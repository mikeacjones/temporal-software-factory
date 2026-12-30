//! Stage-1 `0`-token `Adversarial verification` Brake (`tsf/adversarial-verify`) child
//! `RunWorkflow` execution, `RunnerFault` `1x` fresh-Runner retry, `AdversarialFailed`
//! automated `Rework` wakeup (`+1` epoch strike), and `human_merge`-only `/tsf skip-verify`
//! neutral override (`#46` AC 2 & AC 4, Spec §2.1 #6, §2.3, ADR-0013).

use std::pin::pin;
use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::adversarial::ADVERSARIAL_VERIFY_CHECK_NAME;
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{
    CheckRunConclusion, FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode,
    classify_fault,
};
use tsf_policy::harness::{
    ModelFamily, RoutingPolicyVersion, RoutingTier, preferred_cli_slot_for_policy,
};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AdversarialProbeOutcome, AgentTaskRole, RunProposal};
use tsf_policy::readiness::{
    AutonomousMergeEligibilityInput, is_eligible_for_autonomous_squash_merge,
};
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    AdversarialEffectKind, ExecuteAdversarialStage1Output, FetchAdversarialStage2ContextInput,
    FetchAdversarialStage2ContextOutput, FetchReviewContextInput, FetchReviewContextOutput,
    OrchestratorActivities, PublishAdversarialEffectsInput, PublishAdversarialEffectsOutput,
    ReworkTriggerSpec,
};
use crate::run::{
    RunAdversarialStage1TaskInput, RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput,
};
use crate::select::{RaceOutcome, race_biased};

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::review::compute_review_stall_deadline_ms;
use super::{
    MAX_REWORK_ATTEMPTS_PER_EPOCH, PendingAdversarial, PendingAutonomousMerge,
    PendingLifecycleEffect, PendingReview, PendingSkipVerify, WorkItemWorkflow,
    WorkItemWorkflowInput, allocate_deterministic_run_id, deterministic_workflow_time_ms,
    scoped_adversarial_idempotency_key_with_host, scoped_review_idempotency_key_with_host,
    short_sha,
};

enum ChildAdversarialResult {
    Completed(Box<ExecuteAdversarialStage1Output>),
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
async fn execute_child_adversarial_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    owner: &str,
    repo: &str,
    git_host: Option<&str>,
    base_sha: &str,
    head_sha: &str,
    pr_number: u64,
) -> WorkflowResult<ChildAdversarialResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let (verification_contract, contract_sha256, change_kind_hint) = ctx.state(|s| {
        (
            s.verification_contract.clone(),
            s.contract_sha256.clone(),
            s.last_proposed_change_kind,
        )
    });

    let checkout_target = Some(crate::run::pr_head_checkout_target_for_host(
        git_host,
        owner,
        repo,
        pr_number,
        Some(head_sha.to_string()),
    ));
    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::AdversarialStage1(RunAdversarialStage1TaskInput {
            owner: owner.to_string(),
            repo: repo.to_string(),
            git_host: git_host.map(str::to_string),
            base_sha: base_sha.to_string(),
            head_sha: head_sha.to_string(),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            checkout_target,
            priority: LeasePriority::P1,
            max_project_workitems: input.max_project_workitems,
            verification_contract,
            contract_sha256,
            change_kind_hint,
            autonomy_mode: input.autonomy_mode,
            resolved_plan: None,
        }),
        coordinator_workflow_id: input.coordinator_workflow_id.clone(),
        timing: input.timing,
    };

    let started = ctx
        .start_child_workflow(
            RunWorkflow::run,
            child_input,
            ChildWorkflowOptions::builder()
                .workflow_id(child_wf_id)
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                .cancellation_token(child_token.clone())
                .build(),
        )
        .await?;

    let mut result_fut = pin!(started.result());
    let mut cancelled_by_parent = false;

    loop {
        if cancelled_by_parent {
            let _ = (&mut result_fut).await;
            ctx.state_mut(|s| {
                s.cancelled_adversarial_runs = s.cancelled_adversarial_runs.saturating_add(1);
            });
            return Ok(ChildAdversarialResult::Cancelled);
        }

        match race_biased(
            &mut result_fut,
            ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed),
        )
        .await
        {
            RaceOutcome::First(child_res) => {
                return match child_res {
                    Ok(run_out) => {
                        if run_out.cancelled {
                            ctx.state_mut(|s| {
                                s.cancelled_adversarial_runs =
                                    s.cancelled_adversarial_runs.saturating_add(1);
                            });
                            Ok(ChildAdversarialResult::Cancelled)
                        } else if let Some(adv_out) = run_out.adversarial_stage1_outcome {
                            Ok(ChildAdversarialResult::Completed(Box::new(adv_out)))
                        } else {
                            Ok(ChildAdversarialResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildAdversarialResult::Cancelled),
                };
            }
            RaceOutcome::Second(_) => {
                let checks_enabled =
                    input.enable_check_execution || input.coordinator_workflow_id.is_some();
                let provider_qualified_cancel =
                    ctx.patched(super::P4H_PROVIDER_QUALIFIED_CANCEL_PATCH);
                let companion_queues = ctx.state(|s| s.mailbox_needs_companion_downstream_queues())
                    && ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                let rework_budget_v2 = ctx
                    .state(|s| s.mailbox_has_conflict_rework_signal(input.enable_rework_execution))
                    && ctx.patched(super::REWORK_BUDGET_V2_PATCH);
                let should_cancel = ctx.state_mut(|s| {
                    s.process_mailbox_with_rework_opts_v3(
                        checks_enabled,
                        input.enable_implement_execution,
                        input.enable_rework_execution,
                        ActiveChildRun::Adversarial {
                            owner,
                            repo,
                            git_host,
                            head_sha,
                        },
                        provider_qualified_cancel,
                        companion_queues,
                        false,
                        rework_budget_v2,
                    )
                });
                if should_cancel {
                    child_token.cancel_with_reason(
                        "AdversarialStage1 superseded by newer head_sha, /tsf pause, or workitem closed",
                    );
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

pub(crate) async fn publish_adversarial_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishAdversarialEffectsInput,
) -> WorkflowResult<PublishAdversarialEffectsOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::publish_adversarial_effects,
        req,
        opts
    )?;
    Ok(res)
}

#[allow(clippy::too_many_arguments)]
async fn hydrate_context_if_missing_base(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    owner: &str,
    repo: &str,
    git_host: Option<&str>,
    pr_number: u64,
    issue_number: Option<u64>,
    head_sha: &str,
) -> WorkflowResult<FetchReviewContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(
            OrchestratorActivities::fetch_review_context,
            FetchReviewContextInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: owner.to_string(),
                repo: repo.to_string(),
                git_host: git_host.map(str::to_string),
                kind: input.kind,
                pr_number,
                issue_number,
                head_sha_hint: Some(head_sha.to_string()),
                base_sha_hint: None,
            },
            opts,
        )
        .await?;
    Ok(res)
}

pub(crate) async fn run_adversarial_stage1_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingAdversarial,
) -> WorkflowResult<()> {
    let eff_owner = pending
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = pending
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let is_companion = pending.is_companion(&input.owner, &input.repo);
    let p4h_qualified_review_keys = ctx.patched(super::P4H_PROVIDER_QUALIFIED_REVIEW_KEYS_PATCH);
    let key_host = p4h_qualified_review_keys
        .then_some(pending.target_git_host.as_deref())
        .flatten();

    let idem_key = scoped_adversarial_idempotency_key_with_host(
        key_host,
        pending.target_owner.as_deref(),
        pending.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        pending.pr_number,
        &pending.head_sha,
    );
    if !pending.force && ctx.state(|s| s.adversarial_verified_keys.contains(&idem_key)) {
        return Ok(());
    }

    let mut base_sha = pending
        .base_sha
        .clone()
        .or_else(|| ctx.state(|s| s.last_base_sha.clone()))
        .unwrap_or_default();
    if base_sha.is_empty() {
        let hydrated = hydrate_context_if_missing_base(
            ctx,
            input,
            &eff_owner,
            &eff_repo,
            pending.target_git_host.as_deref(),
            pending.pr_number,
            pending.issue_number,
            &pending.head_sha,
        )
        .await?;
        base_sha = hydrated.base_sha.clone();
        ctx.state_mut(|s| {
            if !is_companion {
                s.last_base_sha = Some(hydrated.base_sha);
                if s.verification_contract.is_none() {
                    s.verification_contract = hydrated.verification_contract;
                    s.contract_sha256 = hydrated.contract_sha256;
                }
            }
        });
    }

    ctx.state_mut(|s| {
        s.phase_label = "running_adversarial_verify".into();
        s.stall_deadline_ms = None;
    });

    loop {
        let adv_out = match execute_child_adversarial_run(
            ctx,
            input,
            &eff_owner,
            &eff_repo,
            pending.target_git_host.as_deref(),
            &base_sha,
            &pending.head_sha,
            pending.pr_number,
        )
        .await?
        {
            ChildAdversarialResult::Completed(out) => *out,
            ChildAdversarialResult::Cancelled => return Ok(()),
        };

        ctx.state_mut(|s| {
            s.force_human_merge |= adv_out.force_human_merge;
        });

        let (epoch_id, contract_sha256, issue_body_sha256) = ctx.state(|s| {
            (
                s.epoch_id,
                s.contract_sha256.clone(),
                s.issue_body_sha256.clone(),
            )
        });
        let short_head = short_sha(&pending.head_sha).to_string();

        // 1. DiskFloorRefused (`0` strikes, `tsf:paused-ops`, global ops alert).
        if let Some(disk) = &adv_out.disk_floor_refused {
            let reason = format!(
                "Host free SSD ({} GiB) is below required {} GiB floor (RunnerFault:DiskFloorRefused)",
                disk.available_gib, disk.floor_gib
            );
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner,
                    repo: eff_repo,
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha,
                    base_sha,
                    epoch_id,
                    pool: input.default_pool,
                    contract_sha256,
                    issue_body_sha256,
                    effect: AdversarialEffectKind::Stage1Outcome {
                        outcome: Box::new(adv_out),
                        conclusion: CheckRunConclusion::ActionRequired,
                        fault_code: Some(FaultCode::DiskFloorRefused),
                        title: format!("{ADVERSARIAL_VERIFY_CHECK_NAME} refused: DiskFloorRefused"),
                        summary: reason.clone(),
                        pinned_status_message: Some(format!("Paused (`tsf:paused-ops`): {reason}")),
                        loud_escalation_message: None,
                        add_labels: vec!["tsf:paused-ops".into()],
                        trigger_global_ops: true,
                    },
                },
            )
            .await?;
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_adversarial_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::DiskFloorRefused);
                s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
            });
            return Ok(());
        }

        // 2. Base-anchored `.tsf.toml` floor violation under `autonomous_squash` -> `PolicyStop:ForbiddenPath` (`0` strikes).
        if let Some(ref forbidden_msg) = adv_out.forbidden_path_failure {
            let msg = forbidden_msg.clone();
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner,
                    repo: eff_repo,
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha,
                    base_sha,
                    epoch_id,
                    pool: input.default_pool,
                    contract_sha256,
                    issue_body_sha256,
                    effect: AdversarialEffectKind::Stage1Outcome {
                        outcome: Box::new(adv_out),
                        conclusion: CheckRunConclusion::ActionRequired,
                        fault_code: Some(FaultCode::ForbiddenPath),
                        title: format!("{ADVERSARIAL_VERIFY_CHECK_NAME} halted (ForbiddenPath)"),
                        summary: msg.clone(),
                        pinned_status_message: Some(format!(
                            "`{ADVERSARIAL_VERIFY_CHECK_NAME}` halted on `{short_head}` (`ForbiddenPath`): {msg}"
                        )),
                        loud_escalation_message: Some(format!(
                            "@{DEFAULT_OPERATOR_LOGIN} `{ADVERSARIAL_VERIFY_CHECK_NAME}` halted (`ForbiddenPath`): {msg}\n\n`0` rework strikes consumed."
                        )),
                        add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                        trigger_global_ops: false,
                    },
                },
            )
            .await?;
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_adversarial_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::ForbiddenPath);
                s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
            });
            return Ok(());
        }

        // 3. Gate-0 PreflightFailure (`CIRefused`) or RunnerFailure (`1x` quiet retry vs halt).
        if let Some(ref pf) = adv_out.preflight_failure {
            let detail = format!("{pf:?}");
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner,
                    repo: eff_repo,
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha,
                    base_sha,
                    epoch_id,
                    pool: input.default_pool,
                    contract_sha256,
                    issue_body_sha256,
                    effect: AdversarialEffectKind::Stage1Outcome {
                        outcome: Box::new(adv_out),
                        conclusion: CheckRunConclusion::ActionRequired,
                        fault_code: Some(FaultCode::CiRefused),
                        title: format!("{ADVERSARIAL_VERIFY_CHECK_NAME} halted (CIRefused)"),
                        summary: detail.clone(),
                        pinned_status_message: Some(format!(
                            "`{ADVERSARIAL_VERIFY_CHECK_NAME}` halted on `{short_head}` (`CIRefused`): {detail}"
                        )),
                        loud_escalation_message: Some(format!(
                            "@{DEFAULT_OPERATOR_LOGIN} `{ADVERSARIAL_VERIFY_CHECK_NAME}` halted (`CIRefused`): {detail}"
                        )),
                        add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                        trigger_global_ops: true,
                    },
                },
            )
            .await?;
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_adversarial_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::CiRefused);
                s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
            });
            return Ok(());
        }

        if let Some(rf) = adv_out.runner_failure {
            let fault = rf.fault_code();
            let consec = ctx.state(|s| s.consecutive_runner_faults);
            let policy = classify_fault(
                fault,
                &FaultContext {
                    consecutive_runner_faults: consec,
                    persistent_transient_duration_ms: 0,
                    quota_wait_duration_ms: None,
                    autonomy_mode: input.autonomy_mode,
                },
            );
            if policy.bucket == FailureBucket::RunnerFault
                && matches!(policy.retry_action, RetryAction::FreshRunnerRetryOnce)
            {
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
                });
                continue;
            }
            let mut labels: Vec<String> = policy
                .surfacing
                .add_labels
                .iter()
                .map(|l| l.as_str().to_string())
                .collect();
            // Never silently halt a WorkItem without operator visibility (Fix #29): whenever
            // Stage-1 transitions to `halted = true`, always surface a pinned status update,
            // a loud escalation comment, and `needs-human` + `tsf:fault` labels.
            if !labels.iter().any(|l| l == "needs-human") {
                labels.push("needs-human".into());
            }
            if !labels.iter().any(|l| l == "tsf:fault") {
                labels.push("tsf:fault".into());
            }
            let summary = adv_out.summary.clone();
            let pinned_msg = Some(format!(
                "`{ADVERSARIAL_VERIFY_CHECK_NAME}` halted on `{short_head}` (`{}`): {summary}",
                fault.as_str()
            ));
            let loud_msg = Some(format!(
                "@{DEFAULT_OPERATOR_LOGIN} `{ADVERSARIAL_VERIFY_CHECK_NAME}` halted (`{}`): {summary}",
                fault.as_str()
            ));
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner,
                    repo: eff_repo,
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha,
                    base_sha,
                    epoch_id,
                    pool: input.default_pool,
                    contract_sha256,
                    issue_body_sha256,
                    effect: AdversarialEffectKind::Stage1Outcome {
                        outcome: Box::new(adv_out),
                        conclusion: CheckRunConclusion::ActionRequired,
                        fault_code: Some(fault),
                        title: format!(
                            "{ADVERSARIAL_VERIFY_CHECK_NAME} halted ({})",
                            fault.as_str()
                        ),
                        summary,
                        pinned_status_message: pinned_msg,
                        loud_escalation_message: loud_msg,
                        add_labels: labels,
                        trigger_global_ops: policy.global_ops.file_tsf_ops_ticket,
                    },
                },
            )
            .await?;
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_adversarial_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(fault);
                s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
            });
            return Ok(());
        }

        // 4. Happy path: Stage-1 `0`-token `Adversarial verification` PASSED!
        if adv_out.passed {
            let carry_forward_adv = if !is_companion {
                ctx.state(|s| {
                    s.clean_rebase_carry_forward
                        .as_ref()
                        .filter(|cf| {
                            cf.target_head_sha == pending.head_sha && cf.epoch_id == s.epoch_id
                        })
                        .cloned()
                })
            } else {
                None
            };
            let carried_stage2 = carry_forward_adv.is_some()
                && ctx.patched("fix-clean-rebase-brake-carry-forward-v1");
            let run_stage2 = if carried_stage2 {
                false
            } else {
                adv_out.stage2_required && ctx.patched("p2d-stage2-adversarial-probe")
            };
            if run_stage2 {
                publish_adversarial_effects(
                    ctx,
                    PublishAdversarialEffectsInput {
                        run_id: adv_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner,
                        repo: eff_repo,
                        git_host: pending.target_git_host.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        contract_sha256,
                        issue_body_sha256,
                        effect: AdversarialEffectKind::Stage1PassedPendingStage2 {
                            outcome: Box::new(adv_out),
                            summary: format!(
                                "Stage-1 `0`-token `{ADVERSARIAL_VERIFY_CHECK_NAME}` passed on `{short_head}`; launching Stage-2 cross-family cold probe..."
                            ),
                        },
                    },
                )
                .await?;

                let p4h_companion_downstream_queues =
                    ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                let parallel_brakes = !is_companion
                    && input.enable_implement_execution
                    && input.kind.is_ticket_workitem()
                    && ctx.state(|s| {
                        let rev_key = scoped_review_idempotency_key_with_host(
                            key_host,
                            pending.target_owner.as_deref(),
                            pending.target_repo.as_deref(),
                            &input.owner,
                            &input.repo,
                            pending.pr_number,
                            &pending.head_sha,
                        );
                        !s.paused && !s.reviewed_keys.contains(&rev_key)
                    })
                    && ctx.patched("fix-parallel-stage2-adversarial-and-review-v1");
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.halted = false;
                    s.last_fault_code = None;
                    s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
                    if s.paused {
                        s.phase_label = "paused_by_operator".into();
                        return;
                    }
                    s.phase_label = if parallel_brakes {
                        "running_parallel_brakes".into()
                    } else {
                        "running_adversarial_stage2".into()
                    };
                    let pr_num = pending.pr_number;
                    let head_sha = pending.head_sha.clone();
                    let issue_num = pending.issue_number;
                    let base_sha_opt = Some(base_sha);
                    s.enqueue_pending_adversarial_stage2(
                        PendingAdversarial {
                            base_sha: base_sha_opt.clone(),
                            ..pending
                        },
                        p4h_companion_downstream_queues,
                    );
                    if parallel_brakes {
                        s.enqueue_pending_review(
                            PendingReview {
                                pr_number: pr_num,
                                head_sha,
                                base_sha: base_sha_opt,
                                issue_number: issue_num.or_else(|| s.resolve_issue_number(None)),
                                force: false,
                                target_owner: None,
                                target_repo: None,
                                target_git_host: None,
                            },
                            p4h_companion_downstream_queues,
                        );
                    }
                });
                return Ok(());
            }

            let summary = if let Some(ref cf) = carry_forward_adv
                && carried_stage2
            {
                let short_prior = short_sha(&cf.prior_head_sha);
                let short_diff = short_sha(&cf.identical_diff_sha256);
                format!(
                    "{}\n\nStage-2 probe carried forward from verified `{short_prior}` after clean host rebase onto `{}` (byte-for-byte identical diff `sha256:{short_diff}`, disjoint base paths).",
                    adv_out.summary,
                    short_sha(&cf.new_base_sha)
                )
            } else {
                adv_out.summary.clone()
            };
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    contract_sha256,
                    issue_body_sha256,
                    effect: AdversarialEffectKind::Stage1Outcome {
                        outcome: Box::new(adv_out),
                        conclusion: CheckRunConclusion::Success,
                        fault_code: None,
                        title: format!("{ADVERSARIAL_VERIFY_CHECK_NAME} passed (Stage-1 0-token)"),
                        summary,
                        pinned_status_message: Some(format!(
                            "`{ADVERSARIAL_VERIFY_CHECK_NAME}` passed on `{short_head}` (`0` tokens)."
                        )),
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                    },
                },
            )
            .await?;

            let p2d_automerge = ctx.patched("p2d-post-review-automerge-and-retro");
            let p4h_companion_downstream_queues =
                ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
            let now_ms = deterministic_workflow_time_ms(ctx);
            let rev_key = scoped_review_idempotency_key_with_host(
                key_host,
                pending.target_owner.as_deref(),
                pending.target_repo.as_deref(),
                &input.owner,
                &input.repo,
                pending.pr_number,
                &pending.head_sha,
            );
            let autonomous_wayfinder_docs_pr = input.kind == WorkItemKind::PrReview
                && input.autonomy_mode == AutonomyMode::AutonomousSquash
                && ctx.state(|s| {
                    tsf_policy::readiness::is_wayfinder_docs_branch(s.branch_name.as_deref())
                })
                && ctx.patched("fix-autonomous-wayfinder-docs-pr-merge-v1");
            ctx.state_mut(|s| {
                s.consecutive_runner_faults = 0;
                s.halted = false;
                s.adversarial_verified_keys.insert(idem_key);
                s.last_adversarial_conclusion = Some(CheckRunConclusion::Success);
                s.last_fault_code = None;
                s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);

                if s.paused {
                    s.phase_label = "paused_by_operator".into();
                    return;
                }

                // Advance to `AutomatedReview` if not yet reviewed on this `(pr_number, head_sha)`.
                match input.kind {
                    WorkItemKind::Delivery | WorkItemKind::Planning => {
                        if input.enable_implement_execution {
                            if !s.reviewed_keys.contains(&rev_key) {
                                s.enqueue_pending_review(
                                    PendingReview {
                                        pr_number: pending.pr_number,
                                        head_sha: pending.head_sha,
                                        base_sha: Some(base_sha),
                                        issue_number: pending
                                            .issue_number
                                            .or_else(|| s.resolve_issue_number(None)),
                                        force: false,
                                        target_owner: pending.target_owner,
                                        target_repo: pending.target_repo,
                                        target_git_host: pending.target_git_host,
                                    },
                                    p4h_companion_downstream_queues,
                                );
                            } else if matches!(
                                s.last_review_conclusion,
                                Some(CheckRunConclusion::Success | CheckRunConclusion::Neutral)
                            ) {
                                let eligible_automerge = p2d_automerge
                                    && !is_companion
                                    && is_eligible_for_autonomous_squash_merge(
                                        &AutonomousMergeEligibilityInput {
                                            autonomy_mode: input.autonomy_mode,
                                            kind: input.kind,
                                            force_human_merge: s.force_human_merge,
                                            head_branch: s.branch_name.as_deref(),
                                            pr_body: None,
                                            paused: s.paused,
                                            halted: s.halted,
                                            check_conclusion: s.last_check_conclusion,
                                            adversarial_conclusion: s.last_adversarial_conclusion,
                                            review_conclusion: s.last_review_conclusion,
                                        },
                                    );
                                if !eligible_automerge {
                                    s.phase_label = "awaiting_human_review".into();
                                    s.stall_deadline_ms = compute_review_stall_deadline_ms(
                                        now_ms,
                                        input.timing.stall_deadline_secs,
                                    );
                                    s.stall_reminded = false;
                                } else {
                                    s.phase_label = "ready_to_autonomous_merge".into();
                                    s.stall_deadline_ms = None;
                                    s.pending_automerge = Some(PendingAutonomousMerge {
                                        pr_number: pending.pr_number,
                                        head_sha: pending.head_sha,
                                        base_sha: Some(base_sha),
                                        issue_number: pending
                                            .issue_number
                                            .or_else(|| s.resolve_issue_number(None)),
                                    });
                                }
                            }
                        } else {
                            s.phase_label = "idle".into();
                        }
                    }
                    WorkItemKind::PrReview => {
                        let should_review =
                            !s.pr_is_draft || s.has_tsf_review_label || autonomous_wayfinder_docs_pr;
                        if input.enable_implement_execution
                            && should_review
                            && !s.reviewed_keys.contains(&rev_key)
                        {
                            s.enqueue_pending_review(
                                PendingReview {
                                    pr_number: pending.pr_number,
                                    head_sha: pending.head_sha,
                                    base_sha: Some(base_sha),
                                    issue_number: None,
                                    force: false,
                                    target_owner: pending.target_owner,
                                    target_repo: pending.target_repo,
                                    target_git_host: pending.target_git_host,
                                },
                                p4h_companion_downstream_queues,
                            );
                        } else if autonomous_wayfinder_docs_pr
                            && !is_companion
                            && p2d_automerge
                            && is_eligible_for_autonomous_squash_merge(
                                &AutonomousMergeEligibilityInput {
                                    autonomy_mode: input.autonomy_mode,
                                    kind: input.kind,
                                    force_human_merge: s.force_human_merge,
                                    head_branch: s.branch_name.as_deref(),
                                    pr_body: None,
                                    paused: s.paused,
                                    halted: s.halted,
                                    check_conclusion: s.last_check_conclusion,
                                    adversarial_conclusion: s.last_adversarial_conclusion,
                                    review_conclusion: s.last_review_conclusion,
                                },
                            )
                        {
                            s.phase_label = "ready_to_autonomous_merge".into();
                            s.stall_deadline_ms = None;
                            s.pending_automerge = Some(PendingAutonomousMerge {
                                pr_number: pending.pr_number,
                                head_sha: pending.head_sha,
                                base_sha: Some(base_sha),
                                issue_number: None,
                            });
                        } else {
                            s.phase_label = "report_only_idle".into();
                        }
                    }
                    WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
                }
            });
            return Ok(());
        }

        // 5. Stage-1 `Adversarial verification` FAILED -> record `Failure` + `adversarial-proof@1`
        //    and wake automated `Rework` (`+1` epoch strike on `Delivery`)!
        let summary = adv_out.summary.clone();
        let failure_reasons = adv_out.failure_reasons.clone();
        let raw_excerpt = adv_out.raw_excerpt.clone();
        publish_adversarial_effects(
            ctx,
            PublishAdversarialEffectsInput {
                run_id: adv_out.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: eff_owner,
                repo: eff_repo,
                git_host: pending.target_git_host.clone(),
                pr_number: pending.pr_number,
                issue_number: pending.issue_number,
                head_sha: pending.head_sha.clone(),
                base_sha,
                epoch_id,
                pool: input.default_pool,
                contract_sha256,
                issue_body_sha256,
                effect: AdversarialEffectKind::Stage1Outcome {
                    outcome: Box::new(adv_out),
                    conclusion: CheckRunConclusion::Failure,
                    fault_code: Some(FaultCode::AdversarialFailed),
                    title: format!("{ADVERSARIAL_VERIFY_CHECK_NAME} failed (Stage-1 0-token)"),
                    summary: summary.clone(),
                    pinned_status_message: Some(format!(
                        "`{ADVERSARIAL_VERIFY_CHECK_NAME}` failed on `{short_head}` (epoch {epoch_id}): {summary}"
                    )),
                    loud_escalation_message: None,
                    add_labels: Vec::new(),
                    trigger_global_ops: false,
                },
            },
        )
        .await?;

        let escalation_enabled = ctx.patched(super::FIX_REWORK_ESCALATION_CONVERGENCE_PATCH);
        let rework_budget_v2 = ctx.patched(super::REWORK_BUDGET_V2_PATCH);
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = 0;
            s.last_adversarial_conclusion = Some(CheckRunConclusion::Failure);
            s.last_fault_code = Some(FaultCode::AdversarialFailed);
            s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);

            if s.paused {
                s.phase_label = "paused_by_operator".into();
                return;
            }
            match input.kind {
                WorkItemKind::Delivery | WorkItemKind::Planning => {
                    s.phase_label = "adversarial_failed".into();
                    if input.enable_rework_execution {
                        s.try_wake_automated_rework_v2(
                            FaultCode::AdversarialFailed,
                            ReworkTriggerSpec::AdversarialFailed {
                                stage: "stage1_zero_token".into(),
                                summary,
                                failure_reasons,
                                excerpt: raw_excerpt,
                                concurrent_review_findings: Vec::new(),
                            },
                            false,
                            escalation_enabled,
                            rework_budget_v2,
                        );
                    }
                }
                WorkItemKind::PrReview => {
                    s.phase_label = "report_only_idle".into();
                    s.stall_deadline_ms = None;
                }
                WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
            }
        });
        return Ok(());
    }
}

/// Execute operator `/tsf skip-verify <reason>` — strictly `human_merge`-only (`#46` AC 4, Spec §2.3)!
pub(crate) async fn run_skip_verify_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    skip: PendingSkipVerify,
) -> WorkflowResult<()> {
    // Refused under `autonomous_squash`!
    if input.autonomy_mode != AutonomyMode::HumanMerge {
        return Ok(());
    }

    let eff_owner = skip
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = skip
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let run_id = allocate_deterministic_run_id(ctx);
    let (operator_login, epoch_id, contract_sha256, issue_body_sha256) = ctx.state(|s| {
        (
            s.operator_login.clone(),
            s.epoch_id,
            s.contract_sha256.clone(),
            s.issue_body_sha256.clone(),
        )
    });
    let base_sha = skip
        .base_sha
        .clone()
        .or_else(|| ctx.state(|s| s.last_base_sha.clone()))
        .unwrap_or_default();

    publish_adversarial_effects(
        ctx,
        PublishAdversarialEffectsInput {
            run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: eff_owner,
            repo: eff_repo,
            git_host: skip.target_git_host.clone(),
            pr_number: skip.pr_number,
            issue_number: skip.issue_number,
            head_sha: skip.head_sha.clone(),
            base_sha: base_sha.clone(),
            epoch_id,
            pool: input.default_pool,
            contract_sha256,
            issue_body_sha256,
            effect: AdversarialEffectKind::SkipVerifyNeutral {
                reason: skip.reason,
                actor: skip.actor,
                operator_login,
            },
        },
    )
    .await?;

    let now_ms = deterministic_workflow_time_ms(ctx);
    let p4h_qualified_review_keys = ctx.patched(super::P4H_PROVIDER_QUALIFIED_REVIEW_KEYS_PATCH);
    let p4h_companion_downstream_queues =
        ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
    let key_host = p4h_qualified_review_keys
        .then_some(skip.target_git_host.as_deref())
        .flatten();
    let adv_key = scoped_adversarial_idempotency_key_with_host(
        key_host,
        skip.target_owner.as_deref(),
        skip.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        skip.pr_number,
        &skip.head_sha,
    );
    let rev_key = scoped_review_idempotency_key_with_host(
        key_host,
        skip.target_owner.as_deref(),
        skip.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        skip.pr_number,
        &skip.head_sha,
    );

    ctx.state_mut(|s| {
        s.adversarial_verified_keys.insert(adv_key);
        s.last_adversarial_conclusion = Some(CheckRunConclusion::Neutral);
        if s.paused {
            return;
        }
        if s.last_check_conclusion == Some(CheckRunConclusion::Success)
            && input.enable_implement_execution
        {
            if !s.reviewed_keys.contains(&rev_key) {
                if input.kind.is_ticket_workitem()
                    || (input.kind == WorkItemKind::PrReview
                        && (!s.pr_is_draft || s.has_tsf_review_label))
                {
                    s.enqueue_pending_review(
                        PendingReview {
                            pr_number: skip.pr_number,
                            head_sha: skip.head_sha,
                            base_sha: (!base_sha.is_empty()).then_some(base_sha),
                            issue_number: skip.issue_number.or_else(|| s.resolve_issue_number(None)),
                            force: false,
                            target_owner: skip.target_owner,
                            target_repo: skip.target_repo,
                            target_git_host: skip.target_git_host,
                        },
                        p4h_companion_downstream_queues,
                    );
                }
            } else if input.kind.is_ticket_workitem()
                && matches!(
                    s.last_review_conclusion,
                    Some(CheckRunConclusion::Success | CheckRunConclusion::Neutral)
                )
            {
                s.phase_label = "awaiting_human_review".into();
                s.stall_deadline_ms =
                    compute_review_stall_deadline_ms(now_ms, input.timing.stall_deadline_secs);
                s.stall_reminded = false;
            }
        }
    });
    Ok(())
}

async fn fetch_adversarial_stage2_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchAdversarialStage2ContextInput,
) -> WorkflowResult<FetchAdversarialStage2ContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(
            OrchestratorActivities::fetch_adversarial_stage2_context,
            req,
            opts,
        )
        .await?;
    Ok(res)
}

/// Prepared Stage-2 `AdversarialVerify` context & task input ready for either serial or
/// parallel execution alongside cold `AutomatedReview` (Fix #53).
pub(crate) struct PreparedAdversarialStage2 {
    pub eff_owner: String,
    pub eff_repo: String,
    pub is_companion: bool,
    pub p4h_qualified_review_keys: bool,
    pub stage2_ctx: FetchAdversarialStage2ContextOutput,
}

pub(crate) async fn prepare_adversarial_stage2_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: &PendingAdversarial,
) -> WorkflowResult<Option<(PreparedAdversarialStage2, RunAgentTaskInput)>> {
    let eff_owner = pending
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = pending
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let is_companion = pending.is_companion(&input.owner, &input.repo);
    let p4h_qualified_review_keys = ctx.patched(super::P4H_PROVIDER_QUALIFIED_REVIEW_KEYS_PATCH);
    let key_host = p4h_qualified_review_keys
        .then_some(pending.target_git_host.as_deref())
        .flatten();

    let idem_key = scoped_adversarial_idempotency_key_with_host(
        key_host,
        pending.target_owner.as_deref(),
        pending.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        pending.pr_number,
        &pending.head_sha,
    );
    if !pending.force && ctx.state(|s| s.adversarial_verified_keys.contains(&idem_key)) {
        return Ok(None);
    }

    let stage2_ctx = fetch_adversarial_stage2_context(
        ctx,
        FetchAdversarialStage2ContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: eff_owner.clone(),
            repo: eff_repo.clone(),
            git_host: pending.target_git_host.clone(),
            kind: input.kind,
            pr_number: pending.pr_number,
            issue_number: pending.issue_number,
            head_sha_hint: Some(pending.head_sha.clone()),
            base_sha_hint: pending.base_sha.clone(),
            pool: input.default_pool,
        },
    )
    .await?;

    ctx.state_mut(|s| {
        s.phase_label = "running_adversarial_stage2".into();
        s.stall_deadline_ms = None;
        if !is_companion {
            s.last_pr_number = Some(stage2_ctx.pr_number);
            s.last_base_sha = Some(stage2_ctx.base_sha.clone());
            if !stage2_ctx.head_branch.is_empty() {
                s.branch_name = Some(stage2_ctx.head_branch.clone());
            }
            if s.verification_contract.is_none() && stage2_ctx.verification_contract.is_some() {
                s.verification_contract = stage2_ctx.verification_contract.clone();
                s.contract_sha256 = stage2_ctx.contract_sha256.clone();
            }
        }
    });

    let coded_by = ctx
        .state(|s| s.last_coding_family)
        .unwrap_or(ModelFamily::Gemini);
    let tier = RoutingTier::CrossFamilyBrake {
        coded_by,
        heavy_origin: true,
    };
    let user_prompt = format!(
        "Stage-2 Cold Adversarial Verification for PR #{}: {}\n\nContext packet staged at /run/context/workitem.md and inline below:\n\n{}",
        stage2_ctx.pr_number, stage2_ctx.pr_title, stage2_ctx.prompt_packet_md
    );
    let checkout_target = Some(crate::run::pr_head_checkout_target_for_host(
        pending.target_git_host.as_deref(),
        &eff_owner,
        &eff_repo,
        stage2_ctx.pr_number,
        Some(stage2_ctx.head_sha.clone()),
    ));
    let routing_policy = if ctx.patched(crate::run::CODEX_ASTRA_HIGH_ROUTING_PATCH) {
        if ctx.patched(crate::run::NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH) {
            RoutingPolicyVersion::NeonClaudeOpus56MediumV3
        } else {
            RoutingPolicyVersion::NeonAstraHighV2
        }
    } else if ctx.patched("codex-astra-routing-v1") {
        RoutingPolicyVersion::CodexAstraMediumV1
    } else {
        RoutingPolicyVersion::LegacyDualCli
    };
    let agent_task = RunAgentTaskInput {
        owner: eff_owner.clone(),
        repo: eff_repo.clone(),
        git_host: pending.target_git_host.clone(),
        role: AgentTaskRole::AdversarialVerify,
        tier,
        base_sha: stage2_ctx.base_sha.clone(),
        head_sha: Some(stage2_ctx.head_sha.clone()),
        system_prompt: stage2_ctx.system_prompt.clone(),
        prompt: user_prompt,
        context_markdown: Some(stage2_ctx.prompt_packet_md.clone()),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs: Vec::new(),
        checkout_target,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot_for_policy(tier, routing_policy)),
        broker_context: Box::new(stage2_ctx.broker_context.clone()),
        priority: LeasePriority::P2,
        max_project_workitems: input.max_project_workitems,
        verification_contract: stage2_ctx.verification_contract.clone(),
        contract_sha256: stage2_ctx.contract_sha256.clone(),
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    Ok(Some((
        PreparedAdversarialStage2 {
            eff_owner,
            eff_repo,
            is_companion,
            p4h_qualified_review_keys,
            stage2_ctx,
        },
        agent_task,
    )))
}

/// Execute Stage-2 cross-family cold `Adversarial verification` (`AgentTaskRole::AdversarialVerify`,
/// `RoutingTier::CrossFamilyBrake`, `--effort high`, P2 lease, zero committed probe edits, and
/// read-only live Simulator / headless Playwright UI runtime probing) (`#52` AC 1, Spec §2.1 #6).
pub(crate) async fn run_adversarial_stage2_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingAdversarial,
) -> WorkflowResult<()> {
    let Some((prepared, agent_task)) = prepare_adversarial_stage2_run(ctx, input, &pending).await?
    else {
        return Ok(());
    };
    let agent_res = execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Adversarial {
            owner: &prepared.eff_owner,
            repo: &prepared.eff_repo,
            git_host: pending.target_git_host.as_deref(),
            head_sha: &prepared.stage2_ctx.head_sha,
        },
        "AdversarialVerify Stage-2 superseded by newer head_sha, /tsf pause, or workitem closed",
    )
    .await?;
    finish_adversarial_stage2_run(ctx, input, pending, prepared, agent_res, false).await
}

pub(crate) async fn finish_adversarial_stage2_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingAdversarial,
    prepared: PreparedAdversarialStage2,
    agent_res: ChildAgentResult,
    suppress_review_enqueue: bool,
) -> WorkflowResult<()> {
    let PreparedAdversarialStage2 {
        eff_owner,
        eff_repo,
        is_companion,
        p4h_qualified_review_keys,
        stage2_ctx,
    } = prepared;
    let key_host = p4h_qualified_review_keys
        .then_some(pending.target_git_host.as_deref())
        .flatten();
    let mut agent_out = match agent_res {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    let (epoch_id, contract_sha256, issue_body_sha256, operator_login) = ctx.state(|s| {
        (
            s.epoch_id,
            s.contract_sha256.clone(),
            s.issue_body_sha256.clone(),
            s.operator_login.clone(),
        )
    });
    let short_head = short_sha(&stage2_ctx.head_sha).to_string();

    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::AdversarialProbeResult(probe) => {
                let survived = probe.outcome == AdversarialProbeOutcome::Survived;
                if survived {
                    let summary = format!(
                        "Stage-2 cross-family cold `{ADVERSARIAL_VERIFY_CHECK_NAME}` survived all `behavioral_criteria` probes on `{short_head}` (ui_grant={}).",
                        stage2_ctx.ui_grant.as_str()
                    );
                    publish_adversarial_effects(
                        ctx,
                        PublishAdversarialEffectsInput {
                            run_id: agent_out.run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            owner: eff_owner.clone(),
                            repo: eff_repo.clone(),
                            git_host: pending.target_git_host.clone(),
                            pr_number: stage2_ctx.pr_number,
                            issue_number: pending.issue_number,
                            head_sha: stage2_ctx.head_sha.clone(),
                            base_sha: stage2_ctx.base_sha.clone(),
                            epoch_id,
                            pool: input.default_pool,
                            contract_sha256,
                            issue_body_sha256,
                            effect: AdversarialEffectKind::Stage2Outcome {
                                proposal: Some(probe),
                                ui_grant: stage2_ctx.ui_grant,
                                harness: agent_out.harness,
                                model: agent_out.model.clone(),
                                duration_ms: agent_out.duration_ms,
                                started_at_ms: agent_out.started_at_ms,
                                finished_at_ms: agent_out.finished_at_ms,
                                usage: agent_out.usage,
                                conclusion: CheckRunConclusion::Success,
                                fault_code: None,
                                title: format!(
                                    "{ADVERSARIAL_VERIFY_CHECK_NAME} passed (Stage-2 cold probe)"
                                ),
                                summary: summary.clone(),
                                pinned_status_message: Some(summary),
                                loud_escalation_message: None,
                                add_labels: Vec::new(),
                                trigger_global_ops: false,
                            },
                        },
                    )
                    .await?;

                    let p2d_automerge = ctx.patched("p2d-post-review-automerge-and-retro");
                    let p4h_companion_downstream_queues =
                        ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                    let autonomous_wayfinder_docs_pr = input.kind == WorkItemKind::PrReview
                        && input.autonomy_mode == AutonomyMode::AutonomousSquash
                        && ctx.state(|s| {
                            tsf_policy::readiness::is_wayfinder_docs_branch(
                                s.branch_name.as_deref(),
                            )
                        })
                        && ctx.patched("fix-autonomous-wayfinder-docs-pr-merge-v1");
                    let now_ms = deterministic_workflow_time_ms(ctx);
                    let live_adv_key = scoped_adversarial_idempotency_key_with_host(
                        key_host,
                        pending.target_owner.as_deref(),
                        pending.target_repo.as_deref(),
                        &input.owner,
                        &input.repo,
                        stage2_ctx.pr_number,
                        &stage2_ctx.head_sha,
                    );
                    let rev_key = scoped_review_idempotency_key_with_host(
                        key_host,
                        pending.target_owner.as_deref(),
                        pending.target_repo.as_deref(),
                        &input.owner,
                        &input.repo,
                        stage2_ctx.pr_number,
                        &stage2_ctx.head_sha,
                    );
                    ctx.state_mut(|s| {
                        s.consecutive_runner_faults = 0;
                        s.halted = false;
                        s.adversarial_verified_keys.insert(live_adv_key);
                        s.last_adversarial_conclusion = Some(CheckRunConclusion::Success);
                        s.last_fault_code = None;
                        s.completed_adversarial_runs =
                            s.completed_adversarial_runs.saturating_add(1);
                        if s.paused {
                            s.phase_label = "paused_by_operator".into();
                            return;
                        }
                        match input.kind {
                            WorkItemKind::Delivery | WorkItemKind::Planning => {
                                if input.enable_implement_execution {
                                    if !s.reviewed_keys.contains(&rev_key) {
                                        if !suppress_review_enqueue {
                                            s.enqueue_pending_review(
                                                PendingReview {
                                                    pr_number: stage2_ctx.pr_number,
                                                    head_sha: stage2_ctx.head_sha,
                                                    base_sha: Some(stage2_ctx.base_sha),
                                                    issue_number: pending
                                                        .issue_number
                                                        .or_else(|| s.resolve_issue_number(None)),
                                                    force: false,
                                                    target_owner: pending.target_owner,
                                                    target_repo: pending.target_repo,
                                                    target_git_host: pending.target_git_host,
                                                },
                                                p4h_companion_downstream_queues,
                                            );
                                        }
                                    } else if matches!(
                                        s.last_review_conclusion,
                                        Some(
                                            CheckRunConclusion::Success
                                                | CheckRunConclusion::Neutral
                                        )
                                    ) {
                                        let eligible_automerge = p2d_automerge
                                            && !is_companion
                                            && is_eligible_for_autonomous_squash_merge(
                                                &AutonomousMergeEligibilityInput {
                                                    autonomy_mode: input.autonomy_mode,
                                                    kind: input.kind,
                                                    force_human_merge: s.force_human_merge,
                                                    head_branch: s.branch_name.as_deref(),
                                                    pr_body: None,
                                                    paused: s.paused,
                                                    halted: s.halted,
                                                    check_conclusion: s.last_check_conclusion,
                                                    adversarial_conclusion: s
                                                        .last_adversarial_conclusion,
                                                    review_conclusion: s.last_review_conclusion,
                                                },
                                            );
                                        if !eligible_automerge {
                                            s.phase_label = "awaiting_human_review".into();
                                            s.stall_deadline_ms = compute_review_stall_deadline_ms(
                                                now_ms,
                                                input.timing.stall_deadline_secs,
                                            );
                                            s.stall_reminded = false;
                                        } else {
                                            s.phase_label = "ready_to_autonomous_merge".into();
                                            s.stall_deadline_ms = None;
                                            s.pending_automerge = Some(PendingAutonomousMerge {
                                                pr_number: stage2_ctx.pr_number,
                                                head_sha: stage2_ctx.head_sha,
                                                base_sha: Some(stage2_ctx.base_sha),
                                                issue_number: pending
                                                    .issue_number
                                                    .or_else(|| s.resolve_issue_number(None)),
                                            });
                                        }
                                    }
                                } else {
                                    s.phase_label = "idle".into();
                                }
                            }
                            WorkItemKind::PrReview => {
                                let should_review = !s.pr_is_draft
                                    || s.has_tsf_review_label
                                    || autonomous_wayfinder_docs_pr;
                                if input.enable_implement_execution
                                    && should_review
                                    && !s.reviewed_keys.contains(&rev_key)
                                {
                                    s.enqueue_pending_review(
                                        PendingReview {
                                            pr_number: stage2_ctx.pr_number,
                                            head_sha: stage2_ctx.head_sha,
                                            base_sha: Some(stage2_ctx.base_sha),
                                            issue_number: None,
                                            force: false,
                                            target_owner: pending.target_owner,
                                            target_repo: pending.target_repo,
                                            target_git_host: pending.target_git_host,
                                        },
                                        p4h_companion_downstream_queues,
                                    );
                                } else if autonomous_wayfinder_docs_pr
                                    && !is_companion
                                    && p2d_automerge
                                    && is_eligible_for_autonomous_squash_merge(
                                        &AutonomousMergeEligibilityInput {
                                            autonomy_mode: input.autonomy_mode,
                                            kind: input.kind,
                                            force_human_merge: s.force_human_merge,
                                            head_branch: s.branch_name.as_deref(),
                                            pr_body: None,
                                            paused: s.paused,
                                            halted: s.halted,
                                            check_conclusion: s.last_check_conclusion,
                                            adversarial_conclusion: s.last_adversarial_conclusion,
                                            review_conclusion: s.last_review_conclusion,
                                        },
                                    )
                                {
                                    s.phase_label = "ready_to_autonomous_merge".into();
                                    s.stall_deadline_ms = None;
                                    s.pending_automerge = Some(PendingAutonomousMerge {
                                        pr_number: stage2_ctx.pr_number,
                                        head_sha: stage2_ctx.head_sha,
                                        base_sha: Some(stage2_ctx.base_sha),
                                        issue_number: None,
                                    });
                                } else {
                                    s.phase_label = "report_only_idle".into();
                                }
                            }
                            WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
                        }
                    });
                    return Ok(());
                }

                // Counterexample found!
                let step = probe
                    .failing_step
                    .clone()
                    .unwrap_or_else(|| "stage2-probe".into());
                let failure_excerpt = probe
                    .failure_excerpt
                    .clone()
                    .unwrap_or_else(|| "Stage-2 cold probe found a counterexample.".into());
                let test_diff = probe.test_diff.clone().unwrap_or_default();
                let summary = format!(
                    "Stage-2 cross-family cold `{ADVERSARIAL_VERIFY_CHECK_NAME}` found counterexample in `{step}`: {failure_excerpt}"
                );
                let combined_rework_excerpt = if test_diff.is_empty() {
                    failure_excerpt.clone()
                } else {
                    format!(
                        "Counterexample probe diff:\n```diff\n{test_diff}\n```\n\nFailure excerpt:\n{failure_excerpt}"
                    )
                };

                publish_adversarial_effects(
                    ctx,
                    PublishAdversarialEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner,
                        repo: eff_repo,
                        git_host: pending.target_git_host.clone(),
                        pr_number: stage2_ctx.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: stage2_ctx.head_sha.clone(),
                        base_sha: stage2_ctx.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        contract_sha256,
                        issue_body_sha256,
                        effect: AdversarialEffectKind::Stage2Outcome {
                            proposal: Some(probe),
                            ui_grant: stage2_ctx.ui_grant,
                            harness: agent_out.harness,
                            model: agent_out.model,
                            duration_ms: agent_out.duration_ms,
                            started_at_ms: agent_out.started_at_ms,
                            finished_at_ms: agent_out.finished_at_ms,
                            usage: agent_out.usage,
                            conclusion: CheckRunConclusion::Failure,
                            fault_code: Some(FaultCode::AdversarialFailed),
                            title: format!(
                                "{ADVERSARIAL_VERIFY_CHECK_NAME} failed (Stage-2 counterexample)"
                            ),
                            summary: summary.clone(),
                            pinned_status_message: Some(format!(
                                "`{ADVERSARIAL_VERIFY_CHECK_NAME}` Stage-2 counterexample on `{short_head}` (epoch {epoch_id}): {summary}"
                            )),
                            loud_escalation_message: None,
                            add_labels: Vec::new(),
                            trigger_global_ops: false,
                        },
                    },
                )
                .await?;

                let escalation_enabled =
                    ctx.patched(super::FIX_REWORK_ESCALATION_CONVERGENCE_PATCH);
                let rework_budget_v2 = ctx.patched(super::REWORK_BUDGET_V2_PATCH);
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.last_adversarial_conclusion = Some(CheckRunConclusion::Failure);
                    s.last_fault_code = Some(FaultCode::AdversarialFailed);
                    s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
                    if s.paused {
                        s.phase_label = "paused_by_operator".into();
                        return;
                    }
                    match input.kind {
                        WorkItemKind::Delivery | WorkItemKind::Planning => {
                            s.phase_label = "adversarial_failed".into();
                            if input.enable_rework_execution {
                                s.try_wake_automated_rework_v2(
                                    FaultCode::AdversarialFailed,
                                    ReworkTriggerSpec::AdversarialFailed {
                                        stage: "stage2_cross_family_probe".into(),
                                        summary,
                                        failure_reasons: vec![failure_excerpt],
                                        excerpt: combined_rework_excerpt,
                                        concurrent_review_findings: Vec::new(),
                                    },
                                    false,
                                    escalation_enabled,
                                    rework_budget_v2,
                                );
                            }
                        }
                        WorkItemKind::PrReview => {
                            s.phase_label = "report_only_idle".into();
                            s.stall_deadline_ms = None;
                        }
                        WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
                    }
                });
                return Ok(());
            }

            other => {
                agent_out.succeeded = false;
                agent_out.fault_code = Some(FaultCode::SchemaProposalInvalid);
                agent_out.error_detail = Some(format!(
                    "AdversarialVerify received disallowed proposal variant '{}'",
                    other.variant_name()
                ));
            }
        }
    }

    // Handle QuotaExhausted on Stage-2 (`<= 24h` zero-slot timer, `0` strikes).
    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);
    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
        match evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms) {
            QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
                publish_adversarial_effects(
                    ctx,
                    PublishAdversarialEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner,
                        repo: eff_repo,
                        git_host: pending.target_git_host.clone(),
                        pr_number: stage2_ctx.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: stage2_ctx.head_sha,
                        base_sha: stage2_ctx.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        contract_sha256,
                        issue_body_sha256,
                        effect: AdversarialEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason: "Stage-2 cold adversarial harness quota exhausted; sleeping until reset"
                                .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_adversarial_stage2 = Some(pending);
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_adversarial_effects(
                    ctx,
                    PublishAdversarialEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner,
                        repo: eff_repo,
                        git_host: pending.target_git_host.clone(),
                        pr_number: stage2_ctx.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: stage2_ctx.head_sha,
                        base_sha: stage2_ctx.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        contract_sha256,
                        issue_body_sha256,
                        effect: AdversarialEffectKind::QuotaPaused {
                            resets_at_ms: agent_out.quota_exhausted_reset_ms,
                            escalate_needs_human: true,
                            operator_login,
                            reason,
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.halted = true;
                    s.phase_label = "halted".into();
                    s.quota_resume_at_ms = None;
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
        }
        return Ok(());
    }

    // Classify remaining faults (`RunnerFault` 1x retry vs `TaskFailure` retry within epoch vs halt).
    let consec = ctx.state(|s| s.consecutive_runner_faults);
    let policy = classify_fault(
        fault_code,
        &FaultContext {
            consecutive_runner_faults: consec,
            persistent_transient_duration_ms: 0,
            quota_wait_duration_ms: None,
            autonomy_mode: input.autonomy_mode,
        },
    );
    if policy.bucket == FailureBucket::RunnerFault
        && matches!(policy.retry_action, RetryAction::FreshRunnerRetryOnce)
    {
        let p4h_companion_downstream_queues =
            ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
            if !s.paused {
                s.enqueue_pending_adversarial_stage2(pending, p4h_companion_downstream_queues);
            }
        });
        return Ok(());
    }

    let message = agent_out.error_detail.unwrap_or_else(|| {
        format!(
            "Stage-2 AdversarialVerify failed with {}",
            fault_code.as_str()
        )
    });

    if matches!(policy.retry_action, RetryAction::WakeRework) {
        let is_standalone_pr = input.kind == WorkItemKind::PrReview;
        publish_adversarial_effects(
            ctx,
            PublishAdversarialEffectsInput {
                run_id: agent_out.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: eff_owner,
                repo: eff_repo,
                git_host: pending.target_git_host.clone(),
                pr_number: stage2_ctx.pr_number,
                issue_number: pending.issue_number,
                head_sha: stage2_ctx.head_sha,
                base_sha: stage2_ctx.base_sha,
                epoch_id,
                pool: input.default_pool,
                contract_sha256,
                issue_body_sha256,
                effect: AdversarialEffectKind::Stage2Outcome {
                    proposal: None,
                    ui_grant: stage2_ctx.ui_grant,
                    harness: agent_out.harness,
                    model: agent_out.model,
                    duration_ms: agent_out.duration_ms,
                    started_at_ms: agent_out.started_at_ms,
                    finished_at_ms: agent_out.finished_at_ms,
                    usage: agent_out.usage,
                    conclusion: CheckRunConclusion::Failure,
                    fault_code: Some(fault_code),
                    title: format!(
                        "{ADVERSARIAL_VERIFY_CHECK_NAME} failed ({})",
                        fault_code.as_str()
                    ),
                    summary: message.clone(),
                    pinned_status_message: Some(message.clone()),
                    loud_escalation_message: is_standalone_pr
                        .then(|| format!("@{operator_login} {message}")),
                    add_labels: if is_standalone_pr {
                        vec!["needs-human".into()]
                    } else {
                        Vec::new()
                    },
                    trigger_global_ops: false,
                },
            },
        )
        .await?;

        let p4h_companion_downstream_queues =
            ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
        let rework_budget_v2 = matches!(input.kind, WorkItemKind::Delivery | WorkItemKind::Planning)
            && ctx.patched(super::REWORK_BUDGET_V2_PATCH);
        ctx.state_mut(|s| {
            s.last_adversarial_conclusion = Some(CheckRunConclusion::Failure);
            s.last_fault_code = Some(fault_code);
            if s.paused {
                s.phase_label = "paused_by_operator".into();
                return;
            }
            match input.kind {
                WorkItemKind::PrReview => {
                    s.phase_label = "report_only_idle".into();
                    s.stall_deadline_ms = None;
                }
                WorkItemKind::Delivery | WorkItemKind::Planning => {
                    let max_attempts = if rework_budget_v2 {
                        s.effective_defect_rework_cap(true, true)
                    } else {
                        MAX_REWORK_ATTEMPTS_PER_EPOCH
                    };
                    if s.rework_attempts_in_epoch >= max_attempts {
                        s.halted = true;
                        s.phase_label = "halted".into();
                        s.last_fault_code = Some(FaultCode::ReworkCapReached);
                        let target_issue = pending
                            .issue_number
                            .or_else(|| s.resolve_issue_number(None))
                            .unwrap_or(stage2_ctx.pr_number);
                        s.pending_lifecycle_effects.push(
                            PendingLifecycleEffect::ReworkCapReached {
                                issue_number: target_issue,
                                pr_number: Some(stage2_ctx.pr_number),
                                triggering_fault: fault_code,
                                attempts: s.rework_attempts_in_epoch,
                                max_attempts,
                            },
                        );
                    } else {
                        s.rework_attempts_in_epoch = s.rework_attempts_in_epoch.saturating_add(1);
                        s.phase_label = "retrying_adversarial_stage2".into();
                        s.enqueue_pending_adversarial_stage2(
                            PendingAdversarial {
                                force: true,
                                ..pending
                            },
                            p4h_companion_downstream_queues,
                        );
                    }
                }
                WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
            }
        });
        return Ok(());
    }

    let add_labels: Vec<String> = policy
        .surfacing
        .add_labels
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    let loud_msg = (policy.surfacing.mode == SurfacingMode::LoudEscalation).then(|| {
        format!(
            "@{operator_login} `{ADVERSARIAL_VERIFY_CHECK_NAME}` Stage-2 halted (`{}`): {message}",
            fault_code.as_str()
        )
    });
    publish_adversarial_effects(
        ctx,
        PublishAdversarialEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: eff_owner,
            repo: eff_repo,
            git_host: pending.target_git_host.clone(),
            pr_number: stage2_ctx.pr_number,
            issue_number: pending.issue_number,
            head_sha: stage2_ctx.head_sha,
            base_sha: stage2_ctx.base_sha,
            epoch_id,
            pool: input.default_pool,
            contract_sha256,
            issue_body_sha256,
            effect: AdversarialEffectKind::Stage2Outcome {
                proposal: None,
                ui_grant: stage2_ctx.ui_grant,
                harness: agent_out.harness,
                model: agent_out.model,
                duration_ms: agent_out.duration_ms,
                started_at_ms: agent_out.started_at_ms,
                finished_at_ms: agent_out.finished_at_ms,
                usage: agent_out.usage,
                conclusion: CheckRunConclusion::ActionRequired,
                fault_code: Some(fault_code),
                title: format!(
                    "{ADVERSARIAL_VERIFY_CHECK_NAME} halted ({})",
                    fault_code.as_str()
                ),
                summary: message.clone(),
                pinned_status_message: Some(message),
                loud_escalation_message: loud_msg,
                add_labels,
                trigger_global_ops: policy.global_ops.file_tsf_ops_ticket,
            },
        },
    )
    .await?;
    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_adversarial_conclusion = Some(CheckRunConclusion::ActionRequired);
        s.last_fault_code = Some(fault_code);
        s.completed_adversarial_runs = s.completed_adversarial_runs.saturating_add(1);
    });
    Ok(())
}
