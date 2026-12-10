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
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    AdversarialEffectKind, ExecuteAdversarialStage1Output, FetchReviewContextInput,
    FetchReviewContextOutput, OrchestratorActivities, PublishAdversarialEffectsInput,
    PublishAdversarialEffectsOutput, ReworkTriggerSpec,
};
use crate::run::{RunAdversarialStage1TaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::agent_lifecycle::ActiveChildRun;
use super::review::compute_review_stall_deadline_ms;
use super::{
    PendingAdversarial, PendingReview, PendingSkipVerify, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id, deterministic_workflow_time_ms,
    scoped_adversarial_idempotency_key, scoped_review_idempotency_key,
};

enum ChildAdversarialResult {
    Completed(Box<ExecuteAdversarialStage1Output>),
    Cancelled,
}

async fn execute_child_adversarial_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    owner: &str,
    repo: &str,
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

    let extra_refspecs = vec![format!(
        "+refs/pull/{pr_number}/head:refs/pull/{pr_number}/head"
    )];
    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::AdversarialStage1(RunAdversarialStage1TaskInput {
            owner: owner.to_string(),
            repo: repo.to_string(),
            base_sha: base_sha.to_string(),
            head_sha: head_sha.to_string(),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs,
            priority: LeasePriority::P1,
            max_project_workitems: input.max_project_workitems,
            verification_contract,
            contract_sha256,
            change_kind_hint,
            autonomy_mode: input.autonomy_mode,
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
                let should_cancel = ctx.state_mut(|s| {
                    s.process_mailbox_with_rework(
                        checks_enabled,
                        input.enable_implement_execution,
                        input.enable_rework_execution,
                        ActiveChildRun::Adversarial {
                            owner,
                            repo,
                            head_sha,
                        },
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

async fn publish_adversarial_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishAdversarialEffectsInput,
) -> WorkflowResult<PublishAdversarialEffectsOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::publish_adversarial_effects, req, opts)
        .await?;
    Ok(res)
}

async fn hydrate_context_if_missing_base(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    owner: &str,
    repo: &str,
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

    let idem_key = scoped_adversarial_idempotency_key(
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
            let labels: Vec<String> = policy
                .surfacing
                .add_labels
                .iter()
                .map(|l| l.as_str().to_string())
                .collect();
            let summary = adv_out.summary.clone();
            let loud_msg = (policy.surfacing.mode == SurfacingMode::LoudEscalation).then(|| {
                format!(
                    "@{DEFAULT_OPERATOR_LOGIN} `{ADVERSARIAL_VERIFY_CHECK_NAME}` halted (`{}`): {summary}",
                    fault.as_str()
                )
            });
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner,
                    repo: eff_repo,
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
                        pinned_status_message: None,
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
            let summary = adv_out.summary.clone();
            publish_adversarial_effects(
                ctx,
                PublishAdversarialEffectsInput {
                    run_id: adv_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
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

            let now_ms = deterministic_workflow_time_ms(ctx);
            let rev_key = scoped_review_idempotency_key(
                pending.target_owner.as_deref(),
                pending.target_repo.as_deref(),
                &input.owner,
                &input.repo,
                pending.pr_number,
                &pending.head_sha,
            );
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
                    WorkItemKind::Delivery => {
                        if input.enable_implement_execution {
                            if !s.reviewed_keys.contains(&rev_key) {
                                s.pending_review = Some(PendingReview {
                                    pr_number: pending.pr_number,
                                    head_sha: pending.head_sha,
                                    base_sha: Some(base_sha),
                                    issue_number: pending
                                        .issue_number
                                        .or_else(|| s.resolve_issue_number(None)),
                                    force: false,
                                    target_owner: pending.target_owner,
                                    target_repo: pending.target_repo,
                                });
                            } else if matches!(
                                s.last_review_conclusion,
                                Some(CheckRunConclusion::Success | CheckRunConclusion::Neutral)
                            ) {
                                if input.autonomy_mode == AutonomyMode::HumanMerge
                                    || s.force_human_merge
                                {
                                    s.phase_label = "awaiting_human_review".into();
                                    s.stall_deadline_ms = compute_review_stall_deadline_ms(
                                        now_ms,
                                        input.timing.stall_deadline_secs,
                                    );
                                    s.stall_reminded = false;
                                } else {
                                    s.phase_label = "ready_to_autonomous_merge".into();
                                    s.stall_deadline_ms = None;
                                }
                            }
                        } else {
                            s.phase_label = "idle".into();
                        }
                    }
                    WorkItemKind::PrReview => {
                        let should_review = !s.pr_is_draft || s.has_tsf_review_label;
                        if input.enable_implement_execution
                            && should_review
                            && !s.reviewed_keys.contains(&rev_key)
                        {
                            s.pending_review = Some(PendingReview {
                                pr_number: pending.pr_number,
                                head_sha: pending.head_sha,
                                base_sha: Some(base_sha),
                                issue_number: None,
                                force: false,
                                target_owner: pending.target_owner,
                                target_repo: pending.target_repo,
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
                WorkItemKind::Delivery => {
                    s.phase_label = "adversarial_failed".into();
                    if input.enable_rework_execution {
                        s.try_wake_automated_rework(
                            FaultCode::AdversarialFailed,
                            ReworkTriggerSpec::AdversarialFailed {
                                stage: "stage1_zero_token".into(),
                                summary,
                                failure_reasons,
                                excerpt: raw_excerpt,
                            },
                            false,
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
    let adv_key = scoped_adversarial_idempotency_key(
        skip.target_owner.as_deref(),
        skip.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        skip.pr_number,
        &skip.head_sha,
    );
    let rev_key = scoped_review_idempotency_key(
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
                if input.kind == WorkItemKind::Delivery
                    || (input.kind == WorkItemKind::PrReview
                        && (!s.pr_is_draft || s.has_tsf_review_label))
                {
                    s.pending_review = Some(PendingReview {
                        pr_number: skip.pr_number,
                        head_sha: skip.head_sha,
                        base_sha: (!base_sha.is_empty()).then_some(base_sha),
                        issue_number: skip
                            .issue_number
                            .or_else(|| s.resolve_issue_number(None)),
                        force: false,
                        target_owner: skip.target_owner,
                        target_repo: skip.target_repo,
                    });
                }
            } else if input.kind == WorkItemKind::Delivery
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

fn short_sha(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}
