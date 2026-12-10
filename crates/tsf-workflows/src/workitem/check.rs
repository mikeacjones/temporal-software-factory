//! Deterministic `Check` Brake execution and six-gate pre-fix failure triage for [`WorkItemWorkflow`].

use std::pin::pin;
use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::fault::{
    CheckRunConclusion, FaultCode, FaultContext, SurfacingMode, classify_fault,
};
use tsf_policy::triage::{
    BaseCheckResult, CheckFailureTriageInput, ExitClass, FailureSignatureInput, FlakyRerunOutcome,
    TriageDecision, compute_failure_signature, evaluate_six_gate_triage,
};
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    CiHealthKind, ExecuteCheckRunOutput, LookupBaseCheckCacheInput, OrchestratorActivities,
    PublishCheckEffectsInput,
};
use crate::run::{RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::agent_lifecycle::ActiveChildRun;
use super::{
    FailedCheckContext, PendingCheck, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id,
};

pub(crate) enum ChildCheckResult {
    Completed(Box<ExecuteCheckRunOutput>),
    Cancelled,
}

/// Bundled parameters for launching a single child `Check` `RunWorkflow` (`run/<ulid>`).
pub(crate) struct ChildCheckRequest<'a> {
    pub owner: &'a str,
    pub repo: &'a str,
    pub target_sha: &'a str,
    pub base_sha: Option<String>,
    pub pr_number: Option<u64>,
    pub is_base_check: bool,
    pub watch_head_sha: &'a str,
}

async fn execute_child_check_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    req: ChildCheckRequest<'_>,
) -> WorkflowResult<ChildCheckResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let mut extra_refspecs = Vec::new();
    if let Some(pr) = req.pr_number
        && !req.is_base_check
    {
        extra_refspecs.push(format!("+refs/pull/{pr}/head:refs/pull/{pr}/head"));
    }

    let verification_contract = if req.is_base_check {
        None
    } else {
        ctx.state(|s| s.verification_contract.clone())
    };

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Check(RunCheckTaskInput {
            owner: req.owner.to_string(),
            repo: req.repo.to_string(),
            head_sha: req.target_sha.to_string(),
            base_sha: req.base_sha,
            pr_number: req.pr_number,
            is_base_check: req.is_base_check,
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs,
            priority: LeasePriority::P1,
            max_project_workitems: input.max_project_workitems,
            verification_contract,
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
                s.cancelled_check_runs = s.cancelled_check_runs.saturating_add(1);
            });
            return Ok(ChildCheckResult::Cancelled);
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
                                s.cancelled_check_runs = s.cancelled_check_runs.saturating_add(1);
                            });
                            Ok(ChildCheckResult::Cancelled)
                        } else if let Some(check_out) = run_out.check_outcome {
                            Ok(ChildCheckResult::Completed(Box::new(check_out)))
                        } else {
                            Ok(ChildCheckResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildCheckResult::Cancelled),
                };
            }
            RaceOutcome::Second(_) => {
                let should_cancel = ctx.state_mut(|s| {
                    s.process_mailbox_with_rework(
                        true,
                        input.enable_implement_execution,
                        input.enable_rework_execution,
                        ActiveChildRun::Check {
                            owner: req.owner,
                            repo: req.repo,
                            head_sha: req.watch_head_sha,
                        },
                    )
                });
                if should_cancel {
                    child_token.cancel_with_reason(
                        "superseded by newer head_sha, /tsf pause, or workitem closed",
                    );
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

async fn publish_check_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishCheckEffectsInput,
) -> WorkflowResult<()> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let _ = ctx
        .execute_activity(OrchestratorActivities::publish_check_effects, req, opts)
        .await?;
    Ok(())
}

async fn lookup_base_cache(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    repo: String,
    base_sha: String,
    check_config_sha: String,
) -> WorkflowResult<Option<BaseCheckResult>> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(30))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(
            OrchestratorActivities::lookup_base_check_cache,
            LookupBaseCheckCacheInput {
                repo,
                base_sha,
                check_config_sha,
            },
            opts,
        )
        .await?;
    Ok(res)
}

pub(crate) async fn run_check_with_six_gate_triage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingCheck,
) -> WorkflowResult<()> {
    let eff_owner = pending
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = pending
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let repo_slug = format!("{eff_owner}/{eff_repo}");
    let mut flaky_rerun_outcome: Option<FlakyRerunOutcome> = None;
    let mut base_check_cache: Option<BaseCheckResult> = None;
    let mut current_output: Option<ExecuteCheckRunOutput> = None;

    loop {
        let check_out = match current_output.take() {
            Some(out) => out,
            None => match execute_child_check_run(
                ctx,
                input,
                ChildCheckRequest {
                    owner: &eff_owner,
                    repo: &eff_repo,
                    target_sha: &pending.head_sha,
                    base_sha: pending.base_sha.clone(),
                    pr_number: pending.pr_number,
                    is_base_check: false,
                    watch_head_sha: &pending.head_sha,
                },
            )
            .await?
            {
                ChildCheckResult::Completed(out) => *out,
                ChildCheckResult::Cancelled => return Ok(()),
            },
        };

        let epoch_id = ctx.state(|s| s.epoch_id);
        ctx.state_mut(|s| {
            s.force_human_merge |= check_out.force_human_merge;
            s.adversarial_enabled = check_out.adversarial_enabled;
        });

        // Base-anchored `.tsf.toml` policy floor relaxation under `autonomous_squash` ->
        // `PolicyStop:ForbiddenPath` (`0` strikes, loud escalation, `ActionRequired`, `#46` AC 2).
        if let Some(ref forbidden_msg) = check_out.forbidden_path_failure {
            let reason = forbidden_msg.clone();
            publish_check_effects(
                ctx,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: pending.base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    check_config_sha: check_out.check_config_sha.clone(),
                    is_base_check: false,
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::ActionRequired,
                    ci_health_kind: CiHealthKind::Refused,
                    fault_code: Some(FaultCode::ForbiddenPath),
                    failing_step: check_out.failing_step.clone(),
                    failure_sig_hash: None,
                    title: "tsf/check halted (ForbiddenPath)".into(),
                    summary: reason.clone(),
                    excerpt: check_out.raw_excerpt.clone(),
                    duration_ms: check_out.duration_ms,
                    started_at_ms: check_out.started_at_ms,
                    finished_at_ms: check_out.finished_at_ms,
                    pinned_status_message: Some(format!(
                        "`tsf/check` halted on `{}` (`ForbiddenPath`): {reason}",
                        short_sha(&pending.head_sha)
                    )),
                    loud_escalation_message: Some(format!(
                        "@{DEFAULT_OPERATOR_LOGIN} `tsf/check` halted (`ForbiddenPath`): {reason}\n\n`0` rework strikes consumed."
                    )),
                    add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                    trigger_global_ops: false,
                    step_results: check_out.step_results.clone(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_check_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::ForbiddenPath);
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            });
            return Ok(());
        }

        // Happy path: all deterministic checks passed!
        if check_out.passed {
            publish_check_effects(
                ctx,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: pending.base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    check_config_sha: check_out.check_config_sha.clone(),
                    is_base_check: false,
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::Success,
                    ci_health_kind: CiHealthKind::Pass,
                    fault_code: None,
                    failing_step: None,
                    failure_sig_hash: None,
                    title: "tsf/check passed".into(),
                    summary: format!(
                        "All {} check step(s) passed on `{}`.",
                        check_out.step_results.len(),
                        short_sha(&pending.head_sha)
                    ),
                    excerpt: check_out.raw_excerpt.clone(),
                    duration_ms: check_out.duration_ms,
                    started_at_ms: check_out.started_at_ms,
                    finished_at_ms: check_out.finished_at_ms,
                    pinned_status_message: Some(format!(
                        "`tsf/check` passed on `{}` ({} step(s)).",
                        short_sha(&pending.head_sha),
                        check_out.step_results.len()
                    )),
                    loud_escalation_message: None,
                    add_labels: Vec::new(),
                    trigger_global_ops: false,
                    step_results: check_out.step_results.clone(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.consecutive_runner_faults = 0;
                s.halted = false;
                s.phase_label = "idle".into();
                s.last_check_conclusion = Some(CheckRunConclusion::Success);
                s.last_fault_code = None;
                s.last_failed_check = None;
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            });
            return Ok(());
        }

        // Host free-SSD floor (< 80 GiB) refusal -> RunnerFault:DiskFloorRefused (0 strikes, tsf:ops + terminal-notifier)
        if let Some(disk) = &check_out.disk_floor_refused {
            let reason = format!(
                "Host free SSD ({} GiB) is below required {} GiB floor (RunnerFault:DiskFloorRefused)",
                disk.available_gib, disk.floor_gib
            );
            publish_check_effects(
                ctx,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: pending.base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    check_config_sha: check_out.check_config_sha.clone(),
                    is_base_check: false,
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::ActionRequired,
                    ci_health_kind: CiHealthKind::Refused,
                    fault_code: Some(FaultCode::DiskFloorRefused),
                    failing_step: None,
                    failure_sig_hash: None,
                    title: "tsf/check refused: DiskFloorRefused".into(),
                    summary: reason.clone(),
                    excerpt: reason.clone(),
                    duration_ms: check_out.duration_ms,
                    started_at_ms: check_out.started_at_ms,
                    finished_at_ms: check_out.finished_at_ms,
                    pinned_status_message: Some(format!("Paused (`tsf:paused-ops`): {reason}")),
                    loud_escalation_message: None,
                    add_labels: vec!["tsf:paused-ops".into()],
                    trigger_global_ops: true,
                    step_results: check_out.step_results.clone(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.halted = true;
                s.last_check_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::DiskFloorRefused);
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            });
            return Ok(());
        }

        // Evaluate six-gate pre-fix failure triage (Spec §2.3).
        let (seen_sigs, consec_faults) = ctx.state(|s| {
            (
                s.seen_signatures_in_epoch.clone(),
                s.consecutive_runner_faults,
            )
        });

        let effective_base_cache = if pending.base_sha.is_none() && base_check_cache.is_none() {
            // If no base_sha was supplied by the trigger, treat Gate 5 as passed so we don't spin.
            Some(BaseCheckResult::Passed)
        } else {
            base_check_cache.clone()
        };

        let triage_input = CheckFailureTriageInput {
            check_step: check_out
                .failing_step
                .clone()
                .unwrap_or_else(|| "check".into()),
            base_sha: pending.base_sha.clone().unwrap_or_default(),
            exit_code: check_out.exit_code,
            raw_output: check_out.raw_excerpt.clone(),
            failing_identifiers: Vec::new(),
            preflight_failure: check_out.preflight_failure.clone(),
            runner_failure: check_out.runner_failure,
            consecutive_runner_faults: consec_faults,
            seen_signatures_in_epoch: seen_sigs,
            flaky_reruns_allowed: check_out.flaky_reruns_allowed,
            flaky_rerun_outcome,
            base_check_cache: effective_base_cache,
            autonomy_mode: input.autonomy_mode,
        };

        let decision = evaluate_six_gate_triage(&triage_input);
        match decision {
            TriageDecision::RetryFreshRunner { .. } => {
                // Gate 1: quiet 1x retry on a fresh disposable Runner (0 strikes).
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
                });
                continue;
            }

            TriageDecision::RequestFlakyRerun { .. } => {
                // Gate 4: 1x fresh-Runner flaky rerun at head_sha (0 strikes).
                match execute_child_check_run(
                    ctx,
                    input,
                    ChildCheckRequest {
                        owner: &eff_owner,
                        repo: &eff_repo,
                        target_sha: &pending.head_sha,
                        base_sha: pending.base_sha.clone(),
                        pr_number: pending.pr_number,
                        is_base_check: false,
                        watch_head_sha: &pending.head_sha,
                    },
                )
                .await?
                {
                    ChildCheckResult::Cancelled => return Ok(()),
                    ChildCheckResult::Completed(rerun_out) => {
                        if rerun_out.passed {
                            flaky_rerun_outcome = Some(FlakyRerunOutcome::Passed);
                            current_output = Some(check_out);
                        } else {
                            flaky_rerun_outcome = Some(FlakyRerunOutcome::Failed);
                            current_output = Some(*rerun_out);
                        }
                    }
                }
            }

            TriageDecision::ResolvedAsFlake {
                failure_sig_hash, ..
            } => {
                // Gate 4 passed on rerun -> mark tsf/check success, record flake-sighting@1 & ci_health=flake!
                publish_check_effects(
                    ctx,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: pending.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha.clone(),
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion: CheckRunConclusion::Success,
                        ci_health_kind: CiHealthKind::Flake,
                        fault_code: None,
                        failing_step: check_out.failing_step.clone(),
                        failure_sig_hash: Some(failure_sig_hash.clone()),
                        title: "tsf/check passed (flaky rerun green)".into(),
                        summary: format!(
                            "Initial failure on step `{}` passed on Gate-4 fresh-Runner rerun (sig `{}`).",
                            check_out.failing_step.as_deref().unwrap_or("check"),
                            &failure_sig_hash[..failure_sig_hash.len().min(12)]
                        ),
                        excerpt: check_out.raw_excerpt.clone(),
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` passed on `{}` after 1× Gate-4 flaky rerun (`flake-sighting@1` recorded).",
                            short_sha(&pending.head_sha)
                        )),
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                        step_results: check_out.step_results.clone(),
                    },
                )
                .await?;

                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.halted = false;
                    s.last_check_conclusion = Some(CheckRunConclusion::Success);
                    s.last_fault_code = None;
                    s.last_failed_check = None;
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                });
                return Ok(());
            }

            TriageDecision::RequestBaseCheck { base_sha, .. } => {
                // Gate 5: Look up `(repo, base_sha, check_config_sha)` in `base_check_cache` first.
                let cached = lookup_base_cache(
                    ctx,
                    repo_slug.clone(),
                    base_sha.clone(),
                    check_out.check_config_sha.clone(),
                )
                .await?;

                if let Some(hit) = cached {
                    base_check_cache = Some(hit);
                    current_output = Some(check_out);
                    continue;
                }

                // Cache miss: execute clean-room `Check` on `base_sha` once across all Work items.
                match execute_child_check_run(
                    ctx,
                    input,
                    ChildCheckRequest {
                        owner: &eff_owner,
                        repo: &eff_repo,
                        target_sha: &base_sha,
                        base_sha: None,
                        pr_number: pending.pr_number,
                        is_base_check: true,
                        watch_head_sha: &pending.head_sha,
                    },
                )
                .await?
                {
                    ChildCheckResult::Cancelled => return Ok(()),
                    ChildCheckResult::Completed(base_out) => {
                        let (base_result, base_sig, base_conclusion, base_health) =
                            if base_out.passed {
                                (
                                    BaseCheckResult::Passed,
                                    None,
                                    CheckRunConclusion::Success,
                                    CiHealthKind::Pass,
                                )
                            } else {
                                let sig = compute_failure_signature(&FailureSignatureInput {
                                    check_step: base_out
                                        .failing_step
                                        .clone()
                                        .unwrap_or_else(|| "check".into()),
                                    exit_class: ExitClass::from_exit_code(base_out.exit_code),
                                    raw_output: base_out.raw_excerpt.clone(),
                                    failing_identifiers: Vec::new(),
                                });
                                (
                                    BaseCheckResult::Failed {
                                        failing_step: base_out.failing_step.clone(),
                                        failure_sig_hash: Some(sig.hash.clone()),
                                    },
                                    Some(sig.hash),
                                    CheckRunConclusion::Failure,
                                    CiHealthKind::Fail,
                                )
                            };

                        // Persist `base_check_cache` row in `runs-ledger.db` (without posting a PR Check Run for base_sha).
                        publish_check_effects(
                            ctx,
                            PublishCheckEffectsInput {
                                run_id: base_out.run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: input.owner.clone(),
                                repo: input.repo.clone(),
                                pr_number: pending.pr_number,
                                issue_number: pending.issue_number,
                                head_sha: base_sha.clone(),
                                base_sha: Some(base_sha.clone()),
                                epoch_id,
                                pool: input.default_pool,
                                check_config_sha: if base_out.check_config_sha.is_empty() {
                                    check_out.check_config_sha.clone()
                                } else {
                                    base_out.check_config_sha.clone()
                                },
                                is_base_check: true,
                                publish_github_check: false,
                                conclusion: base_conclusion,
                                ci_health_kind: base_health,
                                fault_code: None,
                                failing_step: base_out.failing_step.clone(),
                                failure_sig_hash: base_sig,
                                title: "Gate-5 base_sha verification".into(),
                                summary: format!(
                                    "Base branch `{}` verification {}",
                                    short_sha(&base_sha),
                                    if base_out.passed { "passed" } else { "failed" }
                                ),
                                excerpt: base_out.raw_excerpt.clone(),
                                duration_ms: base_out.duration_ms,
                                started_at_ms: base_out.started_at_ms,
                                finished_at_ms: base_out.finished_at_ms,
                                pinned_status_message: None,
                                loud_escalation_message: None,
                                add_labels: Vec::new(),
                                trigger_global_ops: false,
                                step_results: base_out.step_results.clone(),
                            },
                        )
                        .await?;

                        base_check_cache = Some(base_result);
                        current_output = Some(check_out);
                    }
                }
            }

            TriageDecision::Halt {
                gate,
                fault,
                conclusion,
                failure_sig_hash,
                reason,
                triggers_autonomy_demotion,
            } => {
                let policy = classify_fault(
                    fault,
                    &FaultContext {
                        consecutive_runner_faults: consec_faults,
                        persistent_transient_duration_ms: 0,
                        quota_wait_duration_ms: None,
                        autonomy_mode: input.autonomy_mode,
                    },
                );
                let labels: Vec<String> = policy
                    .surfacing
                    .add_labels
                    .iter()
                    .map(|l| l.as_str().to_string())
                    .collect();
                let loud_msg = if policy.surfacing.mode == SurfacingMode::LoudEscalation {
                    Some(format!(
                        "@{DEFAULT_OPERATOR_LOGIN} `tsf/check` halted at Gate {gate} (`{}`): {reason}\n\n`0` rework strikes consumed.",
                        fault.as_str()
                    ))
                } else {
                    None
                };
                let health_kind = match fault {
                    FaultCode::CiRefused
                    | FaultCode::DiskFloorRefused
                    | FaultCode::RunnerOom
                    | FaultCode::StartFailed
                    | FaultCode::RunnerReaped => CiHealthKind::Refused,
                    _ => CiHealthKind::Fail,
                };

                publish_check_effects(
                    ctx,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: pending.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha.clone(),
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion,
                        ci_health_kind: health_kind,
                        fault_code: Some(fault),
                        failing_step: check_out.failing_step.clone(),
                        failure_sig_hash,
                        title: format!("tsf/check halted ({})", fault.as_str()),
                        summary: reason.clone(),
                        excerpt: check_out.raw_excerpt.clone(),
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` halted on `{}` at Gate {gate} (`{}`): {reason}",
                            short_sha(&pending.head_sha),
                            fault.as_str()
                        )),
                        loud_escalation_message: loud_msg,
                        add_labels: labels,
                        trigger_global_ops: policy.global_ops.file_tsf_ops_ticket
                            || triggers_autonomy_demotion,
                        step_results: check_out.step_results.clone(),
                    },
                )
                .await?;

                ctx.state_mut(|s| {
                    s.halted = true;
                    s.last_check_conclusion = Some(conclusion);
                    s.last_fault_code = Some(fault);
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                });
                return Ok(());
            }

            TriageDecision::WakeRework {
                fault,
                failure_sig_hash,
            } => {
                // Survived all 6 gates: real, reproducible, newly introduced, non-duplicate code failure.
                publish_check_effects(
                    ctx,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: pending.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha.clone(),
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion: CheckRunConclusion::Failure,
                        ci_health_kind: CiHealthKind::Fail,
                        fault_code: Some(fault),
                        failing_step: check_out.failing_step.clone(),
                        failure_sig_hash: Some(failure_sig_hash.clone()),
                        title: format!(
                            "tsf/check failed: {}",
                            check_out.failing_step.as_deref().unwrap_or("check")
                        ),
                        summary: format!(
                            "Reproducible failure on `{}` survived all 6 triage gates (sig `{}`).",
                            short_sha(&pending.head_sha),
                            &failure_sig_hash[..failure_sig_hash.len().min(12)]
                        ),
                        excerpt: check_out.raw_excerpt.clone(),
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` failed on `{}` (step `{}`, epoch {epoch_id}).",
                            short_sha(&pending.head_sha),
                            check_out.failing_step.as_deref().unwrap_or("check")
                        )),
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                        step_results: check_out.step_results.clone(),
                    },
                )
                .await?;

                let failed_ctx = FailedCheckContext {
                    check_run_id: format!("check-{}", check_out.run_id),
                    failing_step: check_out
                        .failing_step
                        .clone()
                        .unwrap_or_else(|| "check".into()),
                    exit_code: check_out.exit_code,
                    excerpt: check_out.raw_excerpt.clone(),
                };
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.seen_signatures_in_epoch.insert(failure_sig_hash);
                    s.last_check_conclusion = Some(CheckRunConclusion::Failure);
                    s.last_fault_code = Some(fault);
                    s.last_failed_check = Some(failed_ctx);
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                });
                return Ok(());
            }
        }
    }
}

fn short_sha(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}
