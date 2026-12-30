//! Shared child Agent `RunWorkflow` execution, mailbox race cancellation,
//! `<= 24h` zero-slot quota pause routing, and fault classification for
//! [`WorkItemWorkflow`] (`Implement`, `Rework`, and `AutomatedReview`).

use std::pin::pin;

use temporalio_workflow::{
    ChildWorkflowCancellationType, ChildWorkflowOptions, WorkflowCancellationToken,
    WorkflowContext, WorkflowResult,
};
use tsf_policy::fault::{
    FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode, classify_fault,
};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::workitem::WorkItemKind;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ExecuteAgentRunOutput, ImplementEffectKind, PublishImplementEffectsInput,
    PublishImplementEffectsOutput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::implement::publish_implement_effects;
use super::{
    CompanionWorkItemState, MAX_REWORK_ATTEMPTS_PER_EPOCH, PendingCheck, PendingRework,
    WorkItemWorkflow, WorkItemWorkflowInput, allocate_deterministic_run_id,
    companion_target_matches_compat, deterministic_workflow_time_ms,
};

/// Describes the currently executing child `RunWorkflow` while draining incoming signals.
///
/// Per Spec §2.3 (`L537`), `/tsf pause` and superseded-SHA events cancel active `Check` (and
/// read-only `AutomatedReview`) Brake Runs, whereas paid in-flight coding Runs (`Implement` /
/// `Rework`) are only cancelled if the entire Work item is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveChildRun<'a> {
    None,
    Check {
        owner: &'a str,
        repo: &'a str,
        git_host: Option<&'a str>,
        head_sha: &'a str,
    },
    Adversarial {
        owner: &'a str,
        repo: &'a str,
        git_host: Option<&'a str>,
        head_sha: &'a str,
    },
    Coding,
    Explore,
    Review {
        owner: &'a str,
        repo: &'a str,
        git_host: Option<&'a str>,
        head_sha: &'a str,
    },
}

pub(crate) enum ChildAgentResult {
    Completed(Box<ExecuteAgentRunOutput>),
    Cancelled,
}

/// Start a serialized child Agent `RunWorkflow` (`run/<ulid>`) and race its completion against
/// incoming mailbox signals (`process_mailbox_with_rework`).
pub(crate) async fn execute_child_agent_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    agent_task: RunAgentTaskInput,
    active_run: ActiveChildRun<'_>,
    cancel_reason: &'static str,
) -> WorkflowResult<ChildAgentResult> {
    let role = agent_task.role;
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Agent(agent_task),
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
            record_cancelled_agent_run(ctx, role);
            return Ok(ChildAgentResult::Cancelled);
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
                            record_cancelled_agent_run(ctx, role);
                            Ok(ChildAgentResult::Cancelled)
                        } else if let Some(agent_out) = run_out.agent_outcome {
                            Ok(ChildAgentResult::Completed(Box::new(agent_out)))
                        } else {
                            Ok(ChildAgentResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildAgentResult::Cancelled),
                };
            }
            RaceOutcome::Second(_) => {
                let checks_enabled =
                    input.enable_check_execution || input.coordinator_workflow_id.is_some();
                let provider_qualified_cancel = matches!(
                    active_run,
                    ActiveChildRun::Review { .. } | ActiveChildRun::Adversarial { .. }
                ) && ctx.patched(super::P4H_PROVIDER_QUALIFIED_CANCEL_PATCH);
                let companion_queues = ctx.state(|s| s.mailbox_needs_companion_downstream_queues())
                    && ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                let dedupe_ready_burst = ctx
                    .state(|s| s.mailbox_has_ready_label_burst_while_exploring(active_run))
                    && ctx.patched(super::P4H_DEDUPE_READY_BURST_AND_EXPLORE_HALT_PATCH);
                let rework_budget_v2 = ctx
                    .state(|s| s.mailbox_has_conflict_rework_signal(input.enable_rework_execution))
                    && ctx.patched(super::REWORK_BUDGET_V2_PATCH);
                let should_cancel = ctx.state_mut(|s| {
                    s.process_mailbox_with_rework_opts_v3(
                        checks_enabled,
                        input.enable_implement_execution,
                        input.enable_rework_execution,
                        active_run,
                        provider_qualified_cancel,
                        companion_queues,
                        dedupe_ready_burst,
                        rework_budget_v2,
                    )
                });
                if should_cancel {
                    child_token.cancel_with_reason(cancel_reason);
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

/// Launch and await two read-only child Agent `RunWorkflow`s concurrently (e.g., Stage-2
/// `AdversarialVerify` + cold `AutomatedReview` on the exact same immutable `head_sha`, Fix #53)
/// using deterministic `race_biased` polling while still honouring mailbox cancellation signals.
pub(crate) async fn execute_parallel_child_agent_runs(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    task_a: RunAgentTaskInput,
    task_b: RunAgentTaskInput,
    active_run_a: ActiveChildRun<'_>,
    active_run_b: ActiveChildRun<'_>,
    cancel_reason: &'static str,
) -> WorkflowResult<(ChildAgentResult, ChildAgentResult)> {
    let role_a = task_a.role;
    let role_b = task_b.role;

    let run_id_a = allocate_deterministic_run_id(ctx);
    let token_a = WorkflowCancellationToken::new();
    let started_a = ctx
        .start_child_workflow(
            RunWorkflow::run,
            RunWorkflowInput {
                run_id: run_id_a,
                workitem_id: Some(input.workitem_id.clone()),
                project_id: input.project_id.clone(),
                task_kind: RunTaskKind::Agent(task_a),
                coordinator_workflow_id: input.coordinator_workflow_id.clone(),
                timing: input.timing,
            },
            ChildWorkflowOptions::builder()
                .workflow_id(run_id_a.workflow_id())
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                .cancellation_token(token_a.clone())
                .build(),
        )
        .await?;

    let run_id_b = allocate_deterministic_run_id(ctx);
    let token_b = WorkflowCancellationToken::new();
    let started_b = ctx
        .start_child_workflow(
            RunWorkflow::run,
            RunWorkflowInput {
                run_id: run_id_b,
                workitem_id: Some(input.workitem_id.clone()),
                project_id: input.project_id.clone(),
                task_kind: RunTaskKind::Agent(task_b),
                coordinator_workflow_id: input.coordinator_workflow_id.clone(),
                timing: input.timing,
            },
            ChildWorkflowOptions::builder()
                .workflow_id(run_id_b.workflow_id())
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                .cancellation_token(token_b.clone())
                .build(),
        )
        .await?;

    let mut fut_a = pin!(started_a.result());
    let mut fut_b = pin!(started_b.result());
    let mut res_a: Option<ChildAgentResult> = None;
    let mut res_b: Option<ChildAgentResult> = None;
    let mut cancelled_by_parent = false;

    let classify = |ctx: &mut WorkflowContext<WorkItemWorkflow>,
                    role: AgentTaskRole,
                    child_res: Result<crate::run::RunWorkflowOutput, _>|
     -> ChildAgentResult {
        match child_res {
            Ok(run_out) => {
                if run_out.cancelled {
                    record_cancelled_agent_run(ctx, role);
                    ChildAgentResult::Cancelled
                } else if let Some(agent_out) = run_out.agent_outcome {
                    ChildAgentResult::Completed(Box::new(agent_out))
                } else {
                    ChildAgentResult::Cancelled
                }
            }
            Err(_) => ChildAgentResult::Cancelled,
        }
    };

    loop {
        if res_a.is_some() && res_b.is_some() {
            return Ok((res_a.take().unwrap(), res_b.take().unwrap()));
        }
        if cancelled_by_parent {
            if res_a.is_none() {
                let _ = (&mut fut_a).await;
                record_cancelled_agent_run(ctx, role_a);
                res_a = Some(ChildAgentResult::Cancelled);
            }
            if res_b.is_none() {
                let _ = (&mut fut_b).await;
                record_cancelled_agent_run(ctx, role_b);
                res_b = Some(ChildAgentResult::Cancelled);
            }
            return Ok((
                res_a.unwrap_or(ChildAgentResult::Cancelled),
                res_b.unwrap_or(ChildAgentResult::Cancelled),
            ));
        }

        let mailbox_triggered = match (res_a.is_none(), res_b.is_none()) {
            (true, true) => {
                match race_biased(
                    race_biased(&mut fut_a, &mut fut_b),
                    ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed),
                )
                .await
                {
                    RaceOutcome::First(RaceOutcome::First(out_a)) => {
                        res_a = Some(classify(ctx, role_a, out_a));
                        false
                    }
                    RaceOutcome::First(RaceOutcome::Second(out_b)) => {
                        res_b = Some(classify(ctx, role_b, out_b));
                        false
                    }
                    RaceOutcome::Second(_) => true,
                }
            }
            (true, false) => {
                match race_biased(
                    &mut fut_a,
                    ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed),
                )
                .await
                {
                    RaceOutcome::First(out_a) => {
                        res_a = Some(classify(ctx, role_a, out_a));
                        false
                    }
                    RaceOutcome::Second(_) => true,
                }
            }
            (false, true) => {
                match race_biased(
                    &mut fut_b,
                    ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed),
                )
                .await
                {
                    RaceOutcome::First(out_b) => {
                        res_b = Some(classify(ctx, role_b, out_b));
                        false
                    }
                    RaceOutcome::Second(_) => true,
                }
            }
            (false, false) => false,
        };

        if mailbox_triggered {
            let checks_enabled =
                input.enable_check_execution || input.coordinator_workflow_id.is_some();
            let provider_qualified_cancel =
                ctx.patched(super::P4H_PROVIDER_QUALIFIED_CANCEL_PATCH);
            let companion_queues = ctx.state(|s| s.mailbox_needs_companion_downstream_queues())
                && ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
            let rework_budget_v2 = ctx
                .state(|s| s.mailbox_has_conflict_rework_signal(input.enable_rework_execution))
                && ctx.patched(super::REWORK_BUDGET_V2_PATCH);
            let active_for_cancel = if res_a.is_none() {
                active_run_a
            } else {
                active_run_b
            };
            let should_cancel = ctx.state_mut(|s| {
                s.process_mailbox_with_rework_opts_v3(
                    checks_enabled,
                    input.enable_implement_execution,
                    input.enable_rework_execution,
                    active_for_cancel,
                    provider_qualified_cancel,
                    companion_queues,
                    false,
                    rework_budget_v2,
                )
            });
            if should_cancel {
                if res_a.is_none() {
                    token_a.cancel_with_reason(cancel_reason);
                }
                if res_b.is_none() {
                    token_b.cancel_with_reason(cancel_reason);
                }
                cancelled_by_parent = true;
            }
        }
    }
}

fn record_cancelled_agent_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    role: AgentTaskRole,
) {
    match role {
        AgentTaskRole::AutomatedReview => {
            ctx.state_mut(|s| {
                s.cancelled_review_runs = s.cancelled_review_runs.saturating_add(1);
            });
        }
        AgentTaskRole::Rework => {
            ctx.state_mut(|s| {
                s.cancelled_rework_runs = s.cancelled_rework_runs.saturating_add(1);
            });
        }
        AgentTaskRole::Explore => {
            ctx.state_mut(|s| {
                s.cancelled_explore_runs = s.cancelled_explore_runs.saturating_add(1);
            });
        }
        _ => {}
    }
}

/// Record any published `companion_working` repo PRs/SHAs on [`WorkItemWorkflow`], and when the
/// Run published **only** companion changes (`pub_out.head_sha.is_none()`), queue companion
/// `Check` Brake runs when `!s.paused` without clobbering `primary` state.
///
/// (When `pub_out.head_sha.is_some()`, the primary `PendingCheck` already checks and publishes
/// across both `primary` and all modified `companion_working` sibling checkouts in one coordinated Run.)
pub(crate) fn apply_published_companion_repos(
    s: &mut WorkItemWorkflow,
    pub_out: &PublishImplementEffectsOutput,
    issue_number: Option<u64>,
) {
    let companion_only_publish = pub_out.head_sha.is_none();
    for repo_eff in &pub_out.published_repos {
        if repo_eff.is_primary {
            continue;
        }
        let key = s.resolve_companion_state_key(
            repo_eff.git_host.as_deref(),
            &repo_eff.owner,
            &repo_eff.repo,
        );
        if companion_only_publish {
            if !s.paused {
                s.enqueue_companion_check(PendingCheck {
                    head_sha: repo_eff.head_sha.clone(),
                    base_sha: Some(repo_eff.base_sha.clone()),
                    pr_number: Some(repo_eff.pr_number),
                    issue_number,
                    target_owner: Some(repo_eff.owner.clone()),
                    target_repo: Some(repo_eff.repo.clone()),
                    target_git_host: repo_eff.git_host.clone(),
                    refresh_verification_contract: false,
                });
            }
        } else {
            // Coordinated multi-repo primary Check covers this companion SHA; clear any stale
            // pre-publish companion check queued for this repo while Coding was in flight.
            // Uses `companion_target_matches_compat` so BOTH legacy `ff248e0` (`None` queued +
            // `Some("github")` published) AND `3456406` (`Some("forgejo_local")` queued +
            // `Some("github")` published) preserve identical historical reconciliation!
            s.pending_companion_checks.retain(|c| {
                !companion_target_matches_compat(
                    c.target_git_host.as_deref(),
                    c.target_owner.as_deref(),
                    c.target_repo.as_deref(),
                    repo_eff.git_host.as_deref(),
                    Some(repo_eff.owner.as_str()),
                    Some(repo_eff.repo.as_str()),
                )
            });
        }
        s.companion_repos.insert(
            key,
            CompanionWorkItemState {
                owner: repo_eff.owner.clone(),
                repo: repo_eff.repo.clone(),
                git_host: repo_eff.git_host.clone(),
                pr_number: Some(repo_eff.pr_number),
                active_head_sha: Some(repo_eff.head_sha.clone()),
                base_sha: Some(repo_eff.base_sha.clone()),
                last_auto_checked_sha: Some(repo_eff.head_sha.clone()),
                pr_is_draft: true,
            },
        );
    }
}

pub(crate) enum CodingRetryTarget {
    Implement { issue_number: u64 },
    Rework(Box<PendingRework>),
}

/// Surface a disallowed proposal variant returned by a coding Run (`Implement` or `Rework`).
pub(crate) async fn handle_disallowed_coding_proposal(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    agent_out: &ExecuteAgentRunOutput,
    proposal: &RunProposal,
    effective_issue_number: u64,
    task_role: AgentTaskRole,
) -> WorkflowResult<()> {
    let (epoch_id, operator_login) = ctx.state(|s| (s.epoch_id, s.operator_login.clone()));
    let role_label = match task_role {
        AgentTaskRole::Rework => "Rework",
        _ => "Implement",
    };
    let msg = format!(
        "{role_label} received disallowed proposal variant '{}'",
        proposal.variant_name()
    );
    publish_implement_effects(
        ctx,
        PublishImplementEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number: effective_issue_number,
            epoch_id,
            pool: input.default_pool,
            task_role: Some(task_role),
            harness: agent_out.harness,
            model: agent_out.model.clone(),
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage.clone(),
            effect: ImplementEffectKind::Fault {
                fault_code: FaultCode::SchemaProposalInvalid,
                message: msg,
                loud_escalation: true,
                operator_login,
                add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                trigger_global_ops: false,
            },
        },
    )
    .await?;
    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(FaultCode::SchemaProposalInvalid);
    });
    Ok(())
}

/// Unified `QuotaExhausted` (`<= 24h` zero-slot timer), `RunnerFault` (`1x` quiet retry),
/// `WakeRework` strike accounting, and terminal `ImplementEffectKind::Fault` surfacing for
/// coding Runs (`Implement` and `Rework`).
pub(crate) async fn handle_coding_agent_failure(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    agent_out: ExecuteAgentRunOutput,
    effective_issue_number: u64,
    task_role: AgentTaskRole,
    retry_target: CodingRetryTarget,
) -> WorkflowResult<()> {
    let (epoch_id, operator_login) = ctx.state(|s| (s.epoch_id, s.operator_login.clone()));
    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);

    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
        let sleep_reason = match task_role {
            AgentTaskRole::Rework => "rework harness quota exhausted; sleeping until reset",
            _ => "all eligible harness quota pools exhausted; sleeping until reset",
        };
        match evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms) {
            QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
                publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: effective_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: Some(task_role),
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ImplementEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason: sleep_reason.into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    if let CodingRetryTarget::Rework(pending) = retry_target {
                        s.quota_resume_rework = Some(*pending);
                    }
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: effective_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: Some(task_role),
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ImplementEffectKind::QuotaPaused {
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
    let role_label = match task_role {
        AgentTaskRole::Rework => "Rework",
        _ => "Implement",
    };
    let raw_detail = agent_out
        .error_detail
        .clone()
        .unwrap_or_else(|| format!("{role_label} failed with {}", fault_code.as_str()));

    if policy.bucket == FailureBucket::RunnerFault
        && matches!(policy.retry_action, RetryAction::FreshRunnerRetryOnce)
    {
        if ctx.patched(super::P4H_RECORD_CODING_RETRY_LEDGER_PATCH) {
            let retry_message = format!(
                "{role_label} hit {} (retrying on fresh runner): {raw_detail}",
                fault_code.as_str()
            );
            publish_implement_effects(
                ctx,
                PublishImplementEffectsInput {
                    run_id: agent_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    issue_number: effective_issue_number,
                    epoch_id,
                    pool: input.default_pool,
                    task_role: Some(task_role),
                    harness: agent_out.harness,
                    model: agent_out.model,
                    duration_ms: agent_out.duration_ms,
                    started_at_ms: agent_out.started_at_ms,
                    finished_at_ms: agent_out.finished_at_ms,
                    usage: agent_out.usage,
                    effect: ImplementEffectKind::Fault {
                        fault_code,
                        message: retry_message,
                        loud_escalation: false,
                        operator_login,
                        add_labels: vec![],
                        trigger_global_ops: false,
                    },
                },
            )
            .await?;
        }
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
            if !s.paused {
                match retry_target {
                    CodingRetryTarget::Implement { issue_number } => {
                        s.pending_implement = Some(issue_number);
                    }
                    CodingRetryTarget::Rework(pending) => {
                        s.pending_rework = Some(*pending);
                    }
                }
            }
        });
        return Ok(());
    }

    if let CodingRetryTarget::Rework(pending) = &retry_target
        && input.kind == WorkItemKind::Delivery
        && matches!(policy.retry_action, RetryAction::WakeRework)
        && !ctx.state(|s| s.paused)
    {
        if ctx.patched(super::P4H_RECORD_CODING_RETRY_LEDGER_PATCH) {
            let next_attempt = ctx
                .state(|s| s.rework_attempts_in_epoch)
                .saturating_add(1);
            let retry_message = format!(
                "{role_label} attempt {next_attempt}/{MAX_REWORK_ATTEMPTS_PER_EPOCH} failed with {} (retrying in epoch): {raw_detail}",
                fault_code.as_str()
            );
            publish_implement_effects(
                ctx,
                PublishImplementEffectsInput {
                    run_id: agent_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    issue_number: effective_issue_number,
                    epoch_id,
                    pool: input.default_pool,
                    task_role: Some(task_role),
                    harness: agent_out.harness,
                    model: agent_out.model,
                    duration_ms: agent_out.duration_ms,
                    started_at_ms: agent_out.started_at_ms,
                    finished_at_ms: agent_out.finished_at_ms,
                    usage: agent_out.usage,
                    effect: ImplementEffectKind::Fault {
                        fault_code,
                        message: retry_message,
                        loud_escalation: false,
                        operator_login,
                        add_labels: vec![],
                        trigger_global_ops: false,
                    },
                },
            )
            .await?;
        }
        let trigger = pending.trigger.clone();
        let allow_rebase = pending.allow_force_with_lease_rebase;
        let escalation_enabled = ctx.patched(super::FIX_REWORK_ESCALATION_CONVERGENCE_PATCH);
        let rework_budget_v2 = ctx.patched(super::REWORK_BUDGET_V2_PATCH);
        ctx.state_mut(|s| {
            s.try_wake_automated_rework_v2(
                fault_code,
                trigger,
                allow_rebase,
                escalation_enabled,
                rework_budget_v2,
            );
        });
        return Ok(());
    }

    let p2_implement_retry_and_loud_halt = ctx.patched("p2-implement-retry-and-loud-halt");

    if p2_implement_retry_and_loud_halt
        && let CodingRetryTarget::Implement { issue_number } = retry_target
        && input.kind == WorkItemKind::Delivery
        && matches!(policy.retry_action, RetryAction::WakeRework)
        && !ctx.state(|s| s.paused)
    {
        if ctx.state(|s| s.rework_attempts_in_epoch < MAX_REWORK_ATTEMPTS_PER_EPOCH) {
            let attempt = ctx.state_mut(|s| {
                s.rework_attempts_in_epoch = s.rework_attempts_in_epoch.saturating_add(1);
                s.last_fault_code = Some(fault_code);
                s.rework_attempts_in_epoch
            });
            let retry_message = format!(
                "{role_label} attempt {attempt}/{MAX_REWORK_ATTEMPTS_PER_EPOCH} failed with {} (retrying in epoch): {raw_detail}",
                fault_code.as_str()
            );
            publish_implement_effects(
                ctx,
                PublishImplementEffectsInput {
                    run_id: agent_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    issue_number: effective_issue_number,
                    epoch_id,
                    pool: input.default_pool,
                    task_role: Some(task_role),
                    harness: agent_out.harness,
                    model: agent_out.model,
                    duration_ms: agent_out.duration_ms,
                    started_at_ms: agent_out.started_at_ms,
                    finished_at_ms: agent_out.finished_at_ms,
                    usage: agent_out.usage,
                    effect: ImplementEffectKind::Fault {
                        fault_code,
                        message: retry_message,
                        loud_escalation: false,
                        operator_login,
                        add_labels: vec![],
                        trigger_global_ops: false,
                    },
                },
            )
            .await?;
            ctx.state_mut(|s| {
                if !s.paused && !s.closed {
                    s.pending_implement = Some(issue_number);
                    s.phase_label = "implement_queued".into();
                }
            });
            return Ok(());
        } else {
            let attempts = ctx.state(|s| s.rework_attempts_in_epoch);
            let cap_message = format!(
                "{role_label} exhausted {attempts}/{MAX_REWORK_ATTEMPTS_PER_EPOCH} in-epoch retries after {}: {raw_detail}",
                fault_code.as_str()
            );
            publish_implement_effects(
                ctx,
                PublishImplementEffectsInput {
                    run_id: agent_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    issue_number: effective_issue_number,
                    epoch_id,
                    pool: input.default_pool,
                    task_role: Some(task_role),
                    harness: agent_out.harness,
                    model: agent_out.model,
                    duration_ms: agent_out.duration_ms,
                    started_at_ms: agent_out.started_at_ms,
                    finished_at_ms: agent_out.finished_at_ms,
                    usage: agent_out.usage,
                    effect: ImplementEffectKind::Fault {
                        fault_code: FaultCode::ReworkCapReached,
                        message: cap_message,
                        loud_escalation: true,
                        operator_login,
                        add_labels: vec!["needs-human".into()],
                        trigger_global_ops: false,
                    },
                },
            )
            .await?;
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_fault_code = Some(FaultCode::ReworkCapReached);
            });
            return Ok(());
        }
    }

    let mut add_labels: Vec<String> = policy
        .surfacing
        .add_labels
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    let mut loud = policy.surfacing.mode == SurfacingMode::LoudEscalation;
    if p2_implement_retry_and_loud_halt {
        loud = true;
        if !add_labels.iter().any(|l| l == "needs-human") {
            add_labels.push("needs-human".into());
        }
    }
    let message = raw_detail;

    publish_implement_effects(
        ctx,
        PublishImplementEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number: effective_issue_number,
            epoch_id,
            pool: input.default_pool,
            task_role: Some(task_role),
            harness: agent_out.harness,
            model: agent_out.model,
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage,
            effect: ImplementEffectKind::Fault {
                fault_code,
                message,
                loud_escalation: loud,
                operator_login,
                add_labels,
                trigger_global_ops: policy.global_ops.file_tsf_ops_ticket,
            },
        },
    )
    .await?;

    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
    });
    Ok(())
}

#[cfg(test)]
mod round19_replay_tests {
    use super::*;
    use crate::activities::PublishedRepoEffect;

    #[test]
    fn apply_published_companion_repos_preserves_pre_patch_replay_and_isolates_post_patch_hosts() {
        let mut pre_patch_wf = WorkItemWorkflow {
            primary_owner: "org".into(),
            primary_repo: "app".into(),
            ..Default::default()
        };
        pre_patch_wf.pending_companion_checks.push(PendingCheck {
            head_sha: "old-sha".into(),
            base_sha: Some("base".into()),
            pr_number: Some(11),
            issue_number: Some(1),
            target_owner: Some("org".into()),
            target_repo: Some("lib".into()),
            target_git_host: None,
            refresh_verification_contract: false,
        });

        let pub_out = PublishImplementEffectsOutput {
            run_id: tsf_policy::id::RunId::from_parts(1_700_000_000_001, 1),
            published_pr: true,
            pr_number: Some(10),
            pr_url: Some("https://github.com/org/app/pull/10".into()),
            branch_name: Some("tsf/issue-1".into()),
            head_sha: Some("primary-head".into()),
            base_sha: Some("primary-base".into()),
            pinned_comment_id: None,
            fault_code: None,
            fault_detail: None,
            observed_remote_head_sha: None,
            force_human_merge: false,
            published_repos: vec![PublishedRepoEffect {
                is_primary: false,
                owner: "org".into(),
                repo: "lib".into(),
                git_host: Some("github".into()),
                pr_number: 11,
                pr_url: Some("https://github.com/org/lib/pull/11".into()),
                branch_name: "tsf/issue-1".into(),
                head_sha: "new-sha".into(),
                base_sha: "base".into(),
            }],
        };

        // Legacy `ff248e0` coordinated publication: clears legacy `target_git_host: None`
        // entry identically so replay never schedules an extra child workflow!
        apply_published_companion_repos(&mut pre_patch_wf, &pub_out, Some(1));
        assert!(
            pre_patch_wf.pending_companion_checks.is_empty(),
            "legacy target_git_host=None queued check MUST clear on coordinated publish"
        );
        assert!(pre_patch_wf.companion_repos.contains_key("github:org/lib"));

        // Legacy `ff248e0` companion-only publication: `None` queued + `Some("github")` published
        // collapses to 1 entry instead of creating duplicates!
        let mut comp_only_wf = WorkItemWorkflow {
            primary_owner: "org".into(),
            primary_repo: "app".into(),
            ..Default::default()
        };
        comp_only_wf.pending_companion_checks.push(PendingCheck {
            head_sha: "old-sha".into(),
            base_sha: Some("base".into()),
            pr_number: Some(11),
            issue_number: Some(1),
            target_owner: Some("org".into()),
            target_repo: Some("lib".into()),
            target_git_host: None,
            refresh_verification_contract: false,
        });
        let mut comp_only_pub = pub_out.clone();
        comp_only_pub.head_sha = None;
        apply_published_companion_repos(&mut comp_only_wf, &comp_only_pub, Some(1));
        assert_eq!(
            comp_only_wf.pending_companion_checks.len(),
            1,
            "legacy target_git_host=None queued check + companion-only publish MUST collapse to 1 entry"
        );
        assert_eq!(
            comp_only_wf.pending_companion_checks[0]
                .target_git_host
                .as_deref(),
            Some("github")
        );

        // `3456406` & post-P4H coordinated publication: clears `github:org/lib` while preserving
        // distinct host `forgejo_local:org/lib`!
        let mut post_patch_wf = WorkItemWorkflow {
            primary_owner: "org".into(),
            primary_repo: "app".into(),
            ..Default::default()
        };
        post_patch_wf.pending_companion_checks.push(PendingCheck {
            head_sha: "old-gh".into(),
            base_sha: Some("base".into()),
            pr_number: Some(11),
            issue_number: Some(1),
            target_owner: Some("org".into()),
            target_repo: Some("lib".into()),
            target_git_host: Some("github".into()),
            refresh_verification_contract: false,
        });
        post_patch_wf.pending_companion_checks.push(PendingCheck {
            head_sha: "old-fj".into(),
            base_sha: Some("base".into()),
            pr_number: Some(22),
            issue_number: Some(1),
            target_owner: Some("org".into()),
            target_repo: Some("lib".into()),
            target_git_host: Some("forgejo_local".into()),
            refresh_verification_contract: false,
        });

        apply_published_companion_repos(&mut post_patch_wf, &pub_out, Some(1));
        assert_eq!(post_patch_wf.pending_companion_checks.len(), 1);
        assert_eq!(
            post_patch_wf.pending_companion_checks[0]
                .target_git_host
                .as_deref(),
            Some("forgejo_local")
        );
        assert!(post_patch_wf.companion_repos.contains_key("github:org/lib"));
    }

    #[test]
    fn round21_companion_skip_review_and_versioned_cancel_isolate_same_slug_primary_review() {
        use super::super::{PendingReview, WorkItemSignal};

        // P1-4: Primary `github:org/lib` + companion `forgejo_local:org/lib`.
        // Skipping `forgejo_local:org/lib` MUST NOT cancel active primary Review or clear primary pending_review!
        let mut wf = WorkItemWorkflow {
            workitem_id: "workitem/org/lib/issue/50".into(),
            primary_owner: "org".into(),
            primary_repo: "lib".into(),
            kind: Some(WorkItemKind::Delivery),
            operator_login: "mikeacjones".into(),
            ..Default::default()
        };
        wf.companion_repos.insert(
            "forgejo_local:org/lib".into(),
            CompanionWorkItemState {
                owner: "org".into(),
                repo: "lib".into(),
                git_host: Some("forgejo_local".into()),
                pr_number: Some(22),
                active_head_sha: Some("fj-sha".into()),
                base_sha: Some("fj-base".into()),
                last_auto_checked_sha: None,
                pr_is_draft: true,
            },
        );
        wf.pending_review = Some(PendingReview {
            pr_number: 10,
            head_sha: "gh-sha".into(),
            base_sha: Some("gh-base".into()),
            issue_number: Some(50),
            force: false,
            target_owner: None,
            target_repo: None,
            target_git_host: None,
        });
        wf.mailbox.push(WorkItemSignal {
            delivery_id: "d-r21-skip-fj".into(),
            event_type: "issue_comment".into(),
            action: Some("created".into()),
            sender: Some("mikeacjones".into()),
            comment_body: Some("/tsf skip-review companion only".into()),
            pr_number: Some(22),
            issue_number: Some(50),
            by_human: Some(true),
            source_owner: Some("org".into()),
            source_repo: Some("lib".into()),
            source_git_host: Some("forgejo_local".into()),
            ..Default::default()
        });
        let cancelled = wf.process_mailbox_with_rework_cancel(
            true,
            true,
            false,
            ActiveChildRun::Review {
                owner: "org",
                repo: "lib",
                git_host: None,
                head_sha: "gh-sha",
            },
            true,
        );
        assert!(
            !cancelled,
            "companion forgejo_local /tsf skip-review MUST NOT cancel primary github Review"
        );
        assert!(
            wf.pending_review.is_some(),
            "companion forgejo_local /tsf skip-review MUST NOT clear primary pending_review"
        );
        assert_eq!(
            wf.pending_companion_skip_reviews
                .first()
                .and_then(|s| s.target_git_host.as_deref()),
            Some("forgejo_local")
        );

        // P1-3: Versioned supersession cancellation preserves pre-patch replay (`false`) while
        // isolating cross-provider same-slug Review on fresh patched runs (`true`).
        let superseding_sig = WorkItemSignal {
            delivery_id: "d-r21-fj-push".into(),
            event_type: "pull_request".into(),
            action: Some("synchronize".into()),
            sender: Some("mikeacjones".into()),
            pr_number: Some(22),
            issue_number: Some(50),
            head_sha: Some("fj-sha-2".into()),
            base_sha: Some("fj-base".into()),
            by_human: Some(true),
            source_owner: Some("org".into()),
            source_repo: Some("lib".into()),
            source_git_host: Some("forgejo_local".into()),
            ..Default::default()
        };
        let make_wf = || {
            let mut w = WorkItemWorkflow {
                workitem_id: "workitem/org/lib/issue/50".into(),
                primary_owner: "org".into(),
                primary_repo: "lib".into(),
                kind: Some(WorkItemKind::Delivery),
                operator_login: "mikeacjones".into(),
                ..Default::default()
            };
            w.companion_repos.insert(
                "forgejo_local:org/lib".into(),
                CompanionWorkItemState {
                    owner: "org".into(),
                    repo: "lib".into(),
                    git_host: Some("forgejo_local".into()),
                    pr_number: Some(22),
                    active_head_sha: Some("fj-sha".into()),
                    base_sha: Some("fj-base".into()),
                    last_auto_checked_sha: None,
                    pr_is_draft: true,
                },
            );
            w
        };
        let mut wf_pre = make_wf();
        wf_pre.mailbox.push(superseding_sig.clone());
        assert!(
            wf_pre.process_mailbox_with_rework_cancel(
                true,
                true,
                false,
                ActiveChildRun::Review {
                    owner: "org",
                    repo: "lib",
                    git_host: None,
                    head_sha: "gh-sha",
                },
                false,
            ),
            "pre-patch replay (provider_qualified_cancel=false) preserves legacy slug cancellation"
        );
        let mut wf_post = make_wf();
        wf_post.mailbox.push(superseding_sig);
        assert!(
            !wf_post.process_mailbox_with_rework_cancel(
                true,
                true,
                false,
                ActiveChildRun::Review {
                    owner: "org",
                    repo: "lib",
                    git_host: None,
                    head_sha: "gh-sha",
                },
                true,
            ),
            "post-patch (provider_qualified_cancel=true) isolates forgejo_local push from github Review"
        );
    }

    #[test]
    fn round22_rework_clears_companion_queues_and_batched_skips_preserve_all_targets() {
        use super::super::{PendingAdversarial, PendingCheck, PendingReview, WorkItemSignal};

        let make_wf = || {
            let mut w = WorkItemWorkflow {
                workitem_id: "workitem/org/app/issue/52".into(),
                primary_owner: "org".into(),
                primary_repo: "app".into(),
                kind: Some(WorkItemKind::Delivery),
                operator_login: "mikeacjones".into(),
                autonomy_mode: Some(tsf_policy::config::AutonomyMode::HumanMerge),
                last_pr_number: Some(10),
                active_head_sha: Some("primary-sha".into()),
                ..Default::default()
            };
            w.companion_repos.insert(
                "github:org/lib".into(),
                CompanionWorkItemState {
                    owner: "org".into(),
                    repo: "lib".into(),
                    git_host: Some("github".into()),
                    pr_number: Some(11),
                    active_head_sha: Some("gh-lib-sha".into()),
                    base_sha: Some("base".into()),
                    last_auto_checked_sha: None,
                    pr_is_draft: true,
                },
            );
            w.companion_repos.insert(
                "forgejo_local:org/lib".into(),
                CompanionWorkItemState {
                    owner: "org".into(),
                    repo: "lib".into(),
                    git_host: Some("forgejo_local".into()),
                    pr_number: Some(22),
                    active_head_sha: Some("fj-lib-sha".into()),
                    base_sha: Some("base".into()),
                    last_auto_checked_sha: None,
                    pr_is_draft: true,
                },
            );
            w
        };

        // P2-3: `/tsf rework` clears ALL companion verification queues (check, review,
        // adversarial Stage-1, adversarial Stage-2).
        let mut wf_rework = make_wf();
        wf_rework.pending_companion_checks.push(PendingCheck {
            head_sha: "gh-lib-sha".into(),
            base_sha: Some("base".into()),
            pr_number: Some(11),
            issue_number: Some(52),
            target_owner: Some("org".into()),
            target_repo: Some("lib".into()),
            target_git_host: Some("github".into()),
            refresh_verification_contract: false,
        });
        wf_rework.enqueue_pending_review(
            PendingReview {
                pr_number: 11,
                head_sha: "gh-lib-sha".into(),
                base_sha: Some("base".into()),
                issue_number: Some(52),
                force: false,
                target_owner: Some("org".into()),
                target_repo: Some("lib".into()),
                target_git_host: Some("github".into()),
            },
            true,
        );
        wf_rework.enqueue_pending_adversarial(
            PendingAdversarial {
                pr_number: 11,
                head_sha: "gh-lib-sha".into(),
                base_sha: Some("base".into()),
                issue_number: Some(52),
                force: false,
                target_owner: Some("org".into()),
                target_repo: Some("lib".into()),
                target_git_host: Some("github".into()),
            },
            true,
        );
        wf_rework.enqueue_pending_adversarial_stage2(
            PendingAdversarial {
                pr_number: 22,
                head_sha: "fj-lib-sha".into(),
                base_sha: Some("base".into()),
                issue_number: Some(52),
                force: false,
                target_owner: Some("org".into()),
                target_repo: Some("lib".into()),
                target_git_host: Some("forgejo_local".into()),
            },
            true,
        );
        wf_rework.mailbox.push(WorkItemSignal {
            delivery_id: "d-r22-rework".into(),
            event_type: "issue_comment".into(),
            action: Some("created".into()),
            sender: Some("mikeacjones".into()),
            comment_body: Some("/tsf rework fix edge case".into()),
            pr_number: Some(10),
            issue_number: Some(52),
            by_human: Some(true),
            ..Default::default()
        });
        let _ = wf_rework.process_mailbox_with_rework_opts(
            true,
            true,
            true,
            ActiveChildRun::None,
            true,
            true,
        );
        assert!(wf_rework.pending_rework.is_some());
        assert!(wf_rework.pending_companion_checks.is_empty());
        assert!(wf_rework.pending_companion_reviews.is_empty());
        assert!(wf_rework.pending_companion_adversarials.is_empty());
        assert!(wf_rework.pending_companion_adversarial_stage2.is_empty());

        // P2-4: Two batched `/tsf skip-review` commands targeting different repos in the same
        // mailbox drain BOTH remain queued when `companion_downstream_queues=true`, while
        // `companion_downstream_queues=false` preserves `f776baa` single-slot behavior.
        let skip_gh = WorkItemSignal {
            delivery_id: "d-r22-skip-gh".into(),
            event_type: "issue_comment".into(),
            action: Some("created".into()),
            sender: Some("mikeacjones".into()),
            comment_body: Some("/tsf skip-review gh approved".into()),
            pr_number: Some(11),
            issue_number: Some(52),
            by_human: Some(true),
            source_owner: Some("org".into()),
            source_repo: Some("lib".into()),
            source_git_host: Some("github".into()),
            ..Default::default()
        };
        let skip_fj = WorkItemSignal {
            delivery_id: "d-r22-skip-fj".into(),
            event_type: "issue_comment".into(),
            action: Some("created".into()),
            sender: Some("mikeacjones".into()),
            comment_body: Some("/tsf skip-review fj approved".into()),
            pr_number: Some(22),
            issue_number: Some(52),
            by_human: Some(true),
            source_owner: Some("org".into()),
            source_repo: Some("lib".into()),
            source_git_host: Some("forgejo_local".into()),
            ..Default::default()
        };

        let mut wf_batched = make_wf();
        wf_batched.mailbox.push(skip_gh.clone());
        wf_batched.mailbox.push(skip_fj.clone());
        let _ = wf_batched.process_mailbox_with_rework_opts(
            true,
            true,
            false,
            ActiveChildRun::None,
            true,
            true,
        );
        assert_eq!(
            wf_batched.pending_companion_skip_reviews.len(),
            2,
            "batched /tsf skip-review across github and forgejo_local MUST preserve both neutral verdicts"
        );
        let hosts: Vec<Option<&str>> = wf_batched
            .pending_companion_skip_reviews
            .iter()
            .map(|s| s.target_git_host.as_deref())
            .collect();
        assert!(hosts.contains(&Some("github")));
        assert!(hosts.contains(&Some("forgejo_local")));

        let mut wf_legacy = make_wf();
        wf_legacy.mailbox.push(skip_gh);
        wf_legacy.mailbox.push(skip_fj);
        let _ = wf_legacy.process_mailbox_with_rework_opts(
            true,
            true,
            false,
            ActiveChildRun::None,
            true,
            false,
        );
        assert!(wf_legacy.pending_companion_skip_reviews.is_empty());
        assert_eq!(
            wf_legacy
                .pending_skip_review
                .as_ref()
                .and_then(|s| s.target_git_host.as_deref()),
            Some("forgejo_local"),
            "pre-patch replay preserves single-slot overwrite"
        );

        // Round-23 P1-1: `/tsf rework` preserves `pending_companion_checks` when
        // `companion_downstream_queues=false` (`f776baa` replay), and clears it when `true`.
        let mut wf_rework_legacy = make_wf();
        wf_rework_legacy.mailbox.push(WorkItemSignal {
            delivery_id: "d-r23-comp-sync".into(),
            event_type: "pull_request".into(),
            action: Some("synchronize".into()),
            sender: Some("mikeacjones".into()),
            pr_number: Some(11),
            issue_number: Some(52),
            head_sha: Some("gh-lib-sha-2".into()),
            base_sha: Some("base".into()),
            by_human: Some(true),
            source_owner: Some("org".into()),
            source_repo: Some("lib".into()),
            source_git_host: Some("github".into()),
            ..Default::default()
        });
        wf_rework_legacy.mailbox.push(WorkItemSignal {
            delivery_id: "d-r23-rework-legacy".into(),
            event_type: "issue_comment".into(),
            action: Some("created".into()),
            sender: Some("mikeacjones".into()),
            comment_body: Some("/tsf rework keep legacy companion check".into()),
            pr_number: Some(10),
            issue_number: Some(52),
            by_human: Some(true),
            ..Default::default()
        });
        let _ = wf_rework_legacy.process_mailbox_with_rework_opts(
            true,
            true,
            true,
            ActiveChildRun::None,
            true,
            false,
        );
        assert!(wf_rework_legacy.pending_rework.is_some());
        assert_eq!(
            wf_rework_legacy.pending_companion_checks.len(),
            1,
            "P1-1: pre-patch f776baa replay MUST preserve pending_companion_checks across /tsf rework"
        );

        // Round-23 P2-1: `is_saved_verification_superseded` discards stale SHA1 when Companion A
        // has moved to SHA2 or already has SHA2 queued.
        let mut wf_sup = make_wf();
        if let Some(c) = wf_sup.companion_repos.get_mut("github:org/lib") {
            c.active_head_sha = Some("gh-lib-sha-2".into());
        }
        assert!(
            wf_sup.is_saved_verification_superseded(
                Some("github"),
                Some("org"),
                Some("lib"),
                "gh-lib-sha",
                false,
            ),
            "P2-1: stale SHA1 quota-paused Review MUST be detected as superseded by SHA2"
        );
        assert!(
            !wf_sup.is_saved_verification_superseded(
                Some("github"),
                Some("org"),
                Some("lib"),
                "gh-lib-sha-2",
                false,
            ),
            "current SHA2 Review without duplicate queued entry is NOT superseded"
        );
    }

    #[test]
    fn ready_label_creation_burst_while_exploring_does_not_queue_duplicate_implement() {
        let mut wf = WorkItemWorkflow {
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/794".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "temporal-sdk-zig".into(),
            kind: Some(WorkItemKind::Delivery),
            last_issue_number: Some(794),
            has_tsf_ready_label: true,
            explore_enabled: true,
            ..Default::default()
        };

        let burst_labeled = crate::workitem::WorkItemSignal {
            delivery_id: "d-burst-labeled".into(),
            event_type: "issues".into(),
            action: Some("labeled".into()),
            sender: Some("mikeacjones".into()),
            issue_number: Some(794),
            label: Some("tsf:ready".into()),
            has_tsf_ready_label: Some(true),
            by_human: Some(true),
            ..Default::default()
        };

        // 1. Creation-burst `issues.labeled (tsf:ready)` arriving while pre-code `Explore` is
        //    already active MUST NOT queue a duplicate `pending_implement` when patched.
        wf.mailbox.push(burst_labeled.clone());
        assert!(wf.mailbox_has_ready_label_burst_while_exploring(ActiveChildRun::Explore));
        let cancel = wf.process_mailbox_with_rework_opts_v2(
            true,
            true,
            true,
            ActiveChildRun::Explore,
            true,
            true,
            true,
        );
        assert!(!cancel);
        assert_eq!(
            wf.pending_implement, None,
            "redundant creation-burst labeled(tsf:ready) during Explore must not queue duplicate implement"
        );

        // 2. After a halt, an explicit operator re-application of `tsf:ready` MUST still reset
        //    the epoch and queue `pending_implement`.
        wf.halted = true;
        wf.mailbox.push(burst_labeled);
        assert!(!wf.mailbox_has_ready_label_burst_while_exploring(ActiveChildRun::None));
        let _ = wf.process_mailbox_with_rework_opts_v2(
            true,
            true,
            true,
            ActiveChildRun::None,
            true,
            true,
            true,
        );
        assert!(!wf.halted);
        assert_eq!(wf.pending_implement, Some(794));
    }
}
