//! Epoch-bounded `Rework` Task execution (`#33`, Spec §2.1 #4, §2.3, ADR-0009):
//! - Fetches strictly the active failure packet (`FetchReworkContext`) + `<= 3` prior-attempt
//!   rollups + `<= 8 KiB` `<project>/discoveries`,
//! - Runs serialized child `RunWorkflow` (`AgentTaskRole::Rework`, `LeasePriority::P2`),
//! - Publishes append-only signed commits guarded by expected parent tip SHA (`--force-with-lease`
//!   permitted solely on pre-review Draft PR base rebase),
//! - Recovers non-destructively on `ParentTipMismatch` when a direct human commit lands mid-Run
//!   (incrementing `epoch_id`, resetting `rework_attempts_in_epoch = 0`, and re-entering at `Check`),
//! - Enforces the `3`-attempt automated cap per epoch (`PolicyStop:ReworkCapReached`).

use std::pin::pin;
use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::fault::{
    FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode, classify_fault,
};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, compute_issue_body_sha256, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::review::infer_coding_model_family;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ExecuteAgentRunOutput, FetchReworkContextInput, FetchReworkContextOutput, ImplementEffectKind,
    OrchestratorActivities, PublishImplementEffectsInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::implement::publish_implement_effects;
use super::{
    PendingCheck, PendingRework, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id, deterministic_workflow_time_ms,
};

async fn fetch_rework_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchReworkContextInput,
) -> WorkflowResult<FetchReworkContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::fetch_rework_context, req, opts)
        .await?;
    Ok(res)
}

enum ChildReworkResult {
    Completed(Box<ExecuteAgentRunOutput>),
    Cancelled,
}

async fn execute_child_rework_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    context: &FetchReworkContextOutput,
    allow_force_with_lease_rebase: bool,
) -> WorkflowResult<ChildReworkResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let commit_rule = if allow_force_with_lease_rebase {
        "Pre-review Draft PR conflict resolution: you may rebase cleanly onto base_sha or author a merge commit, leaving a clean working tree."
    } else {
        "Author strictly append-only commit(s) on top of the current PR HEAD (never amend, reset, or rewrite existing commits), leaving a clean working tree."
    };

    let system_prompt = format!(
        "You are executing the Rework Task for {}/{} PR #{} (`{}` at `{}`, base `{}` at `{}`). \
Read /run/context/workitem.md (strictly the active failure packet, <= 3 prior-attempt rollups, and project discoveries) \
and inspect failing check output via `get_check_log` when needed. {} \
Never modify `.github/workflows/**` or empty `.tsf.toml` `[[checks]]`. \
Finish by calling `submit_proposal(CodeChange)` (including `review_replies` for addressed review threads) \
or `submit_proposal(NeedsClarification)` if requirements or merge conflicts are genuinely ambiguous.",
        input.owner,
        input.repo,
        context.pr_number,
        context.head_branch,
        context.head_sha,
        context.base_branch,
        context.base_sha,
        commit_rule
    );
    let user_prompt = format!(
        "Rework PR #{}: {}\n\nActive failure packet staged at /run/context/workitem.md and inline below:\n\n{}",
        context.pr_number, context.pr_title, context.prompt_packet_md
    );

    let mut extra_refspecs = vec![format!(
        "+refs/pull/{}/head:refs/pull/{}/head",
        context.pr_number, context.pr_number
    )];
    if !context.head_branch.is_empty() {
        extra_refspecs.push(format!(
            "+refs/heads/{}:refs/heads/{}",
            context.head_branch, context.head_branch
        ));
    }

    let tier = RoutingTier::Standard;
    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            role: AgentTaskRole::Rework,
            tier,
            base_sha: context.base_sha.clone(),
            head_sha: Some(context.head_sha.clone()),
            system_prompt,
            prompt: user_prompt,
            context_markdown: Some(context.prompt_packet_md.clone()),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs,
            immutable_globs: Vec::new(),
            max_screenshots: None,
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot(tier)),
            broker_context: Box::new(context.broker_context.clone()),
            priority: LeasePriority::P2,
            max_project_workitems: input.max_project_workitems,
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
                s.cancelled_rework_runs = s.cancelled_rework_runs.saturating_add(1);
            });
            return Ok(ChildReworkResult::Cancelled);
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
                                s.cancelled_rework_runs = s.cancelled_rework_runs.saturating_add(1);
                            });
                            Ok(ChildReworkResult::Cancelled)
                        } else if let Some(agent_out) = run_out.agent_outcome {
                            Ok(ChildReworkResult::Completed(Box::new(agent_out)))
                        } else {
                            Ok(ChildReworkResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildReworkResult::Cancelled),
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
                        Some(&context.head_sha),
                        false,
                    )
                });
                if should_cancel {
                    child_token.cancel_with_reason(
                        "Rework superseded by newer head_sha, /tsf pause, or workitem closed",
                    );
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

pub(crate) async fn run_rework_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingRework,
) -> WorkflowResult<()> {
    let (operator_login, epoch_id, branch_hint, head_hint, base_hint) = ctx.state(|s| {
        (
            s.operator_login.clone(),
            s.epoch_id,
            s.branch_name.clone(),
            s.active_head_sha.clone(),
            s.last_base_sha.clone(),
        )
    });

    let context = fetch_rework_context(
        ctx,
        FetchReworkContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: input.kind,
            pr_number: pending.pr_number,
            issue_number: pending.issue_number,
            branch_name_hint: branch_hint,
            head_sha_hint: head_hint,
            base_sha_hint: base_hint,
            epoch_id,
            attempt_in_epoch: pending.attempt_in_epoch,
            max_attempts_in_epoch: pending.max_attempts_in_epoch,
            trigger: pending.trigger.clone(),
        },
    )
    .await?;

    let effective_issue_number = context
        .issue_number
        .or(pending.issue_number)
        .unwrap_or(context.pr_number);

    ctx.state_mut(|s| {
        s.last_pr_number = Some(context.pr_number);
        if let Some(iss) = context.issue_number.or(pending.issue_number) {
            s.last_issue_number = Some(iss);
        }
        if let Some(sha) = &context.issue_body_sha256 {
            s.issue_body_sha256 = Some(sha.clone());
        }
        s.pr_is_draft = context.pr_is_draft;
        s.active_head_sha = Some(context.head_sha.clone());
        s.last_base_sha = Some(context.base_sha.clone());
        if !context.head_branch.is_empty() {
            s.branch_name = Some(context.head_branch.clone());
        }
        s.phase_label = "running_rework".into();
        s.stall_deadline_ms = None;
    });

    // Only allow `--force-with-lease` history rewrite if requested AND PR is still a pre-review Draft!
    let allow_rebase = pending.allow_force_with_lease_rebase && context.pr_is_draft;

    let agent_out = match execute_child_rework_run(ctx, input, &context, allow_rebase).await? {
        ChildReworkResult::Completed(out) => *out,
        ChildReworkResult::Cancelled => return Ok(()),
    };

    if ctx.state(|s| s.paused || s.closed) {
        return Ok(());
    }

    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::CodeChange(cc) => {
                let pub_out = publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: effective_issue_number,
                        epoch_id,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: ImplementEffectKind::CodeChange {
                            proposal: Box::new(cc),
                            base_branch: context.base_branch.clone(),
                            base_sha: context.base_sha.clone(),
                            branch_name: context.head_branch.clone(),
                            expected_remote_tip: Some(context.head_sha.clone()),
                            bundle_path: agent_out.bundle_path.clone(),
                            proposal_path: agent_out.proposal_path.clone(),
                            staged_artifact_ids: agent_out.staged_artifact_ids.clone(),
                            immutable_globs: Vec::new(),
                            task_role: Some(AgentTaskRole::Rework),
                            pr_number_hint: Some(context.pr_number),
                            allow_force_with_lease_rebase: allow_rebase,
                        },
                    },
                )
                .await?;

                // Direct human commit landed on the factory branch while `Rework` was running:
                // NEVER clobber or halt — reset epoch (`epoch_id += 1`, `0` strikes), clear
                // `needs-human`, and re-enter cleanly at `Check` on the human's tip SHA!
                if let Some(remote_sha) = pub_out.observed_remote_head_sha
                    && remote_sha != context.head_sha
                {
                    let base_sha = pub_out.base_sha.unwrap_or_else(|| context.base_sha.clone());
                    let pr_num = pub_out.pr_number.unwrap_or(context.pr_number);
                    ctx.state_mut(|s| {
                        s.reset_epoch_with_effects(true);
                        s.active_head_sha = Some(remote_sha.clone());
                        s.last_auto_checked_sha = Some(remote_sha.clone());
                        s.last_base_sha = Some(base_sha.clone());
                        s.last_pr_number = Some(pr_num);
                        s.pending_review = None;
                        s.pending_rework = None;
                        s.pending_check = Some(PendingCheck {
                            head_sha: remote_sha,
                            base_sha: Some(base_sha),
                            pr_number: Some(pr_num),
                            issue_number: context.issue_number.or(pending.issue_number),
                        });
                    });
                    return Ok(());
                }

                if let Some(fault_code) = pub_out.fault_code {
                    ctx.state_mut(|s| {
                        s.halted = true;
                        s.phase_label = "halted".into();
                        s.last_fault_code = Some(fault_code);
                    });
                    return Ok(());
                }

                if pub_out.published_pr
                    && let Some(head_sha) = pub_out.head_sha
                {
                    let coding_family =
                        infer_coding_model_family(agent_out.harness, agent_out.model.as_deref());
                    let base_sha = pub_out.base_sha.unwrap_or_else(|| context.base_sha.clone());
                    let pr_number = pub_out.pr_number.unwrap_or(context.pr_number);
                    ctx.state_mut(|s| {
                        s.consecutive_runner_faults = 0;
                        s.halted = false;
                        s.last_fault_code = None;
                        s.last_halted_rework = None;
                        s.last_coding_family = Some(coding_family);
                        s.active_head_sha = Some(head_sha.clone());
                        s.last_auto_checked_sha = Some(head_sha.clone());
                        s.last_base_sha = Some(base_sha.clone());
                        s.last_pr_number = Some(pr_number);
                        if let Some(br) = pub_out.branch_name {
                            s.branch_name = Some(br);
                        }
                        s.completed_rework_runs = s.completed_rework_runs.saturating_add(1);
                        // Immediately run fresh-Runner `Check` (`tsf/check`) on the reworked SHA!
                        s.pending_check = Some(PendingCheck {
                            head_sha,
                            base_sha: Some(base_sha),
                            pr_number: Some(pr_number),
                            issue_number: context.issue_number.or(pending.issue_number),
                        });
                    });
                }
                return Ok(());
            }

            RunProposal::NeedsClarification(nc) => {
                let body_sha = context
                    .issue_body_sha256
                    .clone()
                    .unwrap_or_else(|| compute_issue_body_sha256(&context.pr_title));
                let prompt_rev = ctx.state_mut(|s| {
                    s.prompt_rev = s.prompt_rev.saturating_add(1);
                    s.awaiting_clarification = true;
                    s.phase_label = "awaiting_clarification".into();
                    s.last_fault_code = Some(FaultCode::NeedsClarification);
                    s.prompt_rev
                });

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
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ImplementEffectKind::NeedsClarification {
                            prompt_rev,
                            issue_body_sha256: body_sha,
                            question_md: nc.question_md,
                            options: nc.options,
                            operator_login,
                        },
                    },
                )
                .await?;
                return Ok(());
            }

            other => {
                let msg = format!(
                    "Rework received disallowed proposal variant '{}'",
                    other.variant_name()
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
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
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
                return Ok(());
            }
        }
    }

    // Handle `QuotaExhausted` (`<= 24h` zero-slot Temporal timer under `tsf:paused-quota`, 0 strikes).
    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);
    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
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
                            reason: "rework harness quota exhausted; sleeping until reset".into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_rework = Some(pending);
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

    // Classify remaining faults:
    // - `RunnerFault`: quiet 1x fresh-Runner retry (0 strikes)
    // - `TaskFailure` (`WakeRework`): consumes +1 epoch rework strike up to 3 (`ReworkCapReached`)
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
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
            s.pending_rework = Some(pending);
        });
        return Ok(());
    }
    if matches!(policy.retry_action, RetryAction::WakeRework) {
        ctx.state_mut(|s| {
            s.try_wake_automated_rework(
                fault_code,
                pending.trigger,
                pending.allow_force_with_lease_rebase,
            );
        });
        return Ok(());
    }

    let add_labels: Vec<String> = policy
        .surfacing
        .add_labels
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    let loud = policy.surfacing.mode == SurfacingMode::LoudEscalation;
    let message = agent_out
        .error_detail
        .unwrap_or_else(|| format!("Rework failed with {}", fault_code.as_str()));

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
