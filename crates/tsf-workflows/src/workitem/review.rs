//! Cross-family cold `Automated review` Brake (`tsf/automated-review`), Draft-to-Ready
//! human review handoff, `/tsf skip-review` neutral override, and opt-in standalone
//! `pr-review` `/tsf rework` execution for [`WorkItemWorkflow`] (`#32`, Spec §2.1 #3, §2.3).

use std::fmt::Write as _;
use std::pin::pin;
use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{
    CheckRunConclusion, FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode,
    classify_fault,
};
use tsf_policy::harness::{ModelFamily, RoutingTier, UsageStats, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::review::{infer_coding_model_family, review_idempotency_key};
use tsf_policy::workitem::{
    QuietHoursConfig, WorkItemKind, compute_waking_deadline_for_budget_ms,
};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ExecuteAgentRunOutput, FetchReviewContextInput, FetchReviewContextOutput, ImplementEffectKind,
    OrchestratorActivities, PublishImplementEffectsInput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput, ReviewEffectKind, ReworkTriggerSpec,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::implement::publish_implement_effects;
use super::{
    PendingCheck, PendingPrRework, PendingReview, PendingSkipReview, WorkItemWorkflow,
    WorkItemWorkflowInput, allocate_deterministic_run_id, deterministic_workflow_time_ms,
};

/// Compute the quiet-hours-aware review stall deadline (`8` waking hours skipping
/// `22:00..08:00 America/New_York` in production; sub-hour wall-clock scaling in `fast_test`).
pub(crate) fn compute_review_stall_deadline_ms(
    now_ms: u64,
    stall_deadline_secs: u64,
) -> Option<u64> {
    if stall_deadline_secs == 0 {
        return None;
    }
    let stall_ms = stall_deadline_secs.saturating_mul(1_000);
    if stall_deadline_secs >= 3_600 {
        let quiet = QuietHoursConfig::america_new_york_default();
        Some(compute_waking_deadline_for_budget_ms(
            now_ms, stall_ms, &quiet,
        ))
    } else {
        Some(now_ms.saturating_add(stall_ms))
    }
}

async fn fetch_review_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchReviewContextInput,
) -> WorkflowResult<FetchReviewContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::fetch_review_context, req, opts)
        .await?;
    Ok(res)
}

pub(crate) async fn publish_review_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishReviewEffectsInput,
) -> WorkflowResult<PublishReviewEffectsOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::publish_review_effects, req, opts)
        .await?;
    Ok(res)
}

enum ChildReviewAgentResult {
    Completed(Box<ExecuteAgentRunOutput>),
    Cancelled,
}

async fn execute_child_review_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    context: &FetchReviewContextOutput,
) -> WorkflowResult<ChildReviewAgentResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let coded_by = ctx
        .state(|s| s.last_coding_family)
        .unwrap_or(ModelFamily::Gemini);
    let tier = RoutingTier::CrossFamilyBrake {
        coded_by,
        heavy_origin: false,
    };

    let system_prompt = format!(
        "You are executing the stateless cold Automated review Brake (`tsf/automated-review`) \
for {}/{} PR #{} (`{}`...`{}`). Evaluate the clean-room checkout and `git diff --merge-base {} {}` \
against the specification, human clarifications, and repository standards (`AGENTS.md`, `GLOSSARY.md`, `docs/adr/`, `.tsf.toml`). \
Scrutinize any `.tsf.toml` changes for weakened gates. Do not commit or rely on dirty working-tree edits. \
Finish by calling `submit_proposal(ReviewVerdict)` separating `blocking` defects from non-blocking `judgement_calls`, \
anchoring every finding `(repo, path, start_line, end_line)` to changed lines in `git diff --merge-base`.",
        input.owner,
        input.repo,
        context.pr_number,
        context.base_sha,
        context.head_sha,
        context.base_sha,
        context.head_sha
    );
    let user_prompt = format!(
        "Cold Automated Review for PR #{}: {}\n\nContext packet staged at /run/context/workitem.md and inline below:\n\n{}",
        context.pr_number, context.pr_title, context.prompt_packet_md
    );

    let extra_refspecs = vec![format!(
        "+refs/pull/{}/head:refs/pull/{}/head",
        context.pr_number, context.pr_number
    )];

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            role: AgentTaskRole::AutomatedReview,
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
                s.cancelled_review_runs = s.cancelled_review_runs.saturating_add(1);
            });
            return Ok(ChildReviewAgentResult::Cancelled);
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
                                s.cancelled_review_runs =
                                    s.cancelled_review_runs.saturating_add(1);
                            });
                            Ok(ChildReviewAgentResult::Cancelled)
                        } else if let Some(agent_out) = run_out.agent_outcome {
                            Ok(ChildReviewAgentResult::Completed(Box::new(agent_out)))
                        } else {
                            Ok(ChildReviewAgentResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildReviewAgentResult::Cancelled),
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
                        "AutomatedReview superseded by newer head_sha or workitem closed",
                    );
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

pub(crate) async fn run_automated_review_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingReview,
) -> WorkflowResult<()> {
    let idem_key = review_idempotency_key(pending.pr_number, &pending.head_sha);
    if !pending.force && ctx.state(|s| s.reviewed_keys.contains(&idem_key)) {
        return Ok(());
    }

    let operator_login = ctx.state(|s| s.operator_login.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);

    let context = fetch_review_context(
        ctx,
        FetchReviewContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: input.kind,
            pr_number: pending.pr_number,
            issue_number: pending.issue_number,
            head_sha_hint: Some(pending.head_sha.clone()),
            base_sha_hint: pending.base_sha.clone(),
        },
    )
    .await?;

    let live_idem_key = review_idempotency_key(context.pr_number, &context.head_sha);
    let skip_draft_standalone = {
        let mut skip = false;
        ctx.state_mut(|s| {
            s.last_pr_number = Some(context.pr_number);
            s.active_head_sha = Some(context.head_sha.clone());
            s.last_base_sha = Some(context.base_sha.clone());
            s.pr_is_draft = context.pr_is_draft;
            if context.has_tsf_review_label {
                s.has_tsf_review_label = true;
            }
            if !context.head_branch.is_empty() {
                s.branch_name = Some(context.head_branch.clone());
            }
            if !pending.force && s.reviewed_keys.contains(&live_idem_key) {
                skip = true;
            } else if input.kind == WorkItemKind::PrReview
                && !pending.force
                && s.pr_is_draft
                && !s.has_tsf_review_label
            {
                s.phase_label = "report_only_idle".into();
                s.stall_deadline_ms = None;
                skip = true;
            }
        });
        skip
    };
    if skip_draft_standalone {
        return Ok(());
    }

    ctx.state_mut(|s| {
        s.phase_label = "running_automated_review".into();
        s.stall_deadline_ms = None;
    });

    let agent_out = match execute_child_review_run(ctx, input, &context).await? {
        ChildReviewAgentResult::Completed(out) => *out,
        ChildReviewAgentResult::Cancelled => return Ok(()),
    };

    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::ReviewVerdict(verdict) => {
                let is_clean = verdict.blocking.is_empty();
                let handoff_to_human_review = input.kind == WorkItemKind::Delivery
                    && input.autonomy_mode == AutonomyMode::HumanMerge
                    && is_clean;

                let pub_out = publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha.clone(),
                        base_sha: context.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: ReviewEffectKind::Verdict {
                            verdict: verdict.clone(),
                            handoff_to_human_review,
                            operator_login,
                        },
                    },
                )
                .await?;

                let conclusion = pub_out.conclusion.unwrap_or(if is_clean {
                    CheckRunConclusion::Success
                } else {
                    CheckRunConclusion::Failure
                });
                let now_ms = deterministic_workflow_time_ms(ctx);

                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.reviewed_keys.insert(live_idem_key);
                    s.completed_review_runs = s.completed_review_runs.saturating_add(1);
                    s.last_review_conclusion = Some(conclusion);
                    s.last_review_blocking_count = verdict.blocking.len() as u32;
                    let blocking_findings = verdict.blocking.clone();
                    s.last_review_findings = verdict.blocking;

                    match input.kind {
                        WorkItemKind::PrReview => {
                            // Standalone ticketless human PRs are strictly report-only after cold review!
                            s.phase_label = "report_only_idle".into();
                            s.stall_deadline_ms = None;
                        }
                        WorkItemKind::Delivery => {
                            if is_clean {
                                s.halted = false;
                                s.last_fault_code = None;
                                s.last_halted_rework = None;
                                if handoff_to_human_review {
                                    s.pr_is_draft = false;
                                    s.phase_label = "awaiting_human_review".into();
                                    s.stall_deadline_ms = compute_review_stall_deadline_ms(
                                        now_ms,
                                        input.timing.stall_deadline_secs,
                                    );
                                    s.stall_reminded = false;
                                } else {
                                    s.pr_is_draft = false;
                                    s.phase_label = "ready_to_autonomous_merge".into();
                                    s.stall_deadline_ms = None;
                                }
                            } else {
                                s.phase_label = "review_changes_requested".into();
                                s.last_fault_code = Some(FaultCode::ReviewChangesRequested);
                                s.stall_deadline_ms = None;
                                if input.enable_rework_execution && !s.paused {
                                    s.try_wake_automated_rework(
                                        FaultCode::ReviewChangesRequested,
                                        ReworkTriggerSpec::AutomatedReviewBlocking {
                                            findings: blocking_findings,
                                        },
                                        false,
                                    );
                                }
                            }
                        }
                        WorkItemKind::Inception => {}
                    }
                });
                return Ok(());
            }

            other => {
                let msg = format!(
                    "AutomatedReview received disallowed proposal variant '{}'",
                    other.variant_name()
                );
                publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha,
                        base_sha: context.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ReviewEffectKind::Fault {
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

    // Handle QuotaExhausted on cold AutomatedReview (`<= 24h` zero-slot timer).
    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);
    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
        match evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms) {
            QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
                publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha,
                        base_sha: context.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ReviewEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason:
                                "cold review harness quota exhausted; sleeping until quota reset"
                                    .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_review = Some(pending);
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha,
                        base_sha: context.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ReviewEffectKind::QuotaPaused {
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

    // Classify remaining faults (RunnerFault quiet 1x fresh-Runner retry vs loud escalation).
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
            s.pending_review = Some(pending);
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
        .unwrap_or_else(|| format!("AutomatedReview failed with {}", fault_code.as_str()));

    publish_review_effects(
        ctx,
        PublishReviewEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: input.kind,
            pr_number: context.pr_number,
            issue_number: pending.issue_number,
            head_sha: context.head_sha,
            base_sha: context.base_sha,
            epoch_id,
            pool: input.default_pool,
            harness: agent_out.harness,
            model: agent_out.model,
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage,
            effect: ReviewEffectKind::Fault {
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

pub(crate) async fn run_skip_review_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    skip: PendingSkipReview,
) -> WorkflowResult<()> {
    if input.autonomy_mode != AutonomyMode::HumanMerge {
        return Ok(());
    }
    let run_id = allocate_deterministic_run_id(ctx);
    let operator_login = ctx.state(|s| s.operator_login.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);
    let check_passed = ctx.state(|s| s.last_check_conclusion == Some(CheckRunConclusion::Success));
    let handoff = input.kind == WorkItemKind::Delivery && check_passed;

    publish_review_effects(
        ctx,
        PublishReviewEffectsInput {
            run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: input.kind,
            pr_number: skip.pr_number,
            issue_number: skip.issue_number,
            head_sha: skip.head_sha.clone(),
            base_sha: skip.base_sha.unwrap_or_default(),
            epoch_id,
            pool: input.default_pool,
            harness: None,
            model: None,
            duration_ms: 0,
            started_at_ms: 0,
            finished_at_ms: 0,
            usage: UsageStats::default(),
            effect: ReviewEffectKind::SkipReviewNeutral {
                reason: skip.reason,
                handoff_to_human_review: handoff,
                operator_login,
            },
        },
    )
    .await?;

    let now_ms = deterministic_workflow_time_ms(ctx);
    let idem_key = review_idempotency_key(skip.pr_number, &skip.head_sha);
    ctx.state_mut(|s| {
        s.reviewed_keys.insert(idem_key);
        s.last_review_conclusion = Some(CheckRunConclusion::Neutral);
        s.last_review_blocking_count = 0;
        s.last_review_findings.clear();
        if handoff {
            s.pr_is_draft = false;
            s.phase_label = "awaiting_human_review".into();
            s.stall_deadline_ms =
                compute_review_stall_deadline_ms(now_ms, input.timing.stall_deadline_secs);
            s.stall_reminded = false;
        } else if input.kind == WorkItemKind::PrReview {
            s.phase_label = "report_only_idle".into();
        }
    });
    Ok(())
}

/// Execute opt-in `/tsf rework [instructions]` on a standalone `PrReview` Work item (`#32` AC 4).
pub(crate) async fn run_pr_rework_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    rework: PendingPrRework,
) -> WorkflowResult<()> {
    let context = fetch_review_context(
        ctx,
        FetchReviewContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: input.kind,
            pr_number: rework.pr_number,
            issue_number: None,
            head_sha_hint: ctx.state(|s| s.active_head_sha.clone()),
            base_sha_hint: ctx.state(|s| s.last_base_sha.clone()),
        },
    )
    .await?;

    let findings = ctx.state(|s| s.last_review_findings.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let mut prompt = format!(
        "Execute operator-requested `/tsf rework` on standalone PR #{}: {}\n",
        context.pr_number, context.pr_title
    );
    if let Some(instr) = &rework.instructions
        && !instr.trim().is_empty()
    {
        let _ = writeln!(&mut prompt, "\n## Operator Instructions\n\n{}", instr.trim());
    }
    if !findings.is_empty() {
        prompt.push_str("\n## Active Blocking Review Findings\n\n");
        for f in &findings {
            let _ = writeln!(
                &mut prompt,
                "- `{}:{}-{}`: {}",
                f.path, f.start_line, f.end_line, f.message
            );
        }
    }

    let tier = RoutingTier::Standard;
    let extra_refspecs = vec![format!(
        "+refs/pull/{}/head:refs/pull/{}/head",
        context.pr_number, context.pr_number
    )];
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
            system_prompt: format!(
                "You are executing opt-in Rework on {}/{} standalone PR #{}. Fix the requested items on top of {} and call submit_proposal(CodeChange).",
                input.owner, input.repo, context.pr_number, context.head_sha
            ),
            prompt: prompt.clone(),
            context_markdown: Some(prompt),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs,
            immutable_globs: Vec::new(),
            max_screenshots: None,
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot(tier)),
            broker_context: Default::default(),
            priority: LeasePriority::P2,
            max_project_workitems: input.max_project_workitems,
        }),
        coordinator_workflow_id: input.coordinator_workflow_id.clone(),
        timing: input.timing,
    };

    ctx.state_mut(|s| {
        s.phase_label = "running_rework".into();
    });

    let started = ctx
        .start_child_workflow(
            RunWorkflow::run,
            child_input,
            ChildWorkflowOptions::builder()
                .workflow_id(child_wf_id)
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                .cancellation_token(child_token)
                .build(),
        )
        .await?;

    let Ok(run_out) = started.result().await else {
        return Ok(());
    };
    let Some(agent_out) = run_out.agent_outcome else {
        return Ok(());
    };

    if agent_out.succeeded
        && let Some(RunProposal::CodeChange(cc)) = agent_out.proposal
    {
        let coding_family =
            infer_coding_model_family(agent_out.harness, agent_out.model.as_deref());
        let pub_out = publish_implement_effects(
            ctx,
            PublishImplementEffectsInput {
                run_id: agent_out.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                issue_number: context.pr_number,
                epoch_id,
                harness: agent_out.harness,
                model: agent_out.model,
                duration_ms: agent_out.duration_ms,
                started_at_ms: agent_out.started_at_ms,
                finished_at_ms: agent_out.finished_at_ms,
                usage: agent_out.usage,
                effect: ImplementEffectKind::CodeChange {
                    proposal: Box::new(cc),
                    base_branch: context.base_branch,
                    base_sha: context.base_sha.clone(),
                    branch_name: context.head_branch,
                    expected_remote_tip: Some(context.head_sha),
                    bundle_path: agent_out.bundle_path,
                    proposal_path: agent_out.proposal_path,
                    staged_artifact_ids: agent_out.staged_artifact_ids,
                    immutable_globs: Vec::new(),
                    task_role: Some(AgentTaskRole::Rework),
                    pr_number_hint: Some(context.pr_number),
                    allow_force_with_lease_rebase: false,
                },
            },
        )
        .await?;

        if pub_out.published_pr
            && let Some(new_sha) = pub_out.head_sha
        {
            let base_sha = pub_out.base_sha.unwrap_or(context.base_sha);
            ctx.state_mut(|s| {
                s.last_coding_family = Some(coding_family);
                s.active_head_sha = Some(new_sha.clone());
                s.last_auto_checked_sha = Some(new_sha.clone());
                s.last_base_sha = Some(base_sha.clone());
                s.last_pr_number = Some(context.pr_number);
                s.completed_implement_runs = s.completed_implement_runs.saturating_add(1);
                s.completed_rework_runs = s.completed_rework_runs.saturating_add(1);
                s.pending_check = Some(PendingCheck {
                    head_sha: new_sha,
                    base_sha: Some(base_sha),
                    pr_number: Some(context.pr_number),
                    issue_number: None,
                });
            });
        }
    }
    Ok(())
}
