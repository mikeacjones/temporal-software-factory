//! Stateless per-turn `Wayfinder` planning (`wayfinder:map`, `wayfinder:grilling`,
//! and parallel AFK `wayfinder:research`) orchestration for [`WorkItemWorkflow`]
//! (`#48`, Spec §1.5, §2.1 #5 & #13, §3.4 `P2B`, ADR-0012, ADR-0013).
//!
//! Each turn runs **one** serialized `RunWorkflow` (`AgentTaskRole::Wayfinder`,
//! `RoutingTier::Heavy` `--effort high`, `LeasePriority::P3`), releases all Runner RAM
//! and CLI concurrency leases inside `RunWorkflow` before `PublishRunEffects` completes,
//! publishes GitHub/git/ledger effects via `OrchestratorActivities::publish_wayfinder_effects`,
//! and either parks at `0` held resources awaiting the next `(prompt_rev, issue_body_sha256)`-guarded
//! operator reply or terminates immediately when the ticket closes.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_workflow::{ActivityOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::fault::{
    FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode, classify_fault,
};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal, WayfinderAction};
use tsf_policy::wayfinder::{WayfinderTicketMode, build_wayfinder_system_prompt};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ExecuteAgentRunOutput, FetchWayfinderContextInput, FetchWayfinderContextOutput,
    OrchestratorActivities, PublishWayfinderEffectsInput, PublishWayfinderEffectsOutput,
    WayfinderEffectKind,
};
use crate::run::RunAgentTaskInput;

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::{WorkItemWorkflow, WorkItemWorkflowInput, deterministic_workflow_time_ms};

/// Queued stateless `Wayfinder` turn request inside [`WorkItemWorkflow`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWayfinder {
    pub issue_number: u64,
    pub mode: WayfinderTicketMode,
}

async fn fetch_wayfinder_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchWayfinderContextInput,
) -> WorkflowResult<FetchWayfinderContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::fetch_wayfinder_context,
        req,
        opts
    )?;
    Ok(res)
}

pub(crate) async fn publish_wayfinder_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishWayfinderEffectsInput,
) -> WorkflowResult<PublishWayfinderEffectsOutput> {
    // 180s start-to-close timeout accommodates SSH commit signing + secondary rate-limit pacing
    // across spawned sub-issues; retries idempotently via `<!-- tsf-wayfinder-child -->` markers.
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::publish_wayfinder_effects,
        req,
        opts
    )?;
    Ok(res)
}

/// Execute one stateless `Wayfinder` turn (`RoutingTier::Heavy`, `LeasePriority::P3`) and
/// immediately release all Runner/CLI slots when the child `RunWorkflow` finishes.
pub(crate) async fn run_wayfinder_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingWayfinder,
) -> WorkflowResult<()> {
    let (operator_login, epoch_id, current_prompt_rev) =
        ctx.state(|s| (s.operator_login.clone(), s.epoch_id, s.prompt_rev));

    let context = fetch_wayfinder_context(
        ctx,
        FetchWayfinderContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number: pending.issue_number,
            mode_hint: Some(pending.mode),
            prompt_rev: current_prompt_rev,
            base_branch: input.base_branch.clone(),
        },
    )
    .await?;

    let resolved_mode = context.mode;
    ctx.state_mut(|s| {
        s.last_issue_number = Some(pending.issue_number);
        s.wayfinder_mode = Some(resolved_mode);
        s.issue_body_sha256 = Some(context.issue_body_sha256.clone());
        if s.last_wayfinder_initial_sha.is_none() {
            s.last_wayfinder_initial_sha = Some(context.issue_body_sha256.clone());
        }
        s.last_base_sha = Some(context.base_sha.clone());
        s.phase_label = "running_wayfinder".into();
        s.last_halted_wayfinder = None;
    });

    let system_prompt = build_wayfinder_system_prompt(
        &input.owner,
        &input.repo,
        context.issue_number,
        resolved_mode,
        &context.base_sha,
    );
    let user_prompt = format!(
        "Execute one stateless Wayfinder ({}) turn for #{}: {}\n\nFull context packet is staged at /run/context/workitem.md and inline below:\n\n{}",
        resolved_mode.label_name(),
        context.issue_number,
        context.issue_title,
        context.prompt_packet_md
    );
    let tier = RoutingTier::Heavy;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Wayfinder,
        tier,
        base_sha: context.base_sha.clone(),
        head_sha: None,
        system_prompt,
        prompt: user_prompt,
        context_markdown: Some(context.prompt_packet_md.clone()),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(context.broker_context.clone()),
        priority: LeasePriority::P3,
        max_project_workitems: input.max_project_workitems,
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    let agent_out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Wayfinder running",
    )
    .await?
    {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if ctx.state(|s| s.closed) {
        return Ok(());
    }

    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::WayfinderTurn(turn) => {
                let action = turn.action;
                let effective_prompt_rev = if action == WayfinderAction::AskRound
                    && resolved_mode.is_interactive_hitl()
                {
                    ctx.state_mut(|s| {
                        s.prompt_rev = s.prompt_rev.saturating_add(1);
                        s.prompt_rev
                    })
                } else {
                    ctx.state(|s| s.prompt_rev)
                };

                let auto_decompose_after_wayfinder =
                    ctx.state(|s| s.wayfinder_auto_decompose);
                let pub_out = publish_wayfinder_effects(
                    ctx,
                    PublishWayfinderEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: pending.issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: WayfinderEffectKind::Turn {
                            mode: resolved_mode,
                            parent_issue_number: context.parent_issue_number,
                            issue_title: context.issue_title,
                            turn,
                            base_branch: context.base_branch,
                            base_sha: context.base_sha,
                            bundle_path: agent_out.bundle_path.clone(),
                            autonomy_mode: input.autonomy_mode,
                            max_project_workitems: input.max_project_workitems,
                            default_pool: input.default_pool,
                            branch_prefix: input.branch_prefix.clone(),
                            operator_login,
                            prompt_rev: effective_prompt_rev,
                            issue_body_sha256: context.issue_body_sha256,
                            auto_decompose_after_wayfinder,
                        },
                    },
                )
                .await?;

                if let Some(fault_code) = pub_out.fault_code {
                    ctx.state_mut(|s| {
                        s.halted = true;
                        s.last_halted_wayfinder = Some(PendingWayfinder {
                            issue_number: pending.issue_number,
                            mode: resolved_mode,
                        });
                        s.phase_label = "halted".into();
                        s.last_fault_code = Some(fault_code);
                    });
                    return Ok(());
                }

                // Short-circuit `wayfinder_auto_decompose` BEFORE calling `ctx.patched(...)` so
                // existing manual `wayfinder:map` histories never record an extra patch marker.
                let auto_chain_to_decompose = pub_out.ready_for_decompose
                    && ctx.state(|s| s.wayfinder_auto_decompose)
                    && ctx.patched("p2-explore-wayfinder-decompose-routing");

                let spawned_nums: Vec<u64> = pub_out
                    .reconciled_children
                    .iter()
                    .map(|c| c.issue_number)
                    .collect();
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.halted = false;
                    s.last_halted_wayfinder = None;
                    s.last_fault_code = None;
                    s.completed_wayfinder_runs = s.completed_wayfinder_runs.saturating_add(1);
                    for num in spawned_nums {
                        if !s.wayfinder_spawned_issues.contains(&num) {
                            s.wayfinder_spawned_issues.push(num);
                        }
                    }
                    if let Some(branch) = pub_out.committed_branch {
                        s.wayfinder_research_branch = Some(branch);
                    }
                    if let Some(sha) = pub_out.committed_head_sha {
                        s.active_head_sha = Some(sha);
                    }
                    if let Some(updated_sha) = pub_out.updated_issue_body_sha256 {
                        s.issue_body_sha256 = Some(updated_sha);
                    }

                    if pub_out.ticket_closed {
                        s.awaiting_wayfinder_reply = false;
                        s.closed = true;
                        s.phase_label = "completed".into();
                    } else if action == WayfinderAction::AskRound {
                        s.awaiting_wayfinder_reply = true;
                        s.wayfinder_ready_for_decompose = false;
                        s.phase_label = "awaiting_wayfinder_reply".into();
                    } else if pub_out.ready_for_decompose {
                        s.awaiting_wayfinder_reply = false;
                        s.wayfinder_ready_for_decompose = true;
                        if auto_chain_to_decompose {
                            s.wayfinder_auto_decompose = false;
                            s.pending_decompose = Some(pending.issue_number);
                            s.phase_label = "queued_decompose".into();
                        } else {
                            s.phase_label = "wayfinder_destination_ready".into();
                        }
                    } else {
                        s.awaiting_wayfinder_reply = false;
                        s.phase_label = "wayfinder_turn_resolved".into();
                    }
                });
                return Ok(());
            }
            other => {
                let msg = format!(
                    "Wayfinder received disallowed proposal variant '{}'",
                    other.variant_name()
                );
                publish_wayfinder_effects(
                    ctx,
                    PublishWayfinderEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: pending.issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: WayfinderEffectKind::Fault {
                            mode: resolved_mode,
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
                    s.last_halted_wayfinder = Some(PendingWayfinder {
                        issue_number: pending.issue_number,
                        mode: resolved_mode,
                    });
                    s.phase_label = "halted".into();
                    s.last_fault_code = Some(FaultCode::SchemaProposalInvalid);
                });
                return Ok(());
            }
        }
    }

    handle_wayfinder_failure(
        ctx,
        input,
        agent_out,
        PendingWayfinder {
            issue_number: pending.issue_number,
            mode: resolved_mode,
        },
    )
    .await
}

async fn handle_wayfinder_failure(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    agent_out: ExecuteAgentRunOutput,
    pending: PendingWayfinder,
) -> WorkflowResult<()> {
    let (epoch_id, operator_login) = ctx.state(|s| (s.epoch_id, s.operator_login.clone()));
    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);

    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
        match evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms) {
            QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
                publish_wayfinder_effects(
                    ctx,
                    PublishWayfinderEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: pending.issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: WayfinderEffectKind::QuotaPaused {
                            mode: pending.mode,
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason: "wayfinder heavy harness quota exhausted; sleeping until reset"
                                .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_wayfinder = Some(pending);
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_wayfinder_effects(
                    ctx,
                    PublishWayfinderEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: pending.issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: WayfinderEffectKind::QuotaPaused {
                            mode: pending.mode,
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
                    s.last_halted_wayfinder = Some(pending);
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
    if policy.bucket == FailureBucket::RunnerFault
        && matches!(policy.retry_action, RetryAction::FreshRunnerRetryOnce)
    {
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
            if !s.paused {
                s.pending_wayfinder = Some(pending);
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
    let loud = policy.surfacing.mode == SurfacingMode::LoudEscalation;
    let detail = agent_out
        .error_detail
        .unwrap_or_else(|| format!("Wayfinder failed with {}", fault_code.as_str()));

    publish_wayfinder_effects(
        ctx,
        PublishWayfinderEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number: pending.issue_number,
            epoch_id,
            pool: input.default_pool,
            harness: agent_out.harness,
            model: agent_out.model,
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage,
            effect: WayfinderEffectKind::Fault {
                mode: pending.mode,
                fault_code,
                message: detail,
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
        s.last_halted_wayfinder = Some(pending);
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
    });
    Ok(())
}
