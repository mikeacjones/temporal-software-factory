//! Read-only `Explore` Task orchestration (`tsf:explore`, `/tsf explore`, automatic `tsf:intake`
//! triage) and pre-code `VerificationContract` synthesis for prose `tsf:ready` tickets inside
//! [`WorkItemWorkflow`] (`#47`, Spec §1.5, §2.1 #1 & #8, §2.3, ADR-0013).

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::contract::{VerificationContract, compute_contract_sha256};
use tsf_policy::explore::ExploreTriggerMode;
use tsf_policy::fault::{
    FailureBucket, FaultCode, FaultContext, RetryAction, classify_fault,
};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, ExploreOutcome, RunProposal};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ExploreEffectKind, FetchExploreContextInput, FetchExploreContextOutput,
    OrchestratorActivities, PublishExploreEffectsInput, PublishExploreEffectsOutput,
};
use crate::run::RunAgentTaskInput;

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::{
    PendingExplore, WorkItemWorkflow, WorkItemWorkflowInput, deterministic_workflow_time_ms,
};

pub(crate) enum ExploreRunOutcome {
    ReadyWithContract {
        contract: VerificationContract,
        contract_sha256: String,
        base_sha: String,
        issue_body_sha256: String,
        proceed_to_implement: bool,
    },
    HaltedOrParked,
    QuotaPaused,
    Cancelled,
}

async fn fetch_explore_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchExploreContextInput,
) -> WorkflowResult<FetchExploreContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::fetch_explore_context, req, opts)
        .await?;
    Ok(res)
}

pub(crate) async fn publish_explore_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishExploreEffectsInput,
) -> WorkflowResult<PublishExploreEffectsOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::publish_explore_effects, req, opts)
        .await?;
    Ok(res)
}

async fn execute_explore_core(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    issue_number: u64,
    mode: ExploreTriggerMode,
    proceed_to_implement_if_ready: bool,
) -> WorkflowResult<ExploreRunOutcome> {
    let operator_login = ctx.state(|s| s.operator_login.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);

    ctx.state_mut(|s| {
        s.phase_label = "running_explore".into();
        s.stall_deadline_ms = None;
    });

    let explore_ctx = fetch_explore_context(
        ctx,
        FetchExploreContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number,
            base_branch: input.base_branch.clone(),
            mode,
            operator_login: operator_login.clone(),
        },
    )
    .await?;

    ctx.state_mut(|s| {
        s.last_issue_number = Some(issue_number);
        s.issue_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
        s.last_base_sha = Some(explore_ctx.base_sha.clone());
        if explore_ctx.has_tsf_ready_label {
            s.has_tsf_ready_label = true;
        }
    });

    // If a trusted VerificationContract already exists for the current body (e.g. Decompose child
    // or human-authored contract on a `tsf:intake` ticket), lock `(issue_body_sha256, contract_sha256)`
    // without spending a duplicate automatic `Explore` pass (ExplicitExplore still runs on demand).
    if mode != ExploreTriggerMode::ExplicitExplore
        && let (Some(existing_contract), Some(existing_c_sha)) = (
            explore_ctx.existing_verification_contract.clone(),
            explore_ctx.existing_contract_sha256.clone(),
        )
    {
        ctx.state_mut(|s| {
            s.verification_contract = Some(existing_contract.clone());
            s.contract_sha256 = Some(existing_c_sha.clone());
            s.last_explored_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
            s.awaiting_clarification = false;
            s.halted = false;
            s.last_fault_code = None;
        });
        let proceed = mode == ExploreTriggerMode::PreCodeSynthesis
            || explore_ctx.has_tsf_ready_label
            || proceed_to_implement_if_ready;
        return Ok(ExploreRunOutcome::ReadyWithContract {
            contract: existing_contract,
            contract_sha256: existing_c_sha,
            base_sha: explore_ctx.base_sha,
            issue_body_sha256: explore_ctx.issue_body_sha256,
            proceed_to_implement: proceed,
        });
    }

    let tier = RoutingTier::Standard;
    let user_prompt = format!(
        "Explore issue #{}: {}\n\nFull context packet is staged at /run/context/workitem.md and inline below:\n\n{}",
        explore_ctx.issue_number, explore_ctx.issue_title, explore_ctx.prompt_packet_md
    );

    // Execute disposable read-only `Explore` child `RunWorkflow` (`base_sha` checkout, zero branch pushes),
    // with `1x` quiet fresh-Runner retry on `RunnerFault`.
    let mut agent_out = loop {
        let agent_task = RunAgentTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            role: AgentTaskRole::Explore,
            tier,
            base_sha: explore_ctx.base_sha.clone(),
            head_sha: None,
            system_prompt: explore_ctx.system_prompt.clone(),
            prompt: user_prompt.clone(),
            context_markdown: Some(explore_ctx.prompt_packet_md.clone()),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            immutable_globs: Vec::new(),
            max_screenshots: Some(0),
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot(tier)),
            broker_context: Box::new(explore_ctx.broker_context.clone()),
            priority: LeasePriority::P3,
            max_project_workitems: input.max_project_workitems,
            verification_contract: None,
            contract_sha256: None,
            autonomy_mode: input.autonomy_mode,
        };

        let mut out = match execute_child_agent_run(
            ctx,
            input,
            agent_task,
            ActiveChildRun::Explore,
            "Explore cancelled due to /tsf pause, ticket edit, or workitem closed",
        )
        .await?
        {
            ChildAgentResult::Completed(out) => *out,
            ChildAgentResult::Cancelled => return Ok(ExploreRunOutcome::Cancelled),
        };

        if ctx.state(|s| s.closed) {
            return Ok(ExploreRunOutcome::Cancelled);
        }

        if out.succeeded
            && let Some(proposal) = out.proposal.clone()
        {
            match proposal {
                RunProposal::ExploreProposal(exp) => {
                    let prompt_rev = if matches!(
                        exp.outcome,
                        ExploreOutcome::NeedsClarification | ExploreOutcome::RecommendClose
                    ) {
                        ctx.state_mut(|s| {
                            s.prompt_rev = s.prompt_rev.saturating_add(1);
                            s.prompt_rev
                        })
                    } else {
                        ctx.state(|s| s.prompt_rev)
                    };

                    let pub_out = publish_explore_effects(
                        ctx,
                        PublishExploreEffectsInput {
                            run_id: out.run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            issue_number,
                            epoch_id,
                            pool: input.default_pool,
                            harness: out.harness,
                            model: out.model.clone(),
                            discoveries_recorded: out.discoveries_recorded,
                            num_turns: out.num_turns,
                            duration_ms: out.duration_ms,
                            started_at_ms: out.started_at_ms,
                            finished_at_ms: out.finished_at_ms,
                            usage: out.usage.clone(),
                            effect: ExploreEffectKind::Proposal {
                                proposal: Box::new(exp.clone()),
                                mode,
                                explore_auto_ready: input.explore_auto_ready,
                                has_tsf_intake_label: explore_ctx.has_tsf_intake_label,
                                has_tsf_ready_label: explore_ctx.has_tsf_ready_label
                                    || ctx.state(|s| s.has_tsf_ready_label),
                                prompt_rev,
                                issue_body_sha256: explore_ctx.issue_body_sha256.clone(),
                                base_sha: explore_ctx.base_sha.clone(),
                                operator_login,
                            },
                        },
                    )
                    .await?;

                    match exp.outcome {
                        ExploreOutcome::ReadyWithFindings => {
                            let contract = pub_out.stamped_contract.or(exp.contract);
                            let contract_sha256 = pub_out
                                .stamped_contract_sha256
                                .or_else(|| contract.as_ref().map(compute_contract_sha256));
                            let proceed = pub_out.proceed_to_implement
                                || (contract.is_some()
                                    && (mode == ExploreTriggerMode::PreCodeSynthesis
                                        || proceed_to_implement_if_ready));

                            ctx.state_mut(|s| {
                                s.completed_explore_runs =
                                    s.completed_explore_runs.saturating_add(1);
                                s.consecutive_runner_faults = 0;
                                s.last_explored_body_sha256 =
                                    Some(explore_ctx.issue_body_sha256.clone());
                                s.issue_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
                                s.verification_contract = contract.clone();
                                s.contract_sha256 = contract_sha256.clone();
                                s.awaiting_clarification = false;
                                s.halted = false;
                                s.last_fault_code = None;
                                if pub_out.promoted_to_ready {
                                    s.has_tsf_ready_label = true;
                                }
                                s.phase_label = if proceed {
                                    "ready_for_implement".into()
                                } else {
                                    "explore_completed".into()
                                };
                            });

                            if let (Some(c), Some(c_sha)) = (contract, contract_sha256) {
                                return Ok(ExploreRunOutcome::ReadyWithContract {
                                    contract: c,
                                    contract_sha256: c_sha,
                                    base_sha: explore_ctx.base_sha,
                                    issue_body_sha256: explore_ctx.issue_body_sha256,
                                    proceed_to_implement: proceed,
                                });
                            }
                            return Ok(ExploreRunOutcome::HaltedOrParked);
                        }
                        ExploreOutcome::NeedsClarification => {
                            ctx.state_mut(|s| {
                                s.completed_explore_runs =
                                    s.completed_explore_runs.saturating_add(1);
                                s.consecutive_runner_faults = 0;
                                s.last_explored_body_sha256 =
                                    Some(explore_ctx.issue_body_sha256.clone());
                                s.issue_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
                                s.awaiting_clarification = true;
                                s.halted = false;
                                s.phase_label = "awaiting_clarification".into();
                                s.last_fault_code = Some(FaultCode::NeedsClarification);
                            });
                            return Ok(ExploreRunOutcome::HaltedOrParked);
                        }
                        ExploreOutcome::RecommendClose => {
                            // Invariant: Explore NEVER auto-closes human- or public-originated tickets.
                            ctx.state_mut(|s| {
                                s.completed_explore_runs =
                                    s.completed_explore_runs.saturating_add(1);
                                s.consecutive_runner_faults = 0;
                                s.last_explored_body_sha256 =
                                    Some(explore_ctx.issue_body_sha256.clone());
                                s.issue_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
                                s.awaiting_clarification = true;
                                s.halted = true;
                                s.phase_label = "needs_human_close_decision".into();
                                s.last_fault_code = Some(FaultCode::NeedsClarification);
                            });
                            return Ok(ExploreRunOutcome::HaltedOrParked);
                        }
                    }
                }
                other => {
                    out.succeeded = false;
                    out.fault_code = Some(FaultCode::SchemaProposalInvalid);
                    out.error_detail = Some(format!(
                        "Explore received disallowed proposal variant '{}'",
                        other.variant_name()
                    ));
                }
            }
        }

        let fault_code = out.fault_code.unwrap_or(FaultCode::SchemaProposalInvalid);
        if fault_code == FaultCode::QuotaExhausted {
            break out;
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
            });
            continue;
        }
        break out;
    };

    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);
    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
        match evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms) {
            QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
                publish_explore_effects(
                    ctx,
                    PublishExploreEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        discoveries_recorded: agent_out.discoveries_recorded,
                        num_turns: agent_out.num_turns,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ExploreEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason: "explore harness quota exhausted; sleeping until quota reset"
                                .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_explore = Some(PendingExplore {
                        issue_number,
                        mode,
                        proceed_to_implement_if_ready: mode == ExploreTriggerMode::PreCodeSynthesis
                            || proceed_to_implement_if_ready,
                    });
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
                return Ok(ExploreRunOutcome::QuotaPaused);
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_explore_effects(
                    ctx,
                    PublishExploreEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        discoveries_recorded: agent_out.discoveries_recorded,
                        num_turns: agent_out.num_turns,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ExploreEffectKind::QuotaPaused {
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
                return Ok(ExploreRunOutcome::HaltedOrParked);
            }
        }
    }

    let message = agent_out
        .error_detail
        .take()
        .unwrap_or_else(|| format!("Explore failed with {}", fault_code.as_str()));
    publish_explore_effects(
        ctx,
        PublishExploreEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number,
            epoch_id,
            pool: input.default_pool,
            harness: agent_out.harness,
            model: agent_out.model,
            discoveries_recorded: agent_out.discoveries_recorded,
            num_turns: agent_out.num_turns,
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage,
            effect: ExploreEffectKind::Fault {
                fault_code,
                message,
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
        s.last_fault_code = Some(fault_code);
    });
    Ok(ExploreRunOutcome::HaltedOrParked)
}

/// Execute an explicit (`tsf:explore`, `/tsf explore`) or automatic intake (`tsf:intake`) `Explore`
/// Task, transitioning to `Implement` only when `proceed_to_implement` is authorized (`#47` AC 1–2).
pub(crate) async fn run_explore_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingExplore,
) -> WorkflowResult<()> {
    let outcome = execute_explore_core(
        ctx,
        input,
        pending.issue_number,
        pending.mode,
        pending.proceed_to_implement_if_ready,
    )
    .await?;

    if let ExploreRunOutcome::ReadyWithContract {
        proceed_to_implement,
        ..
    } = outcome
        && (proceed_to_implement || pending.proceed_to_implement_if_ready)
        && input.enable_implement_execution
    {
        ctx.state_mut(|s| {
            if !s.paused
                && !s.halted
                && s.last_pr_number.is_none()
                && s.companion_repos.is_empty()
            {
                s.pending_implement = Some(pending.issue_number);
            }
        });
    }
    Ok(())
}

/// Run automatic pre-code `Explore` contract synthesis at `base_sha` when a `tsf:ready`
/// `Delivery` Work item has no trusted `<!-- tsf-verification-contract ... -->` block (`#47` AC 3).
pub(crate) async fn run_pre_code_explore_synthesis(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    issue_number: u64,
) -> WorkflowResult<ExploreRunOutcome> {
    execute_explore_core(
        ctx,
        input,
        issue_number,
        ExploreTriggerMode::PreCodeSynthesis,
        true,
    )
    .await
}
