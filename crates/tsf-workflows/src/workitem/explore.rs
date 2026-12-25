//! Read-only `Explore` Task orchestration (`tsf:explore`, `/tsf explore`, automatic `tsf:intake`
//! triage) and pre-code `VerificationContract` synthesis for prose `tsf:ready` tickets inside
//! [`WorkItemWorkflow`] (`#47`, Spec §1.5, §2.1 #1 & #8, §2.3, ADR-0013).

use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::contract::{VerificationContract, compute_contract_sha256};
use tsf_policy::explore::ExploreTriggerMode;
use tsf_policy::fault::{
    FailureBucket, FaultCode, FaultContext, RetryAction, classify_fault,
};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, ExploreOutcome, RunProposal};
use tsf_policy::wayfinder::WayfinderTicketMode;

use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE};
use crate::activities::{
    ExecuteAgentRunOutput, ExploreEffectKind, FetchExploreContextInput, FetchExploreContextOutput,
    FetchScheduledExploreTargetInput, OrchestratorActivities, PublishExploreEffectsInput,
    PublishExploreEffectsOutput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::scheduled::{
    ScheduledExploreInput, ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
};

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::{
    PendingExplore, PendingWayfinder, WorkItemWorkflow, WorkItemWorkflowInput,
    deterministic_workflow_time_ms,
};

fn with_explore_engineering_skills_directive(base: &str) -> String {
    const DIRECTIVE: &str = "Read and apply the staged host engineering skills (`codebase-design`, `domain-modeling`, `diagnosing-bugs`) as relevant while investigating the codebase and authoring findings/contracts.";
    if base.contains("staged host engineering skills") {
        base.to_string()
    } else if base.trim_end().is_empty() {
        DIRECTIVE.to_string()
    } else {
        format!("{}\n{}", base.trim_end(), DIRECTIVE)
    }
}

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
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::fetch_explore_context,
        req,
        opts
    )?;
    Ok(res)
}

pub(crate) async fn publish_explore_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishExploreEffectsInput,
) -> WorkflowResult<PublishExploreEffectsOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::publish_explore_effects,
        req,
        opts
    )?;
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

    // Parked upstream-watch tickets under `tsf:intake` must NOT trigger automatic `Explore`
    // re-assessment on admission (Spec §2.5, ADR-0016).
    if mode == ExploreTriggerMode::IntakeTriage
        && tsf_policy::upstream_watch::has_upstream_watch_marker(&explore_ctx.prompt_packet_md)
    {
        ctx.state_mut(|s| {
            s.last_explored_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
            s.phase_label = "parked_upstream_watch_intake".into();
        });
        return Ok(ExploreRunOutcome::HaltedOrParked);
    }

    // Parked `tsf:decompose` child issues under `tsf:intake` must NOT trigger automatic `Explore`
    // runs before `/tsf approve-plan` (and before upstream `blocked_by` slices land on `main`).
    // Lock any already-embedded VerificationContract and park quietly until promoted to `tsf:ready`.
    if mode == ExploreTriggerMode::IntakeTriage
        && tsf_policy::decompose::has_decompose_child_marker(&explore_ctx.prompt_packet_md)
        && ctx.patched(super::P4H_PARK_DECOMPOSE_INTAKE_AND_EXPLORE_PHASE_PATCH)
    {
        ctx.state_mut(|s| {
            if let (Some(existing_contract), Some(existing_c_sha)) = (
                explore_ctx.existing_verification_contract.clone(),
                explore_ctx.existing_contract_sha256.clone(),
            ) {
                s.verification_contract = Some(existing_contract);
                s.contract_sha256 = Some(existing_c_sha);
            }
            s.last_explored_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
            s.awaiting_clarification = false;
            s.halted = false;
            s.last_fault_code = None;
            s.phase_label = "parked_decompose_intake".into();
        });
        return Ok(ExploreRunOutcome::HaltedOrParked);
    }

    // If a trusted VerificationContract already exists for the current body (e.g. Decompose child
    // or human-authored contract on a `tsf:intake` ticket), lock `(issue_body_sha256, contract_sha256)`
    // without spending a duplicate automatic `Explore` pass (ExplicitExplore still runs on demand).
    if mode != ExploreTriggerMode::ExplicitExplore
        && let (Some(existing_contract), Some(existing_c_sha)) = (
            explore_ctx.existing_verification_contract.clone(),
            explore_ctx.existing_contract_sha256.clone(),
        )
    {
        let proceed = mode == ExploreTriggerMode::PreCodeSynthesis
            || explore_ctx.has_tsf_ready_label
            || proceed_to_implement_if_ready;
        let update_parked_phase =
            !proceed && ctx.patched(super::P4H_PARK_DECOMPOSE_INTAKE_AND_EXPLORE_PHASE_PATCH);
        ctx.state_mut(|s| {
            s.verification_contract = Some(existing_contract.clone());
            s.contract_sha256 = Some(existing_c_sha.clone());
            s.last_explored_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
            s.awaiting_clarification = false;
            s.halted = false;
            s.last_fault_code = None;
            if update_parked_phase {
                s.phase_label = "explore_completed".into();
            }
        });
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
            git_host: None,
            role: AgentTaskRole::Explore,
            tier,
            base_sha: explore_ctx.base_sha.clone(),
            head_sha: None,
            system_prompt: with_explore_engineering_skills_directive(&explore_ctx.system_prompt),
            prompt: user_prompt.clone(),
            context_markdown: Some(explore_ctx.prompt_packet_md.clone()),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            checkout_target: None,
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
            resolved_plan: None,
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
                        ExploreOutcome::NeedsWayfinderSpec => {
                            let route_in_workflow =
                                ctx.patched("p2-explore-wayfinder-decompose-routing")
                                    && pub_out.routed_to_wayfinder;
                            ctx.state_mut(|s| {
                                s.completed_explore_runs =
                                    s.completed_explore_runs.saturating_add(1);
                                s.consecutive_runner_faults = 0;
                                s.last_explored_body_sha256 =
                                    Some(explore_ctx.issue_body_sha256.clone());
                                s.issue_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
                                s.has_tsf_ready_label = false;
                                s.pending_implement = None;
                                s.halted = false;
                                s.last_fault_code = None;
                                if route_in_workflow {
                                    s.awaiting_clarification = false;
                                    s.wayfinder_auto_decompose = true;
                                    s.wayfinder_mode = Some(WayfinderTicketMode::Map);
                                    s.pending_wayfinder = Some(PendingWayfinder {
                                        issue_number,
                                        mode: WayfinderTicketMode::Map,
                                    });
                                    s.phase_label = "queued_wayfinder".into();
                                } else if pub_out.applied_needs_human {
                                    s.awaiting_clarification = true;
                                    s.phase_label = "parked_intake_needs_human".into();
                                } else {
                                    s.awaiting_clarification = false;
                                    s.phase_label = "explore_routed_wayfinder".into();
                                }
                            });
                            return Ok(ExploreRunOutcome::HaltedOrParked);
                        }
                        ExploreOutcome::NeedsDecompose => {
                            let route_in_workflow =
                                ctx.patched("p2-explore-wayfinder-decompose-routing")
                                    && pub_out.routed_to_decompose;
                            ctx.state_mut(|s| {
                                s.completed_explore_runs =
                                    s.completed_explore_runs.saturating_add(1);
                                s.consecutive_runner_faults = 0;
                                s.last_explored_body_sha256 =
                                    Some(explore_ctx.issue_body_sha256.clone());
                                s.issue_body_sha256 = Some(explore_ctx.issue_body_sha256.clone());
                                s.has_tsf_ready_label = false;
                                s.pending_implement = None;
                                s.halted = false;
                                s.last_fault_code = None;
                                if route_in_workflow {
                                    s.awaiting_clarification = false;
                                    s.pending_decompose = Some(issue_number);
                                    s.phase_label = "queued_decompose".into();
                                } else if pub_out.applied_needs_human {
                                    s.awaiting_clarification = true;
                                    s.phase_label = "parked_intake_needs_human".into();
                                } else {
                                    s.awaiting_clarification = false;
                                    s.phase_label = "explore_routed_decompose".into();
                                }
                            });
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
    let clear_pending_implement = ctx.state(|s| s.pending_implement.is_some())
        && ctx.patched(super::P4H_DEDUPE_READY_BURST_AND_EXPLORE_HALT_PATCH);
    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
        if clear_pending_implement {
            s.pending_implement = None;
        }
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

/// Execute a scheduled or manually-triggered `Explore` Run inside [`ScheduledTriggerWorkflow`]
/// (`[[schedules]] task = "explore"`, Spec §1.4).
pub async fn execute_scheduled_explore(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: tsf_policy::id::RunId,
    now_ms: u64,
    trigger: &ScheduledTriggerInput,
    explore: ScheduledExploreInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let target = ctx
        .execute_activity(
            OrchestratorActivities::fetch_scheduled_explore_target,
            FetchScheduledExploreTargetInput {
                run_id,
                project_id: trigger.project_id.clone(),
                owner: explore.owner.clone(),
                repo: explore.repo.clone(),
                schedule_name: trigger.schedule_name.clone(),
                prompt_file: explore.prompt_file.clone(),
                pool: explore.pool,
                schedule_ticket_policy: explore.ticket_policy,
                manual_trigger: explore.manual_trigger,
                now_ms: now_ms as i64,
            },
            orch_opts.clone(),
        )
        .await?;

    if let Some(skip_reason) = target.skip_reason {
        return Ok(ScheduledTriggerOutput {
            run_id,
            child_workflow_id,
            succeeded: true,
            detail: Some(skip_reason),
            skipped: true,
            opened_pr_number: None,
            created_issue_numbers: Vec::new(),
            force_human_merge: false,
            fault_code: None,
        });
    }

    let Some(explore_ctx) = target.context else {
        return Ok(ScheduledTriggerOutput {
            run_id,
            child_workflow_id,
            succeeded: true,
            detail: Some("no untriaged intake or explore tickets found".into()),
            skipped: true,
            opened_pr_number: None,
            created_issue_numbers: Vec::new(),
            force_human_merge: false,
            fault_code: None,
        });
    };
    let issue_number = target
        .target_issue_number
        .unwrap_or(explore_ctx.issue_number);
    let workitem_id = format!("sched/{}/{}", trigger.project_id, trigger.schedule_name);
    let tier = RoutingTier::Standard;
    let user_prompt = format!(
        "Explore issue #{}: {}\n\nFull context packet is staged at /run/context/workitem.md and inline below:\n\n{}",
        explore_ctx.issue_number, explore_ctx.issue_title, explore_ctx.prompt_packet_md
    );

    let agent_task = RunAgentTaskInput {
        owner: explore.owner.clone(),
        repo: explore.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Explore,
        tier,
        base_sha: explore_ctx.base_sha.clone(),
        head_sha: None,
        system_prompt: with_explore_engineering_skills_directive(&explore_ctx.system_prompt),
        prompt: user_prompt,
        context_markdown: Some(explore_ctx.prompt_packet_md),
        pool: target.pool,
        timeout_minutes: (target.timeout_minutes > 0).then_some(target.timeout_minutes),
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: Vec::new(),
        max_screenshots: Some(0),
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(explore_ctx.broker_context),
        priority: LeasePriority::P4,
        max_project_workitems: target.max_project_workitems.max(1),
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: target.autonomy_mode,
        resolved_plan: None,
    };

    let started = ctx
        .start_child_workflow(
            RunWorkflow::run,
            RunWorkflowInput {
                run_id,
                workitem_id: Some(workitem_id.clone()),
                project_id: trigger.project_id.clone(),
                task_kind: RunTaskKind::Agent(agent_task),
                coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.to_string()),
                timing: trigger.timing,
            },
            ChildWorkflowOptions::builder()
                .workflow_id(child_workflow_id.clone())
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .build(),
        )
        .await?;

    let run_outcome = started.result().await?;
    let agent_out = run_outcome.agent_outcome.unwrap_or(ExecuteAgentRunOutput {
        run_id,
        succeeded: run_outcome.succeeded,
        harness: None,
        model: None,
        observed_model_family: None,
        rebind_cli_slot: None,
        proposal: None,
        failure_bucket: None,
        fault_code: None,
        error_detail: run_outcome.error_summary.clone(),
        quota_exhausted_reset_ms: None,
        runner_failure: None,
        disk_floor_refused: None,
        bundle_path: None,
        proposal_path: None,
        transcript_path: None,
        hooks_path: None,
        manifest_path: None,
        staged_artifact_ids: Vec::new(),
        discoveries_recorded: 0,
        num_turns: 0,
        usage: Default::default(),
        duration_ms: 0,
        started_at_ms: now_ms as i64,
        finished_at_ms: now_ms as i64,
    });

    let operator_login = if target.operator_login.trim().is_empty() {
        tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN.to_string()
    } else {
        target.operator_login
    };

    let (effect, fault) = match (agent_out.succeeded, agent_out.proposal) {
        (true, Some(RunProposal::ExploreProposal(exp))) => {
            let prompt_rev = u32::from(matches!(
                exp.outcome,
                ExploreOutcome::NeedsClarification | ExploreOutcome::RecommendClose
            ));
            (
                ExploreEffectKind::Proposal {
                    proposal: Box::new(exp),
                    mode: ExploreTriggerMode::IntakeTriage,
                    explore_auto_ready: target.explore_auto_ready,
                    has_tsf_intake_label: explore_ctx.has_tsf_intake_label,
                    has_tsf_ready_label: explore_ctx.has_tsf_ready_label,
                    prompt_rev,
                    issue_body_sha256: explore_ctx.issue_body_sha256,
                    base_sha: explore_ctx.base_sha,
                    operator_login,
                },
                None,
            )
        }
        _ => {
            let fc = agent_out
                .fault_code
                .unwrap_or(FaultCode::SchemaProposalInvalid);
            let msg = agent_out
                .error_detail
                .unwrap_or_else(|| format!("scheduled Explore failed with {}", fc.as_str()));
            (
                ExploreEffectKind::Fault {
                    fault_code: fc,
                    message: msg,
                    loud_escalation: false,
                    operator_login,
                    add_labels: Vec::new(),
                    trigger_global_ops: false,
                },
                Some(fc),
            )
        }
    };

    let pub_out = ctx
        .execute_activity(
            OrchestratorActivities::publish_explore_effects,
            PublishExploreEffectsInput {
                run_id,
                workitem_id,
                project_id: trigger.project_id.clone(),
                owner: explore.owner,
                repo: explore.repo,
                issue_number,
                epoch_id: 1,
                pool: target.pool,
                harness: agent_out.harness,
                model: agent_out.model,
                discoveries_recorded: agent_out.discoveries_recorded,
                num_turns: agent_out.num_turns,
                duration_ms: agent_out.duration_ms,
                started_at_ms: agent_out.started_at_ms,
                finished_at_ms: agent_out.finished_at_ms,
                usage: agent_out.usage,
                effect,
            },
            orch_opts,
        )
        .await?;

    Ok(ScheduledTriggerOutput {
        run_id,
        child_workflow_id,
        succeeded: fault.is_none(),
        detail: Some(format!(
            "explored issue #{issue_number} (promoted_to_ready={}, routed_to_wayfinder={}, routed_to_decompose={})",
            pub_out.promoted_to_ready, pub_out.routed_to_wayfinder, pub_out.routed_to_decompose
        )),
        skipped: false,
        opened_pr_number: None,
        created_issue_numbers: Vec::new(),
        force_human_merge: false,
        fault_code: fault,
    })
}
