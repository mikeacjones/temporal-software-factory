//! `Implement` Task lifecycle, prompt assembly, child Agent `RunWorkflow` execution,
//! and retryable `PublishImplementEffects` routing for [`WorkItemWorkflow`].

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
use tsf_policy::harness::{RoutingTier, UsageStats, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::review::infer_coding_model_family;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ExecuteAgentRunOutput, FetchWorkItemContextInput, FetchWorkItemContextOutput,
    ImplementEffectKind, OrchestratorActivities, PublishImplementEffectsInput,
    PublishImplementEffectsOutput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::{
    PendingCheck, WorkItemWorkflow, WorkItemWorkflowInput, allocate_deterministic_run_id,
    deterministic_workflow_time_ms,
};

async fn fetch_workitem_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchWorkItemContextInput,
) -> WorkflowResult<FetchWorkItemContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::fetch_workitem_context, req, opts)
        .await?;
    Ok(res)
}

pub(crate) async fn publish_implement_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishImplementEffectsInput,
) -> WorkflowResult<PublishImplementEffectsOutput> {
    // Retryable on `orchestrator` (default Temporal retry policy) so transient GitHub 503/429
    // errors retry PublishImplementEffects cleanly without re-running ExecuteAgentRun!
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::publish_implement_effects, req, opts)
        .await?;
    Ok(res)
}

enum ChildAgentResult {
    Completed(Box<ExecuteAgentRunOutput>),
    Cancelled,
}

async fn execute_child_implement_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    context: &FetchWorkItemContextOutput,
) -> WorkflowResult<ChildAgentResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let system_prompt = format!(
        "You are executing the Implement Task for {}/{} issue #{}. \
Read /run/context/workitem.md, repo standards (AGENTS.md, GLOSSARY.md, .tsf.toml), \
implement clean, tested commits on top of base {}, never modify .github/workflows/** or empty .tsf.toml [[checks]], \
and finish by calling submit_proposal(CodeChange) or submit_proposal(NeedsClarification).",
        input.owner, input.repo, context.issue_number, context.base_sha
    );
    let user_prompt = format!(
        "Implement issue #{}: {}\n\nFull context packet is staged at /run/context/workitem.md and inline below:\n\n{}",
        context.issue_number, context.issue_title, context.prompt_packet_md
    );

    let tier = RoutingTier::Standard;
    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            role: AgentTaskRole::Implement,
            tier,
            base_sha: context.base_sha.clone(),
            head_sha: context.existing_head_sha.clone(),
            system_prompt,
            prompt: user_prompt,
            context_markdown: Some(context.prompt_packet_md.clone()),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            immutable_globs: Vec::new(),
            max_screenshots: None,
            // Coordinator enforces per-CLI caps (`max_concurrent_agy` / `max_concurrent_claude`)
            // on the requested `cli_slot` prior to granting the lease.
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot(tier)),
            broker_context: Box::new(context.broker_context.clone()),
            priority: LeasePriority::P3,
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
                let should_cancel = ctx.state_mut(|s| {
                    s.process_mailbox_with_rework(
                        checks_enabled,
                        input.enable_implement_execution,
                        input.enable_rework_execution,
                        None,
                        true,
                    )
                });
                if should_cancel {
                    child_token.cancel_with_reason("workitem closed while Implement running");
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

pub(crate) async fn run_implement_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    issue_number: u64,
) -> WorkflowResult<()> {
    let operator_login = ctx.state(|s| s.operator_login.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);

    // 1. Fetch ticket spec, human clarifications (bot status stripped), open native `blocked_by`,
    //    and active `<= 8 KiB` `<project>/discoveries` to build the `<= 32 KiB` prompt packet.
    let context = fetch_workitem_context(
        ctx,
        FetchWorkItemContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number,
            base_branch: input.base_branch.clone(),
            branch_prefix: input.branch_prefix.clone(),
        },
    )
    .await?;

    ctx.state_mut(|s| {
        s.last_issue_number = Some(issue_number);
        s.issue_body_sha256 = Some(context.issue_body_sha256.clone());
        s.last_base_sha = Some(context.base_sha.clone());
        s.branch_name = Some(context.branch_name.clone());
        s.open_blockers = context.open_blockers;
        if let Some(pr) = context.existing_pr_number {
            s.last_pr_number = Some(pr);
        }
    });

    // 2. Native `blocked_by` gate: `0` required to start; park quietly while blocked!
    if context.open_blockers > 0 {
        let notice_run_id = allocate_deterministic_run_id(ctx);
        publish_implement_effects(
            ctx,
            PublishImplementEffectsInput {
                run_id: notice_run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                issue_number,
                epoch_id,
                harness: None,
                model: None,
                duration_ms: 0,
                started_at_ms: 0,
                finished_at_ms: 0,
                usage: UsageStats::default(),
                effect: ImplementEffectKind::BlockedOnDependencies {
                    open_blockers: context.open_blockers,
                },
            },
        )
        .await?;
        ctx.state_mut(|s| {
            s.phase_label = "blocked_on_dependencies".into();
        });
        return Ok(());
    }

    // 3. Execute serialized `Implement` child `RunWorkflow` (`run/<ulid>`, P3 lease, max_attempts=1).
    ctx.state_mut(|s| {
        s.phase_label = "running_implement".into();
    });
    let agent_out = match execute_child_implement_run(ctx, input, &context).await? {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    // 4. Route terminal `ExecuteAgentRunOutput` to retryable `PublishImplementEffects`.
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
                        issue_number,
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
                            branch_name: context.branch_name.clone(),
                            expected_remote_tip: context.existing_head_sha.clone(),
                            bundle_path: agent_out.bundle_path.clone(),
                            proposal_path: agent_out.proposal_path.clone(),
                            staged_artifact_ids: agent_out.staged_artifact_ids.clone(),
                            immutable_globs: Vec::new(),
                            task_role: Some(AgentTaskRole::Implement),
                            pr_number_hint: context.existing_pr_number,
                            allow_force_with_lease_rebase: false,
                        },
                    },
                )
                .await?;

                if let Some(remote_sha) = pub_out.observed_remote_head_sha
                    && context.existing_head_sha.as_deref() != Some(remote_sha.as_str())
                {
                    let base_sha = pub_out
                        .base_sha
                        .unwrap_or_else(|| context.base_sha.clone());
                    let pr_number = pub_out.pr_number.or(context.existing_pr_number);
                    ctx.state_mut(|s| {
                        s.reset_epoch_with_effects(input.enable_rework_execution);
                        s.active_head_sha = Some(remote_sha.clone());
                        s.last_auto_checked_sha = Some(remote_sha.clone());
                        s.last_base_sha = Some(base_sha.clone());
                        if let Some(pr) = pr_number {
                            s.last_pr_number = Some(pr);
                        }
                        s.pending_check = Some(PendingCheck {
                            head_sha: remote_sha,
                            base_sha: Some(base_sha),
                            pr_number,
                            issue_number: Some(issue_number),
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
                    let base_sha = pub_out
                        .base_sha
                        .unwrap_or_else(|| context.base_sha.clone());
                    let pr_number = pub_out.pr_number.or(context.existing_pr_number);
                    ctx.state_mut(|s| {
                        s.consecutive_runner_faults = 0;
                        s.halted = false;
                        s.last_fault_code = None;
                        s.last_coding_family = Some(coding_family);
                        s.pr_is_draft = true;
                        s.active_head_sha = Some(head_sha.clone());
                        s.last_auto_checked_sha = Some(head_sha.clone());
                        s.last_base_sha = Some(base_sha.clone());
                        s.last_pr_number = pr_number;
                        if let Some(br) = pub_out.branch_name {
                            s.branch_name = Some(br);
                        }
                        s.completed_implement_runs = s.completed_implement_runs.saturating_add(1);
                        // Immediately trigger fresh-Runner `Check` (`tsf/check`) on the landed `head_sha`!
                        s.pending_check = Some(PendingCheck {
                            head_sha,
                            base_sha: Some(base_sha),
                            pr_number,
                            issue_number: Some(issue_number),
                        });
                    });
                }
                return Ok(());
            }

            RunProposal::NeedsClarification(nc) => {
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
                        issue_number,
                        epoch_id,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: ImplementEffectKind::NeedsClarification {
                            prompt_rev,
                            issue_body_sha256: context.issue_body_sha256.clone(),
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
                    "Implement received disallowed proposal variant '{}'",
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
                        issue_number,
                        epoch_id,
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
                return Ok(());
            }
        }
    }

    // 5. Handle `QuotaExhausted` (`<= 24h` zero-slot Temporal timer under `tsf:paused-quota`, 0 strikes).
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
                        issue_number,
                        epoch_id,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: ImplementEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason:
                                "all eligible harness quota pools exhausted; sleeping until reset"
                                    .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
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
                        issue_number,
                        epoch_id,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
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

    // 6. Classify remaining faults (RunnerFault quiet 1x retry vs loud escalation).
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
            s.pending_implement = Some(issue_number);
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
        .unwrap_or_else(|| format!("Implement failed with {}", fault_code.as_str()));

    publish_implement_effects(
        ctx,
        PublishImplementEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number,
            epoch_id,
            harness: agent_out.harness,
            model: agent_out.model.clone(),
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage.clone(),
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
