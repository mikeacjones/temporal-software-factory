//! `Decompose` Task lifecycle (`heavy` `--effort high`, P3 lease) and `/tsf approve-plan`
//! frontier batch-promotion orchestration for [`WorkItemWorkflow`] (`#49`, Spec §2.1 #9, §2.3).

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::decompose::build_decompose_system_prompt;
use tsf_policy::fault::{
    FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode, classify_fault,
};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, DecomposeEffectKind,
    ExecuteAgentRunOutput, FetchDecomposeContextInput, FetchDecomposeContextOutput,
    OrchestratorActivities, PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
};
use crate::run::RunAgentTaskInput;

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::{
    WorkItemWorkflow, WorkItemWorkflowInput, allocate_deterministic_run_id,
    deterministic_workflow_time_ms,
};

pub(crate) async fn fetch_decompose_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchDecomposeContextInput,
) -> WorkflowResult<FetchDecomposeContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::fetch_decompose_context,
        req,
        opts
    )?;
    Ok(res)
}

pub(crate) async fn publish_decompose_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishDecomposeEffectsInput,
) -> WorkflowResult<PublishDecomposeEffectsOutput> {
    // 180s start-to-close timeout accommodates secondary rate-limit pacing across <= 25 sub-issues
    // and `blocked_by` edges; retries idempotently via `<!-- tsf-decompose -->` marker reconciliation.
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::publish_decompose_effects,
        req,
        opts
    )?;
    Ok(res)
}

pub(crate) async fn approve_decompose_plan(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: ApproveDecomposePlanInput,
) -> WorkflowResult<ApproveDecomposePlanOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::approve_decompose_plan,
        req,
        opts
    )?;
    Ok(res)
}

/// Execute `/tsf approve-plan` on `<parent>`, batch-promoting open sub-issues from `tsf:intake`
/// to `tsf:ready` and kicking off unblocked frontier items (`#49` AC 3).
pub(crate) async fn run_approve_plan_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    parent_issue_number: u64,
) -> WorkflowResult<()> {
    // Defense-in-depth (Spec §8.3, ADR-0019): feature parent workitems MUST NEVER route through
    // legacy `plan_authorization: None`! Fail closed and direct operator to Checkpoint approval.
    let is_feature_parent = ctx.state(|s| s.feature_planning.is_some());
    if is_feature_parent {
        ctx.state_mut(|s| {
            if let Some(fp) = &mut s.feature_planning {
                fp.last_plan_rejection_reason = Some(format!(
                    "Rejected legacy `/tsf approve-plan` on feature parent #{parent_issue_number}: use `approve_feature_plan` / Checkpoint approval with exact `plan_sha256`."
                ));
            }
        });
        return Ok(());
    }
    ctx.state_mut(|s| {
        s.phase_label = "approving_decompose_plan".into();
    });
    let operator_login = ctx.state(|s| s.operator_login.clone());
    let run_id = allocate_deterministic_run_id(ctx);

    let out = approve_decompose_plan(
        ctx,
        ApproveDecomposePlanInput {
            run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            parent_issue_number,
            autonomy_mode: input.autonomy_mode,
            max_project_workitems: input.max_project_workitems,
            default_pool: input.default_pool,
            base_branch: input.base_branch.clone(),
            branch_prefix: input.branch_prefix.clone(),
            operator_login,
            plan_authorization: None,
            max_parallel_tickets: None,
            already_dispatched_issue_numbers: Vec::new(),
            parked_branch_issue_numbers: Vec::new(),
            verified_merged_issue_numbers: Vec::new(),
        },
    )
    .await?;

    ctx.state_mut(|s| {
        if !out.promoted_issue_numbers.is_empty() {
            s.decomposed_child_issues = out.promoted_issue_numbers;
        }
        s.phase_label = "decompose_plan_approved".into();
    });
    Ok(())
}

/// Execute the `Decompose` Task (`AgentTaskRole::Decompose`, `RoutingTier::Heavy`, `LeasePriority::P3`)
/// on `<parent>`, reconciling `1..=25` contract-stamped GitHub Sub-issues and `blocked_by` edges.
pub(crate) async fn run_decompose_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    parent_issue_number: u64,
) -> WorkflowResult<()> {
    let operator_login = ctx.state(|s| s.operator_login.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);
    let prompt_rev = ctx.state(|s| s.prompt_rev);

    let context = fetch_decompose_context(
        ctx,
        FetchDecomposeContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            parent_issue_number,
            base_branch: input.base_branch.clone(),
        },
    )
    .await?;

    ctx.state_mut(|s| {
        s.last_issue_number = Some(parent_issue_number);
        s.issue_body_sha256 = Some(context.issue_body_sha256.clone());
        s.last_base_sha = Some(context.base_sha.clone());
        s.phase_label = "running_decompose".into();
        s.last_halted_decompose = false;
    });

    let system_prompt = format!(
        "{} Read and apply the staged host engineering skills (`codebase-design`, `domain-modeling`) as relevant when slicing modules, defining interfaces, and writing child contracts.",
        build_decompose_system_prompt(
            &input.owner,
            &input.repo,
            context.parent_issue_number,
            &context.base_sha,
        )
    );
    let user_prompt = format!(
        "Decompose parent spec issue #{}: {}\n\nFull context packet is staged at /run/context/workitem.md and inline below:\n\n{}",
        context.parent_issue_number, context.parent_issue_title, context.prompt_packet_md
    );
    let tier = RoutingTier::Heavy;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Decompose,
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
        "workitem closed while Decompose running",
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
            RunProposal::DecomposePlan(plan) => {
                let pub_out = publish_decompose_effects(
                    ctx,
                    PublishDecomposeEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: DecomposeEffectKind::Plan {
                            plan,
                            autonomy_mode: input.autonomy_mode,
                            max_project_workitems: input.max_project_workitems,
                            default_pool: input.default_pool,
                            base_branch: input.base_branch.clone(),
                            branch_prefix: input.branch_prefix.clone(),
                            operator_login,
                            prompt_rev,
                            issue_body_sha256: context.issue_body_sha256,
                            plan_authorization: None,
                        },
                    },
                )
                .await?;

                if let Some(fault_code) = pub_out.fault_code {
                    ctx.state_mut(|s| {
                        s.halted = true;
                        s.last_halted_decompose = true;
                        s.phase_label = "halted".into();
                        s.last_fault_code = Some(fault_code);
                    });
                    return Ok(());
                }

                let child_numbers: Vec<u64> = pub_out
                    .reconciled_nodes
                    .iter()
                    .map(|n| n.issue_number)
                    .collect();
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.halted = false;
                    s.last_halted_decompose = false;
                    s.last_fault_code = None;
                    s.completed_decompose_runs = s.completed_decompose_runs.saturating_add(1);
                    s.decomposed_child_issues = child_numbers;
                    s.phase_label = match input.autonomy_mode {
                        AutonomyMode::HumanMerge => "awaiting_plan_approval".into(),
                        AutonomyMode::AutonomousSquash => "decompose_frontier_active".into(),
                    };
                });
                return Ok(());
            }
            other => {
                let msg = format!(
                    "Decompose received disallowed proposal variant '{}'",
                    other.variant_name()
                );
                publish_decompose_effects(
                    ctx,
                    PublishDecomposeEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: DecomposeEffectKind::Fault {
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
                    s.last_halted_decompose = true;
                    s.phase_label = "halted".into();
                    s.last_fault_code = Some(FaultCode::SchemaProposalInvalid);
                });
                return Ok(());
            }
        }
    }

    handle_decompose_failure(ctx, input, agent_out, parent_issue_number).await
}

async fn handle_decompose_failure(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    agent_out: ExecuteAgentRunOutput,
    parent_issue_number: u64,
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
                publish_decompose_effects(
                    ctx,
                    PublishDecomposeEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: DecomposeEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason: "decompose heavy harness quota exhausted; sleeping until reset"
                                .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_decompose = Some(parent_issue_number);
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_decompose_effects(
                    ctx,
                    PublishDecomposeEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: DecomposeEffectKind::QuotaPaused {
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
                    s.last_halted_decompose = true;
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
                s.pending_decompose = Some(parent_issue_number);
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
        .unwrap_or_else(|| format!("Decompose failed with {}", fault_code.as_str()));

    publish_decompose_effects(
        ctx,
        PublishDecomposeEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            parent_issue_number,
            epoch_id,
            pool: input.default_pool,
            harness: agent_out.harness,
            model: agent_out.model,
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage,
            effect: DecomposeEffectKind::Fault {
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
        s.last_halted_decompose = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
    });
    Ok(())
}
