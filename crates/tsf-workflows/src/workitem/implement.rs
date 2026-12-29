//! `Implement` Task lifecycle, prompt assembly, child Agent `RunWorkflow` execution,
//! and retryable `PublishImplementEffects` routing for [`WorkItemWorkflow`].

use std::time::Duration;

use temporalio_workflow::common::ActivityCloseTimeouts;
use temporalio_workflow::common::error::IncomingError;
use temporalio_workflow::{
    ActivityExecutionError, ActivityOptions, RetryPolicy, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::explore::attach_synthesized_contract_to_prompt_packet;
use tsf_policy::fault::FaultCode;
use tsf_policy::harness::{RoutingTier, UsageStats, preferred_cli_slot};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::review::infer_coding_model_family;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    FetchWorkItemContextInput, FetchWorkItemContextOutput, ImplementEffectKind,
    OrchestratorActivities, PublishImplementEffectsInput, PublishImplementEffectsOutput,
};
use crate::run::RunAgentTaskInput;

use super::agent_lifecycle::{
    ActiveChildRun, ChildAgentResult, CodingRetryTarget, apply_published_companion_repos,
    execute_child_agent_run, handle_coding_agent_failure, handle_disallowed_coding_proposal,
};
use super::explore::{ExploreRunOutcome, run_pre_code_explore_synthesis};
use super::{
    PendingCheck, WorkItemWorkflow, WorkItemWorkflowInput, allocate_deterministic_run_id,
};

/// Bounded retry policy on `publish_implement_effects` (`#79`): transient GitHub 503/429
/// errors retry up to 5 attempts within 10 minutes without re-running `ExecuteAgentRun`,
/// while deterministic failures can never wedge a Work item in an infinite retry loop.
pub(crate) const PUBLISH_IMPLEMENT_EFFECTS_MAX_ATTEMPTS: u32 = 5;
pub(crate) const PUBLISH_IMPLEMENT_EFFECTS_SCHEDULE_TO_CLOSE_SECS: u64 = 600;

pub(crate) async fn fetch_workitem_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchWorkItemContextInput,
) -> WorkflowResult<FetchWorkItemContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::fetch_workitem_context,
        req,
        opts
    )?;
    Ok(res)
}

fn publish_implement_effects_options() -> ActivityOptions {
    ActivityOptions::with_close_timeouts(ActivityCloseTimeouts::ScheduleAndStartToClose {
        start_to_close: Duration::from_secs(120),
        schedule_to_close: Duration::from_secs(PUBLISH_IMPLEMENT_EFFECTS_SCHEDULE_TO_CLOSE_SECS),
    })
    .retry_policy(
        RetryPolicy::builder()
            .maximum_attempts(PUBLISH_IMPLEMENT_EFFECTS_MAX_ATTEMPTS)
            .build(),
    )
    .task_queue(ORCHESTRATOR_TASK_QUEUE)
    .build()
}

pub(crate) async fn try_publish_implement_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishImplementEffectsInput,
) -> Result<PublishImplementEffectsOutput, Box<ActivityExecutionError>> {
    crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::publish_implement_effects,
        req,
        publish_implement_effects_options()
    )
    .map_err(Box::new)
}

pub(crate) async fn publish_implement_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishImplementEffectsInput,
) -> WorkflowResult<PublishImplementEffectsOutput> {
    let res = try_publish_implement_effects(ctx, req)
        .await
        .map_err(|err| *err)?;
    Ok(res)
}

pub(crate) fn classify_publish_implement_error(err: &ActivityExecutionError) -> FaultCode {
    let mut current = err.cause();
    let mut non_retryable = false;
    while let Some(incoming) = current {
        if let IncomingError::Application(app_err) = incoming {
            if let Some(type_name) = app_err.type_name()
                && let Ok(code) = type_name.parse::<FaultCode>()
            {
                return code;
            }
            if app_err.is_non_retryable() {
                non_retryable = true;
            }
        }
        current = incoming.cause();
    }
    if non_retryable {
        FaultCode::SchemaProposalInvalid
    } else {
        FaultCode::NetworkBlip
    }
}

fn format_publish_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(src) = current {
        parts.push(src.to_string());
        current = src.source();
    }
    parts.join(": ")
}

/// Handle a terminal (non-retryable or retry-exhausted) `publish_implement_effects` activity
/// failure cleanly via loud `needs-human` + `tsf:fault` halt instead of failing/wedging the
/// `WorkItemWorkflow` (`#79`).
pub(crate) async fn handle_publish_implement_failure(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    agent_out: &crate::activities::ExecuteAgentRunOutput,
    issue_number: u64,
    task_role: AgentTaskRole,
    err: &ActivityExecutionError,
) {
    let (epoch_id, operator_login) = ctx.state(|s| (s.epoch_id, s.operator_login.clone()));
    let fault_code = classify_publish_implement_error(err);
    let detail = format!(
        "publish_implement_effects failed ({fault_code}): {}",
        format_publish_error_chain(err)
    );
    let _ = try_publish_implement_effects(
        ctx,
        PublishImplementEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number,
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
                fault_code,
                message: detail,
                loud_escalation: true,
                operator_login,
                add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                trigger_global_ops: false,
            },
        },
    )
    .await;
    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
    });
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
    let mut context = fetch_workitem_context(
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
        let same_body_locked_contract = s.issue_body_sha256.as_deref()
            == Some(context.issue_body_sha256.as_str())
            && s.verification_contract.is_some()
            && s.contract_sha256.is_some();
        s.last_issue_number = Some(issue_number);
        s.issue_body_sha256 = Some(context.issue_body_sha256.clone());
        if context.verification_contract.is_some() {
            s.contract_sha256 = context.contract_sha256.clone();
            s.verification_contract = context.verification_contract.clone();
        } else if same_body_locked_contract {
            context.verification_contract = s.verification_contract.clone();
            context.contract_sha256 = s.contract_sha256.clone();
            if let (Some(contract), Some(c_sha)) = (
                &context.verification_contract,
                &context.contract_sha256,
            ) {
                context.prompt_packet_md = attach_synthesized_contract_to_prompt_packet(
                    &context.prompt_packet_md,
                    contract,
                    c_sha,
                );
            }
        } else {
            s.contract_sha256 = None;
            s.verification_contract = None;
        }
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
                pool: input.default_pool,
                task_role: Some(AgentTaskRole::Implement),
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

    // 2a. Automatic pre-code `Explore` VerificationContract synthesis when a `tsf:ready`
    //     Delivery Work item lacks a trusted `<!-- tsf-verification-contract ... -->` block
    //     (`#47` AC 3, strictly guarded behind `p2b-pre-code-explore-contract` for replay safety).
    if input.enable_explore_execution
        && ctx.patched("p2b-pre-code-explore-contract")
        && context.verification_contract.is_none()
    {
        match run_pre_code_explore_synthesis(ctx, input, issue_number).await? {
            ExploreRunOutcome::ReadyWithContract {
                contract,
                contract_sha256,
                base_sha,
                issue_body_sha256,
                ..
            } => {
                context.prompt_packet_md = attach_synthesized_contract_to_prompt_packet(
                    &context.prompt_packet_md,
                    &contract,
                    &contract_sha256,
                );
                context.verification_contract = Some(contract);
                context.contract_sha256 = Some(contract_sha256);
                context.base_sha = base_sha;
                context.issue_body_sha256 = issue_body_sha256;
            }
            ExploreRunOutcome::HaltedOrParked
            | ExploreRunOutcome::QuotaPaused
            | ExploreRunOutcome::Cancelled => {
                return Ok(());
            }
        }
    }

    // 3. Execute serialized `Implement` child `RunWorkflow` (`run/<ulid>`, P3 lease, max_attempts=1).
    ctx.state_mut(|s| {
        s.phase_label = "running_implement".into();
    });
    let system_prompt = format!(
        "You are executing the Implement Task for {}/{} issue #{}. \
Read /run/context/workitem.md, repo standards (AGENTS.md, GLOSSARY.md, .tsf.toml), \
and read and apply the staged host engineering skills (`tdd`, `codebase-design`, `domain-modeling`, `diagnosing-bugs`, `pr`) as relevant to the ticket. \
Implement clean, tested commits on top of base {}, never modify .github/workflows/** or empty .tsf.toml [[checks]]. {} \
Finish by calling submit_proposal(CodeChange) or submit_proposal(NeedsClarification).",
        input.owner,
        input.repo,
        context.issue_number,
        context.base_sha,
        tsf_policy::rework::IN_CONTEXT_SIMPLIFY_DIRECTIVE
    );
    let user_prompt = format!(
        "Implement issue #{}: {}\n\nFull context packet is staged at /run/context/workitem.md and inline below:\n\n{}",
        context.issue_number, context.issue_title, context.prompt_packet_md
    );
    let tier = RoutingTier::Standard;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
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
        checkout_target: None,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(context.broker_context.clone()),
        priority: LeasePriority::P3,
        max_project_workitems: input.max_project_workitems,
        verification_contract: context.verification_contract.clone(),
        contract_sha256: context.contract_sha256.clone(),
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    let agent_out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Implement running",
    )
    .await?
    {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if ctx.state(|s| s.closed) {
        return Ok(());
    }

    // 4. Route terminal `ExecuteAgentRunOutput` to retryable `PublishImplementEffects`.
    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::CodeChange(cc) => {
                let proposed_change_kind = cc.change_kind;
                let pub_out = match try_publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: Some(AgentTaskRole::Implement),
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
                            verification_contract: context.verification_contract.clone().map(Box::new),
                            contract_sha256: context.contract_sha256.clone(),
                            autonomy_mode: input.autonomy_mode,
                        },
                    },
                )
                .await
                {
                    Ok(out) => out,
                    Err(err) => {
                        handle_publish_implement_failure(
                            ctx,
                            input,
                            &agent_out,
                            issue_number,
                            AgentTaskRole::Implement,
                            &err,
                        )
                        .await;
                        return Ok(());
                    }
                };

                if let Some(remote_sha) = pub_out.observed_remote_head_sha.clone()
                    && context.existing_head_sha.as_deref() != Some(remote_sha.as_str())
                {
                    let base_sha = pub_out
                        .base_sha
                        .clone()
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
                            target_owner: None,
                            target_repo: None,
                            target_git_host: None,
                            refresh_verification_contract: false,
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

                if pub_out.published_pr {
                    ctx.deprecate_patch("p4h-provider-qualified-companion-queue-v1");
                    let coding_family = agent_out.observed_model_family.unwrap_or_else(|| {
                        infer_coding_model_family(agent_out.harness, agent_out.model.as_deref())
                    });
                    ctx.state_mut(|s| {
                        apply_published_companion_repos(s, &pub_out, Some(issue_number));
                        s.consecutive_runner_faults = 0;
                        s.halted = false;
                        s.awaiting_clarification = false;
                        s.last_fault_code = None;
                        s.last_coding_family = Some(coding_family);
                        s.last_proposed_change_kind = Some(proposed_change_kind);
                        s.force_human_merge |= pub_out.force_human_merge;
                        if let Some(br) = pub_out.branch_name.clone() {
                            s.branch_name = Some(br);
                        }
                        s.completed_implement_runs = s.completed_implement_runs.saturating_add(1);
                        if let Some(head_sha) = pub_out.head_sha.clone() {
                            let base_sha = pub_out
                                .base_sha
                                .clone()
                                .unwrap_or_else(|| context.base_sha.clone());
                            let pr_number = pub_out.pr_number.or(context.existing_pr_number);
                            s.pr_is_draft = true;
                            s.active_head_sha = Some(head_sha.clone());
                            s.last_auto_checked_sha = Some(head_sha.clone());
                            s.last_base_sha = Some(base_sha.clone());
                            s.last_pr_number = pr_number;
                            if !s.paused {
                                s.pending_check = Some(PendingCheck {
                                    head_sha,
                                    base_sha: Some(base_sha),
                                    pr_number,
                                    issue_number: Some(issue_number),
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: false,
                                });
                            }
                        }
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
                        pool: input.default_pool,
                        task_role: Some(AgentTaskRole::Implement),
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ImplementEffectKind::NeedsClarification {
                            prompt_rev,
                            issue_body_sha256: context.issue_body_sha256,
                            question_md: nc.question_md,
                            options: nc.options,
                            operator_login,
                            pr_number: None,
                        },
                    },
                )
                .await?;
                return Ok(());
            }

            other => {
                return handle_disallowed_coding_proposal(
                    ctx,
                    input,
                    &agent_out,
                    &other,
                    issue_number,
                    AgentTaskRole::Implement,
                )
                .await;
            }
        }
    }

    handle_coding_agent_failure(
        ctx,
        input,
        agent_out,
        issue_number,
        AgentTaskRole::Implement,
        CodingRetryTarget::Implement { issue_number },
    )
    .await
}
