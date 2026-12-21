//! Hill-Climbing (`[[climbs]]` / `Ratchet`) workflow orchestration helpers for both
//! scheduled `tsf-sched/<project>/<repo>/<name>` (`ScheduledTriggerWorkflow` -> `run/<ulid>`, P4)
//! and ticket-labeled `tsf:climb:<name>` (`WorkItemWorkflow` -> `run/<ulid>`, P3)
//! (`#51`, Spec §2.1 #10, §3.4 `P2C`, ADR-0012).

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

use crate::activities::{
    BrokerContextSnapshot, ExecuteAgentRunOutput, FetchClimbContextInput, OrchestratorActivities,
    PublishClimbEffectsInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::scheduled::{
    ScheduledRatchetInput, ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE};

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::{
    PendingCheck, PendingClimb, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id, deterministic_workflow_time_ms,
};

fn build_synthetic_agent_failure(
    run_id: RunId,
    now_ms: u64,
    outcome: &crate::run::RunWorkflowOutput,
) -> ExecuteAgentRunOutput {
    ExecuteAgentRunOutput {
        run_id,
        succeeded: outcome.succeeded,
        harness: None,
        model: None,
        observed_model_family: None,
        rebind_cli_slot: None,
        proposal: None,
        failure_bucket: None,
        fault_code: None,
        error_detail: outcome.error_summary.clone(),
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
    }
}

/// Execute a scheduled or manually-triggered `Ratchet` (`[[climbs]]`) Run inside
/// [`ScheduledTriggerWorkflow`].
pub async fn execute_scheduled_ratchet(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    now_ms: u64,
    trigger: &ScheduledTriggerInput,
    ratchet: ScheduledRatchetInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let context = ctx
        .execute_activity(
            OrchestratorActivities::fetch_climb_context,
            FetchClimbContextInput {
                run_id,
                project_id: trigger.project_id.clone(),
                owner: ratchet.owner.clone(),
                repo: ratchet.repo.clone(),
                climb_name: ratchet.climb_name.clone(),
                schedule_name: Some(trigger.schedule_name.clone()),
                issue_number: None,
                prompt_file: ratchet.prompt_file.clone(),
                pool: ratchet.pool,
                is_scheduled_tick: true,
                manual_trigger: ratchet.manual_trigger,
                now_ms: now_ms as i64,
            },
            orch_opts.clone(),
        )
        .await?;

    if let Some(skip_reason) = context.skip_reason {
        let succeeded = context.refusal_fault.is_none() && context.rung1_passed;
        return Ok(ScheduledTriggerOutput {
            run_id,
            child_workflow_id,
            succeeded,
            detail: Some(skip_reason),
            skipped: true,
            opened_pr_number: None,
            created_issue_numbers: Vec::new(),
            force_human_merge: false,
            fault_code: context.refusal_fault,
        });
    }

    let workitem_id = format!("sched/{}/{}", trigger.project_id, trigger.schedule_name);
    let tier = RoutingTier::Standard;
    let agent_task = RunAgentTaskInput {
        owner: ratchet.owner.clone(),
        repo: ratchet.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Ratchet,
        tier,
        base_sha: context.base_sha.clone(),
        head_sha: None,
        system_prompt: context.system_prompt,
        prompt: context.prompt_packet_md.clone(),
        context_markdown: Some(context.prompt_packet_md),
        pool: context.pool,
        timeout_minutes: (context.timeout_minutes > 0).then_some(context.timeout_minutes),
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: context.immutable_globs.clone(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(BrokerContextSnapshot::default()),
        priority: LeasePriority::P4,
        max_project_workitems: context.max_project_workitems.max(1),
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: context.autonomy_mode,
        resolved_plan: None,
    };

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(workitem_id.clone()),
        project_id: trigger.project_id.clone(),
        task_kind: RunTaskKind::Agent(agent_task),
        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.to_string()),
        timing: trigger.timing,
    };

    let started = ctx
        .start_child_workflow(
            RunWorkflow::run,
            child_input,
            ChildWorkflowOptions::builder()
                .workflow_id(child_workflow_id.clone())
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .build(),
        )
        .await?;

    let run_outcome = started.result().await?;
    let agent_outcome = run_outcome
        .agent_outcome
        .clone()
        .unwrap_or_else(|| build_synthetic_agent_failure(run_id, now_ms, &run_outcome));

    let pub_out = ctx
        .execute_activity(
            OrchestratorActivities::publish_climb_effects,
            PublishClimbEffectsInput {
                run_id,
                workitem_id,
                project_id: trigger.project_id.clone(),
                owner: ratchet.owner,
                repo: ratchet.repo,
                climb_name: ratchet.climb_name,
                issue_number: None,
                base_branch: context.base_branch,
                base_sha: context.base_sha,
                branch_prefix: context.branch_prefix,
                pool: context.pool,
                immutable_globs: context.immutable_globs,
                agent_outcome: Box::new(agent_outcome),
                now_ms: now_ms as i64,
            },
            orch_opts,
        )
        .await?;

    Ok(ScheduledTriggerOutput {
        run_id,
        child_workflow_id,
        succeeded: pub_out.fault_code.is_none(),
        detail: Some(pub_out.summary),
        skipped: false,
        opened_pr_number: pub_out.pr_number,
        created_issue_numbers: Vec::new(),
        force_human_merge: false,
        fault_code: pub_out.fault_code,
    })
}

/// Execute a ticket-triggered `tsf:climb:<name>` `Ratchet` Run inside [`WorkItemWorkflow`].
pub(crate) async fn run_climb_issue_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingClimb,
) -> WorkflowResult<()> {
    let run_id = allocate_deterministic_run_id(ctx);
    let now_ms = deterministic_workflow_time_ms(ctx);
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let context = ctx
        .execute_activity(
            OrchestratorActivities::fetch_climb_context,
            FetchClimbContextInput {
                run_id,
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                climb_name: pending.climb_name.clone(),
                schedule_name: None,
                issue_number: Some(pending.issue_number),
                prompt_file: None,
                pool: Some(input.default_pool),
                is_scheduled_tick: false,
                manual_trigger: true,
                now_ms: now_ms as i64,
            },
            orch_opts.clone(),
        )
        .await?;

    if let Some(skip_reason) = context.skip_reason {
        let refusal_fault = context.refusal_fault;
        let halted = refusal_fault.is_some() || !context.rung1_passed;
        ctx.state_mut(|s| {
            s.halted = halted;
            s.last_fault_code = refusal_fault;
            s.phase_label = if halted {
                "halted".into()
            } else {
                "climb_skipped".into()
            };
            let _ = skip_reason;
        });
        return Ok(());
    }

    ctx.state_mut(|s| {
        s.phase_label = "running_climb".into();
        s.active_climb_name = Some(pending.climb_name.clone());
        s.last_base_sha = Some(context.base_sha.clone());
    });

    let tier = RoutingTier::Standard;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Ratchet,
        tier,
        base_sha: context.base_sha.clone(),
        head_sha: None,
        system_prompt: context.system_prompt,
        prompt: context.prompt_packet_md.clone(),
        context_markdown: Some(context.prompt_packet_md),
        pool: context.pool,
        timeout_minutes: (context.timeout_minutes > 0).then_some(context.timeout_minutes),
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: context.immutable_globs.clone(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(BrokerContextSnapshot::default()),
        priority: LeasePriority::P3,
        max_project_workitems: context.max_project_workitems.max(1),
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: context.autonomy_mode,
        resolved_plan: None,
    };

    let agent_out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Ratchet running",
    )
    .await?
    {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if ctx.state(|s| s.closed) {
        return Ok(());
    }

    let pub_out = ctx
        .execute_activity(
            OrchestratorActivities::publish_climb_effects,
            PublishClimbEffectsInput {
                run_id: agent_out.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                climb_name: pending.climb_name.clone(),
                issue_number: Some(pending.issue_number),
                base_branch: context.base_branch,
                base_sha: context.base_sha.clone(),
                branch_prefix: context.branch_prefix,
                pool: context.pool,
                immutable_globs: context.immutable_globs,
                agent_outcome: Box::new(agent_out),
                now_ms: now_ms as i64,
            },
            orch_opts,
        )
        .await?;

    if let Some(fault) = pub_out.fault_code {
        ctx.state_mut(|s| {
            s.halted = true;
            s.last_fault_code = Some(fault);
            s.phase_label = "halted".into();
        });
        return Ok(());
    }

    if let (Some(pr_num), Some(head_sha)) = (pub_out.pr_number, pub_out.head_sha.clone()) {
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = 0;
            s.halted = false;
            s.last_fault_code = None;
            s.pr_is_draft = true;
            s.last_pr_number = Some(pr_num);
            s.active_head_sha = Some(head_sha.clone());
            s.last_auto_checked_sha = Some(head_sha.clone());
            s.last_base_sha = Some(context.base_sha.clone());
            if let Some(br) = pub_out.branch_name.clone() {
                s.branch_name = Some(br);
            }
            s.active_climb_name = Some(pending.climb_name);
            s.active_climb_hypothesis = pub_out.hypothesis;
            s.active_climb_changed_paths = pub_out.changed_paths;
            if let Some(ck) = pub_out.change_kind {
                s.last_proposed_change_kind = Some(ck);
            }
            if !s.paused {
                s.pending_check = Some(PendingCheck {
                    head_sha,
                    base_sha: Some(context.base_sha),
                    pr_number: Some(pr_num),
                    issue_number: Some(pending.issue_number),
                    target_owner: None,
                    target_repo: None,
                    target_git_host: None,
                    refresh_verification_contract: false,
                });
            }
        });
    } else {
        ctx.state_mut(|s| {
            s.halted = false;
            s.last_fault_code = None;
            s.phase_label = "climb_noop".into();
        });
    }

    Ok(())
}
