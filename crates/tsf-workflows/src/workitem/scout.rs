//! Scheduled `Scout` workflow orchestration helper (`sched/<project>/<name>` -> `run/<ulid>`,
//! `#50` AC 2 & AC 3, Spec §1.2, §2.1 #7, §2.2 #3).
//!
//! Enforces `projects.toml` `schedules_enabled` and `max_scheduled_runs_per_day` via
//! `FetchScoutContext`, allocates a true chronological ULID `run/<ulid>` child `RunWorkflow`
//! under P4 capacity admission (`CapacityCoordinatorWorkflow`), and publishes `scout_cursors` +
//! 2-layer `ticket_dedupe` outcomes via retryable `PublishScoutEffects`.

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

use crate::activities::{
    BrokerContextSnapshot, ExecuteAgentRunOutput, FetchScoutContextInput, OrchestratorActivities,
    PublishScoutEffectsInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::scheduled::{
    ScheduledScoutInput, ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE};

/// Execute a scheduled or manually-triggered `Scout` Run inside [`ScheduledTriggerWorkflow`].
pub async fn execute_scheduled_scout(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    now_ms: u64,
    trigger: &ScheduledTriggerInput,
    scout: ScheduledScoutInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let context = ctx
        .execute_activity(
            OrchestratorActivities::fetch_scout_context,
            FetchScoutContextInput {
                run_id,
                project_id: trigger.project_id.clone(),
                owner: scout.owner.clone(),
                repo: scout.repo.clone(),
                schedule_name: trigger.schedule_name.clone(),
                prompt_file: scout.prompt_file.clone(),
                pool: scout.pool,
                schedule_ticket_policy: scout.ticket_policy,
                manual_trigger: scout.manual_trigger,
                now_ms: now_ms as i64,
            },
            orch_opts.clone(),
        )
        .await?;

    if let Some(skip_reason) = context.skip_reason {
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

    let workitem_id = format!("sched/{}/{}", trigger.project_id, trigger.schedule_name);
    let tier = RoutingTier::Standard;
    let agent_task = RunAgentTaskInput {
        owner: scout.owner.clone(),
        repo: scout.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Scout,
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
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(BrokerContextSnapshot::default()),
        priority: LeasePriority::P4,
        max_project_workitems: context.max_project_workitems.max(1),
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: AutonomyMode::HumanMerge,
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
    let agent_outcome = run_outcome.agent_outcome.unwrap_or(ExecuteAgentRunOutput {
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

    let pub_out = ctx
        .execute_activity(
            OrchestratorActivities::publish_scout_effects,
            PublishScoutEffectsInput {
                run_id,
                workitem_id,
                project_id: trigger.project_id.clone(),
                owner: scout.owner,
                repo: scout.repo,
                schedule_name: trigger.schedule_name.clone(),
                pool: context.pool,
                schedule_ticket_policy: scout.ticket_policy,
                previous_cursor_json: context.previous_cursor_json,
                base_sha: context.base_sha,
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
        opened_pr_number: None,
        created_issue_numbers: pub_out.created_issue_numbers,
        force_human_merge: false,
        fault_code: pub_out.fault_code,
    })
}
