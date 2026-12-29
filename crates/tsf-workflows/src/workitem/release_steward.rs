//! Scheduled `ReleaseSteward` workflow orchestration (`sched/<project>/<name>` -> `run/<ulid>`,
//! ADR-0026, Fix #68).
//!
//! Runs a read-only `AgentTaskRole::ReleaseSteward` agent to evaluate whether a release should be
//! cut (`ReleaseProposal`), then hands any `CutRelease` decision to the deterministic host
//! `[release]` pipeline via `publish_release_steward_effects`.

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, RunProposal};

use crate::activities::{
    BrokerContextSnapshot, ExecuteAgentRunOutput, FetchReleaseStewardContextInput,
    OrchestratorActivities, PublishReleaseStewardEffectsInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::scheduled::{
    ScheduledReleaseStewardInput, ScheduledTriggerInput, ScheduledTriggerOutput,
    ScheduledTriggerWorkflow,
};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE};

/// Execute a scheduled or manually-triggered `ReleaseSteward` Run inside [`ScheduledTriggerWorkflow`].
pub async fn execute_scheduled_release_steward(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    now_ms: u64,
    trigger: &ScheduledTriggerInput,
    steward: ScheduledReleaseStewardInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let context = ctx
        .execute_activity(
            OrchestratorActivities::fetch_release_steward_context,
            FetchReleaseStewardContextInput {
                run_id,
                project_id: trigger.project_id.clone(),
                owner: steward.owner.clone(),
                repo: steward.repo.clone(),
                schedule_name: trigger.schedule_name.clone(),
                prompt_file: steward.prompt_file.clone(),
                pool: steward.pool,
                manual_trigger: steward.manual_trigger,
                now_ms: now_ms as i64,
            },
            orch_opts,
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
        owner: steward.owner.clone(),
        repo: steward.repo.clone(),
        git_host: None,
        role: AgentTaskRole::ReleaseSteward,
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
        workitem_id: Some(workitem_id),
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

    let release_proposal = match agent_outcome.proposal {
        Some(RunProposal::ReleaseProposal(prop)) => Some(prop),
        _ => None,
    };

    // Release publication may run pre-tag smoke tests + prebuilt binary builds + post-tag smoke tests.
    let pub_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(1800))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let published = ctx
        .execute_activity(
            OrchestratorActivities::publish_release_steward_effects,
            PublishReleaseStewardEffectsInput {
                run_id,
                project_id: trigger.project_id.clone(),
                owner: steward.owner,
                repo: steward.repo,
                schedule_name: trigger.schedule_name.clone(),
                base_sha: context.base_sha,
                pool: context.pool,
                harness: agent_outcome.harness,
                model: agent_outcome.model,
                proposal: release_proposal,
                fault_code: agent_outcome.fault_code,
                error_detail: agent_outcome.error_detail,
                usage: agent_outcome.usage,
                duration_ms: agent_outcome.duration_ms,
                started_at_ms: agent_outcome.started_at_ms,
                finished_at_ms: agent_outcome.finished_at_ms,
            },
            pub_opts,
        )
        .await?;

    Ok(ScheduledTriggerOutput {
        run_id,
        child_workflow_id,
        succeeded: published.succeeded,
        detail: Some(published.detail),
        skipped: false,
        opened_pr_number: None,
        created_issue_numbers: Vec::new(),
        force_human_merge: false,
        fault_code: published.fault_code,
    })
}
