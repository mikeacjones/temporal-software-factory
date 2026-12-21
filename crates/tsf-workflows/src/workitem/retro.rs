//! `1-in-10` watermark and scheduled `Retro` workflow orchestration helper
//! (`sched/<project>/retro-*` -> `run/<ulid>`, `#50` AC 4, Spec §2.1 #11, ADR-0013).
//!
//! Suppresses duplicate launches whenever an open `tsf/retro-*` PR already exists, runs
//! `AgentTaskRole::Retro` (`RoutingTier::Heavy`, `LeasePriority::P4`) when `>= 2`-occurrence
//! defect or flake classes clear the bar, sweeps `base_branch` with newly authored checks,
//! advances `retro_watermark_pr_count`, and flags every opened PR `force_human_merge = true`.

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

use crate::activities::{
    BrokerContextSnapshot, ExecuteAgentRunOutput, FetchRetroContextInput, OrchestratorActivities,
    PublishRetroEffectsInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::scheduled::{
    ScheduledRetroInput, ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE};

/// Execute a `1-in-10` watermark or scheduled `Retro` Run inside [`ScheduledTriggerWorkflow`].
pub async fn execute_scheduled_retro(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    now_ms: u64,
    trigger: &ScheduledTriggerInput,
    retro: ScheduledRetroInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let context = ctx
        .execute_activity(
            OrchestratorActivities::fetch_retro_context,
            FetchRetroContextInput {
                run_id,
                project_id: trigger.project_id.clone(),
                owner: retro.owner.clone(),
                repo: retro.repo.clone(),
                trigger_label: retro.trigger_label.clone(),
                prompt_file: retro.prompt_file.clone(),
                pool: retro.pool,
                is_scheduled_tick: retro.is_scheduled_tick,
                manual_trigger: retro.manual_trigger,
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
    let tier = RoutingTier::Heavy;
    let agent_task = RunAgentTaskInput {
        owner: retro.owner.clone(),
        repo: retro.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Retro,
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
            OrchestratorActivities::publish_retro_effects,
            PublishRetroEffectsInput {
                run_id,
                workitem_id,
                project_id: trigger.project_id.clone(),
                owner: retro.owner,
                repo: retro.repo,
                trigger_label: retro.trigger_label,
                base_branch: context.base_branch,
                base_sha: context.base_sha,
                branch_prefix: context.branch_prefix,
                pool: context.pool,
                merged_delivery_prs: context.merged_delivery_prs,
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
        created_issue_numbers: pub_out.filed_latent_issue_numbers,
        force_human_merge: pub_out.force_human_merge,
        fault_code: pub_out.fault_code,
    })
}
