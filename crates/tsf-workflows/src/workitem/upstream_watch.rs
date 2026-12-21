//! Scheduled `UpstreamWatch` workflow pipeline (`task = "upstream_watch"`, Spec §2.5, ADR-0016):
//!
//! 1. Zero-token host `poll_upstream_watch` -> if `NoChange`, exit `skipped = true` with 0 LLM
//!    tokens, 0 Runner launches, and 0 daily budget consumed.
//! 2. If `PublishPending`, jump straight to Step 5 without running a second LLM assessment.
//! 3. Zero-token host `fetch_upstream_assess_context` (atomic daily budget reservation + frozen
//!    evidence verification + `base_sha` checkout context).
//! 4. Child `RunWorkflow` (`AgentTaskRole::UpstreamAssess`, P4 priority, read-only Runner).
//! 5. Host `persist_upstream_assessment` (`runs` + `runs_fts` + validated `verdict_json` saved
//!    BEFORE any GitHub write).
//! 6. Retry-safe host `publish_upstream_assessment` (marker reconciliation, dedupe, routing).

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

use crate::activities::{
    ExecuteAgentRunOutput, FetchUpstreamAssessContextInput, OrchestratorActivities,
    PersistUpstreamAssessmentInput, PollUpstreamWatchInput, PollUpstreamWatchOutcome,
    PublishUpstreamAssessmentInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::scheduled::{
    ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
    ScheduledUpstreamWatchInput,
};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE};

/// Execute one scheduled or manually-triggered `UpstreamWatch` tick.
pub async fn execute_scheduled_upstream_watch(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    now_ms: u64,
    trigger_input: &ScheduledTriggerInput,
    watch: ScheduledUpstreamWatchInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    // Step 1: Zero-token upstream poll + transactional cursor/outbox + HTTP 304 drain.
    let poll_out = ctx
        .execute_activity(
            OrchestratorActivities::poll_upstream_watch,
            PollUpstreamWatchInput {
                run_id,
                project_id: trigger_input.project_id.clone(),
                owner: watch.owner.clone(),
                repo: watch.repo.clone(),
                schedule_name: trigger_input.schedule_name.clone(),
                watch: watch.watch.clone(),
                manual_trigger: watch.manual_trigger,
                force_reassess: watch.force_reassess,
                target_version: watch.target_version.clone(),
                retry_only: watch.retry_only,
                now_ms: now_ms as i64,
            },
            orch_opts.clone(),
        )
        .await?;

    let assessment_id_to_publish = match poll_out.outcome {
        PollUpstreamWatchOutcome::NoChange { reason } => {
            return Ok(ScheduledTriggerOutput {
                run_id,
                child_workflow_id,
                succeeded: true,
                detail: Some(reason),
                skipped: true,
                opened_pr_number: None,
                created_issue_numbers: Vec::new(),
                force_human_merge: false,
                fault_code: None,
            });
        }
        PollUpstreamWatchOutcome::PublishPending { assessment_id, .. } => {
            // Skip LLM assessment entirely — resume publishing the already-persisted verdict.
            assessment_id
        }
        PollUpstreamWatchOutcome::AssessPending { assessment_id, .. } => {
            // Step 2: Zero-token atomic daily budget reservation + context preparation.
            let assess_ctx = ctx
                .execute_activity(
                    OrchestratorActivities::fetch_upstream_assess_context,
                    FetchUpstreamAssessContextInput {
                        run_id,
                        project_id: trigger_input.project_id.clone(),
                        owner: watch.owner.clone(),
                        repo: watch.repo.clone(),
                        schedule_name: trigger_input.schedule_name.clone(),
                        assessment_id: assessment_id.clone(),
                        prompt_file: watch.prompt_file.clone(),
                        pool: watch.pool,
                        schedule_ticket_policy: watch.ticket_policy,
                        manual_trigger: watch.manual_trigger,
                        now_ms: now_ms as i64,
                    },
                    orch_opts.clone(),
                )
                .await?;

            if let Some(skip_reason) = assess_ctx.skip_reason {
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

            // Step 3: Isolated read-only `UpstreamAssess` child `RunWorkflow` (P4 priority).
            let workitem_id = format!(
                "sched/{}/{}",
                trigger_input.project_id, trigger_input.schedule_name
            );
            let tier = RoutingTier::Standard;
            let agent_task = RunAgentTaskInput {
                owner: watch.owner.clone(),
                repo: watch.repo.clone(),
                git_host: None,
                role: AgentTaskRole::UpstreamAssess,
                tier,
                base_sha: assess_ctx.base_sha.clone(),
                head_sha: None,
                system_prompt: assess_ctx.system_prompt,
                prompt: assess_ctx.prompt_packet_md.clone(),
                context_markdown: Some(assess_ctx.prompt_packet_md),
                pool: assess_ctx.pool,
                timeout_minutes: (assess_ctx.timeout_minutes > 0)
                    .then_some(assess_ctx.timeout_minutes),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                immutable_globs: Vec::new(),
                max_screenshots: Some(0),
                agy_in_flight: 0,
                claude_in_flight: 0,
                cli_slot: Some(preferred_cli_slot(tier)),
                broker_context: Box::new(assess_ctx.broker_context),
                priority: LeasePriority::P4,
                max_project_workitems: assess_ctx.max_project_workitems.max(1),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            };

            let started = ctx
                .start_child_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id,
                        workitem_id: Some(workitem_id),
                        project_id: trigger_input.project_id.clone(),
                        task_kind: RunTaskKind::Agent(agent_task),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.to_string()),
                        timing: trigger_input.timing,
                    },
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

            // Step 4: Persist `runs` + `runs_fts` and validated `verdict_json` BEFORE any GitHub write.
            let persist_out = ctx
                .execute_activity(
                    OrchestratorActivities::persist_upstream_assessment,
                    PersistUpstreamAssessmentInput {
                        run_id,
                        project_id: trigger_input.project_id.clone(),
                        owner: watch.owner.clone(),
                        repo: watch.repo.clone(),
                        schedule_name: trigger_input.schedule_name.clone(),
                        assessment_id: assessment_id.clone(),
                        base_sha: assess_ctx.base_sha,
                        pool: assess_ctx.pool,
                        agent_outcome: Box::new(agent_outcome),
                        now_ms: now_ms as i64,
                    },
                    orch_opts.clone(),
                )
                .await?;

            if !persist_out.persisted {
                return Ok(ScheduledTriggerOutput {
                    run_id,
                    child_workflow_id,
                    succeeded: false,
                    detail: Some(persist_out.summary),
                    skipped: false,
                    opened_pr_number: None,
                    created_issue_numbers: Vec::new(),
                    force_human_merge: false,
                    fault_code: persist_out.fault_code,
                });
            }

            assessment_id
        }
    };

    // Step 5: Retry-safe GitHub publication with marker reconciliation, dedupe, and policy clamping.
    let pub_out = ctx
        .execute_activity(
            OrchestratorActivities::publish_upstream_assessment,
            PublishUpstreamAssessmentInput {
                run_id,
                project_id: trigger_input.project_id.clone(),
                owner: watch.owner,
                repo: watch.repo,
                schedule_name: trigger_input.schedule_name.clone(),
                assessment_id: assessment_id_to_publish,
                schedule_ticket_policy: watch.ticket_policy,
                now_ms: now_ms as i64,
            },
            orch_opts,
        )
        .await?;

    Ok(ScheduledTriggerOutput {
        run_id,
        child_workflow_id,
        succeeded: true,
        detail: Some(pub_out.summary),
        skipped: false,
        opened_pr_number: None,
        created_issue_numbers: pub_out.created_issue_number.into_iter().collect(),
        force_human_merge: false,
        fault_code: None,
    })
}
