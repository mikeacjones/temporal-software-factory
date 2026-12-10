//! Thin `ScheduledTriggerWorkflow` (`sched/_factory/*`, `sched/<project>/*`)
//! allocating a deterministic chronological ULID and launching child `run/<ulid>`
//! so Temporal-fenced ULID orphan invariants hold uniformly (ADR-0003, Spec §1.2).

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::id::RunId;

use crate::activities::{
    PruneCachesAndArchivesInput, ReconcileOrphanResourcesInput, ReplayMissedWebhooksInput,
    RunHotBackupsInput,
};
use crate::run::{RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

/// Maintenance or project task triggered by a Temporal Schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduledTaskKind {
    HotBackups(RunHotBackupsInput),
    WebhookReplay(ReplayMissedWebhooksInput),
    ReconcileOrphans(ReconcileOrphanResourcesInput),
    PruneCachesAndArchives(PruneCachesAndArchivesInput),
}

/// Input payload configured on Temporal Schedule actions targeting `ScheduledTriggerWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTriggerInput {
    pub schedule_name: String,
    pub project_id: String,
    pub task_kind: ScheduledTaskKind,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Result of a scheduled trigger run, surfacing the allocated child `run/<ulid>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTriggerOutput {
    pub run_id: RunId,
    pub child_workflow_id: String,
    pub succeeded: bool,
    pub detail: Option<String>,
}

/// Thin scheduled-trigger workflow that allocates a deterministic ULID and invokes `RunWorkflow`.
#[workflow]
#[derive(Default)]
pub struct ScheduledTriggerWorkflow;

#[allow(clippy::disallowed_types)]
fn deterministic_workflow_time_ms(ctx: &WorkflowContext<ScheduledTriggerWorkflow>) -> u64 {
    ctx.workflow_time()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[workflow_methods]
impl ScheduledTriggerWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: ScheduledTriggerInput,
    ) -> WorkflowResult<ScheduledTriggerOutput> {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let entropy_hi = u128::from(ctx.random::<u64>());
        let entropy_lo = u128::from(ctx.random::<u64>());
        let random_80 = ((entropy_hi << 16) | (entropy_lo & 0xFFFF)) & ((1u128 << 80) - 1);
        let run_id = RunId::from_parts(now_ms, random_80);
        let child_workflow_id = run_id.workflow_id();

        let (task_kind, coordinator_workflow_id) = match input.task_kind {
            ScheduledTaskKind::HotBackups(req) => (RunTaskKind::HotBackups(req), None),
            ScheduledTaskKind::WebhookReplay(req) => (RunTaskKind::WebhookReplay(req), None),
            ScheduledTaskKind::ReconcileOrphans(req) => (RunTaskKind::ReconcileOrphans(req), None),
            ScheduledTaskKind::PruneCachesAndArchives(req) => (
                RunTaskKind::PruneCachesAndArchives(req),
                Some(COORDINATOR_WORKFLOW_ID.to_string()),
            ),
        };

        let child_input = RunWorkflowInput {
            run_id,
            workitem_id: None,
            project_id: input.project_id,
            task_kind,
            coordinator_workflow_id,
            timing: input.timing,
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

        let outcome = started.result().await?;

        Ok(ScheduledTriggerOutput {
            run_id,
            child_workflow_id,
            succeeded: outcome.succeeded,
            detail: outcome.runner_output.or(outcome.error_summary),
        })
    }
}
