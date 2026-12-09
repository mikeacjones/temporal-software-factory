//! Ephemeral black-box `RunWorkflow` (`run/<ulid>`) executing one Task on one
//! disposable Runner or maintenance activity, publishing effects on `orchestrator`,
//! and releasing coordinator leases in its `finally` path (ADR-0003, ADR-0008).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::common::error::IncomingError;
use temporalio_workflow::{
    ActivityExecutionError, ActivityOptions, RetryPolicy, SignalWorkflowOptions, WorkflowContext,
    WorkflowResult,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;

use crate::activities::{
    MaintenanceActivities, OrchestratorActivities, PublishRunEffectsInput,
    ReplayMissedWebhooksInput, RunHotBackupsInput, RunnerActivities,
};
use crate::coordinator::{ActiveLease, CapacityCoordinatorWorkflow};
use crate::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

/// Concrete activity work performed by one `RunWorkflow` execution (`run/<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunTaskKind {
    RunnerStep {
        task_queue: String,
        payload: String,
    },
    HotBackups(RunHotBackupsInput),
    WebhookReplay(ReplayMissedWebhooksInput),
}

/// Input to `RunWorkflow` (`run/<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunWorkflowInput {
    pub run_id: RunId,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub task_kind: RunTaskKind,
    #[serde(default)]
    pub coordinator_workflow_id: Option<String>,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Terminal outcome returned by `RunWorkflow` (`run/<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunWorkflowOutput {
    pub run_id: RunId,
    pub succeeded: bool,
    pub effects_published: bool,
    pub lease_released: bool,
    pub reaped_on_drain: bool,
    pub runner_output: Option<String>,
    pub error_summary: Option<String>,
}

/// Ephemeral single-Run workflow (`run/<ulid>`). Never waits for humans.
#[workflow]
#[derive(Default)]
pub struct RunWorkflow;

#[workflow_methods]
impl RunWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: RunWorkflowInput,
    ) -> WorkflowResult<RunWorkflowOutput> {
        match input.task_kind {
            RunTaskKind::RunnerStep {
                task_queue,
                payload,
            } => {
                // 1. Acquire lease on CapacityCoordinatorWorkflow if configured.
                if let Some(coord_id) = &input.coordinator_workflow_id {
                    let lease = ActiveLease {
                        run_id: input.run_id,
                        pool: task_queue.clone(),
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                    };
                    let _ = ctx
                        .external_workflow(coord_id.clone(), None)
                        .signal(
                            CapacityCoordinatorWorkflow::acquire_lease,
                            lease,
                            SignalWorkflowOptions::default(),
                        )
                        .await;
                }

                // 2. Execute paid Runner activity with maximum_attempts = 1 (ADR-0003).
                let runner_opts =
                    ActivityOptions::with_start_to_close_timeout(input.timing.run_timeout())
                        .task_queue(task_queue)
                        .heartbeat_timeout(input.timing.heartbeat_timeout())
                        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                        .build();

                let runner_res = ctx
                    .execute_activity(RunnerActivities::run_step, payload, runner_opts)
                    .await;

                let (succeeded, reaped_on_drain, runner_output, error_summary, outcome_label) =
                    match runner_res {
                        Ok(out) => (true, false, Some(out.clone()), None, out),
                        Err(err) => {
                            let msg = format_error_chain(&err);
                            let reaped = matches!(
                                classify_activity_fault_code(&err),
                                Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                            );
                            (false, reaped, None, Some(msg.clone()), msg)
                        }
                    };

                // 3. Publish Run effects on `orchestrator` (remains ACTIVE throughout Stage-A drain).
                let publish_opts =
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build();

                let publish_out = ctx
                    .execute_activity(
                        OrchestratorActivities::publish_run_effects,
                        PublishRunEffectsInput {
                            run_id: input.run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            runner_outcome: outcome_label,
                            succeeded,
                            reaped_on_drain,
                        },
                        publish_opts,
                    )
                    .await?;

                // 4. Always release capacity lease in `finally` path.
                let mut lease_released = false;
                if let Some(coord_id) = &input.coordinator_workflow_id {
                    let _ = ctx
                        .external_workflow(coord_id.clone(), None)
                        .signal(
                            CapacityCoordinatorWorkflow::release_lease,
                            input.run_id,
                            SignalWorkflowOptions::default(),
                        )
                        .await;
                    lease_released = true;
                }

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded,
                    effects_published: publish_out.published,
                    lease_released,
                    reaped_on_drain,
                    runner_output,
                    error_summary,
                })
            }

            RunTaskKind::HotBackups(req) => {
                let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(300))
                    .task_queue(ORCHESTRATOR_TASK_QUEUE)
                    .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                    .build();

                let out = ctx
                    .execute_activity(MaintenanceActivities::run_hot_backups, req, opts)
                    .await?;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    effects_published: true,
                    lease_released: false,
                    reaped_on_drain: false,
                    runner_output: Some(out.snapshot_dir),
                    error_summary: None,
                })
            }

            RunTaskKind::WebhookReplay(req) => {
                let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
                    .task_queue(ORCHESTRATOR_TASK_QUEUE)
                    .build();

                let out = ctx
                    .execute_activity(MaintenanceActivities::replay_missed_webhooks, req, opts)
                    .await?;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    effects_published: true,
                    lease_released: false,
                    reaped_on_drain: false,
                    runner_output: Some(format!(
                        "scanned={} replayed={} deduplicated={}",
                        out.scanned, out.replayed, out.deduplicated
                    )),
                    error_summary: None,
                })
            }
        }
    }
}

fn classify_activity_fault_code(err: &ActivityExecutionError) -> Option<FaultCode> {
    let mut current = err.cause();
    while let Some(incoming) = current {
        if let IncomingError::Application(app_err) = incoming
            && let Some(type_name) = app_err.type_name()
            && let Ok(code) = type_name.parse::<FaultCode>()
        {
            return Some(code);
        }
        current = incoming.cause();
    }
    None
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(src) = current {
        parts.push(src.to_string());
        current = src.source();
    }
    parts.join(": ")
}
