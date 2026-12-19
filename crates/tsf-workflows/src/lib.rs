//! Deterministic Temporal workflow definitions and typed activity contracts.
//!
//! Physically excludes `tokio`, `temporalio-sdk`, `temporalio-client`, and
//! `tsf-adapters` from normal dependencies (ADR-0010).

pub mod activities;
pub mod coordinator;
pub mod release_staging;
pub mod run;
pub mod scheduled;
pub(crate) mod select;
pub mod session_turn;
pub mod timing;
pub mod upgrade;
pub mod workitem;

/// Task Queue for `AutoUpgrade`-versioned workflows and retryable Orchestrator activities.
pub const ORCHESTRATOR_TASK_QUEUE: &str = "orchestrator";
/// Task Queue for unversioned activity-only OrbStack Linux Runner workers.
pub const RUNNER_LINUX_TASK_QUEUE: &str = "runner-linux";
/// Task Queue for unversioned activity-only Tart macOS Runner workers.
pub const RUNNER_MACOS_TASK_QUEUE: &str = "runner-macos";
/// Dedicated host Task Queue for trusted Apple signing & TestFlight staging (ADR-0015).
pub const TRUSTED_MACOS_RELEASE_TASK_QUEUE: &str =
    tsf_policy::release_staging::TRUSTED_MACOS_RELEASE_TASK_QUEUE;
/// Worker Deployment Versioning deployment name shared across `tsf worker` queues.
pub const TSF_DEPLOYMENT_NAME: &str = "tsf";
/// Singleton Capacity Coordinator Workflow ID.
pub const COORDINATOR_WORKFLOW_ID: &str = "coordinator/mac-studio";
/// Canonical Temporal Schedule ID for daily `VACUUM INTO` hot backups.
pub const HOT_BACKUPS_SCHEDULE_ID: &str = "sched/_factory/hot-backups";
/// Canonical Temporal Schedule ID for 3-minute missed-webhook replay (ticket #27).
pub const WEBHOOK_REPLAY_SCHEDULE_ID: &str = "sched/_factory/webhook-replay";
/// Canonical Temporal Schedule ID for 15-minute fail-closed orphan resource reaping (ADR-0008, ticket #29).
pub const RECONCILE_ORPHANS_SCHEDULE_ID: &str = "sched/_factory/reconcile-orphans";
/// Canonical Temporal Schedule ID for daily P4 Runner cache, Run archive, and `_tsf-artifacts/pr-<m>` pruning (`#33`).
pub const PRUNE_CACHES_SCHEDULE_ID: &str = "sched/_factory/prune-caches";

/// Canonical custom `Keyword` Search Attributes registered in the `factory` namespace (Spec §1.6).
pub const TSF_SEARCH_ATTRIBUTES: &[&str] = &[
    "TsfProject",
    "TsfRepo",
    "TsfWorkItem",
    "TsfTask",
    "TsfHarness",
    "TsfFailureBucket",
    "TsfFaultCode",
];

pub use coordinator::CapacityCoordinatorWorkflow;
pub use release_staging::{
    ReleaseStagingWorkflow, ReleaseStagingWorkflowInput, ReleaseStagingWorkflowOutput,
};
pub use run::RunWorkflow;
pub use scheduled::ScheduledTriggerWorkflow;
pub use session_turn::{
    InteractiveTurnStatus, InteractiveTurnWorkflow, InteractiveTurnWorkflowInput,
    InteractiveTurnWorkflowOutput, clamp_interactive_turn_timeout_secs, session_turn_workflow_id,
};
pub use timing::WorkflowTimingConfig;
pub use upgrade::UpgradeWorkflow;
pub use workitem::WorkItemWorkflow;
