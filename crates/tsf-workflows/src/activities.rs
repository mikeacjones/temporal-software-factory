//! Typed Temporal activity contract definitions (`#[activity_definitions]`).
//!
//! `tsf-activities` binds implementations via `#[activity(definition = ...)]`
//! using the marker structs re-exported from this module (ADR-0010).

use serde::{Deserialize, Serialize};
use temporalio_macros::activity_definitions;
use tsf_policy::id::RunId;

/// Input to `OrchestratorActivities::publish_run_effects` executed on `orchestrator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRunEffectsInput {
    pub run_id: RunId,
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub runner_outcome: String,
    pub succeeded: bool,
    pub reaped_on_drain: bool,
}

/// Output from `OrchestratorActivities::publish_run_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRunEffectsOutput {
    pub run_id: RunId,
    pub published: bool,
    pub summary: String,
}

/// Input to `MaintenanceActivities::run_hot_backups` (`sched/_factory/hot-backups`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunHotBackupsInput {
    pub state_dir: String,
    /// Optional explicit `YYYY-MM-DD` UTC snapshot date (defaults to host UTC date when `None`).
    #[serde(default)]
    pub date_ymd: Option<String>,
    #[serde(default)]
    pub daily_retention: Option<usize>,
    #[serde(default)]
    pub weekly_retention: Option<usize>,
}

/// Output from `MaintenanceActivities::run_hot_backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunHotBackupsOutput {
    pub date_ymd: String,
    pub snapshot_dir: String,
    pub temporal_db_backed_up: bool,
    pub runs_ledger_db_backed_up: bool,
    pub copied_configs: Vec<String>,
    pub pruned_dirs: Vec<String>,
}

/// Input to `MaintenanceActivities::replay_missed_webhooks` (`sched/_factory/webhook-replay`, ticket #27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMissedWebhooksInput {
    #[serde(default)]
    pub owner_filter: Option<String>,
    #[serde(default = "default_replay_lookback_minutes")]
    pub lookback_minutes: u32,
}

const fn default_replay_lookback_minutes() -> u32 {
    120
}

/// Output from `MaintenanceActivities::replay_missed_webhooks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMissedWebhooksOutput {
    pub scanned: u64,
    pub replayed: u64,
    pub deduplicated: u64,
}

/// Activity contract executed on disposable Runner workers (`runner-linux`, `runner-macos`).
pub struct RunnerActivities;

#[activity_definitions]
impl RunnerActivities {
    /// Execute a single named step on a Runner (exercised by `UpgradeWorkflow`
    /// golden replay, `RunWorkflow`, and local `WorkflowEnvironment` verification).
    #[activity(name = "run_step")]
    pub fn run_step(input: String) -> String {
        unimplemented!()
    }
}

/// Retryable Orchestrator-side effect publication activities (`orchestrator` Task Queue).
pub struct OrchestratorActivities;

#[activity_definitions]
impl OrchestratorActivities {
    /// Publish Run outcomes, ledger updates, and GitHub mutations after a Runner activity exits.
    #[activity(name = "publish_run_effects")]
    pub fn publish_run_effects(input: PublishRunEffectsInput) -> PublishRunEffectsOutput {
        unimplemented!()
    }
}

/// Factory maintenance activities executed on `orchestrator` (`hot-backups`, `webhook-replay`).
pub struct MaintenanceActivities;

#[activity_definitions]
impl MaintenanceActivities {
    /// Execute SQLite `VACUUM INTO` hot snapshots + config backups + 14d/4w pruning.
    #[activity(name = "run_hot_backups")]
    pub fn run_hot_backups(input: RunHotBackupsInput) -> RunHotBackupsOutput {
        unimplemented!()
    }

    /// Poll missed GitHub App webhook deliveries and dispatch deduplicated triggers (ticket #27).
    #[activity(name = "replay_missed_webhooks")]
    pub fn replay_missed_webhooks(input: ReplayMissedWebhooksInput) -> ReplayMissedWebhooksOutput {
        unimplemented!()
    }
}

// Re-export generated private marker structs so `tsf-activities` can enforce
// compile-time signature equality via `#[activity(definition = ...)]`.
pub use maintenance_activities::*;
pub use orchestrator_activities::*;
pub use runner_activities::*;
