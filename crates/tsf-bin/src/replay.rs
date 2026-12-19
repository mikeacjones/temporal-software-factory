//! Offline and live-history Temporal `WorkflowReplayer` verification (`tsf worker --verify-replay`).

use std::path::{Path, PathBuf};

use futures::StreamExt;
use temporalio_client::{
    Client, UntypedWorkflow, WorkflowFetchHistoryOptions, WorkflowHistory, WorkflowListOptions,
};
use temporalio_sdk::workflow_replayer::{WorkflowReplayer, WorkflowReplayerOptions};
use thiserror::Error;
use tsf_workflows::{
    CapacityCoordinatorWorkflow, InteractiveTurnWorkflow, ReleaseStagingWorkflow, RunWorkflow,
    ScheduledTriggerWorkflow, UpgradeWorkflow, WorkItemWorkflow,
};

#[derive(Debug, Error)]
pub enum ReplayVerifyError {
    #[error("failed to read history path '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse WorkflowHistory JSON '{label}': {message}")]
    HistoryParse { label: String, message: String },

    #[error("failed to initialize WorkflowReplayer: {0}")]
    ReplayerInit(String),

    #[error("no workflow histories found to verify")]
    NoHistories,

    #[error("replay failed for '{label}': {message}")]
    ReplayFailed { label: String, message: String },

    #[error("failed to fetch live running workflows from Temporal: {0}")]
    LiveFetch(String),
}

/// Construct the canonical factory `WorkflowReplayer` with `detect_nondeterministic_futures = true`.
pub fn build_replayer() -> Result<WorkflowReplayer, ReplayVerifyError> {
    let opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<UpgradeWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .register_workflow::<ScheduledTriggerWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .register_workflow::<RunWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .register_workflow::<WorkItemWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .register_workflow::<ReleaseStagingWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .register_workflow::<InteractiveTurnWorkflow>()
        .map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))?
        .build();
    WorkflowReplayer::new(opts).map_err(|e| ReplayVerifyError::ReplayerInit(e.to_string()))
}

/// Collect all `*.json` history files from `dir` in deterministic sorted path order.
pub fn collect_history_files(dir: &Path) -> Result<Vec<PathBuf>, ReplayVerifyError> {
    let mut paths = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|source| ReplayVerifyError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| ReplayVerifyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "json") {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

/// Replay a set of golden `WorkflowHistory` JSON files (snake_case `WorkflowHistory::to_json`).
pub async fn verify_replay_files(paths: &[PathBuf]) -> Result<usize, ReplayVerifyError> {
    if paths.is_empty() {
        return Err(ReplayVerifyError::NoHistories);
    }
    let replayer = build_replayer()?;
    for path in paths {
        let bytes = std::fs::read(path).map_err(|source| ReplayVerifyError::Io {
            path: path.clone(),
            source,
        })?;
        let history =
            WorkflowHistory::from_json(&bytes).map_err(|e| ReplayVerifyError::HistoryParse {
                label: path.display().to_string(),
                message: e.to_string(),
            })?;
        replayer
            .replay_workflow(history)
            .await
            .map_err(|e| ReplayVerifyError::ReplayFailed {
                label: path.display().to_string(),
                message: e.to_string(),
            })?;
    }
    Ok(paths.len())
}

/// Fetch all live `ExecutionStatus = 'Running'` workflows read-only and replay them.
pub async fn verify_live_running_workflows(client: &Client) -> Result<usize, ReplayVerifyError> {
    let replayer = build_replayer()?;
    let mut stream = client.list_workflows(
        "ExecutionStatus = 'Running'",
        WorkflowListOptions::default(),
    );

    let mut count = 0usize;
    while let Some(item) = stream.next().await {
        let info = item.map_err(|e| ReplayVerifyError::LiveFetch(e.to_string()))?;
        let wf_id = info.id().to_string();
        let handle = client.get_workflow_handle::<UntypedWorkflow>(wf_id.clone());
        let history = handle.fetch_history(WorkflowFetchHistoryOptions::default());
        replayer
            .replay_workflow(history)
            .await
            .map_err(|e| ReplayVerifyError::ReplayFailed {
                label: format!("live:{wf_id}"),
                message: e.to_string(),
            })?;
        count += 1;
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_replayer_registers_interactive_turn_workflow() {
        let replayer = build_replayer().expect("replayer must initialize with InteractiveTurnWorkflow");
        drop(replayer);
    }
}
