//! Snake_case `WorkflowHistory::to_json()` export (`tsf ctl export-history`, ADR-0010).

use std::path::{Path, PathBuf};

use temporalio_client::{Client, UntypedWorkflow, WorkflowFetchHistoryOptions};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExportHistoryError {
    #[error("failed to fetch/serialize workflow history for '{workflow_id}': {message}")]
    Fetch {
        workflow_id: String,
        message: String,
    },

    #[error("failed to write exported history to '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Fetch `workflow_id`'s history via `WorkflowHistory::to_json()` (snake_case
/// `prost` + `serde` JSON compatible with `WorkflowHistory::from_json`) and
/// write it to `output_path`.
pub async fn export_workflow_history(
    client: &Client,
    workflow_id: &str,
    output_path: &Path,
) -> Result<usize, ExportHistoryError> {
    let handle = client.get_workflow_handle::<UntypedWorkflow>(workflow_id.to_string());
    let json_bytes = handle
        .fetch_history(WorkflowFetchHistoryOptions::default())
        .to_json()
        .await
        .map_err(|err| ExportHistoryError::Fetch {
            workflow_id: workflow_id.to_string(),
            message: err.to_string(),
        })?;

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| ExportHistoryError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    std::fs::write(output_path, &json_bytes).map_err(|source| ExportHistoryError::Io {
        path: output_path.to_path_buf(),
        source,
    })?;

    Ok(json_bytes.len())
}
