//! Dedicated operator-triggered `ReleaseStagingWorkflow` (`release-stage/<owner>/<primary>/<version>`,
//! Spec §4.2, ADR-0015). Ticket 5 (`#110`) implements the full three-output release staging
//! pipeline (private Fastlane/QA Draft PR, trusted host-side TestFlight upload & bounded Temporal
//! timer processing poll, and paired sanitized `SpokenShelf` Draft PR).

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{WorkflowContext, WorkflowResult};
use tsf_policy::release_staging::ReleaseStagingState;

use crate::WorkflowTimingConfig;

/// Initialization input for `ReleaseStagingWorkflow` (`release-stage/<owner>/<primary>/<version>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingWorkflowInput {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub version: String,
    pub source_sha: String,
    #[serde(default)]
    pub base_branch: String,
    #[serde(default)]
    pub operator_login: String,
    #[serde(default)]
    pub generation: u32,
    #[serde(default)]
    pub skip_testflight: bool,
    #[serde(default)]
    pub skip_public_pr: bool,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Result returned when `ReleaseStagingWorkflow` completes staging a release candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingWorkflowOutput {
    pub candidate_id: String,
    pub version: String,
    pub generation: u32,
    pub source_sha: String,
    pub state: ReleaseStagingState,
    #[serde(default)]
    pub private_pr_number: Option<u64>,
    #[serde(default)]
    pub public_pr_number: Option<u64>,
    #[serde(default)]
    pub build_number: Option<u64>,
    #[serde(default)]
    pub asc_build_id: Option<String>,
    pub summary: String,
}

/// Explicitly operator-triggered pre-tag release staging workflow (`orchestrator` Task Queue).
#[workflow]
#[derive(Default)]
pub struct ReleaseStagingWorkflow;

#[workflow_methods]
impl ReleaseStagingWorkflow {
    #[run]
    pub async fn run(
        _ctx: &mut WorkflowContext<Self>,
        input: ReleaseStagingWorkflowInput,
    ) -> WorkflowResult<ReleaseStagingWorkflowOutput> {
        let generation = input.generation.max(1);
        let candidate_id = format!("{}-{}-g{generation}", input.project_id, input.version);
        Ok(ReleaseStagingWorkflowOutput {
            candidate_id,
            version: input.version,
            generation,
            source_sha: input.source_sha,
            state: ReleaseStagingState::Failed,
            private_pr_number: None,
            public_pr_number: None,
            build_number: None,
            asc_build_id: None,
            summary: "ReleaseStagingWorkflow stub: live pipeline pending Ticket #110".into(),
        })
    }
}
