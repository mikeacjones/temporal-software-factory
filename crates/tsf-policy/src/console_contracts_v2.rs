//! Console API v2 side-by-side wire contracts for Phase 4 platform seams,
//! Execution platform readiness, Brake publication receipts, and CI migration coverage
//! (ADR-0020, ADR-0021, ADR-0022, Phase 4 Spec §5).
//!
//! Strictly independent from frozen v1 (`console_contracts.rs`).
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::{JsonSchema, Schema, schema_for};
use serde::{Deserialize, Serialize};

use crate::ci_migration::{
    CiCoverageEntry, CiDisposition, CiMigrationOperatorAcknowledgments, CiMigrationPlan,
    CiWorkflowEdit, OnboardingDryRunCheckReceiptV2, ReleaseCostAdvisory,
};
use crate::config::{AutonomyMode, ProjectEntry, RunnerPool, ScheduledTicketPolicy};
use crate::console_contracts::{
    ApprovalManifest, CallerAuthority, ConsoleApiSchemaBundle, SessionProfile, SessionProposalDto,
    SessionState,
};
use crate::evidence::CiHealthStepSummary;
use crate::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, RunnerCapability, RunnerIsolationProfile,
};
use crate::fault::CheckRunConclusion;
use crate::feature::FeaturePlanningLimits;
use crate::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
    WorkItemIdentity,
};
use crate::inception::{InceptionOwner, InceptionVisibility};
use crate::protection::{ProtectionEvaluation, ProtectionIntent, ProtectionReport};
use crate::readiness::ProjectReadinessReport;
use crate::triage::sha256_hex;
use crate::trigger::{BrakePublicationPolicy, NormalizedTrigger, PublicationReceipt};
use crate::ui::{
    PromptConcurrencyToken, UiBlockSchema, UiCompactedChannelTree, canonical_ui_channel_path,
};

/// Version of the `/api/v2/*` and `/local/v2/*` Console API contract (Spec §5).
pub const CONSOLE_CONTRACT_VERSION_V2: u32 = 2;

/// Host-configured Git host adapter descriptor surfaced in Console v2 (Spec §2.3, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GitHostDescriptor {
    pub id: GitHostId,
    pub adapter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_base_url: Option<String>,
    pub supports_native_branch_protection: bool,
    pub supports_source_pinned_checks: bool,
    pub supports_expected_sha_merge: bool,
    pub supports_immutable_releases: bool,
}

/// Host-configured Ticket tracker adapter descriptor surfaced in Console v2 (Spec §2.3, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TicketTrackerDescriptor {
    pub id: TicketTrackerId,
    pub adapter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_base_url: Option<String>,
    pub supports_native_dependencies: bool,
}

/// Host-owned Runner Execution platform readiness summary surfaced in Console v2 (Spec §3.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunnerPlatformSummary {
    pub platform_id: PlatformId,
    pub adapter: String,
    pub capacity_group: CapacityGroupId,
    pub os: String,
    pub arch: String,
    pub isolation: RunnerIsolationProfile,
    #[serde(default)]
    pub capabilities: BTreeSet<RunnerCapability>,
    pub platform_revision: String,
    pub image_revision: String,
    pub verified: bool,
    #[serde(default)]
    pub diagnostics: Vec<String>,
}

/// Lifecycle state of a durable Brake publication record (Spec §2.6, §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrakePublicationState {
    Pending,
    Published,
    Retrying,
    FailedLocalPreserved,
    NotRequired,
}

/// Durable Brake publication status and receipt surfaced in Console v2 (Spec §2.6, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrakePublicationStatus {
    pub policy: BrakePublicationPolicy,
    pub target: VerificationTarget,
    pub repository: RepositoryRef,
    pub published_sha: String,
    pub context_name: String,
    pub state: BrakePublicationState,
    /// Outcome verdict recorded for the underlying Brake (`success`, `failure`, `action_required`, `neutral`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<CheckRunConclusion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PublicationReceipt>,
    pub attempt_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// `GET /api/v2/meta` and `GET /local/v2/meta` response summary (Spec §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleMetaV2Response {
    pub build_id: String,
    pub contract_version: u32,
    pub schema_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_spki_pin: Option<String>,
    pub routing_policy_version: String,
    pub caller_authority: CallerAuthority,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub git_hosts: Vec<GitHostDescriptor>,
    #[serde(default)]
    pub ticket_trackers: Vec<TicketTrackerDescriptor>,
    #[serde(default)]
    pub runner_platforms: Vec<RunnerPlatformSummary>,
}

/// `GET /api/v2/platforms` and `GET /local/v2/platforms` response (Spec §3.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunnerPlatformsV2Response {
    #[serde(default)]
    pub platforms: Vec<RunnerPlatformSummary>,
    #[serde(default)]
    pub git_hosts: Vec<GitHostDescriptor>,
    #[serde(default)]
    pub ticket_trackers: Vec<TicketTrackerDescriptor>,
}

/// Compact CI coverage disposition and advisory counters for Project list views (Spec §4.1, §5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiCoverageCountsV2 {
    pub migrated: u32,
    pub retained: u32,
    pub blocked: u32,
    pub advisories: u32,
}

impl CiCoverageCountsV2 {
    /// Deterministically summarize dispositions and advisories from a [`CiMigrationPlan`].
    pub fn from_plan(plan: &CiMigrationPlan) -> Self {
        let mut counts = Self {
            advisories: plan.advisories.len() as u32,
            ..Self::default()
        };
        for entry in &plan.coverage_entries {
            match entry.disposition {
                CiDisposition::Migrated => counts.migrated = counts.migrated.saturating_add(1),
                CiDisposition::Retained => counts.retained = counts.retained.saturating_add(1),
                CiDisposition::Blocked => counts.blocked = counts.blocked.saturating_add(1),
            }
        }
        counts
    }
}

/// Provider-aware Project summary returned by `GET /api/v2/projects` and `/local/v2/projects`
/// (Spec §2.1, §2.6, §4.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectV2Summary {
    pub project_id: String,
    pub enabled: bool,
    pub autonomy_mode: AutonomyMode,
    pub publish_base_checks: bool,
    pub primary_repository: RepositoryRef,
    #[serde(default)]
    pub repositories: Vec<RepositoryRef>,
    pub ticket_tracker_id: TicketTrackerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_coverage_summary: Option<CiCoverageCountsV2>,
    #[serde(default)]
    pub latest_brake_publications: Vec<BrakePublicationStatus>,
}

/// `GET /api/v2/projects` and `GET /local/v2/projects` response (Spec §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectsV2Response {
    #[serde(default)]
    pub projects: Vec<ProjectV2Summary>,
}

/// `GET /api/v2/projects/{project_id}/ci-coverage` and `/local/v2/projects/{project_id}/ci-coverage`
/// response (Spec §4.1, §4.3, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectCiCoverageV2Response {
    pub project_id: String,
    pub repository: RepositoryRef,
    pub publish_base_checks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_plan: Option<CiMigrationPlan>,
    #[serde(default)]
    pub coverage: Vec<CiCoverageEntry>,
    #[serde(default)]
    pub advisories: Vec<ReleaseCostAdvisory>,
    #[serde(default)]
    pub brake_publications: Vec<BrakePublicationStatus>,
}

/// `GET /api/v2/projects/{project_id}/brakes` and `/local/v2/projects/{project_id}/brakes`
/// response (Spec §2.6, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrakePublicationsV2Response {
    pub project_id: String,
    #[serde(default)]
    pub publications: Vec<BrakePublicationStatus>,
}

/// `GET /api/v2/projects/{project_id}/prs/{pr_number}/refs` and
/// `/local/v2/projects/{project_id}/prs/{pr_number}/refs` response providing provider-generated
/// `web_url` links and matching PR Brake publications (Spec §2.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrV2ReferenceBundle {
    pub project_id: String,
    pub repository: RepositoryRef,
    pub pull_request: PullRequestRef,
    #[serde(default)]
    pub linked_tickets: Vec<TicketRef>,
    #[serde(default)]
    pub brake_publications: Vec<BrakePublicationStatus>,
}

const fn default_pr_verification_target_v2() -> VerificationTarget {
    VerificationTarget::PullRequestHead
}

const fn default_include_proposed_edits_v2() -> bool {
    true
}

/// Wire options for pre-enrollment CI migration preview (`POST /local/v2/onboarding/ci-migration-plan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingCiPlanOptionsV2 {
    #[serde(default = "default_pr_verification_target_v2")]
    pub pr_verification_target: VerificationTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_base_checks: Option<bool>,
    #[serde(default)]
    pub acknowledgments: CiMigrationOperatorAcknowledgments,
    #[serde(default = "default_include_proposed_edits_v2")]
    pub include_proposed_edits: bool,
    #[serde(default)]
    pub observed_release_minutes: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_default_branch: Option<String>,
}

impl Default for OnboardingCiPlanOptionsV2 {
    fn default() -> Self {
        Self {
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: None,
            acknowledgments: CiMigrationOperatorAcknowledgments::default(),
            include_proposed_edits: true,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        }
    }
}

/// Request body for `POST /local/v2/onboarding/ci-migration-plan` (Local-Mac-UDS-only, Spec §4.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingCiMigrationPreviewRequestV2 {
    pub repo: String,
    pub base_sha: String,
    pub tsf_toml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    /// Optional reviewed extra files (`AGENTS.md`, `.tsf/watches/*`) bound into
    /// `extra_files_sha256` when verifying whether a matching dry-run receipt exists (Spec P1-1).
    #[serde(default)]
    pub extra_files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_plan_options: Option<OnboardingCiPlanOptionsV2>,
}

/// Provider-aware Work item summary returned by `GET /api/v2/projects/{project_id}/workitems`
/// and `/local/v2/projects/{project_id}/workitems` so standalone tickets and PRs carry
/// provider-generated `web_url` fields without UI synthesis (Spec §2.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkItemV2Summary {
    pub workitem_id: String,
    pub project_id: String,
    pub repository: RepositoryRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<PullRequestRef>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_run_ulid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
}

/// `GET /api/v2/projects/{project_id}/workitems` and `/local/v2/projects/{project_id}/workitems`
/// response (Spec §2.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkItemsV2Response {
    pub project_id: String,
    #[serde(default)]
    pub workitems: Vec<WorkItemV2Summary>,
}

/// Pre-enrollment CI migration preview returned by `POST /local/v2/onboarding/ci-migration-plan`
/// (Local-Mac-UDS-only, Spec §4.1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingCiMigrationPreviewV2Response {
    pub repository: RepositoryRef,
    pub plan: CiMigrationPlan,
    #[serde(default)]
    pub coverage: Vec<CiCoverageEntry>,
    #[serde(default)]
    pub advisories: Vec<ReleaseCostAdvisory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_receipt_v2: Option<OnboardingDryRunCheckReceiptV2>,
    #[serde(default)]
    pub platforms: Vec<RunnerPlatformSummary>,
}

/// Request body for `POST /local/v{1,2}/onboarding/inspect` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingInspectRequest {
    pub repo: String,
}

/// Response body for `POST /local/v{1,2}/onboarding/inspect` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingInspectResponse {
    pub repo: String,
    pub default_branch: String,
    pub pinned_sha: String,
    pub existing_tsf_toml: Option<String>,
    pub draft_tsf_toml: String,
    pub draft_project_entry: ProjectEntry,
    pub detected_stacks: Vec<String>,
    pub already_enrolled: bool,
}

/// Outcome of one onboarding dry-run preflight or check command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingDryRunCheckResult {
    pub name: String,
    /// `"preflight"` or `"check"`.
    pub kind: String,
    pub passed: bool,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub output: String,
}

/// Request body for `POST /local/v{1,2}/onboarding/dry-run` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingDryRunRequest {
    pub repo: String,
    pub base_sha: String,
    pub tsf_toml: String,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub extra_files: BTreeMap<String, String>,
    #[serde(default)]
    pub project_entry: Option<ProjectEntry>,
    #[serde(default)]
    pub ci_plan_options: Option<OnboardingCiPlanOptionsV2>,
}

/// Response body for `POST /local/v{1,2}/onboarding/dry-run` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingDryRunResponse {
    pub passed: bool,
    pub repo: String,
    pub base_sha: String,
    pub pool: String,
    pub tsf_toml_sha256: String,
    pub dry_run_checks_sha256: Option<String>,
    pub preflight_passed: bool,
    pub checks_passed: bool,
    pub check_results: Vec<OnboardingDryRunCheckResult>,
    pub receipt_written: bool,
}

/// Request body for `POST /local/v{1,2}/onboarding/open-config-pr` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingOpenConfigPrRequest {
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub tsf_toml: String,
    pub project_entry: ProjectEntry,
    #[serde(default)]
    pub existing_tsf_toml: Option<String>,
    #[serde(default)]
    pub extra_files: BTreeMap<String, String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
}

/// Response body for `POST /local/v{1,2}/onboarding/{open-config-pr,enroll}` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingProposalResponse {
    pub session_id: String,
    pub writer_revision: i64,
    pub proposal: SessionProposalDto,
    pub approval: ApprovalManifest,
    pub diff_sha256: String,
    pub validation_evidence_sha256: String,
    pub policy_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_revision: Option<String>,
}

/// Request body for `POST /local/v{1,2}/onboarding/pr-status` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingPrStatusRequest {
    pub repo: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
}

/// Live PR merge status and post-merge default-branch `HEAD` SHA returned by
/// `POST /local/v{1,2}/onboarding/pr-status` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingPrStatusResult {
    pub repo: String,
    pub pr_number: u64,
    pub pr_url: String,
    pub state: String,
    pub merged: bool,
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    pub merge_commit_sha: Option<String>,
    pub enrolled_base_sha: Option<String>,
}

/// Request body for `POST /local/v{1,2}/onboarding/enroll` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingEnrollRequest {
    pub repo: String,
    pub enrolled_base_sha: String,
    pub project_entry: ProjectEntry,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
}

/// Source of a required status check enforced on a repository's default branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequiredStatusCheckSource {
    BranchProtection,
    Ruleset,
}

/// One required status check entry observed on a repository's default branch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct RequiredStatusCheckEntry {
    pub source: RequiredStatusCheckSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset_name: Option<String>,
    pub context: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<i64>,
}

/// Recoverable pre-change snapshot of a single repository ruleset's required status checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RulesetRequiredChecksSnapshot {
    pub ruleset_id: u64,
    pub ruleset_name: String,
    #[serde(default)]
    pub contexts: Vec<String>,
    pub raw_ruleset_json: String,
}

/// Complete live required status checks snapshot for a repository's default branch,
/// covering both classic branch protection and GitHub Repository Rulesets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequiredStatusChecksSnapshot {
    pub repo: String,
    pub default_branch: String,
    #[serde(default)]
    pub checks: Vec<RequiredStatusCheckEntry>,
    #[serde(default)]
    pub raw_branch_protection_contexts: Vec<String>,
    #[serde(default)]
    pub raw_ruleset_snapshots: Vec<RulesetRequiredChecksSnapshot>,
}

impl RequiredStatusChecksSnapshot {
    /// Construct an empty snapshot for `repo` / `default_branch`.
    pub fn empty(repo: impl Into<String>, default_branch: impl Into<String>) -> Self {
        Self {
            repo: repo.into(),
            default_branch: default_branch.into(),
            checks: Vec::new(),
            raw_branch_protection_contexts: Vec::new(),
            raw_ruleset_snapshots: Vec::new(),
        }
    }

    /// Return all unique required status check context names in deterministic sorted order.
    pub fn all_context_names(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for entry in &self.checks {
            let trimmed = entry.context.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        set.into_iter().collect()
    }
}

/// Request body for `POST /local/v2/onboarding/reconcile-required-checks` (Local-Mac-UDS-only,
/// Phase 4G Spec §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingReconcileRequiredChecksRequestV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    pub base_sha: String,
    pub edits: Vec<CiWorkflowEdit>,
    pub contexts_to_remove: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Response body for `POST /local/v2/onboarding/reconcile-required-checks` (Local-Mac-UDS-only,
/// Phase 4G Spec §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingReconcileRequiredChecksResponseV2 {
    pub session_id: String,
    pub writer_revision: i64,
    pub proposal: SessionProposalDto,
    pub approval: ApprovalManifest,
    pub diff_sha256: String,
    pub validation_evidence_sha256: String,
    pub policy_revision: String,
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub reviewed_protection_snapshot_sha256: String,
    #[serde(default)]
    pub contexts_to_remove: Vec<String>,
    #[serde(default)]
    pub remaining_required_checks: Vec<String>,
    pub pre_change_snapshot: RequiredStatusChecksSnapshot,
}

/// Request body for `POST /local/v2/onboarding/open-ci-migration-pr` (Local-Mac-UDS-only,
/// Phase 4G Spec §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingOpenCiMigrationPrRequestV2 {
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub edits: Vec<CiWorkflowEdit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
}

/// Durable execution outcome for `onboarding.open_ci_migration_pr` (Phase 4G Spec §4.2),
/// recording either the operator-attributed PR opened on `github.com` or the fail-closed
/// `0600` reviewed local `.patch` fallback when the operator lacks the `workflow` scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingCiMigrationPrOutcomeV2 {
    pub operation_id: String,
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub workflow_scope_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_patch_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_patch_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub retired_jobs: Vec<String>,
    #[serde(default)]
    pub remaining_required_checks: Vec<String>,
}

/// Response body for `POST /local/v2/onboarding/open-ci-migration-pr` (Local-Mac-UDS-only,
/// Phase 4G Spec §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingCiMigrationPrResponseV2 {
    pub session_id: String,
    pub writer_revision: i64,
    pub proposal: SessionProposalDto,
    pub approval: ApprovalManifest,
    pub diff_sha256: String,
    pub validation_evidence_sha256: String,
    pub policy_revision: String,
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub workflow_scope_verified: bool,
    #[serde(default)]
    pub retired_jobs: Vec<String>,
    #[serde(default)]
    pub remaining_required_checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_patch_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_patch_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OnboardingCiMigrationPrOutcomeV2>,
}

/// PR review decision submitted by the operator via the Operator console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperatorPrReviewDecision {
    Approve,
    RequestChanges,
    Comment,
}

/// Merge method used by `POST /api/v{1,2}/actions/pr/merge`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperatorPrMergeMethod {
    #[default]
    Squash,
    Merge,
    Rebase,
}

/// Request body for `POST /api/v{1,2}/features/{id}/approve-stage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApproveFeatureStageRequest {
    pub stage: String,
    pub planning_revision: u64,
    #[serde(default)]
    pub note: Option<String>,
}

/// Request body for `POST /local/v{1,2}/inception/{id}/authorize-enroll` (Local-Mac-UDS-only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthorizeInceptionEnrollRequest {
    #[serde(default)]
    pub choice: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `PATCH /api/v{1,2}/projects/{project_id}/settings` and `/local/v{1,2}/...`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PatchProjectSettingsRequest {
    #[serde(default)]
    pub autonomy_mode: Option<String>,
    #[serde(default)]
    pub schedules_enabled: Option<bool>,
    #[serde(default)]
    pub max_timeout_minutes: Option<u32>,
    #[serde(default)]
    pub max_concurrent_workitems: Option<u32>,
    #[serde(default)]
    pub explore_auto_ready: Option<bool>,
    #[serde(default)]
    pub max_scheduled_runs_per_day: Option<u32>,
    #[serde(default)]
    pub scheduled_ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub feature_planning: Option<FeaturePlanningLimits>,
    #[serde(default)]
    pub expected_registry_revision: Option<String>,
}

/// Request body for `POST /local/v{1,2}/projects/{project_id}/publish-public`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PublishPublicRequest {
    #[serde(default)]
    pub tag: Option<String>,
}

/// Request body for `POST /local/v{1,2}/schedules/reconcile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReconcileSchedulesRequest {
    #[serde(default)]
    pub project_id: Option<String>,
}

/// Request body for `POST /api/v{1,2}/inbox` and `/local/v{1,2}/inbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UiInboxTriageRequest {
    MarkRead {
        thread_id: String,
        #[serde(default)]
        cursor_id: Option<i64>,
    },
    MarkUnread {
        thread_id: String,
        #[serde(default)]
        unread_from_cursor: Option<i64>,
    },
    Snooze {
        thread_id: String,
        #[serde(default)]
        snoozed_until_ms: Option<i64>,
        #[serde(default)]
        duration_ms: Option<i64>,
        #[serde(default)]
        cursor_id: Option<i64>,
    },
    Unsnooze {
        thread_id: String,
    },
}

/// Request body for `POST /api/v{1,2}/actions/clarification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClarificationReplyRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub issue_number: u64,
    pub answer: String,
    pub concurrency: PromptConcurrencyToken,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `POST /api/v{1,2}/actions/promote-intake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PromoteIntakeRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub issue_number: u64,
    #[serde(default)]
    pub concurrency: Option<PromptConcurrencyToken>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `POST /api/v{1,2}/actions/slash-command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SlashCommandActionRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub target_number: u64,
    #[serde(default)]
    pub is_pr: bool,
    pub command: String,
    #[serde(default)]
    pub concurrency: Option<PromptConcurrencyToken>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `POST /api/v{1,2}/actions/pr/review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrReviewActionRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub pr_number: u64,
    pub decision: OperatorPrReviewDecision,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub expected_head_sha: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `POST /api/v{1,2}/actions/pr/merge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrMergeActionRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub pr_number: u64,
    #[serde(default)]
    pub merge_method: OperatorPrMergeMethod,
    #[serde(default)]
    pub expected_head_sha: Option<String>,
    #[serde(default)]
    pub commit_title: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `POST /api/v{1,2}/actions/inception/new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NewProjectComposerRequest {
    pub idea: String,
    #[serde(default)]
    pub owner: InceptionOwner,
    #[serde(default)]
    pub visibility: InceptionVisibility,
    #[serde(default)]
    pub auto_accept_first: bool,
    #[serde(default)]
    pub pool: RunnerPool,
    #[serde(default)]
    pub inception_id: Option<String>,
}

/// Request body for `POST /api/v{1,2}/actions/inception/pick` and `/local/v{1,2}/actions/inception/pick`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PickInceptionSlugActionRequest {
    pub workflow_id: String,
    pub choice: String,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// Request body for `POST /local/v{1,2}/bootstrap/steps/skip` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapStepSkipRequest {
    pub step_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request body for `POST /local/v{1,2}/bootstrap/proposals` (Local-Mac-UDS-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreateBootstrapProposalRequest {
    pub operation: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub canonical_payload: serde_json::Value,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Outcome status of one host prerequisite/doctor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Warn,
    Skip,
}

/// One host prerequisite/doctor check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostCheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// Passive 0-token CLI detection record surfaced by `/local/v{1,2}/bootstrap/status` & `/probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DetectedCliDto {
    pub harness: String,
    pub binary_present: bool,
    pub version: Option<String>,
    pub auth_present: bool,
    pub active_in_routing: bool,
    pub routing_role: String,
    pub informational_only: bool,
}

/// Aggregated stage progress returned by `GET /local/v{1,2}/bootstrap/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapStageStatusDto {
    pub stage: String,
    pub name: String,
    pub optional: bool,
    pub status: String,
    pub updated_at_ms: Option<i64>,
    pub verify_json: Option<serde_json::Value>,
    pub error_message: Option<String>,
}

/// Detailed persisted row from `bootstrap_steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapStepStatusDto {
    pub step_id: String,
    pub stage: String,
    pub op_kind: String,
    pub status: String,
    pub mode: String,
    pub session_id: Option<String>,
    pub last_approval_id: Option<String>,
    pub plan_json: Option<serde_json::Value>,
    pub verify_json: Option<serde_json::Value>,
    pub error_message: Option<String>,
    pub updated_at_ms: i64,
}

/// Response returned by `GET /local/v{1,2}/bootstrap/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapStatusResponse {
    pub stages: Vec<BootstrapStageStatusDto>,
    pub steps: Vec<BootstrapStepStatusDto>,
    pub infrastructure_ready: bool,
    pub agent_providers_ready: bool,
    pub existing_host_detected: bool,
    pub routing_policy_version: String,
    pub detected_clis: Vec<DetectedCliDto>,
    pub infrastructure_checks: Vec<HostCheckResult>,
    pub checked_at_ms: i64,
}

/// Request body for `POST /local/v{1,2}/bootstrap/probe`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BootstrapProbeRequest {
    #[serde(default)]
    pub ssd_floor_gib: Option<u64>,
    #[serde(default)]
    pub tart_base_image: Option<String>,
    #[serde(default)]
    pub bootstrap_image: Option<String>,
    #[serde(default)]
    pub temporal_config_path: Option<String>,
    #[serde(default)]
    pub temporal_address: Option<String>,
}

/// Snapshot returned by `POST /local/v{1,2}/bootstrap/probe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapProbeSnapshot {
    pub infrastructure_ready: bool,
    pub agent_providers_ready: bool,
    pub existing_host_detected: bool,
    pub detected_clis: Vec<DetectedCliDto>,
    pub doctor_checks: Vec<HostCheckResult>,
    pub orbstack_ready: bool,
    pub tart_ready: bool,
    pub softnet_ready: bool,
    pub gh_ready: bool,
    pub brew_ready: bool,
    pub temporal_cli_ready: bool,
    pub tsf_cli_ready: bool,
    pub en0_ip: Option<String>,
    pub ssd_free_gib: Option<f64>,
    pub ssd_floor_gib: u64,
    pub ssd_ok: bool,
    pub pinned_bootstrap_image: Option<String>,
    pub tart_base_image_ready: bool,
}

/// Response returned by `POST /local/v{1,2}/bootstrap/probe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapProbeResponse {
    pub step_id: String,
    pub stage: String,
    pub status: String,
    pub snapshot: BootstrapProbeSnapshot,
    pub checked_at_ms: i64,
}

/// Response returned by `POST /local/v{1,2}/bootstrap/steps/skip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapStepSkipResponse {
    pub step: BootstrapStepStatusDto,
    pub skipped: bool,
}

/// Response returned by `POST /local/v{1,2}/bootstrap/proposals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreateBootstrapProposalResponse {
    pub proposal: SessionProposalDto,
    pub approval_manifest: ApprovalManifest,
    pub session_id: String,
    pub writer_revision: i64,
    pub stage: String,
    pub step_id: String,
    pub canonical_operation: String,
    pub validation_evidence_sha256: String,
    pub manual_instructions: Option<String>,
}

/// Request body for `POST /api/v{1,2}/projects/{project_id}/demote-autonomy`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DemoteAutonomyRequest {
    #[serde(default)]
    pub target_mode: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request body for `POST /api/v{1,2}/schedules/{project_id}/{name}/reassess`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReassessScheduleRequest {
    #[serde(default)]
    pub version: Option<String>,
}

/// One persisted Run record in `runs-ledger.db` surfaced via `GET /api/v{1,2}/runs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunRecord {
    pub run_ulid: String,
    pub workitem_id: String,
    pub project_id: String,
    pub repo: String,
    pub task: String,
    pub tier: String,
    pub runner_pool: String,
    pub harness: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub epoch_id: i64,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub failure_sig_hash: Option<String>,
    pub duration_ms: Option<i64>,
    pub turns: Option<i64>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub thinking_tokens: Option<i64>,
    pub landed_at_ms: Option<i64>,
    pub archive_pruned_stage: i64,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

/// Bounded (`<= 64 KiB`) FTS5 search excerpt indexed for a single Run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RunFtsEntry {
    pub summary_text: String,
    pub findings_text: String,
    pub check_excerpt: String,
    pub tool_signatures: String,
}

/// One persisted event row returned on Run detail responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventRow {
    pub cursor_id: i64,
    pub project_id: String,
    pub channel_path: String,
    pub thread_id: String,
    pub workitem_id: Option<String>,
    pub run_ulid: Option<String>,
    pub block_schema: String,
    pub actionable: bool,
    pub prompt_rev: Option<i64>,
    pub issue_body_sha256: Option<String>,
    pub payload_json: String,
    pub created_at_ms: i64,
}

/// Detailed view of a persisted Run returned by `GET /api/v{1,2}/runs/{ulid}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunDetail {
    pub run: RunRecord,
    pub fts: Option<RunFtsEntry>,
    pub events: Vec<EventRow>,
}

/// Ranked FTS5 search match returned by `GET /api/v{1,2}/runs?q=...`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RunSearchHit {
    pub run: RunRecord,
    pub rank: f64,
    pub snippet: String,
}

/// One row of `project_rollups` surfaced on `GET /api/v{1,2}/projects/{project_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectRollupRow {
    pub project_id: String,
    pub merged_delivery_prs: i64,
    pub retro_watermark_pr_count: i64,
    pub last_post_merge_break_at_ms: Option<i64>,
    pub last_human_revert_at_ms: Option<i64>,
    pub rolling_outcomes_json: String,
}

/// Presence and byte size of an archived Run file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ArchiveFileInfo {
    pub exists: bool,
    pub size_bytes: Option<u64>,
}

/// Summary of persisted artifacts inside `<state_dir>/runs/<ulid>/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RunArchiveSummary {
    pub run_ulid: String,
    pub run_dir_exists: bool,
    pub check_log: ArchiveFileInfo,
    pub transcript: ArchiveFileInfo,
    pub proposal: ArchiveFileInfo,
    pub manifest_file: ArchiveFileInfo,
    pub manifest: Option<serde_json::Value>,
    pub artifacts: Vec<String>,
}

/// Listed Temporal Schedule summary returned by `GET /api/v{1,2}/schedules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ListedScheduleEntry {
    pub schedule_id: String,
    pub project_id: Option<String>,
    pub repo_name: Option<String>,
    pub schedule_name: Option<String>,
    pub workflow_type: Option<String>,
    pub paused: bool,
    pub note: Option<String>,
    pub recent_actions: usize,
}

/// Outcome report emitted by schedule trigger/reassess/retry/pause/resume endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleMutationReport {
    pub schedule_id: String,
    pub action: String,
    pub paused: Option<bool>,
}

/// Enrolled Project status entry returned by `GET /api/v{1,2}/projects/{project_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UiProjectStatusEntry {
    pub project: ProjectEntry,
    pub readiness: ProjectReadinessReport,
    pub rollup: Option<ProjectRollupRow>,
}

/// Response envelope for Project status lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UiProjectsListResponse {
    pub projects: Vec<UiProjectStatusEntry>,
}

/// Response envelope returned by `GET /api/v{1,2}/runs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiRunsListResponse {
    pub query: Option<String>,
    pub runs: Vec<RunRecord>,
    pub hits: Vec<RunSearchHit>,
}

/// Response envelope returned by `GET /api/v{1,2}/runs/{ulid}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiRunDetailResponse {
    pub run: Option<RunDetail>,
    pub archive: Option<RunArchiveSummary>,
}

/// Response envelope returned by `GET /api/v{1,2}/schedules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UiSchedulesListResponse {
    pub schedules: Vec<ListedScheduleEntry>,
}

/// One row of `discoveries` surfaced on the Project Evidence blackboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiscoveryRow {
    pub discovery_id: String,
    pub project_id: String,
    pub repo: String,
    pub kind: String,
    pub anchor_hash: String,
    pub paths_json: String,
    pub symbol: Option<String>,
    pub summary: String,
    pub status: String,
    pub source_run_ulid: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// One row of `ci_health` surfaced on the Project Evidence blackboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiHealthRow {
    pub sighting_id: i64,
    pub project_id: String,
    pub repo: String,
    pub step_name: String,
    pub event_kind: String,
    pub duration_ms: i64,
    pub failure_sig_hash: Option<String>,
    pub fault_code: Option<String>,
    pub run_ulid: String,
    pub recorded_at_ms: i64,
}

/// Pre-parsed event block DTO served on `/snapshot`, `/events`, `/channel`, `/thread`, and `/inbox`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiEventBlock {
    pub cursor_id: i64,
    pub project_id: String,
    pub channel_path: String,
    pub canonical_channel: String,
    pub thread_id: String,
    pub workitem_id: Option<String>,
    pub run_ulid: Option<String>,
    pub block_schema: String,
    pub schema_title: String,
    pub actionable: bool,
    pub prompt_rev: Option<i64>,
    pub issue_body_sha256: Option<String>,
    pub payload: serde_json::Value,
    pub created_at_ms: i64,
}

impl From<EventRow> for UiEventBlock {
    fn from(row: EventRow) -> Self {
        let parsed_schema = UiBlockSchema::parse(&row.block_schema);
        let schema_title = parsed_schema.display_title().to_string();
        let canonical_channel = canonical_ui_channel_path(&row.channel_path);
        let payload = serde_json::from_str::<serde_json::Value>(&row.payload_json)
            .unwrap_or_else(|_| serde_json::json!({ "raw": row.payload_json }));
        Self {
            cursor_id: row.cursor_id,
            project_id: row.project_id,
            channel_path: row.channel_path,
            canonical_channel,
            thread_id: row.thread_id,
            workitem_id: row.workitem_id,
            run_ulid: row.run_ulid,
            block_schema: row.block_schema,
            schema_title,
            actionable: row.actionable,
            prompt_rev: row.prompt_rev,
            issue_body_sha256: row.issue_body_sha256,
            payload,
            created_at_ms: row.created_at_ms,
        }
    }
}

/// One actionable thread item in the Operator console Attention Inbox.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiAttentionItem {
    pub thread_id: String,
    pub project_id: String,
    pub channel_path: String,
    pub workitem_id: Option<String>,
    pub actionable_event_count: u64,
    pub is_unread: bool,
    pub unread_from_cursor: i64,
    pub snoozed_until_ms: Option<i64>,
    #[serde(default)]
    pub is_snoozed: bool,
    pub early_woken_from_snooze: bool,
    #[serde(default)]
    pub last_reply_cursor: Option<i64>,
    pub latest_event: UiEventBlock,
}

/// Live ledger-derived status snapshot for one tracked Work item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UiWorkItemSnapshot {
    pub workitem_id: String,
    pub project_id: String,
    pub repo: String,
    pub status: String,
    pub latest_run_ulid: Option<String>,
    pub latest_task: Option<String>,
    pub runner_pool: Option<String>,
    pub harness: Option<String>,
    pub model: Option<String>,
    pub epoch_id: Option<i64>,
    pub head_sha: Option<String>,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub total_runs: u64,
    pub latest_cursor_id: Option<i64>,
    pub latest_block_schema: Option<String>,
    pub actionable: bool,
    pub prompt_rev: Option<i64>,
    pub issue_body_sha256: Option<String>,
    pub updated_at_ms: i64,
}

/// Subscription CLI quota gauge displayed in the Operator console header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiQuotaGauge {
    pub pool: String,
    pub label: String,
    pub remaining_fraction: Option<f64>,
    pub reserve_fraction: f64,
    pub available_above_reserve: Option<bool>,
    pub resets_at_ms: Option<i64>,
    pub captured_at_ms: Option<i64>,
    pub source_run_ulid: Option<String>,
}

/// Two-stream Evidence blackboard view for one Project (`<project>/discoveries` + `<project>/ci-health`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UiProjectBlackboardView {
    pub project_id: String,
    pub active_discoveries: Vec<DiscoveryRow>,
    pub stale_discoveries: Vec<DiscoveryRow>,
    pub ci_health_rollups: Vec<CiHealthStepSummary>,
    pub recent_ci_sightings: Vec<CiHealthRow>,
}

/// Full read-only Operator console snapshot returned by `GET /api/v{1,2}/snapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiConsoleSnapshot {
    pub cursor: i64,
    pub server_time_ms: i64,
    pub channel_tree: UiCompactedChannelTree,
    pub attention_inbox: Vec<UiAttentionItem>,
    pub recent_events: Vec<UiEventBlock>,
    pub workitems: Vec<UiWorkItemSnapshot>,
    pub quota_gauges: Vec<UiQuotaGauge>,
    pub blackboards: BTreeMap<String, UiProjectBlackboardView>,
}

/// Response returned by `GET /api/v{1,2}/events?after=<cursor>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UiEventsPollResponse {
    pub cursor: i64,
    pub server_time_ms: i64,
    pub events: Vec<UiEventBlock>,
    pub channel_tree: UiCompactedChannelTree,
    pub attention_inbox: Vec<UiAttentionItem>,
    pub workitems: Vec<UiWorkItemSnapshot>,
    pub quota_gauges: Vec<UiQuotaGauge>,
    pub blackboards: BTreeMap<String, UiProjectBlackboardView>,
}

/// Query parameters for `GET /api/v{1,2}/events`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventsPollQuery {
    pub after: Option<i64>,
    pub timeout_ms: Option<u64>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/channel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChannelEventsQuery {
    pub path: String,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/thread`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ThreadEventsQuery {
    pub id: String,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/blackboard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlackboardQuery {
    pub project: String,
}

/// Query parameters for `GET /api/v{1,2}/inbox`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InboxListQuery {
    pub include_all: Option<bool>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/runs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunsListQuery {
    pub project: Option<String>,
    pub task: Option<String>,
    pub workitem_id: Option<String>,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/runs/{ulid}/log`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunLogQuery {
    pub regex: Option<String>,
    pub pattern: Option<String>,
    pub start_line: Option<usize>,
    pub max_lines: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/runs/{ulid}/transcript`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunTranscriptQuery {
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/schedules`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SchedulesListQuery {
    pub project: Option<String>,
}

/// Summary of one Check Run on a PR head commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrCheckRunSummary {
    pub id: u64,
    pub name: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub details_url: Option<String>,
    pub output_title: Option<String>,
    pub output_summary: Option<String>,
}

/// Raw PR changed-file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrDiffFileEntry {
    pub filename: String,
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
    pub patch: Option<String>,
}

/// Summary of a pull request review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrReviewSummary {
    pub id: u64,
    pub state: String,
    pub body: String,
    pub commit_id: Option<String>,
    pub author_login: String,
    pub author_is_bot: bool,
    pub submitted_at: Option<String>,
}

/// Summary of an inline pull request review comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrReviewCommentSummary {
    pub id: u64,
    pub review_id: Option<u64>,
    pub path: String,
    pub line: Option<i64>,
    pub diff_hunk: String,
    pub body: String,
    pub author_login: String,
    pub in_reply_to_id: Option<u64>,
    pub created_at: Option<String>,
}

/// Changed file with unified diff patch and truncation marker inside [`PrInspectionDetail`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrDiffFile {
    pub filename: String,
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
    pub patch: Option<String>,
    pub patch_truncated: bool,
}

/// Extracted screenshot/artifact reference mapped to its authenticated Operator console API route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrArtifactLink {
    pub filename: String,
    pub source_url: String,
    pub api_path: String,
}

/// Source used to compute per-file unified diffs in [`PrInspectionDetail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrDiffSource {
    LocalMirror,
    GitHubApi,
}

/// Combined pull request detail payload returned by `GET /api/v{1,2}/prs/{owner}/{repo}/{number}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrInspectionDetail {
    pub number: u64,
    pub title: String,
    pub body: String,
    pub state: String,
    pub is_draft: bool,
    pub mergeable: Option<bool>,
    pub head_sha: String,
    pub base_sha: String,
    pub head_ref: String,
    pub base_ref: String,
    pub author_login: String,
    pub html_url: Option<String>,
    pub check_runs: Vec<PrCheckRunSummary>,
    pub reviews: Vec<PrReviewSummary>,
    pub review_comments: Vec<PrReviewCommentSummary>,
    pub files: Vec<PrDiffFile>,
    pub diff_source: PrDiffSource,
    pub diff_truncated: bool,
    pub artifacts: Vec<PrArtifactLink>,
}

/// One numbered line from a `check.log.zst` slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckLogLine {
    pub line_number: usize,
    pub text: String,
}

/// Paginated slice of `check.log.zst` returned by `GET /api/v{1,2}/runs/{ulid}/log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckLogSlice {
    pub run_ulid: String,
    pub total_lines: usize,
    pub matched_total: usize,
    pub start_line: usize,
    pub lines: Vec<CheckLogLine>,
    pub has_more: bool,
}

/// Normalized card category across transcripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptCardKind {
    System,
    Assistant,
    ToolCall,
    ToolResult,
    Proposal,
}

/// Normalized, size-bounded event card extracted from a Run transcript or proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TranscriptCard {
    pub index: usize,
    pub kind: TranscriptCardKind,
    pub title: String,
    pub body: String,
    pub truncated: bool,
}

/// Paginated slice of normalized transcript cards returned by `GET /api/v{1,2}/runs/{ulid}/transcript`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TranscriptSlice {
    pub run_ulid: String,
    pub total_cards: usize,
    pub offset: usize,
    pub limit: usize,
    pub cards: Vec<TranscriptCard>,
    pub has_more: bool,
}

/// One row of `ui_inbox_state` persisted in `runs-ledger.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UiInboxStateRow {
    pub thread_id: String,
    pub unread_from_cursor: i64,
    pub is_unread: bool,
    pub snoozed_until_ms: Option<i64>,
    pub last_reply_cursor: Option<i64>,
    pub updated_at_ms: i64,
}

/// Query parameters for `GET /api/v{1,2}/watches`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectFilterQuery {
    pub project: Option<String>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/releases`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleasesQuery {
    pub project: Option<String>,
    pub version: Option<String>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/sessions` and `/local/v{1,2}/sessions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ListSessionsQuery {
    pub profile: Option<SessionProfile>,
    pub project_id: Option<String>,
    pub state: Option<SessionState>,
    pub limit: Option<usize>,
}

/// Query parameters for `GET /api/v{1,2}/sessions/{id}/events` and `/local/v{1,2}/sessions/{id}/events`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionEventsQuery {
    pub after: Option<i64>,
    pub limit: Option<usize>,
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub resync: Option<bool>,
}

/// Golden contract manifest exported to `testdata/console-contracts/v2/manifest.json` (Spec §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleContractManifestV2 {
    pub contract_version: u32,
    pub schema_sha256: String,
    pub session_event_schema_version: u32,
    pub fixtures: BTreeMap<String, String>,
}

/// Root bundle of all `:7334` `/api/v2/*` and `/local/v2/*` DTOs for deterministic
/// `schema_sha256` lockstep verification, strictly independent from v1 while committing to
/// 100% of shared v1-compatible DTOs exposed under `/api/v2/*` and `/local/v2/*`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleApiSchemaBundleV2 {
    pub shared_v1: ConsoleApiSchemaBundle,
    pub meta_v2: ConsoleMetaV2Response,
    pub runner_platforms_v2: RunnerPlatformsV2Response,
    pub ci_coverage_counts_v2: CiCoverageCountsV2,
    pub project_v2_summary: ProjectV2Summary,
    pub projects_v2: ProjectsV2Response,
    pub project_ci_coverage_v2: ProjectCiCoverageV2Response,
    pub brake_publications_v2: BrakePublicationsV2Response,
    pub pr_v2_reference_bundle: PrV2ReferenceBundle,
    pub work_item_v2_summary: WorkItemV2Summary,
    pub work_items_v2: WorkItemsV2Response,
    pub onboarding_ci_migration_preview_request_v2: OnboardingCiMigrationPreviewRequestV2,
    pub onboarding_ci_migration_preview_v2: OnboardingCiMigrationPreviewV2Response,
    pub onboarding_inspect_request: OnboardingInspectRequest,
    pub onboarding_inspect_response: OnboardingInspectResponse,
    pub onboarding_dry_run_request: OnboardingDryRunRequest,
    pub onboarding_dry_run_response: OnboardingDryRunResponse,
    pub onboarding_open_config_pr_request: OnboardingOpenConfigPrRequest,
    pub onboarding_proposal_response: OnboardingProposalResponse,
    pub onboarding_pr_status_request: OnboardingPrStatusRequest,
    pub onboarding_pr_status_result: OnboardingPrStatusResult,
    pub onboarding_enroll_request: OnboardingEnrollRequest,
    pub required_status_checks_snapshot: RequiredStatusChecksSnapshot,
    pub onboarding_reconcile_required_checks_request_v2: OnboardingReconcileRequiredChecksRequestV2,
    pub onboarding_reconcile_required_checks_response_v2:
        OnboardingReconcileRequiredChecksResponseV2,
    pub onboarding_open_ci_migration_pr_request_v2: OnboardingOpenCiMigrationPrRequestV2,
    pub onboarding_ci_migration_pr_outcome_v2: OnboardingCiMigrationPrOutcomeV2,
    pub onboarding_ci_migration_pr_response_v2: OnboardingCiMigrationPrResponseV2,
    pub approve_feature_stage_request: ApproveFeatureStageRequest,
    pub authorize_inception_enroll_request: AuthorizeInceptionEnrollRequest,
    pub patch_project_settings_request: PatchProjectSettingsRequest,
    pub publish_public_request: PublishPublicRequest,
    pub reconcile_schedules_request: ReconcileSchedulesRequest,
    pub ui_inbox_triage_request: UiInboxTriageRequest,
    pub clarification_reply_request: ClarificationReplyRequest,
    pub promote_intake_request: PromoteIntakeRequest,
    pub slash_command_action_request: SlashCommandActionRequest,
    pub pr_review_action_request: PrReviewActionRequest,
    pub pr_merge_action_request: PrMergeActionRequest,
    pub new_project_composer_request: NewProjectComposerRequest,
    pub pick_inception_slug_action_request: PickInceptionSlugActionRequest,
    pub bootstrap_step_skip_request: BootstrapStepSkipRequest,
    pub bootstrap_step_skip_response: BootstrapStepSkipResponse,
    pub bootstrap_status_response: BootstrapStatusResponse,
    pub bootstrap_probe_request: BootstrapProbeRequest,
    pub bootstrap_probe_response: BootstrapProbeResponse,
    pub create_bootstrap_proposal_request: CreateBootstrapProposalRequest,
    pub create_bootstrap_proposal_response: CreateBootstrapProposalResponse,
    pub demote_autonomy_request: DemoteAutonomyRequest,
    pub reassess_schedule_request: ReassessScheduleRequest,
    pub ui_project_status_entry: UiProjectStatusEntry,
    pub ui_projects_list_response: UiProjectsListResponse,
    pub ui_runs_list_response: UiRunsListResponse,
    pub ui_run_detail_response: UiRunDetailResponse,
    pub ui_schedules_list_response: UiSchedulesListResponse,
    pub schedule_mutation_report: ScheduleMutationReport,
    pub ui_console_snapshot: UiConsoleSnapshot,
    pub ui_events_poll_response: UiEventsPollResponse,
    pub ui_event_block: UiEventBlock,
    pub ui_attention_item: UiAttentionItem,
    pub ui_work_item_snapshot: UiWorkItemSnapshot,
    pub ui_quota_gauge: UiQuotaGauge,
    pub ui_project_blackboard_view: UiProjectBlackboardView,
    pub discovery_row: DiscoveryRow,
    pub ci_health_row: CiHealthRow,
    pub events_poll_query: EventsPollQuery,
    pub channel_events_query: ChannelEventsQuery,
    pub thread_events_query: ThreadEventsQuery,
    pub blackboard_query: BlackboardQuery,
    pub inbox_list_query: InboxListQuery,
    pub runs_list_query: RunsListQuery,
    pub run_log_query: RunLogQuery,
    pub run_transcript_query: RunTranscriptQuery,
    pub schedules_list_query: SchedulesListQuery,
    pub pr_inspection_detail: PrInspectionDetail,
    pub check_log_slice: CheckLogSlice,
    pub transcript_slice: TranscriptSlice,
    pub ui_inbox_state_row: UiInboxStateRow,
    pub project_filter_query: ProjectFilterQuery,
    pub releases_query: ReleasesQuery,
    pub list_sessions_query: ListSessionsQuery,
    pub session_events_query: SessionEventsQuery,
    pub contract_manifest_v2: ConsoleContractManifestV2,
    pub git_host: GitHostDescriptor,
    pub ticket_tracker: TicketTrackerDescriptor,
    pub runner_platform: RunnerPlatformSummary,
    pub brake_publication: BrakePublicationStatus,
    pub work_item_identity: WorkItemIdentity,
    pub repository_ref: RepositoryRef,
    pub ticket_ref: TicketRef,
    pub pull_request_ref: PullRequestRef,
    pub protection_intent: ProtectionIntent,
    pub protection_report: ProtectionReport,
    pub protection_evaluation: ProtectionEvaluation,
    pub resolved_execution_plan: ResolvedExecutionPlan,
    pub ci_coverage_entry: CiCoverageEntry,
    pub release_cost_advisory: ReleaseCostAdvisory,
    pub ci_migration_plan: CiMigrationPlan,
    pub onboarding_dry_run_receipt_v2: OnboardingDryRunCheckReceiptV2,
    pub normalized_trigger: NormalizedTrigger,
}

/// Generate the deterministic JSON Schema document for Console API v2.
pub fn console_api_v2_json_schema() -> Schema {
    schema_for!(ConsoleApiSchemaBundleV2)
}

/// Compute the deterministic canonical SHA-256 hex digest over `schema_for!(ConsoleApiSchemaBundleV2)`.
pub fn compute_console_schema_v2_sha256() -> String {
    let schema = console_api_v2_json_schema();
    let rendered =
        serde_json::to_string_pretty(&schema).expect("console API v2 JSON schema serialization");
    sha256_hex(rendered.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console_contracts::{ACTIVE_ROUTING_POLICY_VERSION, SESSION_EVENT_SCHEMA_VERSION};

    #[test]
    fn console_v2_schema_is_deterministic_and_independent_from_frozen_v1() {
        assert_eq!(CONSOLE_CONTRACT_VERSION_V2, 2);

        let h1 = compute_console_schema_v2_sha256();
        let h2 = compute_console_schema_v2_sha256();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        println!("console_v2_schema_sha256={h1}");

        let v1_schema = crate::console_contracts::console_api_json_schema();
        let v1_rendered = serde_json::to_string_pretty(&v1_schema).expect("v1 schema");
        let v1_sha = sha256_hex(v1_rendered.as_bytes());
        assert_eq!(
            v1_sha,
            "3339b69e4e0f8c53a2faf9ee10c589740daccddfd1ef72e2d26be4f580db1301",
            "frozen Console v1 schema_sha256 must never change"
        );
        assert_ne!(h1, v1_sha);
    }

    #[test]
    fn console_v2_descriptors_and_read_models_round_trip_serde() {
        let git_host = GitHostDescriptor {
            id: GitHostId::new("forgejo-local").unwrap(),
            adapter: "forgejo".into(),
            web_base_url: Some("https://forgejo.local".into()),
            supports_native_branch_protection: true,
            supports_source_pinned_checks: false,
            supports_expected_sha_merge: true,
            supports_immutable_releases: false,
        };
        let tracker = TicketTrackerDescriptor {
            id: TicketTrackerId::new("forgejo-local").unwrap(),
            adapter: "forgejo".into(),
            web_base_url: Some("https://forgejo.local".into()),
            supports_native_dependencies: true,
        };
        let platform = RunnerPlatformSummary {
            platform_id: PlatformId::new("studio-linux-web").unwrap(),
            adapter: "docker".into(),
            capacity_group: CapacityGroupId::new("studio-linux").unwrap(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: BTreeSet::from([
                RunnerCapability::new("rust").unwrap(),
                RunnerCapability::new("playwright-chromium").unwrap(),
            ]),
            platform_revision: "rev-1".into(),
            image_revision: "sha256:beef".into(),
            verified: true,
            diagnostics: Vec::new(),
        };
        let repo_ref = RepositoryRef::new(
            GitHostId::new("forgejo-local").unwrap(),
            "operator/demo-app",
            Some("https://forgejo.local/operator/demo-app".into()),
        )
        .unwrap();
        let pub_status = BrakePublicationStatus {
            policy: BrakePublicationPolicy::BaseBranch,
            target: VerificationTarget::BaseBranch,
            repository: repo_ref.clone(),
            published_sha: "deadbeef".into(),
            context_name: "tsf/check".into(),
            state: BrakePublicationState::Published,
            conclusion: Some(CheckRunConclusion::Success),
            receipt: Some(PublicationReceipt {
                external_id: "tsf/demo-app/wi/run".into(),
                external_check_id: Some("1001".into()),
                published_sha: "deadbeef".into(),
                context_name: "tsf/check".into(),
                published_at_ms: 1_766_000_000_000,
            }),
            attempt_count: 1,
            last_error: None,
        };
        let ledger_only_status = BrakePublicationStatus {
            policy: BrakePublicationPolicy::LedgerOnly,
            target: VerificationTarget::BaseBranch,
            repository: repo_ref.clone(),
            published_sha: String::new(),
            context_name: String::new(),
            state: BrakePublicationState::NotRequired,
            conclusion: Some(CheckRunConclusion::Failure),
            receipt: None,
            attempt_count: 0,
            last_error: None,
        };
        let ledger_only_back: BrakePublicationStatus =
            serde_json::from_str(&serde_json::to_string(&ledger_only_status).unwrap()).unwrap();
        assert_eq!(ledger_only_back, ledger_only_status);

        let meta = ConsoleMetaV2Response {
            build_id: "test-build".into(),
            contract_version: CONSOLE_CONTRACT_VERSION_V2,
            schema_sha256: compute_console_schema_v2_sha256(),
            tls_spki_pin: Some("pin-hex".into()),
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.into(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            capabilities: vec!["console_v2".into(), "platforms_v2".into()],
            git_hosts: vec![git_host.clone()],
            ticket_trackers: vec![tracker.clone()],
            runner_platforms: vec![platform.clone()],
        };
        let meta_back: ConsoleMetaV2Response =
            serde_json::from_str(&serde_json::to_string(&meta).unwrap()).unwrap();
        assert_eq!(meta_back, meta);

        let platforms_resp = RunnerPlatformsV2Response {
            platforms: vec![platform],
            git_hosts: vec![git_host],
            ticket_trackers: vec![tracker],
        };
        let platforms_back: RunnerPlatformsV2Response =
            serde_json::from_str(&serde_json::to_string(&platforms_resp).unwrap()).unwrap();
        assert_eq!(platforms_back, platforms_resp);

        let projects_resp = ProjectsV2Response {
            projects: vec![ProjectV2Summary {
                project_id: "demo-app".into(),
                enabled: true,
                autonomy_mode: AutonomyMode::HumanMerge,
                publish_base_checks: true,
                primary_repository: repo_ref.clone(),
                repositories: vec![repo_ref.clone()],
                ticket_tracker_id: TicketTrackerId::new("forgejo-local").unwrap(),
                ci_coverage_summary: Some(CiCoverageCountsV2 {
                    migrated: 2,
                    retained: 1,
                    blocked: 1,
                    advisories: 1,
                }),
                latest_brake_publications: vec![pub_status.clone()],
            }],
        };
        let projects_back: ProjectsV2Response =
            serde_json::from_str(&serde_json::to_string(&projects_resp).unwrap()).unwrap();
        assert_eq!(projects_back, projects_resp);

        let coverage_resp = ProjectCiCoverageV2Response {
            project_id: "demo-app".into(),
            repository: repo_ref.clone(),
            publish_base_checks: true,
            latest_plan: None,
            coverage: Vec::new(),
            advisories: Vec::new(),
            brake_publications: vec![pub_status.clone()],
        };
        let coverage_back: ProjectCiCoverageV2Response =
            serde_json::from_str(&serde_json::to_string(&coverage_resp).unwrap()).unwrap();
        assert_eq!(coverage_back, coverage_resp);

        let brakes_resp = BrakePublicationsV2Response {
            project_id: "demo-app".into(),
            publications: vec![pub_status.clone()],
        };
        let brakes_back: BrakePublicationsV2Response =
            serde_json::from_str(&serde_json::to_string(&brakes_resp).unwrap()).unwrap();
        assert_eq!(brakes_back, brakes_resp);

        let pr_bundle = PrV2ReferenceBundle {
            project_id: "demo-app".into(),
            repository: repo_ref.clone(),
            pull_request: PullRequestRef {
                repository: repo_ref,
                pull_request_id: "7".into(),
                display_key: "#7".into(),
                web_url: Some("https://forgejo.local/operator/demo-app/pulls/7".into()),
            },
            linked_tickets: vec![TicketRef {
                tracker: TicketTrackerId::new("forgejo-local").unwrap(),
                ticket_id: "3".into(),
                display_key: "#3".into(),
                web_url: Some("https://forgejo.local/operator/demo-app/issues/3".into()),
            }],
            brake_publications: vec![pub_status],
        };
        let pr_back: PrV2ReferenceBundle =
            serde_json::from_str(&serde_json::to_string(&pr_bundle).unwrap()).unwrap();
        assert_eq!(pr_back, pr_bundle);

        let manifest = ConsoleContractManifestV2 {
            contract_version: CONSOLE_CONTRACT_VERSION_V2,
            schema_sha256: compute_console_schema_v2_sha256(),
            session_event_schema_version: SESSION_EVENT_SCHEMA_VERSION,
            fixtures: BTreeMap::from([("meta_v2.json".into(), "abc".into())]),
        };
        let manifest_back: ConsoleContractManifestV2 =
            serde_json::from_str(&serde_json::to_string(&manifest).unwrap()).unwrap();
        assert_eq!(manifest_back, manifest);
    }
}
