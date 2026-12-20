//! Console API v2 side-by-side wire contracts for Phase 4 platform seams,
//! Execution platform readiness, Brake publication receipts, and CI migration coverage
//! (ADR-0020, ADR-0021, ADR-0022, Phase 4 Spec §5).
//!
//! Strictly independent from frozen v1 (`console_contracts.rs`).
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::BTreeSet;

use schemars::{JsonSchema, Schema, schema_for};
use serde::{Deserialize, Serialize};

use crate::ci_migration::{
    CiCoverageEntry, CiMigrationPlan, OnboardingDryRunCheckReceiptV2, ReleaseCostAdvisory,
};
use crate::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, RunnerCapability, RunnerIsolationProfile,
};
use crate::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
    WorkItemIdentity,
};
use crate::protection::{ProtectionEvaluation, ProtectionIntent, ProtectionReport};
use crate::triage::sha256_hex;
use crate::trigger::{BrakePublicationPolicy, NormalizedTrigger, PublicationReceipt};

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
    #[serde(default)]
    pub git_hosts: Vec<GitHostDescriptor>,
    #[serde(default)]
    pub ticket_trackers: Vec<TicketTrackerDescriptor>,
    #[serde(default)]
    pub runner_platforms: Vec<RunnerPlatformSummary>,
}

/// Root bundle of all `:7334` `/api/v2/*` and `/local/v2/*` DTOs for deterministic
/// `schema_sha256` lockstep verification, strictly independent from v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleApiSchemaBundleV2 {
    pub meta_v2: ConsoleMetaV2Response,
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
    fn console_v2_descriptors_round_trip_serde() {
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
        let pub_status = BrakePublicationStatus {
            policy: BrakePublicationPolicy::BaseBranch,
            target: VerificationTarget::BaseBranch,
            repository: RepositoryRef::new(
                GitHostId::github(),
                "mikeacjones/shelfarr",
                Some("https://github.com/mikeacjones/shelfarr".into()),
            )
            .unwrap(),
            published_sha: "deadbeef".into(),
            context_name: "tsf/check".into(),
            state: BrakePublicationState::Published,
            receipt: Some(PublicationReceipt {
                external_id: "tsf/shelfarr/wi/run".into(),
                external_check_id: Some("1001".into()),
                published_sha: "deadbeef".into(),
                context_name: "tsf/check".into(),
                published_at_ms: 1_766_000_000_000,
            }),
            attempt_count: 1,
            last_error: None,
        };

        let meta = ConsoleMetaV2Response {
            build_id: "test-build".into(),
            contract_version: CONSOLE_CONTRACT_VERSION_V2,
            schema_sha256: compute_console_schema_v2_sha256(),
            git_hosts: vec![git_host],
            ticket_trackers: vec![tracker],
            runner_platforms: vec![platform],
        };

        let meta_json = serde_json::to_string(&meta).unwrap();
        let meta_back: ConsoleMetaV2Response = serde_json::from_str(&meta_json).unwrap();
        assert_eq!(meta_back, meta);

        let pub_json = serde_json::to_string(&pub_status).unwrap();
        let pub_back: BrakePublicationStatus = serde_json::from_str(&pub_json).unwrap();
        assert_eq!(pub_back, pub_status);
    }
}
