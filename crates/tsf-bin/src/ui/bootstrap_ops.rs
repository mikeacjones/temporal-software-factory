//! Phase 3 / P3G Clean-Host Bootstrap (B0–B5), 12 Typed Host Operations, Deterministic
//! 0-CLI Wizard (`origin = 'deterministic_wizard'`), and Existing-Host Adoption
//! (Spec §5.1–§5.6, ADR-0017).
//!
//! Security & Operational Invariants:
//! - Every `/local/v1/bootstrap/*` endpoint enforces [`CallerAuthority::LocalMacUds`]
//!   (`403 local_uds_required` on any remote caller) and executes zero bare-host LLM models.
//! - Never invokes `sudo`: privileged setup steps (`softnet` SUID, `tsf-signer` Keychain)
//!   return copyable manual Terminal instructions and verify post-conditions only.
//! - Zero hardcoded personal MACs, IPs, NAS hosts, webhook domains, GitHub owners, or repos.
//! - Zero-shreds temporary `.pem`, `.p12`, and `.p8` secret files instead of plain `rm -f`.
//! - Scrubs all persisted `bootstrap_steps` and approval records before writing to SQLite.
//! - `infrastructure_ready` is evaluated 100% independently of `agent_providers_ready` so
//!   0-CLI deterministic bootstrap flows cleanly B0 -> B1 -> (B2/B3 skipped) -> B4 -> B5.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tsf_adapters::app_store_connect::{
    ASC_JWT_DEFAULT_TTL_SECS, AppStoreConnectClient, DEFAULT_ASC_API_BASE_URL, StoredAscKey,
    asc_keychain_account, mint_asc_jwt,
};
use tsf_adapters::console_auth::ensure_console_tls_identity;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_rendered_unlocked};
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_SOFTNET_PATH, DEFAULT_SSD_FLOOR_GIB, HostCheckResult,
    SigningReceiptExpectation, build_candidate_ingress_host_config, check_agy_credentials,
    check_codex_credentials, check_free_ssd_floor, check_orbstack_runtime,
    check_release_staging_signing_with_expectation, check_softnet_suid, check_temporal_endpoint,
    compute_bootstrap_policy_revision, evaluate_host_readiness_summary,
    load_and_verify_signing_keychain_receipt_with_expectation, load_or_parameterized_host_config,
    render_ingress_host_config_diff, resolve_pinned_temporal_config_path_str_with_default,
    resolve_temporal_config_file_path, signing_keychain_receipt_path, validate_allowlisted_softnet_path,
    validate_isolated_signing_account_and_keychain,
    validate_isolated_signing_keychain_path_with_test_dir, validate_isolated_signing_user,
};
pub use tsf_adapters::host_checks::{
    ConfigureIngressNetworkPayload, HostConfigFlockGuard, preview_ingress_host_config_diff,
    shell_single_quote,
};
use tsf_adapters::keychain::{FactoryKeychain, random_hex};
use tsf_adapters::launchd::{
    DEFAULT_TEMPORAL_BIN, LaunchAgentConfig, all_factory_launch_agents, default_launch_agents_dir,
    install_launch_agents,
};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, BootstrapStepRow, CreateProposalAndApprovalParams, CreateSessionParams,
    scrub_json_value, scrub_secrets,
};
use tsf_adapters::session_runtime::{
    BootstrapCheckpointFile, BootstrapCheckpointOpRecord, BootstrapEgressNetworkEnsureError,
    DEFAULT_BOOTSTRAP_CONTAINER_USER, DEFAULT_BOOTSTRAP_EGRESS_NETWORK, PinnedShredTarget,
    TSF_EGRESS_POLICY_PROVIDER_ONLY, compute_pinned_shred_target,
    ensure_docker_bootstrap_egress_network_detailed, format_shred_target_line,
    is_valid_bootstrap_egress_network, parse_shred_target_lines, read_bootstrap_checkpoint_file,
    resolve_agy_credential_sources, validate_agy_credential_source_path,
    write_bootstrap_checkpoint_file_atomic_0600,
};
use tsf_adapters::signing::{SshCommitSigner, generate_ed25519_signing_key};
use tsf_policy::config::{GitHubAppConfig, HostConfig, ProjectTestFlightConfig, ProjectsConfig};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, APPROVAL_MANIFEST_TTL_MS, ApprovalDecisionRequest,
    ApprovalManifest, AttachmentMode, CallerAuthority, ConsoleOperation, ProposalKind,
    ProposalOrigin, RequiredAuthority, SessionExecutionMode, SessionProfile, SessionProposalDto,
};
use zeroize::Zeroizing;

use crate::auth::{DEFAULT_AGY_BIN, DEFAULT_CODEX_BIN, DEFAULT_SSH_SIGNING_ACCOUNT};
use crate::doctor_host::{
    HostDoctorOptions, collect_host_checks_unprivileged, probe_local_ingress_health_port,
};
use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::console_routes::{
    ApprovalExecutionContext, ApprovalExecutionEvidence, ApprovalExecutionOutcome,
    ApprovalReconciliationOutcome, json_no_store, map_session_ledger_err,
    read_projects_toml_raw_and_rev, render_projects_toml_canonical_diff, require_authority,
    resolve_approval_core, write_approval_evidence_standalone, write_approval_evidence_unlocked,
};
use crate::ui::ingress_control::default_ingress_control_socket_path;

pub type BoxBootstrapFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Canonical ordered Clean-Host Bootstrap stages (Spec §5.2).
const ORDERED_STAGES: &[(&str, &str, bool)] = &[
    ("B0", "discovery", false),
    ("B1", "minimum_substrate", false),
    ("B2", "identity", true),
    ("B3", "agent_assist", true),
    ("B4", "guided_provisioning", false),
    ("B5", "verified_handoff", false),
];

/// Required Stage B4 substeps that constitute Guided Provisioning completion.
const B4_REQUIRED_STEP_IDS: &[&str] = &[
    "B4:verify_softnet_and_temporal_pin",
    "B4:configure_ingress_network",
    "B4:init_keychain_and_signing",
    "B4:verify_github_ssh_signing_key",
    "B4:import_github_app",
];

// ---------------------------------------------------------------------------
// 12 Typed Host Operations Catalog (Spec §5.4)
// ---------------------------------------------------------------------------

/// The 12 typed host bootstrap and post-B5 release operations (Spec §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BootstrapHostOpKind {
    ProbePrerequisites,
    VerifyBootstrapSubstrate,
    VerifySoftnetAndTemporalPin,
    ConfigureIngressNetwork,
    InitKeychainAndSigning,
    VerifyGitHubSshSigningKey,
    ImportGitHubApp,
    ConfigureCliAuth,
    InstallAndStartServices,
    SetupSigningKeychain,
    ImportAscKey,
    ConfigureProjectTestFlight,
}

impl BootstrapHostOpKind {
    /// Parse either the canonical Spec §5.4 identifier (`host.*` / `release.*`) or the
    /// `tsf-mcp-session` `bootstrap.*` alias.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "host.probe_prerequisites" | "bootstrap.probe_prerequisites" => {
                Some(Self::ProbePrerequisites)
            }
            "host.verify_bootstrap_substrate" | "bootstrap.verify_bootstrap_substrate" => {
                Some(Self::VerifyBootstrapSubstrate)
            }
            "host.verify_softnet_and_temporal_pin" | "bootstrap.verify_softnet_and_temporal_pin" => {
                Some(Self::VerifySoftnetAndTemporalPin)
            }
            "host.configure_ingress_network" | "bootstrap.configure_ingress_network" => {
                Some(Self::ConfigureIngressNetwork)
            }
            "host.init_keychain_and_signing" | "bootstrap.init_keychain_and_signing" => {
                Some(Self::InitKeychainAndSigning)
            }
            "host.verify_github_ssh_signing_key" | "bootstrap.verify_github_ssh_signing_key" => {
                Some(Self::VerifyGitHubSshSigningKey)
            }
            "host.import_github_app" | "bootstrap.import_github_app" => Some(Self::ImportGitHubApp),
            "host.configure_cli_auth" | "bootstrap.configure_cli_auth" => {
                Some(Self::ConfigureCliAuth)
            }
            "host.install_and_start_services" | "bootstrap.install_and_start_services" => {
                Some(Self::InstallAndStartServices)
            }
            "release.setup_signing_keychain" | "bootstrap.setup_signing_keychain" => {
                Some(Self::SetupSigningKeychain)
            }
            "release.import_asc_key" | "bootstrap.import_asc_key" => Some(Self::ImportAscKey),
            "release.configure_project_testflight" | "bootstrap.configure_project_testflight" => {
                Some(Self::ConfigureProjectTestFlight)
            }
            _ => None,
        }
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::ProbePrerequisites => "host.probe_prerequisites",
            Self::VerifyBootstrapSubstrate => "host.verify_bootstrap_substrate",
            Self::VerifySoftnetAndTemporalPin => "host.verify_softnet_and_temporal_pin",
            Self::ConfigureIngressNetwork => "host.configure_ingress_network",
            Self::InitKeychainAndSigning => "host.init_keychain_and_signing",
            Self::VerifyGitHubSshSigningKey => "host.verify_github_ssh_signing_key",
            Self::ImportGitHubApp => "host.import_github_app",
            Self::ConfigureCliAuth => "host.configure_cli_auth",
            Self::InstallAndStartServices => "host.install_and_start_services",
            Self::SetupSigningKeychain => "release.setup_signing_keychain",
            Self::ImportAscKey => "release.import_asc_key",
            Self::ConfigureProjectTestFlight => "release.configure_project_testflight",
        }
    }

    /// Stage stored in SQLite `bootstrap_steps.stage` (`CHECK IN ('B0'..'B5')`).
    pub const fn db_stage(self) -> &'static str {
        match self {
            Self::ProbePrerequisites => "B0",
            Self::VerifyBootstrapSubstrate => "B1",
            Self::ConfigureCliAuth => "B2",
            Self::VerifySoftnetAndTemporalPin
            | Self::ConfigureIngressNetwork
            | Self::InitKeychainAndSigning
            | Self::VerifyGitHubSshSigningKey
            | Self::ImportGitHubApp => "B4",
            Self::InstallAndStartServices
            | Self::SetupSigningKeychain
            | Self::ImportAscKey
            | Self::ConfigureProjectTestFlight => "B5",
        }
    }

    pub const fn default_step_id(self) -> &'static str {
        match self {
            Self::ProbePrerequisites => "B0",
            Self::VerifyBootstrapSubstrate => "B1",
            Self::VerifySoftnetAndTemporalPin => "B4:verify_softnet_and_temporal_pin",
            Self::ConfigureIngressNetwork => "B4:configure_ingress_network",
            Self::InitKeychainAndSigning => "B4:init_keychain_and_signing",
            Self::VerifyGitHubSshSigningKey => "B4:verify_github_ssh_signing_key",
            Self::ImportGitHubApp => "B4:import_github_app",
            Self::ConfigureCliAuth => "B2",
            Self::InstallAndStartServices => "B5",
            Self::SetupSigningKeychain => "post_b5:release.setup_signing_keychain",
            Self::ImportAscKey => "post_b5:release.import_asc_key",
            Self::ConfigureProjectTestFlight => "post_b5:release.configure_project_testflight",
        }
    }

    pub const fn default_summary(self) -> &'static str {
        match self {
            Self::ProbePrerequisites => "Probe clean-host prerequisites (Stage B0)",
            Self::VerifyBootstrapSubstrate => {
                "Verify OrbStack health and pinned bootstrap image SHA-256 digest (Stage B1)"
            }
            Self::VerifySoftnetAndTemporalPin => {
                "Verify softnet SUID permissions and brew pin temporal (Stage B4)"
            }
            Self::ConfigureIngressNetwork => {
                "Configure parameterized ingress bind, allowed CIDRs, and webhook proxies in host.toml (Stage B4)"
            }
            Self::InitKeychainAndSigning => {
                "Initialize factory Keychain, local codesign, SSH signing key, and :7334 TLS leaf cert (Stage B4)"
            }
            Self::VerifyGitHubSshSigningKey => {
                "Verify GitHub SSH commit signing key registration via gh api (Stage B4)"
            }
            Self::ImportGitHubApp => {
                "Import parameterized GitHub App PEM and webhook secret into Keychain (Stage B4)"
            }
            Self::ConfigureCliAuth => {
                "Configure or skip CLI provider authentication under NeonAstraHighV2 (Stage B2/B4)"
            }
            Self::InstallAndStartServices => {
                "Install LaunchAgents, start Temporal/ingress/worker, reconcile Temporal, and verify infrastructure readiness (Stage B5)"
            }
            Self::SetupSigningKeychain => {
                "Verify isolated release signing Keychain and zero-shred temporary .p12 (Post-B5)"
            }
            Self::ImportAscKey => {
                "Validate and import App Store Connect ES256 .p8 key into Keychain (Post-B5)"
            }
            Self::ConfigureProjectTestFlight => {
                "Configure [projects.testflight] with reverse-DNS CFBundleIdentifier profile keys (Post-B5)"
            }
        }
    }
}

// ---------------------------------------------------------------------------
// API Request & Response DTOs
// ---------------------------------------------------------------------------

/// Passive 0-token CLI detection record surfaced by `/local/v1/bootstrap/status` & `/probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedCliDto {
    pub harness: String,
    pub binary_present: bool,
    pub version: Option<String>,
    pub auth_present: bool,
    pub active_in_routing: bool,
    pub routing_role: String,
    pub informational_only: bool,
}

/// Aggregated stage progress returned by `GET /local/v1/bootstrap/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStageStatusDto {
    pub stage: String,
    pub name: String,
    pub optional: bool,
    /// One of `"pending" | "in_progress" | "completed" | "skipped" | "failed"`.
    pub status: String,
    pub updated_at_ms: Option<i64>,
    pub verify_json: Option<Value>,
    pub error_message: Option<String>,
}

/// Detailed persisted row from `bootstrap_steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStepStatusDto {
    pub step_id: String,
    pub stage: String,
    pub op_kind: String,
    pub status: String,
    pub mode: String,
    pub session_id: Option<String>,
    pub last_approval_id: Option<String>,
    pub plan_json: Option<Value>,
    pub verify_json: Option<Value>,
    pub error_message: Option<String>,
    pub updated_at_ms: i64,
}

/// Response returned by `GET /local/v1/bootstrap/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Request body for `POST /local/v1/bootstrap/probe` and `host.probe_prerequisites`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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

/// Snapshot returned by [`BootstrapHostOpBackend::probe_status`].
#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// Response returned by `POST /local/v1/bootstrap/probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapProbeResponse {
    pub step_id: String,
    pub stage: String,
    pub status: String,
    pub snapshot: BootstrapProbeSnapshot,
    pub checked_at_ms: i64,
}

/// Request body for `POST /local/v1/bootstrap/steps/skip`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapStepSkipRequest {
    pub step_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response returned by `POST /local/v1/bootstrap/steps/skip`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapStepSkipResponse {
    pub step: BootstrapStepStatusDto,
    pub skipped: bool,
}

/// Request body for `POST /local/v1/bootstrap/proposals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBootstrapProposalRequest {
    pub operation: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub canonical_payload: Value,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Response returned by `POST /local/v1/bootstrap/proposals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

// ---------------------------------------------------------------------------
// Typed Payloads for the 12 Host Operations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyBootstrapSubstratePayload {
    pub image_ref: String,
    #[serde(default)]
    pub expected_digest_sha256: Option<String>,
    #[serde(default = "default_true")]
    pub pull_if_missing: bool,
    #[serde(default)]
    pub egress_network: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifySoftnetAndTemporalPinPayload {
    #[serde(default)]
    pub softnet_path: Option<String>,
    #[serde(default = "default_true")]
    pub pin_temporal: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitKeychainAndSigningPayload {
    #[serde(default)]
    pub committer_name: Option<String>,
    #[serde(default)]
    pub committer_email: Option<String>,
    #[serde(default)]
    pub ops_repo: Option<String>,
    #[serde(default)]
    pub san_ips: Vec<String>,
    #[serde(default)]
    pub skip_codesign: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyGitHubSshSigningKeyPayload {
    #[serde(default)]
    pub public_key_path: Option<String>,
    #[serde(default)]
    pub expected_public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportGitHubAppPayload {
    pub owner: String,
    pub app_slug: String,
    pub app_id: u64,
    pub installation_id: u64,
    pub pem_path: String,
    #[serde(default = "default_true")]
    pub delete_pem: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigureCliAuthPayload {
    #[serde(default)]
    pub skip: bool,
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub codex_device_auth: bool,
    #[serde(default)]
    pub agy_token_src: Option<String>,
    #[serde(default)]
    pub agy_scope_src: Option<String>,
    #[serde(default)]
    pub skip_probe: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallAndStartServicesPayload {
    #[serde(default)]
    pub temporal_address: Option<String>,
    #[serde(default)]
    pub temporal_namespace: Option<String>,
    #[serde(default)]
    pub temporal_profile: Option<String>,
    #[serde(default)]
    pub launch_agents_dir: Option<String>,
    #[serde(default)]
    pub logs_dir: Option<String>,
    #[serde(default)]
    pub temporal_config_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupSigningKeychainPayload {
    pub project_id: String,
    #[serde(default = "default_signing_user_str")]
    pub signing_user: String,
    pub signing_keychain_path: String,
    #[serde(default = "default_signing_identity_str")]
    pub signing_identity: String,
    pub team_id: String,
    #[serde(default)]
    pub temp_p12_path: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportAscKeyPayload {
    pub project_id: String,
    pub key_id: String,
    pub issuer_id: String,
    pub p8_path: String,
    pub asc_app_id: String,
    #[serde(default = "default_true")]
    pub shred_source: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigureProjectTestFlightPayload {
    pub project_id: String,
    pub testflight: ProjectTestFlightConfig,
    #[serde(default)]
    pub expected_registry_revision: Option<String>,
}

const fn default_true() -> bool {
    true
}

fn default_signing_user_str() -> String {
    "tsf-signer".to_string()
}

fn default_signing_identity_str() -> String {
    "Apple Distribution".to_string()
}

// ---------------------------------------------------------------------------
// Injectable Host Operations Backend Trait (Production + Hermetic Tests)
// ---------------------------------------------------------------------------

/// Structured outcome returned by [`BootstrapHostOpBackend`] operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostOpVerifyResult {
    /// True iff post-conditions are verified (`bootstrap_steps.status = 'verified'`).
    pub verified: bool,
    /// True when human Terminal/browser action is still needed (`bootstrap_steps.status = 'waiting_human'`).
    pub waiting_human: bool,
    pub summary: String,
    #[serde(default)]
    pub manual_instructions: Option<String>,
    pub details: Value,
}

/// Result of importing GitHub App PEM + webhook secret into Keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubAppKeychainImportResult {
    pub private_key_account: String,
    pub webhook_secret_account: String,
    pub webhook_secret_generated: bool,
}

/// Typed error distinguishing failures BEFORE any host mutation begins (safe to terminate as
/// `Failed`) from failures AFTER a host mutation has started/succeeded (MUST transition to
/// `ApprovalExecutionOutcome::Uncertain`, NEVER terminal `Failed`) (#9, #10, #14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeychainImportError {
    PreMutation(String),
    PostMutationUncertain(String),
}

impl std::fmt::Display for KeychainImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreMutation(msg) | Self::PostMutationUncertain(msg) => f.write_str(msg),
        }
    }
}

/// Typed error for Stage B1 `host.verify_bootstrap_substrate` distinguishing pre-mutation
/// validation/probe errors from failures occurring AFTER a Docker egress network was created (#14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapSubstrateError {
    PreMutation(String),
    PostMutationUncertain(String),
}

impl std::fmt::Display for BootstrapSubstrateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreMutation(msg) | Self::PostMutationUncertain(msg) => f.write_str(msg),
        }
    }
}

/// Strict receipt freshness and payload/certificate binding parameters passed when verifying
/// `release.setup_signing_keychain` (#8).
#[derive(Debug, Clone)]
pub struct SigningKeychainVerifyBinding<'a> {
    pub operation_id: &'a str,
    pub allowed_operation_ids: &'a [String],
    pub payload_sha256: &'a str,
    pub p12_sha256: Option<&'a str>,
    pub min_verified_at_ms: i64,
    pub now_ms: i64,
}

/// Result of importing an App Store Connect ES256 `.p8` key into Keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AscKeyImportResult {
    pub keychain_account: String,
    pub asc_probe_ok: bool,
}

/// Injectable backend trait abstracting OS/Keychain/OrbStack/`launchctl`/`gh` side effects so
/// production Mac Studio runs against live host tools while hermetic integration tests execute
/// deterministically in a temporary directory without touching live host state.
pub trait BootstrapHostOpBackend: Send + Sync {
    /// Test-only hook allowing isolated integration tests that cannot create real macOS users
    /// under `/Users/<signing_user>/Library/Keychains/` to place a readable mock Keychain file
    /// directly inside `state_dir`. Production (`LiveHostOpBackend`) ALWAYS returns `false`.
    fn allow_test_keychain_path_in_state_dir(&self) -> bool {
        false
    }

    /// Resolve the default `temporal.toml` file path when a B5 `host.install_and_start_services`
    /// proposal omits `temporal_config_path`. Production (`LiveHostOpBackend`) uses
    /// [`resolve_temporal_config_file_path`]; tests can override per-instance without mutating
    /// process-global `TEMPORAL_CONFIG_FILE` (P2 #5).
    fn resolve_default_temporal_config_path(&self) -> Option<PathBuf> {
        resolve_temporal_config_file_path(None)
    }

    fn probe_status<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        opts: &'a BootstrapProbeRequest,
    ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>>;

    fn verify_bootstrap_substrate<'a>(
        &'a self,
        req: &'a VerifyBootstrapSubstratePayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, BootstrapSubstrateError>>;

    fn verify_softnet_and_temporal_pin<'a>(
        &'a self,
        req: &'a VerifySoftnetAndTemporalPinPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

    fn init_keychain_and_signing<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a InitKeychainAndSigningPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

    fn verify_github_ssh_signing_key<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a VerifyGitHubSshSigningKeyPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

    fn import_github_app_secrets<'a>(
        &'a self,
        state_dir: &'a Path,
        owner: &'a str,
        pem_bytes: &'a [u8],
        webhook_secret: &'a [u8],
    ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, KeychainImportError>>;

    fn configure_cli_auth<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a ConfigureCliAuthPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

    fn install_and_start_services<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a InstallAndStartServicesPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

    fn verify_release_signing_keychain<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

    /// Variant of [`Self::verify_release_signing_keychain`] carrying strict approval binding
    /// (`operation_id`, allowed `waiting_human` operation IDs, `payload_sha256`, `p12_sha256`,
    /// and bounded freshness window) so isolated signer verification receipts can NEVER replay
    /// across operations or authorize shredding a different `.p12` (#8, #11).
    fn verify_release_signing_keychain_with_binding<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
        binding: SigningKeychainVerifyBinding<'a>,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        let _ = binding;
        self.verify_release_signing_keychain(state_dir, req)
    }

    #[allow(clippy::too_many_arguments)]
    fn import_asc_key_secret<'a>(
        &'a self,
        state_dir: &'a Path,
        project_id: &'a str,
        keychain_account: &'a str,
        payload_bytes: &'a [u8],
        asc_app_id: &'a str,
        stored_key: &'a StoredAscKey,
    ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, KeychainImportError>>;
}

/// Live Mac Studio implementation of [`BootstrapHostOpBackend`].
#[derive(Debug, Default)]
pub struct LiveHostOpBackend;

impl LiveHostOpBackend {
    fn verify_release_signing_keychain_inner<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
        binding: Option<SigningKeychainVerifyBinding<'a>>,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let security_bin = std::env::var_os("TSF_SECURITY_BIN")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(tsf_adapters::host_checks::DEFAULT_SECURITY_BIN));
            verify_release_signing_keychain_with_security_bin(state_dir, req, binding, &security_bin)
        })
    }
}

/// Core unprivileged release signing Keychain verifier with injectable `security_bin` for
/// deterministic testing without mutating process-global env vars (#9).
pub fn verify_release_signing_keychain_with_security_bin(
    state_dir: &Path,
    req: &SetupSigningKeychainPayload,
    binding: Option<SigningKeychainVerifyBinding<'_>>,
    security_bin: &Path,
) -> Result<HostOpVerifyResult, String> {
    verify_release_signing_keychain_with_security_bin_and_policy(
        state_dir,
        req,
        binding,
        security_bin,
        false,
    )
}

/// Test-only variant of [`verify_release_signing_keychain_with_security_bin`] allowing an isolated
/// test Keychain file placed directly in `state_dir` when `allow_test_keychain_in_state_dir = true`.
pub fn verify_release_signing_keychain_with_security_bin_and_policy(
    state_dir: &Path,
    req: &SetupSigningKeychainPayload,
    binding: Option<SigningKeychainVerifyBinding<'_>>,
    security_bin: &Path,
    allow_test_keychain_in_state_dir: bool,
) -> Result<HostOpVerifyResult, String> {
            let tf = ProjectTestFlightConfig {
                enabled: true,
                signing_user: req.signing_user.clone(),
                team_id: req.team_id.clone(),
                signing_identity: req.signing_identity.clone(),
                signing_keychain_path: Some(req.signing_keychain_path.clone()),
                profiles: if req.profiles.is_empty() {
                    BTreeMap::from([("com.placeholder.check".to_string(), "placeholder".to_string())])
                } else {
                    req.profiles.clone()
                },
                ..default_testflight_config()
            };
            let expectation = match binding.as_ref() {
                Some(b) => SigningReceiptExpectation {
                    allowed_operation_ids: Some(b.allowed_operation_ids),
                    expected_payload_sha256: Some(b.payload_sha256),
                    expected_p12_sha256: b.p12_sha256,
                    require_p12_sha256: req.temp_p12_path.is_some(),
                    min_verified_at_ms: Some(b.min_verified_at_ms),
                    now_ms: Some(b.now_ms),
                    max_age_ms: None,
                },
                None => SigningReceiptExpectation {
                    require_p12_sha256: req.temp_p12_path.is_some(),
                    ..Default::default()
                },
            };
            // Spec §5.3–§5.4 & #8/#9/#11: helper MUST NEVER invoke `sudo` during signing Keychain
            // verification; when `temp_p12_path` is present, ALWAYS require a fresh operator
            // verification receipt matching the exact pinned `p12_sha256`, `payload_sha256`, and
            // non-empty `identity_fingerprint` BEFORE allowing verification or shredding — even if
            // the Keychain is readable by the current user!
            let check = check_release_staging_signing_with_expectation(
                &req.project_id,
                &tf,
                security_bin,
                false,
                Some(state_dir),
                &expectation,
            );
            let receipt_path =
                signing_keychain_receipt_path(state_dir, &req.project_id, &req.signing_keychain_path);
            let op_id = binding.as_ref().map(|b| b.operation_id);
            let payload_sha256 = binding.as_ref().map(|b| b.payload_sha256);
            let p12_sha256 = binding.as_ref().and_then(|b| b.p12_sha256);
            let approval_created_at_ms = binding.as_ref().map(|b| b.min_verified_at_ms);

            // Belt-and-suspenders enforcement (#9): whenever `temp_p12_path` is present, explicitly
            // confirm a valid fresh `SigningKeychainVerificationReceipt` exists matching the pinned
            // `p12_sha256`, `payload_sha256`, and non-empty `identity_fingerprint` before returning
            // `verified = true` (which authorizes shredding `temp_p12_path`).
            let p12_receipt_check: Result<Option<String>, String> = if req.temp_p12_path.is_some() {
                match load_and_verify_signing_keychain_receipt_with_expectation(
                    state_dir,
                    &req.project_id,
                    &tf,
                    &expectation,
                ) {
                    Ok(Some(receipt))
                        if receipt.identity_fingerprint.trim().len() == 40
                            && receipt
                                .identity_fingerprint
                                .trim()
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit()) =>
                    {
                        Ok(Some(receipt.identity_fingerprint))
                    }
                    Ok(Some(_)) => Err(
                        "replacement .p12 verification receipt is missing a valid 40-hex SHA-1 identity_fingerprint"
                            .to_string(),
                    ),
                    Ok(None) => Err(
                        "replacement .p12 requires a fresh operator verification receipt proving the new certificate was imported before shredding".to_string(),
                    ),
                    Err(e) => Err(format!(
                        "replacement .p12 verification receipt invalid: {e}"
                    )),
                }
            } else {
                Ok(None)
            };

            let failed_detail = if check.status != CheckStatus::Pass {
                Some(check.detail.clone())
            } else if let Err(ref receipt_err) = p12_receipt_check {
                Some(receipt_err.clone())
            } else {
                None
            };

            if let Some(detail) = failed_detail {
                let allowed_test_dir = allow_test_keychain_in_state_dir.then_some(state_dir);
                let manual = format_signer_sudo_instructions_with_test_dir(
                    req,
                    Some(state_dir),
                    op_id,
                    payload_sha256,
                    p12_sha256,
                    allowed_test_dir,
                )?;
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: format!(
                        "isolated release signing Keychain not ready: {detail}"
                    ),
                    manual_instructions: Some(manual),
                    details: json!({
                        "project_id": req.project_id,
                        "signing_user": req.signing_user,
                        "signing_keychain_path": req.signing_keychain_path,
                        "receipt_path": receipt_path.display().to_string(),
                        "operation_id": op_id,
                        "payload_sha256": payload_sha256,
                        "p12_sha256": p12_sha256,
                        "approval_created_at_ms": approval_created_at_ms,
                        "verified": false,
                        "detail": detail,
                    }),
                });
            }
            let verified_fp = p12_receipt_check.ok().flatten();
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: check.detail.clone(),
                manual_instructions: None,
                details: json!({
                    "project_id": req.project_id,
                    "signing_user": req.signing_user,
                    "signing_keychain_path": req.signing_keychain_path,
                    "receipt_path": receipt_path.display().to_string(),
                    "operation_id": op_id,
                    "payload_sha256": payload_sha256,
                    "p12_sha256": p12_sha256,
                    "identity_fingerprint": verified_fp,
                    "approval_created_at_ms": approval_created_at_ms,
                    "verified": true,
                    "detail": check.detail,
                }),
            })
}

/// Pure helper evaluating whether Temporal gRPC endpoint doctor checks are passing (#6/#15).
/// Delegates to the single shared [`evaluate_host_readiness_summary`] predicate.
pub fn evaluate_temporal_check_ok(checks: &[HostCheckResult]) -> bool {
    evaluate_host_readiness_summary(checks).temporal_ok
}

/// Pure helper evaluating `infrastructure_ready` 100% independently of `agent_providers_ready` (#6/#15).
///
/// Requires `keychain_read == CheckStatus::Pass` via the single shared
/// [`evaluate_host_readiness_summary`] predicate (NEVER satisfied by mere file existence!).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_infrastructure_ready(
    host_toml_present: bool,
    _keychain_file_present: bool,
    doctor_checks: &[HostCheckResult],
    ingress_health_ok: bool,
    orbstack_ready: bool,
    softnet_ready: bool,
    ssd_ok: bool,
) -> bool {
    let summary = evaluate_host_readiness_summary(doctor_checks);
    let ingress_check_passed = doctor_checks
        .iter()
        .filter(|c| c.name == "ingress_health")
        .all(|c| c.status == CheckStatus::Pass);
    host_toml_present
        && summary.keychain_ok
        && summary.temporal_ok
        && summary.infrastructure_ready
        && ingress_check_passed
        && ingress_health_ok
        && orbstack_ready
        && softnet_ready
        && ssd_ok
}

/// Shared live App Store Connect probe + Keychain import helper (#9).
///
/// Mirrors `host.import_github_app`'s `KeychainImportError::{PreMutation, PostMutationUncertain}`:
/// - Pre-mutation validation & live Apple `GET /v1/apps/{id}` probe failures return `PreMutation`.
/// - Once Keychain write (`set_generic_password` / partition-list update) begins, ANY error
///   returns `PostMutationUncertain` so the approval transitions to `Uncertain` (NEVER terminal `Failed`).
///
/// In production [`LiveHostOpBackend`], `test_asc_api_base_url` is ALWAYS `None`, locking
/// bearer JWT transmission strictly to [`DEFAULT_ASC_API_BASE_URL`] (`https://api.appstoreconnect.apple.com`).
/// Only Rust-level test harnesses may inject a local mock base URL — NEVER HTTP/JSON proposal payloads (#9).
pub async fn execute_live_import_asc_key_secret(
    state_dir: &Path,
    keychain_account: &str,
    payload_bytes: &[u8],
    asc_app_id: &str,
    stored_key: &StoredAscKey,
    test_asc_api_base_url: Option<&str>,
    skip_keychain_write_for_test: bool,
) -> Result<AscKeyImportResult, KeychainImportError> {
    let app_id = asc_app_id.trim();
    if app_id.is_empty() || !app_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(KeychainImportError::PreMutation(format!(
            "asc_app_id '{asc_app_id}' must be a non-empty numeric App Store Connect app ID"
        )));
    }

    let mut client = AppStoreConnectClient::from_stored_key(stored_key.clone())
        .map_err(|e| KeychainImportError::PreMutation(format!("construct AppStoreConnectClient: {e}")))?;
    let effective_base = test_asc_api_base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ASC_API_BASE_URL);
    client = client.with_api_base_url(effective_base);

    let now_secs = tsf_adapters::time::current_unix_secs();
    client
        .verify_app_access(app_id, now_secs)
        .await
        .map_err(|e| {
            KeychainImportError::PreMutation(format!(
                "live App Store Connect verification for asc_app_id '{app_id}' failed: {e}"
            ))
        })?;

    if !skip_keychain_write_for_test {
        let bin_path = std::env::current_exe().map_err(|e| {
            KeychainImportError::PreMutation(format!("resolve current tsf binary path: {e}"))
        })?;
        let kc = FactoryKeychain::in_dir(state_dir);
        kc.init().map_err(|e| {
            KeychainImportError::PreMutation(format!("keychain init failed: {e}"))
        })?;
        // Spec #9: Once Keychain item write / partition-list update starts, ANY failure MUST
        // return `PostMutationUncertain` -> `ApprovalExecutionOutcome::Uncertain` (NEVER `Failed`!).
        kc.set_generic_password(keychain_account, payload_bytes, &[bin_path.as_path()])
            .map_err(|e| {
                KeychainImportError::PostMutationUncertain(format!(
                    "store ASC key / partition list in Keychain: {e}"
                ))
            })?;
    }

    Ok(AscKeyImportResult {
        keychain_account: keychain_account.to_string(),
        asc_probe_ok: true,
    })
}

impl BootstrapHostOpBackend for LiveHostOpBackend {
    fn probe_status<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        opts: &'a BootstrapProbeRequest,
    ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>> {
        Box::pin(async move {
            let host_cfg = state_dir
                .and_then(|sd| fs::read_to_string(sd.join("host.toml")).ok())
                .and_then(|raw| HostConfig::from_toml_str(&raw).ok());
            // Round-6 P2 #8: Honor `host.toml` `capacity.free_ssd_floor_gib` whenever present
            // (falling back to 80 GiB only if `host.toml` is absent) so B5 and `doctor_host`
            // enforce the exact same SSD floor.
            let ssd_floor_gib = opts.ssd_floor_gib.unwrap_or_else(|| {
                host_cfg
                    .as_ref()
                    .map(|cfg| u64::from(cfg.capacity.free_ssd_floor_gib))
                    .unwrap_or(DEFAULT_SSD_FLOOR_GIB)
            });
            let configured_webhook_url = host_cfg
                .as_ref()
                .and_then(|cfg| cfg.ingress.webhook_url.clone())
                .unwrap_or_default();
            let doctor_opts = HostDoctorOptions {
                state_dir: state_dir.map(Path::to_path_buf),
                softnet_path: None,
                gh_bin: None,
                tart_bin: None,
                tart_base_image: opts.tart_base_image.clone(),
                ssd_floor_gib: Some(ssd_floor_gib),
                temporal_address: opts.temporal_address.clone(),
                temporal_config_path: opts.temporal_config_path.as_deref().map(PathBuf::from),
                verify_live: false,
                github_api_base_url: None,
                swag_webhook_url: configured_webhook_url,
                json: true,
            };

            // Spec §5.3–§5.4: helper/bootstrap discovery MUST NEVER execute `sudo`.
            let mut doctor_checks = collect_host_checks_unprivileged(&doctor_opts)
                .await
                .unwrap_or_else(|err| {
                    vec![HostCheckResult {
                        name: "doctor_collect".into(),
                        status: CheckStatus::Fail,
                        detail: err.to_string(),
                    }]
                });

            let host_toml_present = state_dir.is_some_and(|sd| sd.join("host.toml").is_file());
            let orbstack_ready = if let Some(orb) =
                doctor_checks.iter().find(|c| c.name == "orbstack")
            {
                orb.status == CheckStatus::Pass
            } else {
                let orb = check_orbstack_runtime();
                let ok = orb.status == CheckStatus::Pass;
                doctor_checks.push(orb);
                ok
            };
            let softnet_ready = check_softnet_suid(Path::new(DEFAULT_SOFTNET_PATH)).status
                == CheckStatus::Pass;
            let tart_ready = probe_binary_version("tart", &["--version"]).is_some();
            let gh_ready = probe_binary_version("gh", &["--version"]).is_some();
            let brew_ready = probe_binary_version("brew", &["--version"]).is_some();
            let temporal_cli_ready = probe_binary_version("temporal", &["--version"]).is_some();
            let tsf_cli_ready = std::env::current_exe().is_ok();
            let en0_ip = detect_en0_ipv4();

            let ssd_probe_path = state_dir
                .filter(|p| p.exists())
                .unwrap_or_else(|| Path::new("/"));
            let ssd_check = check_free_ssd_floor(ssd_probe_path, ssd_floor_gib);
            let ssd_ok = ssd_check.status == CheckStatus::Pass;
            let ssd_free_gib = tsf_adapters::host_checks::free_bytes_at(ssd_probe_path)
                .ok()
                .map(|b| (b as f64) / (1024.0 * 1024.0 * 1024.0));

            let ingress_health_ok = match doctor_checks
                .iter()
                .position(|c| c.name == "ingress_health")
            {
                Some(idx) if doctor_checks[idx].status == CheckStatus::Pass => true,
                Some(idx) if host_toml_present => {
                    // When `host.toml` exists, preserve `doctor_host`'s exact verdict (`Fail` or `Skip` -> false).
                    doctor_checks[idx].status == CheckStatus::Pass
                }
                Some(idx) => {
                    // Unbootstrapped host without `host.toml`: `doctor_host` emitted `Fail`
                    // ("host.toml not configured; local ingress health unready"). Still probe
                    // `:7334` so existing-host adoption can detect an already-running ingress
                    // listener while `host_toml == Fail` keeps `infrastructure_ready == false`
                    // across both `doctor_host` and `bootstrap_ops` (Round-5 #13).
                    let reachable = probe_local_ingress_health_port(7334).await;
                    if reachable {
                        doctor_checks[idx] = HostCheckResult {
                            name: "ingress_health".into(),
                            status: CheckStatus::Pass,
                            detail: "https://127.0.0.1:7334/ui/health reachable".into(),
                        };
                    }
                    reachable
                }
                None => {
                    let reachable = probe_local_ingress_health_port(7334).await;
                    doctor_checks.push(HostCheckResult {
                        name: "ingress_health".into(),
                        status: if reachable {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        detail: if reachable {
                            "https://127.0.0.1:7334/ui/health reachable".into()
                        } else {
                            "https://127.0.0.1:7334/ui/health unreachable".into()
                        },
                    });
                    reachable
                }
            };
            let ingress_sock_exists = state_dir
                .is_some_and(|sd| default_ingress_control_socket_path(sd).exists());
            let existing_host_detected =
                ingress_health_ok || (host_toml_present && ingress_sock_exists);

            let tart_base_image_ready = doctor_checks
                .iter()
                .any(|c| c.name == "tart_base_image" && c.status == CheckStatus::Pass);

            if !doctor_checks.iter().any(|c| c.name == "host_toml") {
                doctor_checks.push(HostCheckResult {
                    name: "host_toml".into(),
                    status: if host_toml_present {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    detail: if host_toml_present {
                        "host.toml present".into()
                    } else {
                        "host.toml missing".into()
                    },
                });
            }

            // Passive 0-token CLI detection aligned to NeonAstraHighV2.
            let detected_clis = detect_clis_passive(state_dir);

            // Spec #15: Use the single shared readiness summary predicate across both
            // `bootstrap_ops` and `doctor_host` (requires `keychain_read == Pass`, never
            // mere file existence, and keeps `infrastructure_ready` independent of providers).
            let readiness = evaluate_host_readiness_summary(&doctor_checks);
            let agent_providers_ready = readiness.agent_providers_ready;
            let infrastructure_ready = evaluate_infrastructure_ready(
                host_toml_present,
                readiness.keychain_ok,
                &doctor_checks,
                ingress_health_ok,
                orbstack_ready,
                softnet_ready,
                ssd_ok,
            );

            let pinned_bootstrap_image = opts.bootstrap_image.clone().or_else(|| {
                state_dir.and_then(tsf_adapters::session_runtime::read_verified_b1_bootstrap_image)
            });

            Ok(BootstrapProbeSnapshot {
                infrastructure_ready,
                agent_providers_ready,
                existing_host_detected,
                detected_clis,
                doctor_checks,
                orbstack_ready,
                tart_ready,
                softnet_ready,
                gh_ready,
                brew_ready,
                temporal_cli_ready,
                tsf_cli_ready,
                en0_ip,
                ssd_free_gib,
                ssd_floor_gib,
                ssd_ok,
                pinned_bootstrap_image,
                tart_base_image_ready,
            })
        })
    }

    fn verify_bootstrap_substrate<'a>(
        &'a self,
        req: &'a VerifyBootstrapSubstratePayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, BootstrapSubstrateError>> {
        Box::pin(async move {
            let pinned_digest = parse_pinned_image_digest(&req.image_ref)
                .map_err(BootstrapSubstrateError::PreMutation)?;
            if !probe_orbstack_running() {
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: "OrbStack / Docker runtime is not running".into(),
                    manual_instructions: Some(
                        "Install/start OrbStack (`brew install --cask orbstack && open -a OrbStack`) and retry."
                            .into(),
                    ),
                    details: json!({
                        "orbstack_running": false,
                        "image_ref": req.image_ref,
                    }),
                });
            }

            if req.pull_if_missing {
                let pull = Command::new("docker")
                    .args(["pull", &req.image_ref])
                    .output()
                    .map_err(|e| {
                        BootstrapSubstrateError::PreMutation(format!(
                            "failed to run docker pull: {e}"
                        ))
                    })?;
                if !pull.status.success() {
                    return Err(BootstrapSubstrateError::PreMutation(format!(
                        "docker pull '{}' failed: {}",
                        req.image_ref,
                        String::from_utf8_lossy(&pull.stderr).trim()
                    )));
                }
            }

            let inspect = Command::new("docker")
                .args([
                    "image",
                    "inspect",
                    "--format",
                    "{{json .RepoDigests}}",
                    &req.image_ref,
                ])
                .output()
                .map_err(|e| {
                    BootstrapSubstrateError::PreMutation(format!(
                        "failed to inspect bootstrap image: {e}"
                    ))
                })?;
            if !inspect.status.success() {
                return Err(BootstrapSubstrateError::PreMutation(format!(
                    "bootstrap image '{}' not present locally: {}",
                    req.image_ref,
                    String::from_utf8_lossy(&inspect.stderr).trim()
                )));
            }
            let stdout = String::from_utf8_lossy(&inspect.stdout);
            let digests: Vec<String> = serde_json::from_str(stdout.trim()).unwrap_or_default();
            let digest_suffix = format!("@sha256:{pinned_digest}");
            let matched = digests.iter().any(|d| d.ends_with(&digest_suffix));
            if !matched {
                return Err(BootstrapSubstrateError::PreMutation(format!(
                    "bootstrap image '{}' digest mismatch: expected sha256:{pinned_digest}, found {:?}",
                    req.image_ref, digests
                )));
            }

            // Spec #7 & #14: Verify or provision the kernel-enforced `--internal` TSF-managed
            // `provider_only` (`chatgpt.com:443`) bootstrap egress network. If network creation
            // succeeded and post-creation verification fails, return `PostMutationUncertain`!
            let egress_network = req
                .egress_network
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_BOOTSTRAP_EGRESS_NETWORK);
            let egress_network_created =
                ensure_docker_bootstrap_egress_network_detailed(Path::new("docker"), egress_network)
                    .map_err(|err| match err {
                        BootstrapEgressNetworkEnsureError::PreCreation(msg) => {
                            BootstrapSubstrateError::PreMutation(msg)
                        }
                        BootstrapEgressNetworkEnsureError::PostCreationVerification {
                            network,
                            reason,
                        } => BootstrapSubstrateError::PostMutationUncertain(format!(
                            "restricted bootstrap egress network '{network}' creation/verification is uncertain: {reason}"
                        )),
                    })?;

            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "OrbStack healthy, bootstrap image '{}' digest sha256:{pinned_digest} verified, and restricted egress network '{egress_network}' ({TSF_EGRESS_POLICY_PROVIDER_ONLY}) verified",
                    req.image_ref
                ),
                manual_instructions: None,
                details: json!({
                    "orbstack_running": true,
                    "image_ref": req.image_ref,
                    "verified_digest_sha256": format!("sha256:{pinned_digest}"),
                    "egress_network": egress_network,
                    "egress_policy": TSF_EGRESS_POLICY_PROVIDER_ONLY,
                    "egress_network_created": egress_network_created,
                    "enforced_non_root_user": DEFAULT_BOOTSTRAP_CONTAINER_USER,
                }),
            })
        })
    }

    fn verify_softnet_and_temporal_pin<'a>(
        &'a self,
        req: &'a VerifySoftnetAndTemporalPinPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let softnet_raw = req
                .softnet_path
                .as_deref()
                .unwrap_or(DEFAULT_SOFTNET_PATH);
            let validated_softnet = validate_allowlisted_softnet_path(softnet_raw)?;
            let softnet_str = validated_softnet.to_string_lossy().into_owned();
            let check = check_softnet_suid(&validated_softnet);
            if check.status != CheckStatus::Pass {
                let cmd = format_softnet_sudo_command(&softnet_str)?;
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: format!(
                        "softnet SUID verification pending ({}); run in Terminal: {cmd}",
                        check.detail
                    ),
                    manual_instructions: Some(cmd),
                    details: json!({
                        "softnet_path": softnet_str,
                        "softnet_suid_ok": false,
                        "check_detail": check.detail,
                        "temporal_pinned": false,
                    }),
                });
            }

            // NEVER invoke sudo. `brew pin temporal` is unprivileged.
            if req.pin_temporal {
                let pin_out = Command::new("brew")
                    .args(["pin", "temporal"])
                    .output()
                    .map_err(|e| format!("failed to run `brew pin temporal`: {e}"))?;
                if !pin_out.status.success() {
                    let stderr = String::from_utf8_lossy(&pin_out.stderr);
                    if !stderr.to_ascii_lowercase().contains("already pinned") {
                        return Err(format!("`brew pin temporal` failed: {}", stderr.trim()));
                    }
                }
            }
            let list_out = Command::new("brew")
                .args(["list", "--pinned"])
                .output()
                .map_err(|e| format!("failed to run `brew list --pinned`: {e}"))?;
            if !list_out.status.success() {
                let stderr = String::from_utf8_lossy(&list_out.stderr);
                return Err(format!("`brew list --pinned` failed: {}", stderr.trim()));
            }
            let pinned_list = String::from_utf8_lossy(&list_out.stdout);
            let temporal_pinned = pinned_list.lines().any(|l| l.trim() == "temporal");
            evaluate_softnet_and_temporal_pin_outcome(&softnet_str, req.pin_temporal, temporal_pinned)
        })
    }

    fn init_keychain_and_signing<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a InitKeychainAndSigningPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            fs::create_dir_all(state_dir)
                .map_err(|e| format!("create state_dir '{}': {e}", state_dir.display()))?;
            let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));

            let kc = FactoryKeychain::in_dir(state_dir);
            kc.init().map_err(|e| format!("keychain init failed: {e}"))?;
            let cert_sha1 = kc
                .ensure_codesign_identity()
                .map_err(|e| format!("ensure codesign identity failed: {e}"))?;

            let bin_path = std::env::current_exe()
                .map_err(|e| format!("resolve current tsf binary path: {e}"))?;
            if !req.skip_codesign {
                let parent = bin_path.parent().ok_or_else(|| {
                    format!("binary path '{}' has no parent directory", bin_path.display())
                })?;
                let fname = bin_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("tsf");
                let tmp = parent.join(format!(".{fname}.codesign.tmp.{}", std::process::id()));
                fs::copy(&bin_path, &tmp).map_err(|e| format!("copy fresh inode: {e}"))?;
                if let Err(err) = kc.codesign_binary(&cert_sha1, &tmp) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("codesign fresh inode failed: {err}"));
                }
                fs::rename(&tmp, &bin_path).map_err(|e| format!("rename signed binary: {e}"))?;
            }

            let ssh_pub = match kc.read_generic_password(DEFAULT_SSH_SIGNING_ACCOUNT) {
                Ok(existing) => {
                    let pem = Zeroizing::new(
                        String::from_utf8(existing.to_vec())
                            .map_err(|_| "stored SSH signing key is not valid UTF-8".to_string())?,
                    );
                    let signer = SshCommitSigner::from_openssh_pem(&pem)
                        .map_err(|e| format!("parse stored SSH signing key: {e}"))?;
                    signer
                        .public_key_openssh()
                        .map_err(|e| format!("extract SSH public key: {e}"))?
                }
                Err(tsf_adapters::keychain::KeychainError::NotFound(_)) => {
                    let generated = generate_ed25519_signing_key("tsf-host-signing")
                        .map_err(|e| format!("generate Ed25519 SSH signing key: {e}"))?;
                    kc.set_generic_password(
                        DEFAULT_SSH_SIGNING_ACCOUNT,
                        generated.private_key_openssh_pem.as_bytes(),
                        &[bin_path.as_path()],
                    )
                    .map_err(|e| format!("store SSH signing key in Keychain: {e}"))?;
                    generated.public_key_openssh
                }
                Err(err) => return Err(format!("read SSH signing key from Keychain: {err}")),
            };
            // Caller (`execute_approved_bootstrap_host_op`) holds `HostConfigFlockGuard` across
            // the entire `init_keychain_and_signing` execution so Keychain SSH key creation,
            // atomic `ssh-signing.pub` write, and `host.toml` update are serialized against CLI
            // `tsf auth bootstrap --init-keychain` (P1 #5).
            let pub_file = state_dir.join("ssh-signing.pub");
            let tmp_pub = state_dir.join(format!(
                ".ssh-signing.pub.tmp.{}.{}",
                std::process::id(),
                current_unix_ms()
            ));
            {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o644)
                    .open(&tmp_pub)
                    .map_err(|e| format!("create temp ssh-signing.pub: {e}"))?;
                f.write_all(format!("{ssh_pub}\n").as_bytes())
                    .and_then(|_| f.sync_all())
                    .map_err(|e| format!("write temp ssh-signing.pub: {e}"))?;
            }
            let _ = fs::set_permissions(&tmp_pub, fs::Permissions::from_mode(0o644));
            fs::rename(&tmp_pub, &pub_file)
                .map_err(|e| format!("commit ssh-signing.pub atomically: {e}"))?;

            let tls_identity = ensure_console_tls_identity(
                &state_dir.join("tls"),
                &req.san_ips,
                &["localhost".to_string()],
            )
            .map_err(|e| format!("provision :7334 ECDSA P-256 TLS leaf cert: {e}"))?;

            let mut host_cfg = load_or_parameterized_host_config(
                state_dir,
                req.committer_name.as_deref(),
                req.committer_email.as_deref(),
                req.ops_repo.as_deref(),
            )?;
            host_cfg.signing.codesign_cert_sha1 = cert_sha1.clone();
            write_host_config_atomic_0600(state_dir, &host_cfg)?;
            ensure_projects_config_0600(state_dir)?;

            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "initialized tsf.keychain-db, local codesign ({cert_sha1}), Ed25519 SSH signing key, and :7334 TLS leaf cert"
                ),
                manual_instructions: None,
                details: json!({
                    "keychain_initialized": true,
                    "codesign_cert_sha1": cert_sha1,
                    "ssh_signing_public_key": ssh_pub,
                    "tls_spki_pin": tls_identity.spki_pin_sha256,
                    "host_toml_present": true,
                    "projects_toml_present": true,
                }),
            })
        })
    }

    fn verify_github_ssh_signing_key<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a VerifyGitHubSshSigningKeyPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let expected_blob = resolve_expected_ssh_pub_key(state_dir, req)?;

            let out = Command::new("gh")
                .args(["api", "user/ssh_signing_keys"])
                .output()
                .map_err(|e| format!("failed to run `gh api user/ssh_signing_keys`: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "`gh api user/ssh_signing_keys` failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let keys: Vec<Value> = serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("parse `gh api user/ssh_signing_keys` JSON: {e}"))?;

            for entry in &keys {
                if let Some(key_str) = entry.get("key").and_then(Value::as_str)
                    && parse_and_validate_openssh_public_key(key_str).ok().as_deref()
                        == Some(expected_blob.as_str())
                {
                    let key_id = entry.get("id").and_then(Value::as_u64);
                    let title = entry
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("tsf-signing-key");
                    return Ok(HostOpVerifyResult {
                        verified: true,
                        waiting_human: false,
                        summary: format!(
                            "verified GitHub SSH signing key '{title}' (id={key_id:?}) matches local ssh-signing.pub"
                        ),
                        manual_instructions: None,
                        details: json!({
                            "registered": true,
                            "github_key_id": key_id,
                            "title": title,
                        }),
                    });
                }
            }

            // Never echo raw unparsed file contents; only reference the verified canonical
            // RFC 4253 OpenSSH public key (`<alg> <base64>`).
            let instructions = format!(
                "Upload your SSH signing public key at https://github.com/settings/ssh/new (Key type: Signing Key), then retry verification. Public key: {expected_blob}"
            );
            Ok(HostOpVerifyResult {
                verified: false,
                waiting_human: true,
                summary: "GitHub SSH signing key not yet registered on account".into(),
                manual_instructions: Some(instructions),
                details: json!({
                    "registered": false,
                    "upload_url": "https://github.com/settings/ssh/new",
                }),
            })
        })
    }

    fn import_github_app_secrets<'a>(
        &'a self,
        state_dir: &'a Path,
        owner: &'a str,
        pem_bytes: &'a [u8],
        webhook_secret: &'a [u8],
    ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, KeychainImportError>> {
        Box::pin(async move {
            let owner_key = owner.trim().to_ascii_lowercase();
            let pem_account = format!("github-app-pem-{owner_key}");
            let webhook_account = format!("github-webhook-secret-{owner_key}");
            let bin_path = std::env::current_exe().map_err(|e| {
                KeychainImportError::PreMutation(format!("resolve current tsf binary path: {e}"))
            })?;
            let kc = FactoryKeychain::in_dir(state_dir);
            kc.init().map_err(|e| {
                KeychainImportError::PreMutation(format!("keychain init failed: {e}"))
            })?;
            // Spec #10: Once the FIRST Keychain write begins, ANY failure MUST return
            // `PostMutationUncertain` so the approval transitions to `uncertain_reconciling`
            // (NEVER terminal `Failed` after partial Keychain mutation!).
            kc.set_generic_password(&pem_account, pem_bytes, &[bin_path.as_path()])
                .map_err(|e| {
                    KeychainImportError::PostMutationUncertain(format!(
                        "store GitHub App PEM in Keychain: {e}"
                    ))
                })?;
            kc.set_generic_password(&webhook_account, webhook_secret, &[bin_path.as_path()])
                .map_err(|e| {
                    KeychainImportError::PostMutationUncertain(format!(
                        "stored GitHub App PEM in Keychain, but failed to store webhook secret: {e}"
                    ))
                })?;
            Ok(GitHubAppKeychainImportResult {
                private_key_account: pem_account,
                webhook_secret_account: webhook_account,
                webhook_secret_generated: true,
            })
        })
    }

    fn configure_cli_auth<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a ConfigureCliAuthPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let mut configured = Vec::new();
            let mut details_map = serde_json::Map::new();

            for provider in &req.providers {
                match provider.trim().to_ascii_lowercase().as_str() {
                    "codex" => {
                        let auth_dir = tsf_adapters::codex_auth::codex_runner_auth_dir(state_dir);
                        fs::create_dir_all(&auth_dir)
                            .map_err(|e| format!("create codex-runner dir: {e}"))?;
                        let _ = fs::set_permissions(&auth_dir, fs::Permissions::from_mode(0o700));
                        let cfg_path = auth_dir.join("config.toml");
                        if !cfg_path.exists() {
                            fs::write(&cfg_path, "cli_auth_credentials_store = \"file\"\n")
                                .map_err(|e| format!("write codex config.toml: {e}"))?;
                            let _ =
                                fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600));
                        }
                        if req.codex_device_auth {
                            // Cross-repo parity (#17): Never spawn `codex login --device-auth`
                            // with hidden `/dev/null` stdout! Check existing tokens first; if
                            // missing, return guided Terminal instructions and wait for re-verify.
                            let existing_ok =
                                tsf_adapters::codex_auth::inspect_codex_auth_summary(state_dir)
                                    .ok()
                                    .is_some_and(|s| s.has_access_token && s.has_refresh_token);
                            if !existing_ok {
                                let manual_cmd = format_codex_device_auth_command(state_dir)?;
                                return Ok(HostOpVerifyResult {
                                    verified: false,
                                    waiting_human: true,
                                    summary: format!(
                                        "Codex device authentication requires interactive Terminal sign-in; run `{manual_cmd}` in Terminal and then re-verify"
                                    ),
                                    manual_instructions: Some(manual_cmd.clone()),
                                    details: json!({
                                        "provider": "codex",
                                        "codex_device_auth": true,
                                        "codex_ready": false,
                                        "terminal_command": manual_cmd,
                                    }),
                                });
                            }
                            configured.push("codex".to_string());
                            details_map.insert("codex_ready".into(), json!(true));
                            details_map.insert("codex_device_auth".into(), json!(true));
                        } else {
                            let mut cmd = Command::new(DEFAULT_CODEX_BIN);
                            cmd.arg("login");
                            cmd.env("CODEX_HOME", &auth_dir)
                                .env_remove("OPENAI_API_KEY")
                                .env_remove("CODEX_API_KEY");
                            let status = cmd
                                .status()
                                .map_err(|e| format!("failed to launch codex login: {e}"))?;
                            if !status.success() {
                                return Err(format!("codex login exited with status {status}"));
                            }
                            let summary =
                                tsf_adapters::codex_auth::inspect_codex_auth_summary(state_dir)
                                    .map_err(|e| format!("verify codex auth.json: {e}"))?;
                            if !summary.has_access_token || !summary.has_refresh_token {
                                return Err(
                                    "codex login completed without access_token and refresh_token"
                                        .into(),
                                );
                            }
                            configured.push("codex".to_string());
                            details_map.insert("codex_ready".into(), json!(true));
                        }
                    }
                    "agy" => {
                        let home = std::env::var_os("HOME")
                            .map(PathBuf::from)
                            .ok_or_else(|| "HOME unavailable".to_string())?;
                        // Spec #5: Strictly confine AGY credential sources to allowlisted user-home
                        // AGY roots with ancestor symlink rejection and O_NOFOLLOW regular-file read!
                        let (token_src, scope_src) = resolve_agy_credential_sources(
                            &home,
                            req.agy_token_src.as_deref(),
                            req.agy_scope_src.as_deref(),
                        )?;
                        let dest_dir = state_dir.join("auth").join("agy-runner");
                        fs::create_dir_all(&dest_dir)
                            .map_err(|e| format!("create agy-runner dir: {e}"))?;
                        let _ = fs::set_permissions(&dest_dir, fs::Permissions::from_mode(0o700));
                        copy_secret_file_0600_nofollow(
                            &home,
                            &token_src,
                            &dest_dir.join("antigravity-oauth-token"),
                        )?;
                        copy_secret_file_0600_nofollow(
                            &home,
                            &scope_src,
                            &dest_dir.join("credential-user-scope"),
                        )?;

                        // Spec §5.4: unset DBUS_SESSION_BUS_ADDRESS for AGY probe, never log secrets.
                        let mut probe_ok = false;
                        if !req.skip_probe {
                            let agy_bin = std::env::var("TSF_AGY_BIN")
                                .unwrap_or_else(|_| DEFAULT_AGY_BIN.to_string());
                            let output = Command::new(&agy_bin)
                                .args(["usage", "--json"])
                                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                                .output()
                                .map_err(|e| format!("spawn agy usage probe: {e}"))?;
                            if !output.status.success() {
                                return Err(format!(
                                    "agy usage probe exited {}",
                                    output.status.code().unwrap_or(-1)
                                ));
                            }
                            let val: Value = serde_json::from_slice(&output.stdout)
                                .map_err(|e| format!("invalid JSON from agy usage probe: {e}"))?;
                            if val.get("status").and_then(Value::as_str) != Some("SUCCESS") {
                                return Err("agy usage probe returned non-SUCCESS status".into());
                            }
                            probe_ok = true;
                        }
                        configured.push("agy".to_string());
                        details_map.insert("agy_ready".into(), json!(true));
                        details_map.insert("agy_probe_ok".into(), json!(probe_ok));
                        details_map.insert("dbus_env_unset".into(), json!(true));
                    }
                    "claude" => {
                        configured.push("claude".to_string());
                        details_map.insert("claude_optional".into(), json!(true));
                    }
                    other => {
                        return Err(format!(
                            "unsupported CLI provider '{other}'; expected codex, agy, or claude"
                        ));
                    }
                }
            }

            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!("configured CLI provider auth for {:?}", configured),
                manual_instructions: None,
                details: Value::Object(details_map),
            })
        })
    }

    fn install_and_start_services<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a InstallAndStartServicesPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let profile = req
                .temporal_profile
                .as_deref()
                .unwrap_or("factory")
                .trim();
            let temporal_addr = req
                .temporal_address
                .as_deref()
                .unwrap_or("127.0.0.1:7333")
                .trim();
            let temporal_ns = req
                .temporal_namespace
                .as_deref()
                .unwrap_or("factory")
                .trim();

            // 1. Write Temporal factory profile strictly to the pinned absolute
            //    `temporal_config_path` bound at proposal creation time (P2 #10) so restarting
            //    the helper with a different `TEMPORAL_CONFIG_FILE` env can never redirect writes.
            let temporal_cfg_path = match req
                .temporal_config_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(p) => PathBuf::from(p),
                None => {
                    return Err(
                        "host.install_and_start_services requires a pinned absolute temporal_config_path bound at proposal creation time".to_string(),
                    );
                }
            };
            write_temporal_profile(&temporal_cfg_path, profile, temporal_addr, temporal_ns)?;

            // 2. Initialize runs-ledger.db (`0600`)
            let ledger_path = state_dir.join("runs-ledger.db");
            let _ledger = RunsLedger::open(&ledger_path)
                .map_err(|e| format!("initialize runs-ledger.db: {e}"))?;
            let _ = fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600));

            // 3. Install LaunchAgents (`temporal`, `worker`, `ingress`)
            let agents_dir = match &req.launch_agents_dir {
                Some(p) => PathBuf::from(p),
                None => default_launch_agents_dir()
                    .map_err(|e| format!("resolve LaunchAgents dir: {e}"))?,
            };
            let logs_dir = match &req.logs_dir {
                Some(p) => PathBuf::from(p),
                None => LaunchAgentConfig::default_logs_dir()
                    .map_err(|e| format!("resolve logs dir: {e}"))?,
            };
            let bin_path = std::env::current_exe()
                .map_err(|e| format!("resolve current tsf binary: {e}"))?;
            let la_cfg = LaunchAgentConfig {
                tsf_bin: bin_path,
                temporal_bin: PathBuf::from(DEFAULT_TEMPORAL_BIN),
                state_dir: state_dir.to_path_buf(),
                logs_dir,
                include_state_dir_arg: true,
                temporal_config_file: Some(temporal_cfg_path.clone()),
                temporal_profile: Some(profile.to_string()),
            };
            let specs = all_factory_launch_agents(&la_cfg);
            let installed = install_launch_agents(&agents_dir, &specs)
                .map_err(|e| format!("install LaunchAgents: {e}"))?;

            // 4. Typed launchctl bootstrap/kickstart for each LaunchAgent (P2 #6: fail closed on
            //    `launchctl bootstrap` errors unless `launchctl print` confirms the service is
            //    already loaded, and always fail closed on `kickstart -k` errors!).
            let uid = unsafe { libc::geteuid() };
            let domain = format!("gui/{uid}");
            for (spec, plist_path) in specs.iter().zip(installed.iter()) {
                bootstrap_and_kickstart_launch_agent(
                    Path::new("/bin/launchctl"),
                    &domain,
                    &spec.label,
                    plist_path,
                )?;
            }

            // 5. Wait for Temporal :7333 and reconcile namespace/search attributes
            let mut temporal_up = false;
            for _ in 0..20 {
                if check_temporal_endpoint(temporal_addr, Duration::from_millis(500))
                    .await
                    .status
                    == CheckStatus::Pass
                {
                    temporal_up = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            if !temporal_up {
                return Err(format!(
                    "Temporal server at '{temporal_addr}' did not become ready"
                ));
            }

            let client = crate::temporal::connect_temporal_client(
                Some(temporal_addr),
                Some(temporal_ns),
                profile,
            )
            .await
            .map_err(|e| format!("connect Temporal client: {e}"))?;
            crate::worker::reconcile_namespace_retention(
                &client,
                temporal_ns,
                crate::worker::FACTORY_NAMESPACE_RETENTION,
            )
            .await
            .map_err(|e| format!("reconcile Temporal namespace retention: {e}"))?;
            crate::worker::register_tsf_search_attributes(&client, temporal_ns)
                .await
                .map_err(|e| format!("register Temporal search attributes: {e}"))?;

            // 6. Verify infrastructure_ready independently of agent_providers_ready,
            //    propagating the exact resolved `temporal_cfg_path` written above (P2 #4).
            let probe_req = BootstrapProbeRequest {
                temporal_config_path: Some(temporal_cfg_path.display().to_string()),
                temporal_address: Some(temporal_addr.to_string()),
                ..BootstrapProbeRequest::default()
            };
            let probe = self
                .probe_status(Some(state_dir), &probe_req)
                .await?;
            if !probe.infrastructure_ready {
                return Err(
                    "services installed and started, but infrastructure_ready is still false"
                        .into(),
                );
            }

            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "installed {} LaunchAgents, reconciled Temporal, infrastructure_ready=true (agent_providers_ready={})",
                    installed.len(),
                    probe.agent_providers_ready
                ),
                manual_instructions: None,
                details: json!({
                    "launch_agents_installed": installed.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                    "temporal_reconciled": true,
                    "infrastructure_ready": probe.infrastructure_ready,
                    "agent_providers_ready": probe.agent_providers_ready,
                }),
            })
        })
    }

    fn verify_release_signing_keychain<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        self.verify_release_signing_keychain_inner(state_dir, req, None)
    }

    fn verify_release_signing_keychain_with_binding<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
        binding: SigningKeychainVerifyBinding<'a>,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        self.verify_release_signing_keychain_inner(state_dir, req, Some(binding))
    }

    fn import_asc_key_secret<'a>(
        &'a self,
        state_dir: &'a Path,
        _project_id: &'a str,
        keychain_account: &'a str,
        payload_bytes: &'a [u8],
        asc_app_id: &'a str,
        stored_key: &'a StoredAscKey,
    ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, KeychainImportError>> {
        Box::pin(async move {
            execute_live_import_asc_key_secret(
                state_dir,
                keychain_account,
                payload_bytes,
                asc_app_id,
                stored_key,
                None,
                false,
            )
            .await
        })
    }
}

// ---------------------------------------------------------------------------
// Local-UDS-Only HTTP Handlers (`/local/v1/bootstrap/*`)
// ---------------------------------------------------------------------------

/// `GET /local/v1/bootstrap/status` — Strictly Local Mac UDS.
pub async fn handle_bootstrap_status(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::HostOperation) {
        return resp;
    }

    let now_ms = current_unix_ms();
    let probe = match state
        .bootstrap_backend
        .probe_status(state.state_dir.as_deref(), &BootstrapProbeRequest::default())
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("bootstrap status probe failed: {err}") }),
            );
        }
    };

    let rows = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.list_bootstrap_steps() {
            Ok(r) => r,
            Err(err) => return map_session_ledger_err(err),
        }
    };

    let stages = build_stage_summaries(&rows);
    let steps = rows.into_iter().map(row_to_step_dto).collect();
    let infrastructure_checks = probe
        .doctor_checks
        .into_iter()
        .filter(|c| {
            let n = c.name.to_ascii_lowercase();
            !n.contains("agy") && !n.contains("codex") && !n.contains("claude")
        })
        .collect();

    json_no_store(
        StatusCode::OK,
        &BootstrapStatusResponse {
            stages,
            steps,
            infrastructure_ready: probe.infrastructure_ready,
            agent_providers_ready: probe.agent_providers_ready,
            existing_host_detected: probe.existing_host_detected,
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            detected_clis: probe.detected_clis,
            infrastructure_checks,
            checked_at_ms: now_ms,
        },
    )
}

/// `POST /local/v1/bootstrap/probe` — Strictly Local Mac UDS.
/// Runs read-only Stage B0 (`host.probe_prerequisites`) and persists verified B0 checkpoint.
pub async fn handle_bootstrap_probe(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::HostOperation) {
        return resp;
    }

    let req: BootstrapProbeRequest = if body.is_empty() {
        BootstrapProbeRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("invalid bootstrap probe payload: {err}") }),
                );
            }
        }
    };

    if let Some(floor) = req.ssd_floor_gib
        && floor == 0
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "ssd_floor_gib must be > 0" }),
        );
    }
    if let Some(ref img) = req.bootstrap_image
        && parse_pinned_image_digest(img).is_err()
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "bootstrap_image must be digest-pinned (@sha256:<64-hex>), got '{img}'"
                )
            }),
        );
    }

    let now_ms = current_unix_ms();
    let snapshot = match state
        .bootstrap_backend
        .probe_status(state.state_dir.as_deref(), &req)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("bootstrap probe failed: {err}") }),
            );
        }
    };

    let verify_val = scrub_json_value(&serde_json::to_value(&snapshot).unwrap_or_else(|_| json!({})));
    let verify_json = serde_json::to_string(&verify_val).ok();
    let plan_json = serde_json::to_string(&json!({
        "origin": "deterministic_wizard",
        "operation": BootstrapHostOpKind::ProbePrerequisites.canonical_name(),
    }))
    .ok();

    let row = BootstrapStepRow {
        step_id: "B0".to_string(),
        stage: "B0".to_string(),
        op_kind: BootstrapHostOpKind::ProbePrerequisites.canonical_name().to_string(),
        status: "verified".to_string(),
        mode: "deterministic".to_string(),
        session_id: None,
        last_approval_id: None,
        plan_json,
        verify_json,
        error_message: None,
        updated_at_ms: now_ms,
    };

    let persist_res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.upsert_bootstrap_step(&row)
    };
    if let Err(err) = persist_res {
        return map_session_ledger_err(err);
    }

    json_no_store(
        StatusCode::OK,
        &BootstrapProbeResponse {
            step_id: "B0".to_string(),
            stage: "B0".to_string(),
            status: "verified".to_string(),
            snapshot,
            checked_at_ms: now_ms,
        },
    )
}

/// `POST /local/v1/bootstrap/steps/skip` — Strictly Local Mac UDS.
/// Allows skipping ONLY optional provider stages (`B2`, `B3`); rejects `B0`/`B1`/`B4`/`B5` with 400.
pub async fn handle_bootstrap_step_skip(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<BootstrapStepSkipRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::HostOperation) {
        return resp;
    }

    let normalized = req.step_id.trim().to_ascii_uppercase();
    let (stage, op_kind) = match normalized.as_str() {
        "B2" => ("B2", BootstrapHostOpKind::ConfigureCliAuth.canonical_name()),
        "B3" => ("B3", "host.agent_assist"),
        _ => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "bootstrap step '{}' is required and cannot be skipped; only optional CLI/agent stages 'B2' and 'B3' may be skipped",
                        req.step_id
                    ),
                    "code": "step_not_skippable",
                }),
            );
        }
    };

    let now_ms = current_unix_ms();
    let clean_reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(scrub_secrets)
        .unwrap_or_else(|| "0-CLI deterministic bootstrap mode".to_string());

    let verify_json = serde_json::to_string(&json!({
        "skipped": true,
        "reason": clean_reason,
        "origin": "deterministic_wizard",
    }))
    .ok();

    let row = BootstrapStepRow {
        step_id: stage.to_string(),
        stage: stage.to_string(),
        op_kind: op_kind.to_string(),
        status: "skipped".to_string(),
        mode: "deterministic".to_string(),
        session_id: None,
        last_approval_id: None,
        plan_json: None,
        verify_json,
        error_message: None,
        updated_at_ms: now_ms,
    };

    // Spec #14 & Round-6 P2 #7: Persist `b2_skipped = true` in `<state_dir>/bootstrap-checkpoint.json`
    // BEFORE committing SQLite rows so a JSON checkpoint write failure returns an explicit error
    // without leaving SQLite out of sync with `bootstrap-checkpoint.json`!
    if stage == "B2"
        && let Some(state_dir) = state.state_dir.as_deref()
        && let Err(err) = set_bootstrap_checkpoint_b2_skipped(state_dir, true, now_ms)
    {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({
                "error": format!("failed to persist b2_skipped in bootstrap-checkpoint.json: {err}"),
                "code": "bootstrap_checkpoint_write_failed",
            }),
        );
    }

    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        // Round-5 #14: Atomically persist B2 skip + B3 skip inside one SQLite IMMEDIATE transaction
        // so B2 can NEVER be marked skipped without B3 also being durably skipped!
        if stage == "B2" {
            let b3_verify_json = serde_json::to_string(&json!({
                "skipped": true,
                "reason": "skipped automatically because B2 identity was skipped (0-CLI deterministic mode)",
                "origin": "deterministic_wizard",
                "auto_skipped_by": "B2",
            }))
            .ok();
            let b3_row = BootstrapStepRow {
                step_id: "B3".to_string(),
                stage: "B3".to_string(),
                op_kind: "host.agent_assist".to_string(),
                status: "skipped".to_string(),
                mode: "deterministic".to_string(),
                session_id: None,
                last_approval_id: None,
                plan_json: None,
                verify_json: b3_verify_json,
                error_message: None,
                updated_at_ms: now_ms,
            };
            tsf_adapters::session_runtime::upsert_bootstrap_steps_atomic(
                &guard,
                &[row.clone(), b3_row],
            )
        } else {
            guard.upsert_bootstrap_step(&row)
        }
    };
    if let Err(err) = res {
        return map_session_ledger_err(err);
    }

    json_no_store(
        StatusCode::OK,
        &BootstrapStepSkipResponse {
            step: row_to_step_dto(row),
            skipped: true,
        },
    )
}

/// `POST /local/v1/bootstrap/proposals` — Strictly Local Mac UDS.
/// Deterministic 0-CLI wizard endpoint (`origin = 'deterministic_wizard'`, `turn_id = None`).
pub async fn handle_create_bootstrap_proposal(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateBootstrapProposalRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::HostOperation) {
        return resp;
    }

    let Some(op_kind) = BootstrapHostOpKind::parse(&req.operation) else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "unsupported bootstrap host operation '{}'; expected one of the 12 typed host/release operations",
                    req.operation
                ),
                "code": "unsupported_bootstrap_operation",
            }),
        );
    };

    let allowed_test_kc_dir = state
        .bootstrap_backend
        .allow_test_keychain_path_in_state_dir()
        .then(|| state.state_dir.as_deref())
        .flatten();
    let default_temporal_cfg_path = state
        .bootstrap_backend
        .resolve_default_temporal_config_path();
    let prepared = match validate_and_prepare_bootstrap_proposal_with_policy(
        op_kind,
        &req.canonical_payload,
        state.state_dir.as_deref(),
        allowed_test_kc_dir,
        default_temporal_cfg_path.as_deref(),
    ) {
        Ok(p) => p,
        Err((status, msg)) => {
            return json_no_store(status, &json!({ "error": msg }));
        }
    };

    let now_ms = current_unix_ms();
    let target = req
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| prepared.default_target.clone());
    let summary = req
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| op_kind.default_summary().to_string());

    let policy_revision = match compute_bootstrap_policy_revision(state.state_dir.as_deref()) {
        Ok(rev) => rev,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({
                    "error": err,
                    "code": "policy_revision_unavailable",
                }),
            );
        }
    };

    let create_res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        ensure_deterministic_wizard_session_and_create_proposal(
            &guard,
            &caller,
            req.session_id.as_deref(),
            op_kind,
            &target,
            &summary,
            &prepared,
            &policy_revision,
            now_ms,
        )
    };

    match create_res {
        Ok((session_id, writer_revision, proposal, manifest)) => json_no_store(
            StatusCode::CREATED,
            &CreateBootstrapProposalResponse {
                proposal,
                approval_manifest: manifest,
                session_id,
                writer_revision,
                stage: prepared.stage,
                step_id: prepared.step_id,
                canonical_operation: op_kind.canonical_name().to_string(),
                validation_evidence_sha256: prepared.validation_evidence_sha256,
                manual_instructions: prepared.manual_instructions,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

/// `POST /local/v1/bootstrap/approvals/{approval_id}` — Strictly Local Mac UDS.
/// Executes an authorized deterministic bootstrap approval through the exact same crash-safe
/// two-phase claim (`approved_executing` + `operation_id` reconciliation) as session approvals.
pub async fn handle_resolve_bootstrap_approval(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<String>,
    Json(mut req): Json<ApprovalDecisionRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::HostOperation) {
        return resp;
    }

    let lookup = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let rec = match guard.get_approval(&approval_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                return json_no_store(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("bootstrap approval '{approval_id}' not found") }),
                );
            }
            Err(err) => return map_session_ledger_err(err),
        };
        let sess = guard.get_interactive_session(&rec.manifest.session_id).ok().flatten();
        (rec, sess)
    };

    let (record, maybe_session) = lookup;
    if BootstrapHostOpKind::parse(&record.manifest.operation).is_none() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "approval '{}' operation '{}' is not a bootstrap host operation",
                    approval_id, record.manifest.operation
                )
            }),
        );
    }

    // For a deterministic wizard session, renew the same-device writer lease if it expired during
    // a human Terminal/browser action within the 15-minute manifest TTL, ONLY when the caller
    // already matches `writer_device_id` and echoes the exact current `writer_revision` (never
    // bypassing stale `writer_revision` fencing!).
    if let Some(sess) = maybe_session
        && sess.execution_mode == SessionExecutionMode::DeterministicLocal
        && sess.writer_device_id.as_deref() == Some(caller.device_id.as_str())
        && sess.writer_revision == req.writer_revision
        && sess.writer_lease_exp_ms.unwrap_or(0) <= current_unix_ms()
    {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        if let Ok(att) = guard.attach_session(&AttachSessionParams {
            session_id: sess.session_id.clone(),
            device_id: caller.device_id.clone(),
            mode: AttachmentMode::Writer,
            takeover: true,
            expected_writer_revision: Some(req.writer_revision),
            caller_authority: caller.authority,
            now_ms: current_unix_ms(),
        }) {
            // Spec #14: Forward the renewed `writer_revision` so `resolve_approval_core`
            // does not reject the approval with stale `writer_revision`!
            req.writer_revision = att.writer_revision;
        }
    }

    resolve_approval_core(state, caller, headers, record.manifest.session_id, approval_id, req)
        .await
}

// ---------------------------------------------------------------------------
// Proposal Validation & Preparation
// ---------------------------------------------------------------------------

struct PreparedBootstrapProposal {
    stage: String,
    step_id: String,
    default_target: String,
    canonical_payload: String,
    diff_text: String,
    validation_evidence_sha256: String,
    registry_revision: Option<String>,
    manual_instructions: Option<String>,
}

fn validate_and_prepare_bootstrap_proposal_with_policy(
    op: BootstrapHostOpKind,
    raw_payload: &Value,
    state_dir: Option<&Path>,
    allowed_test_kc_dir: Option<&Path>,
    default_temporal_config_path: Option<&Path>,
) -> Result<PreparedBootstrapProposal, (StatusCode, String)> {
    let payload_or_obj = if raw_payload.is_null() {
        json!({})
    } else {
        raw_payload.clone()
    };

    match op {
        BootstrapHostOpKind::ProbePrerequisites => {
            let parsed: BootstrapProbeRequest = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.probe_prerequisites payload: {e}")))?;
            if let Some(floor) = parsed.ssd_floor_gib
                && floor == 0
            {
                return Err((StatusCode::BAD_REQUEST, "ssd_floor_gib must be > 0".into()));
            }
            if let Some(ref img) = parsed.bootstrap_image {
                parse_pinned_image_digest(img).map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
            }
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated B0 probe request");
            Ok(PreparedBootstrapProposal {
                stage: "B0".into(),
                step_id: "B0".into(),
                default_target: "host".into(),
                canonical_payload,
                diff_text: format!("+ probe host prerequisites (ssd_floor_gib={:?})\n", parsed.ssd_floor_gib),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::VerifyBootstrapSubstrate => {
            let parsed: VerifyBootstrapSubstratePayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.verify_bootstrap_substrate payload: {e}")))?;
            let pinned = parse_pinned_image_digest(&parsed.image_ref)
                .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
            if let Some(ref exp) = parsed.expected_digest_sha256 {
                let norm = exp
                    .trim()
                    .strip_prefix("sha256:")
                    .unwrap_or(exp.trim())
                    .to_ascii_lowercase();
                if norm != pinned {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "expected_digest_sha256 ('{exp}') does not match pinned digest in image_ref ('sha256:{pinned}')"
                        ),
                    ));
                }
            }
            if let Some(ref net) = parsed.egress_network
                && !is_valid_bootstrap_egress_network(net.trim())
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "invalid egress_network '{net}'; expected '{DEFAULT_BOOTSTRAP_EGRESS_NETWORK}' or 'tsf-bootstrap-egress-<profile>'"
                    ),
                ));
            }
            let effective_net = parsed
                .egress_network
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_BOOTSTRAP_EGRESS_NETWORK);
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(
                op,
                &canonical_payload,
                &format!("verified pinned sha256:{pinned} and egress network {effective_net}"),
            );
            Ok(PreparedBootstrapProposal {
                stage: "B1".into(),
                step_id: "B1".into(),
                default_target: "host".into(),
                canonical_payload,
                diff_text: format!(
                    "+ verify OrbStack runtime, pinned bootstrap image {} (sha256:{pinned}), and restricted egress network '{effective_net}' ({TSF_EGRESS_POLICY_PROVIDER_ONLY})\n",
                    parsed.image_ref
                ),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::VerifySoftnetAndTemporalPin => {
            let parsed: VerifySoftnetAndTemporalPinPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.verify_softnet_and_temporal_pin payload: {e}")))?;
            let softnet_raw = parsed
                .softnet_path
                .as_deref()
                .unwrap_or(DEFAULT_SOFTNET_PATH);
            let validated_softnet = validate_allowlisted_softnet_path(softnet_raw)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let softnet_display = validated_softnet.to_string_lossy().into_owned();
            let manual_cmd = format_softnet_sudo_command(&softnet_display)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated softnet verification request");
            Ok(PreparedBootstrapProposal {
                stage: "B4".into(),
                step_id: op.default_step_id().into(),
                default_target: "host".into(),
                canonical_payload,
                diff_text: format!(
                    "# Manual sudo command (run in Terminal if not yet set):\n# {manual_cmd}\n+ verify softnet SUID root:wheel 4755 at {softnet_display}\n+ pin_temporal={}\n",
                    parsed.pin_temporal
                ),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: Some(manual_cmd),
            })
        }
        BootstrapHostOpKind::ConfigureIngressNetwork => {
            let mut parsed: ConfigureIngressNetworkPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.configure_ingress_network payload: {e}")))?;
            let candidate_cfg = build_candidate_ingress_host_config(&parsed, state_dir)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let rendered_post_toml = toml::to_string_pretty(&candidate_cfg)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("serialize candidate host.toml: {e}")))?;
            // P2 #5: Pin the exact server-computed post-write `host.toml` SHA-256 inside the
            // immutable approval payload so crash recovery verifies live `host.toml` directly
            // against the approved post-write digest (never reconstructing from a mutated file).
            parsed.resulting_host_toml_sha256 = Some(sha256_hex(rendered_post_toml.as_bytes()));
            let diff_text = render_ingress_host_config_diff(state_dir, &candidate_cfg)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated parameterized host.toml ingress");
            Ok(PreparedBootstrapProposal {
                stage: "B4".into(),
                step_id: op.default_step_id().into(),
                default_target: "host:host.toml".into(),
                canonical_payload,
                diff_text,
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::InitKeychainAndSigning => {
            let parsed: InitKeychainAndSigningPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.init_keychain_and_signing payload: {e}")))?;
            validate_init_keychain_payload(&parsed).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated keychain & signing init");
            Ok(PreparedBootstrapProposal {
                stage: "B4".into(),
                step_id: op.default_step_id().into(),
                default_target: "host:keychain".into(),
                canonical_payload,
                diff_text: format!(
                    "+ init tsf.keychain-db, tsf-local-codesign, Ed25519 SSH signing key, :7334 TLS leaf cert (san_ips={:?})\n",
                    parsed.san_ips
                ),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::VerifyGitHubSshSigningKey => {
            let parsed: VerifyGitHubSshSigningKeyPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.verify_github_ssh_signing_key payload: {e}")))?;
            validate_verify_github_ssh_payload(&parsed, state_dir)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated GitHub SSH signing verification");
            Ok(PreparedBootstrapProposal {
                stage: "B4".into(),
                step_id: op.default_step_id().into(),
                default_target: "host:github-ssh-signing".into(),
                canonical_payload,
                diff_text: "+ verify ssh-signing.pub via `gh api user/ssh_signing_keys`\n".into(),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: Some(
                    "Upload ssh-signing.pub at https://github.com/settings/ssh/new (Key type: Signing Key), then approve verification."
                        .into(),
                ),
            })
        }
        BootstrapHostOpKind::ImportGitHubApp => {
            let parsed: ImportGitHubAppPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.import_github_app payload: {e}")))?;
            validate_import_github_app_payload(&parsed).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let owner_norm = parsed.owner.trim().to_ascii_lowercase();
            let mut diff_text = format!(
                "+ [github.apps.{owner_norm}]\n+ app_slug = \"{}\"\n+ app_id = {}\n+ installation_id = {}\n+ pem_path = \"{}\"\n+ delete_pem = {}\n",
                parsed.app_slug.trim(),
                parsed.app_id,
                parsed.installation_id,
                parsed.pem_path.trim(),
                parsed.delete_pem
            );
            if parsed.delete_pem {
                let pinned = compute_pinned_shred_target("pem_path", &parsed.pem_path, ".pem")
                    .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
                diff_text.push_str(&format!("{}\n", format_shred_target_line(&pinned)));
            }
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(
                op,
                &canonical_payload,
                &format!("validated GitHub App import for owner '{owner_norm}'"),
            );
            Ok(PreparedBootstrapProposal {
                stage: "B4".into(),
                step_id: op.default_step_id().into(),
                default_target: format!("host:github-app:{owner_norm}"),
                canonical_payload,
                diff_text,
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::ConfigureCliAuth => {
            let parsed: ConfigureCliAuthPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.configure_cli_auth payload: {e}")))?;
            let (stage, step_id) = validate_configure_cli_auth_payload(&parsed)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(
                op,
                &canonical_payload,
                &format!("validated NeonAstraHighV2 CLI auth (skip={})", parsed.skip),
            );
            let diff_text = if parsed.skip {
                "+ skip CLI provider auth (0-CLI deterministic mode)\n".into()
            } else {
                let mut diff = format!(
                    "+ configure CLI provider auth for {:?} (DBUS_SESSION_BUS_ADDRESS unset for agy)\n",
                    parsed.providers
                );
                let includes_agy = parsed
                    .providers
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case("agy"));
                if includes_agy || parsed.agy_token_src.is_some() || parsed.agy_scope_src.is_some()
                {
                    let home = std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .ok_or_else(|| (StatusCode::BAD_REQUEST, "HOME unavailable".to_string()))?;
                    let (tok, scope) = resolve_agy_credential_sources(
                        &home,
                        parsed.agy_token_src.as_deref(),
                        parsed.agy_scope_src.as_deref(),
                    )
                    .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
                    diff.push_str(&format!("AGY_TOKEN_SRC: {}\n", tok.display()));
                    diff.push_str(&format!("AGY_SCOPE_SRC: {}\n", scope.display()));
                }
                diff
            };
            Ok(PreparedBootstrapProposal {
                stage: stage.into(),
                step_id: step_id.into(),
                default_target: "host:cli-auth".into(),
                canonical_payload,
                diff_text,
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::InstallAndStartServices => {
            let mut parsed: InstallAndStartServicesPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.install_and_start_services payload: {e}")))?;
            // P2 #10: Resolve and bind exact absolute `temporal_config_path` AT PROPOSAL CREATION
            // TIME so restarting the helper with a different `TEMPORAL_CONFIG_FILE` env can NEVER
            // redirect an approved write.
            let pinned_temporal_cfg = resolve_pinned_temporal_config_path_str_with_default(
                parsed.temporal_config_path.as_deref(),
                default_temporal_config_path,
            )
            .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            parsed.temporal_config_path = Some(pinned_temporal_cfg.clone());
            validate_install_and_start_services_payload(&parsed)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated B5 service install/start");
            Ok(PreparedBootstrapProposal {
                stage: "B5".into(),
                step_id: "B5".into(),
                default_target: "host:services".into(),
                canonical_payload,
                diff_text: format!(
                    "+ write Temporal factory profile ({pinned_temporal_cfg}), init runs-ledger.db, install/start LaunchAgents (temporal, ingress, worker), reconcile Temporal, verify infrastructure_ready\n"
                ),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::SetupSigningKeychain => {
            let parsed: SetupSigningKeychainPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid release.setup_signing_keychain payload: {e}")))?;
            validate_setup_signing_keychain_payload_with_test_dir(&parsed, allowed_test_kc_dir)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let payload_sha256 = sha256_hex(canonical_payload.as_bytes());
            let pinned_p12 = match parsed
                .temp_p12_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(p) => Some(
                    compute_pinned_shred_target("temp_p12_path", p, ".p12")
                        .map_err(|m| (StatusCode::BAD_REQUEST, m))?,
                ),
                None => None,
            };
            let manual = format_signer_sudo_instructions_with_test_dir(
                &parsed,
                state_dir,
                None,
                Some(&payload_sha256),
                pinned_p12.as_ref().map(|p| p.sha256.as_str()),
                allowed_test_kc_dir,
            )
            .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated isolated signing keychain setup");
            let temp_p12_line = match pinned_p12.as_ref() {
                Some(pinned) => format!("{}\n", format_shred_target_line(pinned)),
                None => "+ temp_p12_path_to_shred = none\n".to_string(),
            };
            Ok(PreparedBootstrapProposal {
                stage: "B5".into(),
                step_id: op.default_step_id().into(),
                default_target: format!("release:signing:{}", parsed.project_id.trim()),
                canonical_payload,
                diff_text: format!(
                    "# Manual sudo -u {} command if signing identity not yet imported:\n# {manual}\n+ verify signing identity '{}' (team '{}') at {}\n{temp_p12_line}",
                    parsed.signing_user.trim(),
                    parsed.signing_identity.trim(),
                    parsed.team_id.trim(),
                    parsed.signing_keychain_path.trim(),
                ),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: Some(manual),
            })
        }
        BootstrapHostOpKind::ImportAscKey => {
            let parsed: ImportAscKeyPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid release.import_asc_key payload: {e}")))?;
            validate_import_asc_key_payload(&parsed).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let mut diff_text = format!(
                "+ import ASC ES256 key '{}' (issuer '{}', asc_app_id '{}') for project '{}' into Keychain\n+ p8_path = \"{}\"\n+ shred_source = {}\n",
                parsed.key_id.trim(),
                parsed.issuer_id.trim(),
                parsed.asc_app_id.trim(),
                parsed.project_id.trim(),
                parsed.p8_path.trim(),
                parsed.shred_source
            );
            if parsed.shred_source {
                let pinned = compute_pinned_shred_target("p8_path", &parsed.p8_path, ".p8")
                    .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
                diff_text.push_str(&format!("{}\n", format_shred_target_line(&pinned)));
            }
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(
                op,
                &canonical_payload,
                &format!("validated ASC ES256 .p8 import for '{}'", parsed.project_id.trim()),
            );
            Ok(PreparedBootstrapProposal {
                stage: "B5".into(),
                step_id: op.default_step_id().into(),
                default_target: format!("release:asc-key:{}", parsed.project_id.trim()),
                canonical_payload,
                diff_text,
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::ConfigureProjectTestFlight => {
            let parsed: ConfigureProjectTestFlightPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid release.configure_project_testflight payload: {e}")))?;
            validate_configure_testflight_payload(&parsed)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let (diff_text, registry_revision) = preview_testflight_projects_toml_diff(&parsed, state_dir)?;
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(
                op,
                &canonical_payload,
                &format!(
                    "validated reverse-DNS CFBundleIdentifier TestFlight profiles for '{}'",
                    parsed.project_id.trim()
                ),
            );
            Ok(PreparedBootstrapProposal {
                stage: "B5".into(),
                step_id: op.default_step_id().into(),
                default_target: format!("host:projects.toml:{}", parsed.project_id.trim()),
                canonical_payload,
                diff_text,
                validation_evidence_sha256: evidence,
                registry_revision,
                manual_instructions: None,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ensure_deterministic_wizard_session_and_create_proposal(
    ledger: &RunsLedger,
    caller: &AuthenticatedCaller,
    explicit_session_id: Option<&str>,
    op_kind: BootstrapHostOpKind,
    target: &str,
    summary: &str,
    prepared: &PreparedBootstrapProposal,
    policy_revision: &str,
    now_ms: i64,
) -> Result<(String, i64, SessionProposalDto, ApprovalManifest), tsf_adapters::ledger_sessions::SessionLedgerError> {
    let session_id = if let Some(sid) = explicit_session_id.map(str::trim).filter(|s| !s.is_empty())
    {
        let existing = ledger.get_interactive_session(sid)?.ok_or_else(|| {
            tsf_adapters::ledger_sessions::SessionLedgerError::NotFound(sid.to_string())
        })?;
        if existing.profile != SessionProfile::HostOnboarding {
            return Err(
                tsf_adapters::ledger_sessions::SessionLedgerError::InvalidInput(format!(
                    "bootstrap proposals require a host_onboarding session (got '{:?}')",
                    existing.profile
                )),
            );
        }
        sid.to_string()
    } else {
        let idemp = format!("deterministic_bootstrap_wizard:{}", caller.device_id);
        let (sess, _att) = ledger.create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::HostOnboarding,
            project_id: None,
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: None,
            adapter_mode: "deterministic_local".to_string(),
            execution_mode: SessionExecutionMode::DeterministicLocal,
            title: "Deterministic Host Bootstrap Wizard".to_string(),
            created_by_device: caller.device_id.clone(),
            caller_authority: caller.authority,
            idempotency_key: Some(idemp),
            now_ms,
        })?;
        sess.session_id
    };

    let att = ledger.attach_session(&AttachSessionParams {
        session_id: session_id.clone(),
        device_id: caller.device_id.clone(),
        mode: AttachmentMode::Writer,
        takeover: true,
        expected_writer_revision: None,
        caller_authority: caller.authority,
        now_ms,
    })?;

    let (proposal, manifest) = ledger.create_proposal_with_approval(&CreateProposalAndApprovalParams {
        session_id: session_id.clone(),
        turn_id: None,
        origin: ProposalOrigin::DeterministicWizard,
        proposal_kind: ProposalKind::HostOperation,
        operation: op_kind.canonical_name().to_string(),
        target: target.to_string(),
        base_sha: None,
        diff_text: Some(prepared.diff_text.clone()),
        canonical_payload: prepared.canonical_payload.clone(),
        validation_evidence_sha256: Some(prepared.validation_evidence_sha256.clone()),
        registry_revision: prepared.registry_revision.clone(),
        policy_revision: Some(policy_revision.to_string()),
        summary: summary.to_string(),
        authorized_principal: caller.principal(),
        required_authority: RequiredAuthority::LocalUds,
        now_ms,
    })?;

    Ok((session_id, att.writer_revision, proposal, manifest))
}

// ---------------------------------------------------------------------------
// Shared Executor Hook (called by DefaultApprovalOperationExecutor)
// ---------------------------------------------------------------------------

/// Execute any of the 12 typed host bootstrap / release operations after durable Phase-1
/// `approved_executing` claim. Used identically by BOTH `/local/v1/bootstrap/approvals/{id}`
/// (deterministic wizard) and `/local/v1/sessions/{id}/approvals/{id}` (`host_onboarding` agent turns).
pub async fn execute_bootstrap_host_operation(
    ctx: ApprovalExecutionContext<'_>,
) -> ApprovalExecutionOutcome {
    if ctx.caller.authority != CallerAuthority::LocalMacUds {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: local_uds_required for bootstrap host operation '{}'",
                ctx.operation_id, ctx.manifest.operation
            ),
        };
    }

    let Some(op_kind) = BootstrapHostOpKind::parse(&ctx.manifest.operation) else {
        return ApprovalExecutionOutcome::Unsupported {
            operation: ctx.manifest.operation.clone(),
        };
    };

    let actual_sha = sha256_hex(ctx.canonical_payload.as_bytes());
    if actual_sha != ctx.manifest.payload_sha256 {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: approval payload_sha256 mismatch (expected '{}', got '{actual_sha}')",
                ctx.operation_id, ctx.manifest.payload_sha256
            ),
        };
    }

    // P2 #10: Verify live server-derived `policy_revision` matches `manifest.policy_revision`
    // before executing ANY host bootstrap mutation (rejecting missing or drifted policy tokens).
    let live_policy_revision = match compute_bootstrap_policy_revision(ctx.state.state_dir.as_deref()) {
        Ok(rev) => rev,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: failed to compute live bootstrap policy_revision: {err}", ctx.operation_id),
            };
        }
    };
    let Some(expected_policy_revision) = ctx
        .manifest
        .policy_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: bootstrap host operation '{}' requires server-derived manifest.policy_revision",
                ctx.operation_id, ctx.manifest.operation
            ),
        };
    };
    if expected_policy_revision != live_policy_revision {
        if op_kind == BootstrapHostOpKind::ConfigureProjectTestFlight
            && let Some(sd) = ctx.state.state_dir.as_deref()
            && let Some(expected_reg_rev) = ctx
                .manifest
                .registry_revision
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Ok((_cfg, _raw, live_reg_rev)) = read_projects_toml_raw_and_rev(sd)
            && live_reg_rev != expected_reg_rev
        {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: projects.toml registry_revision mismatch (expected '{expected_reg_rev}', live '{live_reg_rev}'); bootstrap policy_revision also drifted ('{expected_policy_revision}' vs '{live_policy_revision}')",
                    ctx.operation_id
                ),
            };
        }
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: bootstrap policy_revision mismatch: manifest expects '{expected_policy_revision}', live host policy is '{live_policy_revision}'",
                ctx.operation_id
            ),
        };
    }

    let payload_val: Value = match serde_json::from_str(ctx.canonical_payload) {
        Ok(v) => v,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: invalid canonical_payload JSON: {err}", ctx.operation_id),
            };
        }
    };

    // Determine proposal origin (`agent_assisted` vs `deterministic`) and fetch its approved
    // `diff_text` so destructive cleanup operations can verify the approved preview (#8).
    let (mode, approved_diff_text) = {
        let guard = ctx.state.ledger.lock().expect("runs-ledger mutex");
        let matched = guard
            .list_session_proposals(&ctx.manifest.session_id)
            .ok()
            .and_then(|props| {
                props
                    .into_iter()
                    .find(|p| p.proposal_id == ctx.manifest.proposal_id)
            });
        let is_agent_turn = matched
            .as_ref()
            .is_some_and(|p| p.origin == ProposalOrigin::AgentTurn);
        let diff_text = matched.and_then(|p| p.diff_text);
        let mode = if is_agent_turn {
            "agent_assisted"
        } else {
            "deterministic"
        };
        (mode, diff_text)
    };

    let now_ms = current_unix_ms();
    match op_kind {
        BootstrapHostOpKind::ProbePrerequisites => {
            let req: BootstrapProbeRequest = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        "B0",
                        "B0",
                        op_kind,
                        mode,
                        format!("invalid host.probe_prerequisites payload: {e}"),
                        now_ms,
                    );
                }
            };
            match ctx
                .state
                .bootstrap_backend
                .probe_status(ctx.state.state_dir.as_deref(), &req)
                .await
            {
                Ok(snapshot) => {
                    let details = scrub_json_value(
                        &serde_json::to_value(&snapshot).unwrap_or_else(|_| json!({})),
                    );
                    let summary = format!(
                        "op={} B0 probe verified (infrastructure_ready={}, agent_providers_ready={}, existing_host_detected={})",
                        ctx.operation_id,
                        snapshot.infrastructure_ready,
                        snapshot.agent_providers_ready,
                        snapshot.existing_host_detected
                    );
                    if let Err(err) = persist_post_mutation_records(
                        &ctx,
                        "B0",
                        "B0",
                        op_kind,
                        "verified",
                        mode,
                        Some(details),
                        "host",
                        "verified",
                        &summary,
                        None,
                        now_ms,
                    ) {
                        return ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: B0 probe succeeded, but failed to persist durable checkpoint/evidence: {err}",
                                ctx.operation_id
                            ),
                        };
                    }
                    ApprovalExecutionOutcome::Executed { summary }
                }
                Err(err) => fail_and_checkpoint(&ctx, "B0", "B0", op_kind, mode, err, now_ms),
            }
        }
        BootstrapHostOpKind::VerifyBootstrapSubstrate => {
            let req: VerifyBootstrapSubstratePayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        "B1",
                        "B1",
                        op_kind,
                        mode,
                        format!("invalid host.verify_bootstrap_substrate payload: {e}"),
                        now_ms,
                    );
                }
            };
            let pinned_digest = match parse_pinned_image_digest(&req.image_ref) {
                Ok(d) => d,
                Err(msg) => {
                    return fail_and_checkpoint(&ctx, "B1", "B1", op_kind, mode, msg, now_ms);
                }
            };
            if let Some(ref exp) = req.expected_digest_sha256 {
                let norm = exp
                    .trim()
                    .strip_prefix("sha256:")
                    .unwrap_or(exp.trim())
                    .to_ascii_lowercase();
                if norm != pinned_digest {
                    return fail_and_checkpoint(
                        &ctx,
                        "B1",
                        "B1",
                        op_kind,
                        mode,
                        format!(
                            "expected_digest_sha256 ('{exp}') does not match pinned digest in image_ref ('sha256:{pinned_digest}')"
                        ),
                        now_ms,
                    );
                }
            }
            let egress_network = req
                .egress_network
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_BOOTSTRAP_EGRESS_NETWORK);
            if !is_valid_bootstrap_egress_network(egress_network) {
                return fail_and_checkpoint(
                    &ctx,
                    "B1",
                    "B1",
                    op_kind,
                    mode,
                    format!(
                        "invalid egress_network '{egress_network}'; expected '{DEFAULT_BOOTSTRAP_EGRESS_NETWORK}' or 'tsf-bootstrap-egress-<profile>'"
                    ),
                    now_ms,
                );
            }
            match ctx
                .state
                .bootstrap_backend
                .verify_bootstrap_substrate(&req)
                .await
            {
                Ok(verify) => {
                    let created_net = verify
                        .details
                        .get("egress_network_created")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let verified_net = verify
                        .details
                        .get("egress_network")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| is_valid_bootstrap_egress_network(s))
                        .unwrap_or(egress_network)
                        .to_string();
                    finalize_verify_result(
                        &ctx,
                        "B1",
                        "B1",
                        op_kind,
                        mode,
                        Ok(verify),
                        created_net,
                        Some((
                            req.image_ref.trim(),
                            pinned_digest.as_str(),
                            verified_net.as_str(),
                        )),
                        now_ms,
                    )
                }
                Err(BootstrapSubstrateError::PreMutation(err)) => {
                    fail_and_checkpoint(&ctx, "B1", "B1", op_kind, mode, err, now_ms)
                }
                Err(BootstrapSubstrateError::PostMutationUncertain(err)) => {
                    // Spec #14: Docker egress network creation already mutated host Docker state;
                    // subsequent verification/checkpoint failure MUST return `Uncertain` (NEVER `Failed`).
                    let clean = scrub_secrets(&err);
                    let _ = record_bootstrap_checkpoint(
                        &ctx,
                        "B1",
                        "B1",
                        op_kind,
                        "failed",
                        mode,
                        None,
                        None,
                        Some(clean.clone()),
                        now_ms,
                    );
                    ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: Stage B1 egress network mutation encountered a post-creation failure: {clean}",
                            ctx.operation_id
                        ),
                    }
                }
            }
        }
        BootstrapHostOpKind::VerifySoftnetAndTemporalPin => {
            let req: VerifySoftnetAndTemporalPinPayload = match serde_json::from_value(payload_val)
            {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("invalid host.verify_softnet_and_temporal_pin payload: {e}"),
                        now_ms,
                    );
                }
            };
            let softnet_path = req
                .softnet_path
                .as_deref()
                .unwrap_or(DEFAULT_SOFTNET_PATH);
            if let Err(msg) = validate_allowlisted_softnet_path(softnet_path) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }
            let res = ctx
                .state
                .bootstrap_backend
                .verify_softnet_and_temporal_pin(&req)
                .await;
            finalize_verify_result(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                mode,
                res,
                false,
                None,
                now_ms,
            )
        }
        BootstrapHostOpKind::ConfigureIngressNetwork => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: ConfigureIngressNetworkPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("invalid host.configure_ingress_network payload: {e}"),
                        now_ms,
                    );
                }
            };
            // P1 #4: Serialize all `host.toml` read-modify-write operations under the shared
            // `<state_dir>/.host.toml.lock` `flock` guard and re-verify live `policy_revision`,
            // `diff_sha256`, and `resulting_host_toml_sha256` INSIDE the lock before writing!
            let _host_lock = match acquire_host_config_flock_async(state_dir).await {
                Ok(g) => g,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
            };
            if let Err(e) =
                revalidate_policy_revision_under_host_lock(state_dir, expected_policy_revision)
            {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    e,
                    now_ms,
                );
            }
            let cfg = match build_candidate_ingress_host_config(&req, Some(state_dir)) {
                Ok(c) => c,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
            };
            // Round-7 P1 #3 + Final P1 #4: Enforce `manifest.diff_sha256` against the CURRENT live
            // `host.toml` INSIDE `.host.toml.lock` BEFORE writing so any intervening modification
            // fails closed instead of silently clobbering `host.toml`!
            let live_diff = match render_ingress_host_config_diff(Some(state_dir), &cfg) {
                Ok(d) => d,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
            };
            let live_diff_sha256 = sha256_hex(scrub_secrets(&live_diff).as_bytes());
            if live_diff_sha256 != ctx.manifest.diff_sha256 {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    format!(
                        "host.toml drift detected before write: approved diff_sha256 '{}' does not match live diff_sha256 '{}'; re-draft and re-approve host.configure_ingress_network",
                        ctx.manifest.diff_sha256, live_diff_sha256
                    ),
                    now_ms,
                );
            }
            let rendered_post = match toml::to_string_pretty(&cfg) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("serialize candidate host.toml: {e}"),
                        now_ms,
                    );
                }
            };
            let actual_post_sha = sha256_hex(rendered_post.as_bytes());
            if let Some(expected_post_sha) = req
                .resulting_host_toml_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !actual_post_sha.eq_ignore_ascii_case(expected_post_sha)
            {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    format!(
                        "host.toml post-write digest drift detected inside lock: expected '{expected_post_sha}', candidate '{actual_post_sha}'; re-draft and re-approve host.configure_ingress_network"
                    ),
                    now_ms,
                );
            }
            if let Err(e) = write_host_config_atomic_0600(state_dir, &cfg) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    e,
                    now_ms,
                );
            }
            // Post-condition (P1 #1): re-read written `host.toml` inside `_host_lock` and verify
            // BOTH exact SHA-256 digest match against the approved candidate AND schema validity!
            if let Err(e) = verify_host_toml_readback_digest(state_dir, &actual_post_sha) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: wrote host.toml but post-condition verification failed: {e}",
                        ctx.operation_id
                    ),
                };
            }
            drop(_host_lock);
            let verify_details = json!({
                "ui_bind": cfg.ingress.ui_bind,
                "webhook_bind": cfg.ingress.webhook_bind,
                "lan_ip": cfg.ingress.lan_ip,
                "allowed_cidrs": cfg.ingress.ui_allowed_cidrs,
                "trusted_webhook_proxies": cfg.ingress.trusted_webhook_proxies,
                "webhook_url": cfg.ingress.webhook_url,
                "mirror_nas_host": req.mirror_nas_host,
                "host_toml_mode": "0600",
            });
            let summary = format!(
                "op={} updated host.toml ingress (ui_bind={}, allowed_cidrs={:?})",
                ctx.operation_id, cfg.ingress.ui_bind, cfg.ingress.ui_allowed_cidrs
            );
            if let Err(err) = persist_post_mutation_records(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                "verified",
                mode,
                Some(verify_details),
                "host:host.toml",
                "verified",
                &summary,
                None,
                now_ms,
            ) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: wrote host.toml ingress, but failed to persist durable checkpoint/evidence: {err}",
                        ctx.operation_id
                    ),
                };
            }
            ApprovalExecutionOutcome::Executed { summary }
        }
        BootstrapHostOpKind::InitKeychainAndSigning => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: InitKeychainAndSigningPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("invalid host.init_keychain_and_signing payload: {e}"),
                        now_ms,
                    );
                }
            };
            if let Err(msg) = validate_init_keychain_payload(&req) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }
            // P1 #4: Serialize `host.toml` updates under `.host.toml.lock` and revalidate
            // `policy_revision` inside the lock before mutating Keychain / `host.toml`.
            let _host_lock = match acquire_host_config_flock_async(state_dir).await {
                Ok(g) => g,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
            };
            if let Err(e) =
                revalidate_policy_revision_under_host_lock(state_dir, expected_policy_revision)
            {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    e,
                    now_ms,
                );
            }
            let res = ctx
                .state
                .bootstrap_backend
                .init_keychain_and_signing(state_dir, &req)
                .await;
            drop(_host_lock);
            finalize_verify_result(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                mode,
                res,
                true,
                None,
                now_ms,
            )
        }
        BootstrapHostOpKind::VerifyGitHubSshSigningKey => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: VerifyGitHubSshSigningKeyPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("invalid host.verify_github_ssh_signing_key payload: {e}"),
                        now_ms,
                    );
                }
            };
            if let Err(msg) = validate_verify_github_ssh_payload(&req, Some(state_dir)) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }
            let res = ctx
                .state
                .bootstrap_backend
                .verify_github_ssh_signing_key(state_dir, &req)
                .await;
            finalize_verify_result(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                mode,
                res,
                false,
                None,
                now_ms,
            )
        }
        BootstrapHostOpKind::ImportGitHubApp => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: ImportGitHubAppPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("invalid host.import_github_app payload: {e}"),
                        now_ms,
                    );
                }
            };
            if let Err(msg) = validate_import_github_app_payload(&req) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }
            let pinned_pem = if req.delete_pem {
                match verify_shred_path_in_approved_preview(
                    &ctx,
                    approved_diff_text.as_deref(),
                    "pem_path",
                    &req.pem_path,
                    ".pem",
                ) {
                    Ok(pin) => Some(pin),
                    Err(msg) => {
                        return fail_and_checkpoint(
                            &ctx,
                            op_kind.default_step_id(),
                            "B4",
                            op_kind,
                            mode,
                            msg,
                            now_ms,
                        );
                    }
                }
            } else {
                None
            };
            let pem_path = match validate_shreddable_secret_path("pem_path", &req.pem_path, ".pem") {
                Ok(p) => p,
                Err(msg) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        msg,
                        now_ms,
                    );
                }
            };
            let (pem_bytes_raw, pem_dev_ino) = match read_regular_file_nofollow(&pem_path, 65_536) {
                Ok(v) => v,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("failed to read GitHub App PEM '{}': {e}", pem_path.display()),
                        now_ms,
                    );
                }
            };
            let pem_bytes = Zeroizing::new(pem_bytes_raw);
            if let Some(ref pin) = pinned_pem {
                let actual_sha = sha256_hex(pem_bytes.as_slice());
                if pem_dev_ino != (pin.dev, pin.ino) || actual_sha != pin.sha256 {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!(
                            "refusing GitHub App PEM import/shred: '{}' changed identity or content since proposal approval",
                            pem_path.display()
                        ),
                        now_ms,
                    );
                }
            }
            let pem_preview = String::from_utf8_lossy(pem_bytes.as_slice());
            if !pem_preview.contains("-----BEGIN ") || !pem_preview.contains("PRIVATE KEY-----") {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    "PEM file does not contain a valid PEM private key header".into(),
                    now_ms,
                );
            }
            let webhook_secret = match random_hex(32) {
                Ok(s) => s,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        format!("generate webhook secret: {e}"),
                        now_ms,
                    );
                }
            };
            // P1 #4: Acquire `.host.toml.lock` BEFORE mutating Keychain or `host.toml` and
            // re-verify `policy_revision` inside the lock so concurrent `host.toml` mutations
            // never interleave or clobber one another!
            let _host_lock = match acquire_host_config_flock_async(state_dir).await {
                Ok(g) => g,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
            };
            if let Err(e) =
                revalidate_policy_revision_under_host_lock(state_dir, expected_policy_revision)
            {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B4",
                    op_kind,
                    mode,
                    e,
                    now_ms,
                );
            }
            let owner_key = req.owner.trim().to_ascii_lowercase();
            let import_res = match ctx
                .state
                .bootstrap_backend
                .import_github_app_secrets(
                    state_dir,
                    &owner_key,
                    pem_bytes.as_slice(),
                    webhook_secret.as_bytes(),
                )
                .await
            {
                Ok(r) => r,
                Err(KeychainImportError::PreMutation(e)) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B4",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
                Err(KeychainImportError::PostMutationUncertain(e)) => {
                    // Spec #10: Once the first Keychain write has started/succeeded, NEVER
                    // terminate as `Failed`! Enter `uncertain_reconciling`.
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: partial or ambiguous GitHub App Keychain write for '{owner_key}': {}",
                            ctx.operation_id,
                            scrub_secrets(&e)
                        ),
                    };
                }
            };

            // External Keychain mutation has succeeded; any subsequent error MUST return
            // `Uncertain` (NEVER terminal `Failed`) so crash recovery reconciles cleanly (#10/#12).
            let mut host_cfg = match load_or_parameterized_host_config(state_dir, None, None, None)
            {
                Ok(c) => c,
                Err(e) => {
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: imported GitHub App '{owner_key}' secrets into Keychain, but failed to load host.toml: {e}",
                            ctx.operation_id
                        ),
                    };
                }
            };
            host_cfg
                .github
                .apps
                .retain(|k, _| !k.trim().eq_ignore_ascii_case(&owner_key));
            host_cfg.github.apps.insert(
                owner_key.clone(),
                GitHubAppConfig {
                    app_slug: req.app_slug.trim().to_string(),
                    app_id: req.app_id,
                    installation_id: req.installation_id,
                    private_key_keychain_account: import_res.private_key_account.clone(),
                    webhook_secret_keychain_account: import_res.webhook_secret_account.clone(),
                },
            );
            if let Err(e) = write_host_config_atomic_0600(state_dir, &host_cfg) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: imported GitHub App '{owner_key}' secrets into Keychain, but failed to write host.toml: {e}",
                        ctx.operation_id
                    ),
                };
            }
            drop(_host_lock);

            let mut pem_shredded = false;
            if req.delete_pem {
                if let Err(e) =
                    zero_shred_file_with_pinned_identity(&pem_path, pinned_pem.as_ref())
                {
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: imported GitHub App '{owner_key}' into Keychain and host.toml, but failed to zero-shred PEM '{}': {e}",
                            ctx.operation_id,
                            pem_path.display()
                        ),
                    };
                }
                pem_shredded = true;
            }

            let verify_details = json!({
                "owner": owner_key,
                "app_slug": req.app_slug.trim(),
                "app_id": req.app_id,
                "installation_id": req.installation_id,
                "private_key_account": import_res.private_key_account,
                "webhook_secret_account": import_res.webhook_secret_account,
                "webhook_secret_generated": import_res.webhook_secret_generated,
                "pem_shredded": pem_shredded,
            });
            let summary = format!(
                "op={} imported GitHub App '{}' (owner={}, app_id={}, pem_shredded={pem_shredded})",
                ctx.operation_id,
                req.app_slug.trim(),
                owner_key,
                req.app_id
            );
            if let Err(err) = persist_post_mutation_records(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                "verified",
                mode,
                Some(verify_details),
                &format!("github-app:{owner_key}"),
                "verified",
                &summary,
                None,
                now_ms,
            ) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: imported GitHub App '{owner_key}' into Keychain and host.toml, but failed to persist durable checkpoint/evidence: {err}",
                        ctx.operation_id
                    ),
                };
            }
            ApprovalExecutionOutcome::Executed { summary }
        }
        BootstrapHostOpKind::ConfigureCliAuth => {
            let req: ConfigureCliAuthPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        "B2",
                        "B2",
                        op_kind,
                        mode,
                        format!("invalid host.configure_cli_auth payload: {e}"),
                        now_ms,
                    );
                }
            };
            let (stage, step_id) = match validate_configure_cli_auth_payload(&req) {
                Ok(pair) => pair,
                Err(e) => {
                    return fail_and_checkpoint(&ctx, "B2", "B2", op_kind, mode, e, now_ms);
                }
            };
            if req.skip {
                let verify_details = json!({
                    "skipped": true,
                    "routing_policy_version": ACTIVE_ROUTING_POLICY_VERSION,
                    "note": "0-CLI deterministic bootstrap mode (agent_providers_ready=false is valid)",
                });
                let summary = format!(
                    "op={} skipped CLI provider auth for 0-CLI deterministic bootstrap ({stage})",
                    ctx.operation_id
                );
                // Round-6 P2 #7: For B2 skip, persist BOTH B2 and B3 atomically in ONE SQLite
                // transaction AND write `bootstrap-checkpoint.json` (`b2_skipped = true`) BEFORE
                // writing durable `approval-evidence/<op_id>.json`!
                let persist_res: Result<(), String> = if stage == "B2" {
                    let b2_row = BootstrapStepRow {
                        step_id: step_id.to_string(),
                        stage: stage.to_string(),
                        op_kind: op_kind.canonical_name().to_string(),
                        status: "skipped".to_string(),
                        mode: mode.to_string(),
                        session_id: Some(ctx.manifest.session_id.clone()),
                        last_approval_id: Some(ctx.manifest.approval_id.clone()),
                        plan_json: None,
                        verify_json: serde_json::to_string(&scrub_json_value(&verify_details)).ok(),
                        error_message: None,
                        updated_at_ms: now_ms,
                    };
                    let b3_verify = json!({
                        "skipped": true,
                        "reason": "skipped automatically because B2 identity was skipped (0-CLI deterministic mode)",
                        "origin": mode,
                        "auto_skipped_by": "B2",
                    });
                    let b3_row = BootstrapStepRow {
                        step_id: "B3".to_string(),
                        stage: "B3".to_string(),
                        op_kind: op_kind.canonical_name().to_string(),
                        status: "skipped".to_string(),
                        mode: mode.to_string(),
                        session_id: Some(ctx.manifest.session_id.clone()),
                        last_approval_id: Some(ctx.manifest.approval_id.clone()),
                        plan_json: None,
                        verify_json: serde_json::to_string(&scrub_json_value(&b3_verify)).ok(),
                        error_message: None,
                        updated_at_ms: now_ms,
                    };
                    let sql_res = {
                        let guard = ctx
                            .state
                            .ledger
                            .lock()
                            .map_err(|_| "runs-ledger mutex poisoned".to_string());
                        guard.and_then(|g| {
                            tsf_adapters::session_runtime::upsert_bootstrap_steps_atomic(
                                &g,
                                &[b2_row, b3_row],
                            )
                            .map_err(|e| format!("atomic upsert bootstrap_steps B2+B3: {e}"))
                        })
                    };
                    sql_res.and_then(|()| {
                        if let Some(state_dir) = ctx.state.state_dir.as_deref() {
                            record_bootstrap_checkpoint_file(
                                state_dir,
                                &ctx,
                                step_id,
                                stage,
                                "skipped",
                                &summary,
                                None,
                                now_ms,
                            )?;
                            record_bootstrap_evidence(&ctx, state_dir, "host:cli-auth", "skipped")?;
                        }
                        Ok(())
                    })
                } else {
                    persist_post_mutation_records(
                        &ctx,
                        step_id,
                        stage,
                        op_kind,
                        "skipped",
                        mode,
                        Some(verify_details),
                        "host:cli-auth",
                        "skipped",
                        &summary,
                        None,
                        now_ms,
                    )
                };
                if let Err(err) = persist_res {
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: failed to persist CLI auth skip checkpoint/evidence: {err}",
                            ctx.operation_id
                        ),
                    };
                }
                return ApprovalExecutionOutcome::Executed { summary };
            }
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    step_id,
                    stage,
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let includes_agy = req
                .providers
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case("agy"));
            if (includes_agy || req.agy_token_src.is_some() || req.agy_scope_src.is_some())
                && let Err(msg) = verify_agy_sources_in_approved_preview(
                    &ctx,
                    approved_diff_text.as_deref(),
                    req.agy_token_src.as_deref(),
                    req.agy_scope_src.as_deref(),
                )
            {
                return fail_and_checkpoint(&ctx, step_id, stage, op_kind, mode, msg, now_ms);
            }
            let res = ctx
                .state
                .bootstrap_backend
                .configure_cli_auth(state_dir, &req)
                .await;
            finalize_verify_result(&ctx, step_id, stage, op_kind, mode, res, true, None, now_ms)
        }
        BootstrapHostOpKind::InstallAndStartServices => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    "B5",
                    "B5",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: InstallAndStartServicesPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        "B5",
                        "B5",
                        op_kind,
                        mode,
                        format!("invalid host.install_and_start_services payload: {e}"),
                        now_ms,
                    );
                }
            };
            if let Err(msg) = validate_install_and_start_services_payload(&req) {
                return fail_and_checkpoint(&ctx, "B5", "B5", op_kind, mode, msg, now_ms);
            }
            if req
                .temporal_config_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return fail_and_checkpoint(
                    &ctx,
                    "B5",
                    "B5",
                    op_kind,
                    mode,
                    "host.install_and_start_services requires a pinned absolute temporal_config_path bound at proposal creation time".into(),
                    now_ms,
                );
            }
            // P1 #4: Serialize service install/start against concurrent `host.toml` mutations
            // and revalidate `policy_revision` inside `.host.toml.lock`.
            let _host_lock = match acquire_host_config_flock_async(state_dir).await {
                Ok(g) => g,
                Err(e) => {
                    return fail_and_checkpoint(&ctx, "B5", "B5", op_kind, mode, e, now_ms);
                }
            };
            if let Err(e) =
                revalidate_policy_revision_under_host_lock(state_dir, expected_policy_revision)
            {
                return fail_and_checkpoint(&ctx, "B5", "B5", op_kind, mode, e, now_ms);
            }
            let res = ctx
                .state
                .bootstrap_backend
                .install_and_start_services(state_dir, &req)
                .await;
            drop(_host_lock);
            finalize_verify_result(&ctx, "B5", "B5", op_kind, mode, res, true, None, now_ms)
        }
        BootstrapHostOpKind::SetupSigningKeychain => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: SetupSigningKeychainPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!("invalid release.setup_signing_keychain payload: {e}"),
                        now_ms,
                    );
                }
            };
            let allowed_test_kc_dir = ctx
                .state
                .bootstrap_backend
                .allow_test_keychain_path_in_state_dir()
                .then_some(state_dir);
            if let Err(msg) =
                validate_setup_signing_keychain_payload_with_test_dir(&req, allowed_test_kc_dir)
            {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }
            let pinned_p12 = if let Some(ref p12_str) = req.temp_p12_path {
                match verify_shred_path_in_approved_preview(
                    &ctx,
                    approved_diff_text.as_deref(),
                    "temp_p12_path",
                    p12_str,
                    ".p12",
                ) {
                    Ok(pin) => Some(pin),
                    Err(msg) => {
                        return fail_and_checkpoint(
                            &ctx,
                            op_kind.default_step_id(),
                            "B5",
                            op_kind,
                            mode,
                            msg,
                            now_ms,
                        );
                    }
                }
            } else {
                None
            };
            // Spec #8 & #11: Only include a prior `operation_id` when the prior `bootstrap_steps`
            // row is strictly in `waiting_human` status AND matches `(project_id, keychain_path,
            // signer_user, payload_sha256, p12_sha256)`! Never allow an old `verified`/executed
            // receipt or a receipt from a different payload/.p12 to authorize shredding a new `.p12`.
            let current_approval_created_at_ms = {
                let guard = ctx.state.ledger.lock().expect("runs-ledger mutex");
                guard
                    .get_approval(&ctx.manifest.approval_id)
                    .ok()
                    .flatten()
                    .map(|rec| rec.created_at_ms)
                    .unwrap_or_else(|| {
                        ctx.manifest
                            .expires_at_ms
                            .saturating_sub(APPROVAL_MANIFEST_TTL_MS)
                    })
            };
            let current_p12_sha256 = pinned_p12.as_ref().map(|p| p.sha256.as_str());
            let mut allowed_operation_ids = vec![ctx.operation_id.to_string()];
            let mut min_verified_at_ms = current_approval_created_at_ms;
            if let Ok(rows) = ctx
                .state
                .ledger
                .lock()
                .expect("runs-ledger mutex")
                .list_bootstrap_steps()
                && let Some(prev) = rows
                    .into_iter()
                    .find(|r| r.step_id == op_kind.default_step_id())
                && prev.status == "waiting_human"
                && let Some(raw_verify) = prev.verify_json
                && let Ok(val) = serde_json::from_str::<Value>(&raw_verify)
            {
                let prev_project_ok = val
                    .get("project_id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim() == req.project_id.trim());
                let prev_kc_ok = val
                    .get("signing_keychain_path")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim() == req.signing_keychain_path.trim());
                let prev_user_ok = val
                    .get("signing_user")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim() == req.signing_user.trim());
                let prev_payload_ok = val
                    .get("payload_sha256")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(&ctx.manifest.payload_sha256));
                let prev_p12_opt = val
                    .get("p12_sha256")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let prev_p12_ok = match (current_p12_sha256, prev_p12_opt) {
                    (Some(cur), Some(prev_sha)) => cur.eq_ignore_ascii_case(prev_sha),
                    (None, None) => true,
                    _ => false,
                };
                if prev_project_ok
                    && prev_kc_ok
                    && prev_user_ok
                    && prev_payload_ok
                    && prev_p12_ok
                    && let Some(prev_op) = val.get("operation_id").and_then(Value::as_str)
                    && !prev_op.trim().is_empty()
                {
                    if !allowed_operation_ids.iter().any(|s| s == prev_op) {
                        allowed_operation_ids.push(prev_op.to_string());
                    }
                    if let Some(prev_created) =
                        val.get("approval_created_at_ms").and_then(Value::as_i64)
                    {
                        min_verified_at_ms = min_verified_at_ms.min(prev_created);
                    }
                }
            }
            let binding = SigningKeychainVerifyBinding {
                operation_id: ctx.operation_id,
                allowed_operation_ids: &allowed_operation_ids,
                payload_sha256: &ctx.manifest.payload_sha256,
                p12_sha256: current_p12_sha256,
                min_verified_at_ms,
                now_ms,
            };
            let mut res = ctx
                .state
                .bootstrap_backend
                .verify_release_signing_keychain_with_binding(state_dir, &req, binding)
                .await;

            // Security fix (Spec §5.4, #4/#8/#11): zero-shred approved temporary .p12 copy via
            // O_NOFOLLOW regular-file + pinned (dev, ino, sha256) verification once verified!
            let mut shredded_p12 = false;
            if let Ok(ref mut verify) = res
                && verify.verified
                && let Some(ref pin) = pinned_p12
            {
                match fs::symlink_metadata(&pin.canonical_path) {
                    Ok(_) => {
                        if let Err(e) =
                            zero_shred_file_with_pinned_identity(&pin.canonical_path, Some(pin))
                        {
                            return ApprovalExecutionOutcome::Uncertain {
                                reason: format!(
                                    "op={}: signing Keychain verified, but failed to zero-shred temporary .p12 '{}': {e}",
                                    ctx.operation_id,
                                    pin.canonical_path.display()
                                ),
                            };
                        }
                        shredded_p12 = true;
                        if let Some(obj) = verify.details.as_object_mut() {
                            obj.insert("temp_p12_shredded".into(), json!(true));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: signing Keychain verified, but failed to inspect temporary .p12 '{}': {err}",
                                ctx.operation_id,
                                pin.canonical_path.display()
                            ),
                        };
                    }
                }
            }

            finalize_verify_result(
                &ctx,
                op_kind.default_step_id(),
                "B5",
                op_kind,
                mode,
                res,
                shredded_p12,
                None,
                now_ms,
            )
        }
        BootstrapHostOpKind::ImportAscKey => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: ImportAscKeyPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!("invalid release.import_asc_key payload: {e}"),
                        now_ms,
                    );
                }
            };
            if let Err(msg) = validate_import_asc_key_payload(&req) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }
            let pinned_p8 = if req.shred_source {
                match verify_shred_path_in_approved_preview(
                    &ctx,
                    approved_diff_text.as_deref(),
                    "p8_path",
                    &req.p8_path,
                    ".p8",
                ) {
                    Ok(pin) => Some(pin),
                    Err(msg) => {
                        return fail_and_checkpoint(
                            &ctx,
                            op_kind.default_step_id(),
                            "B5",
                            op_kind,
                            mode,
                            msg,
                            now_ms,
                        );
                    }
                }
            } else {
                None
            };
            let p8_path = match validate_shreddable_secret_path("p8_path", &req.p8_path, ".p8") {
                Ok(p) => p,
                Err(msg) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        msg,
                        now_ms,
                    );
                }
            };
            let (raw_bytes_vec, p8_dev_ino) = match read_regular_file_nofollow(&p8_path, 32_768) {
                Ok(v) => v,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!("failed to read ASC .p8 file '{}': {e}", p8_path.display()),
                        now_ms,
                    );
                }
            };
            let raw_bytes = Zeroizing::new(raw_bytes_vec);
            if let Some(ref pin) = pinned_p8 {
                let actual_sha = sha256_hex(raw_bytes.as_slice());
                if p8_dev_ino != (pin.dev, pin.ino) || actual_sha != pin.sha256 {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!(
                            "refusing ASC .p8 import/shred: '{}' changed identity or content since proposal approval",
                            p8_path.display()
                        ),
                        now_ms,
                    );
                }
            }
            let pem_text = match String::from_utf8(raw_bytes.to_vec()) {
                Ok(t) => Zeroizing::new(t),
                Err(_) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        "App Store Connect .p8 file is not valid UTF-8 PEM".into(),
                        now_ms,
                    );
                }
            };
            // Strictly validate ES256 PKCS#8 private key & test JWT minting in memory (never log key/JWT!)
            let stored_key = match StoredAscKey::new(&req.key_id, &req.issuer_id, pem_text) {
                Ok(k) => k,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!("ES256 PKCS#8 .p8 validation failed: {e}"),
                        now_ms,
                    );
                }
            };
            let now_secs = tsf_adapters::time::current_unix_secs();
            if let Err(e) = mint_asc_jwt(
                &stored_key.key_id,
                &stored_key.issuer_id,
                stored_key.private_key_pem.as_bytes(),
                now_secs,
                ASC_JWT_DEFAULT_TTL_SECS,
            ) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    format!("ES256 JWT mint check failed: {e}"),
                    now_ms,
                );
            }
            let payload_bytes = match stored_key.to_keychain_bytes() {
                Ok(b) => b,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!("serialize ASC Keychain payload: {e}"),
                        now_ms,
                    );
                }
            };
            let account = asc_keychain_account(req.project_id.trim());
            let import_res = match ctx
                .state
                .bootstrap_backend
                .import_asc_key_secret(
                    state_dir,
                    req.project_id.trim(),
                    &account,
                    payload_bytes.as_slice(),
                    req.asc_app_id.trim(),
                    &stored_key,
                )
                .await
            {
                Ok(r) => r,
                Err(KeychainImportError::PreMutation(e)) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        e,
                        now_ms,
                    );
                }
                Err(KeychainImportError::PostMutationUncertain(e)) => {
                    // Spec #9: Once ASC Keychain write / partition-list mutation begins, NEVER
                    // terminate as `Failed`! Enter `uncertain_reconciling`.
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: partial or ambiguous ASC Keychain write for '{}': {}",
                            ctx.operation_id,
                            req.project_id.trim(),
                            scrub_secrets(&e)
                        ),
                    };
                }
            };

            let mut source_shredded = false;
            if req.shred_source {
                if let Err(e) =
                    zero_shred_file_with_pinned_identity(&p8_path, pinned_p8.as_ref())
                {
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: imported ASC key for '{}' into Keychain, but failed to zero-shred source '{}': {e}",
                            ctx.operation_id,
                            req.project_id.trim(),
                            p8_path.display()
                        ),
                    };
                }
                source_shredded = true;
            }

            let verify_details = json!({
                "project_id": req.project_id.trim(),
                "key_id": req.key_id.trim(),
                "issuer_id": req.issuer_id.trim(),
                "asc_app_id": req.asc_app_id.trim(),
                "keychain_account": import_res.keychain_account,
                "asc_probe_ok": import_res.asc_probe_ok,
                "source_shredded": source_shredded,
            });
            let summary = format!(
                "op={} imported ES256 ASC key '{}' for '{}' (account={}, source_shredded={source_shredded})",
                ctx.operation_id,
                req.key_id.trim(),
                req.project_id.trim(),
                import_res.keychain_account
            );
            if let Err(err) = persist_post_mutation_records(
                &ctx,
                op_kind.default_step_id(),
                "B5",
                op_kind,
                "verified",
                mode,
                Some(verify_details),
                &format!("release:asc-key:{}", req.project_id.trim()),
                "verified",
                &summary,
                None,
                now_ms,
            ) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: imported ASC key for '{}' into Keychain, but failed to persist durable checkpoint/evidence: {err}",
                        ctx.operation_id,
                        req.project_id.trim()
                    ),
                };
            }
            ApprovalExecutionOutcome::Executed { summary }
        }
        BootstrapHostOpKind::ConfigureProjectTestFlight => {
            let Some(state_dir) = ctx.state.state_dir.as_deref() else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    "host state_dir not configured".into(),
                    now_ms,
                );
            };
            let req: ConfigureProjectTestFlightPayload = match serde_json::from_value(payload_val) {
                Ok(r) => r,
                Err(e) => {
                    return fail_and_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        mode,
                        format!("invalid release.configure_project_testflight payload: {e}"),
                        now_ms,
                    );
                }
            };
            if let Err(msg) = validate_configure_testflight_payload(&req) {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    msg,
                    now_ms,
                );
            }

            // Spec #17: Unconditionally require manifest.registry_revision CAS token!
            let Some(expected_manifest_rev) = ctx
                .manifest
                .registry_revision
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            else {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    "409 conflict: release.configure_project_testflight requires a non-empty manifest.registry_revision CAS token".into(),
                    now_ms,
                );
            };
            if let Some(ref payload_rev) = req.expected_registry_revision
                && !payload_rev.trim().is_empty()
                && payload_rev.trim() != expected_manifest_rev
            {
                return fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    format!(
                        "409 conflict: payload expected_registry_revision ('{}') does not match manifest registry_revision ('{expected_manifest_rev}')",
                        payload_rev.trim()
                    ),
                    now_ms,
                );
            }

            enum TestFlightWriteErr {
                PreMutation(String),
                PostMutation(String),
            }

            let state_dir_owned = state_dir.to_path_buf();
            let op_id = ctx.operation_id.to_string();
            let approval_id = ctx.manifest.approval_id.clone();
            let op_name = ctx.manifest.operation.clone();
            let target = ctx.manifest.target.clone();
            let payload_sha256 = ctx.manifest.payload_sha256.clone();
            let diff_sha256 = ctx.manifest.diff_sha256.clone();
            let req_clone = req.clone();

            let write_res = tokio::task::spawn_blocking(
                move || -> Result<(String, Vec<String>), TestFlightWriteErr> {
                    let lock = RegistryFlockGuard::acquire(&state_dir_owned)
                        .map_err(TestFlightWriteErr::PreMutation)?;
                    let (mut cfg, _raw, current_rev) =
                        read_projects_toml_raw_and_rev(&state_dir_owned)
                            .map_err(|(_, m)| TestFlightWriteErr::PreMutation(m))?;
                    if expected_manifest_rev != current_rev {
                        return Err(TestFlightWriteErr::PreMutation(format!(
                            "409 conflict: projects.toml registry_revision mismatch: expected '{expected_manifest_rev}', current '{current_rev}'"
                        )));
                    }
                    let Some(project) = cfg
                        .projects
                        .iter_mut()
                        .find(|p| p.project_id == req_clone.project_id.trim())
                    else {
                        return Err(TestFlightWriteErr::PreMutation(format!(
                            "project '{}' not found in projects.toml",
                            req_clone.project_id.trim()
                        )));
                    };
                    project.testflight = Some(req_clone.testflight.clone());
                    let after_toml = cfg
                        .to_toml_string()
                        .map_err(|e| TestFlightWriteErr::PreMutation(format!("render projects.toml: {e}")))?;
                    let new_rev = format!("sha256:{}", sha256_hex(after_toml.as_bytes()));
                    write_projects_toml_rendered_unlocked(&state_dir_owned, &after_toml, &lock)
                        .map_err(TestFlightWriteErr::PreMutation)?;

                    // External projects.toml write succeeded; any failure below MUST be Uncertain (#12).
                    let reparsed = ProjectsConfig::from_toml_str(
                        &fs::read_to_string(state_dir_owned.join("projects.toml"))
                            .map_err(|e| TestFlightWriteErr::PostMutation(format!("re-read projects.toml: {e}")))?,
                    )
                    .map_err(|e| TestFlightWriteErr::PostMutation(format!("re-parse projects.toml: {e}")))?;
                    let tf_verified = reparsed
                        .projects
                        .iter()
                        .find(|p| p.project_id == req_clone.project_id.trim())
                        .and_then(|p| p.testflight.as_ref())
                        .ok_or_else(|| {
                            TestFlightWriteErr::PostMutation(
                                "testflight block missing after write".to_string(),
                            )
                        })?;
                    tf_verified
                        .validate_profile_bundle_ids(req_clone.project_id.trim())
                        .map_err(|e| TestFlightWriteErr::PostMutation(e.to_string()))?;

                    let evidence = ApprovalExecutionEvidence {
                        operation_id: op_id,
                        approval_id,
                        operation: op_name,
                        target,
                        payload_sha256,
                        diff_sha256,
                        project_id: req_clone.project_id.trim().to_string(),
                        previous_registry_revision: current_rev,
                        resulting_registry_revision: new_rev.clone(),
                        reconciled_repos: Vec::new(),
                        recorded_at_ms: current_unix_ms(),
                    };
                    write_approval_evidence_unlocked(&state_dir_owned, &evidence, &lock)
                        .map_err(TestFlightWriteErr::PostMutation)?;
                    let profile_keys: Vec<String> = tf_verified.profiles.keys().cloned().collect();
                    Ok((new_rev, profile_keys))
                },
            )
            .await;

            match write_res {
                Ok(Ok((new_rev, profile_keys))) => {
                    let verify_details = json!({
                        "project_id": req.project_id.trim(),
                        "registry_revision": new_rev,
                        "profile_bundle_ids": profile_keys,
                        "enabled": req.testflight.enabled,
                    });
                    let summary = format!(
                        "op={} configured [projects.testflight] for '{}' ({new_rev}, profiles={:?})",
                        ctx.operation_id,
                        req.project_id.trim(),
                        profile_keys
                    );
                    if let Err(err) = record_bootstrap_checkpoint(
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        op_kind,
                        "verified",
                        mode,
                        None,
                        Some(verify_details),
                        None,
                        now_ms,
                    ) {
                        return ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: updated projects.toml for '{}', but failed to persist SQLite bootstrap checkpoint: {err}",
                                ctx.operation_id,
                                req.project_id.trim()
                            ),
                        };
                    }
                    if let Err(err) = record_bootstrap_checkpoint_file(
                        state_dir,
                        &ctx,
                        op_kind.default_step_id(),
                        "B5",
                        "verified",
                        &summary,
                        None,
                        now_ms,
                    ) {
                        return ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: updated projects.toml for '{}', but failed to persist bootstrap-checkpoint.json: {err}",
                                ctx.operation_id,
                                req.project_id.trim()
                            ),
                        };
                    }
                    ApprovalExecutionOutcome::Executed { summary }
                }
                Ok(Err(TestFlightWriteErr::PreMutation(err))) => fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    err,
                    now_ms,
                ),
                Ok(Err(TestFlightWriteErr::PostMutation(err))) => {
                    ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: projects.toml mutated for '{}', but post-write verification/evidence failed: {err}",
                            ctx.operation_id,
                            req.project_id.trim()
                        ),
                    }
                }
                Err(err) => ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: testflight projects.toml task join failed: {err}",
                        ctx.operation_id
                    ),
                },
            }
        }
    }
}

/// Synchronously reconcile an interrupted `uncertain_reconciling` bootstrap host operation (#12).
///
/// Order of verification (never produces false `Failed`):
/// 1. Durable `<state_dir>/approval-evidence/<operation_id>.json` with strict 6-field manifest binding.
/// 2. Durable `<state_dir>/bootstrap-checkpoint.json` `operations[operation_id]` with strict 6-field binding.
/// 3. Deterministic live host state probes (`host.toml` / `projects.toml`) for operations whose
///    post-mutation content is uniquely verifiable when the crash occurred before evidence/checkpoint write.
/// 4. Otherwise returns `StillUncertain`.
pub fn reconcile_bootstrap_operation_blocking(
    operation_id: &str,
    manifest: &ApprovalManifest,
    canonical_payload: &str,
    state_dir: &Path,
) -> ApprovalReconciliationOutcome {
    let Some(op_kind) = BootstrapHostOpKind::parse(&manifest.operation) else {
        return ApprovalReconciliationOutcome::StillUncertain {
            diagnostic: format!(
                "operation '{}' is not a bootstrap host operation",
                manifest.operation
            ),
        };
    };

    // 1. Check durable approval-evidence/<operation_id>.json first.
    if let Some(ev) = read_bootstrap_approval_evidence(state_dir, operation_id) {
        if ev.operation_id == operation_id
            && ev.approval_id == manifest.approval_id
            && ev.operation == manifest.operation
            && ev.target == manifest.target
            && ev.payload_sha256 == manifest.payload_sha256
            && ev.diff_sha256 == manifest.diff_sha256
        {
            return ApprovalReconciliationOutcome::Executed {
                summary: format!(
                    "reconciled from durable approval-evidence: op={} ({}, state={})",
                    ev.operation_id, ev.operation, ev.resulting_registry_revision
                ),
            };
        }
        return ApprovalReconciliationOutcome::StillUncertain {
            diagnostic: format!(
                "durable approval-evidence for op={operation_id} failed strict manifest binding check"
            ),
        };
    }

    // 2. Check durable bootstrap-checkpoint.json recording operation_id.
    if let Ok(Some(cp)) = read_bootstrap_checkpoint_file(state_dir)
        && let Some(rec) = cp.operations.get(operation_id)
    {
        if rec.operation_id == operation_id
            && rec.approval_id == manifest.approval_id
            && rec.operation == manifest.operation
            && rec.target == manifest.target
            && rec.payload_sha256 == manifest.payload_sha256
            && rec.diff_sha256 == manifest.diff_sha256
            && matches!(rec.status.as_str(), "verified" | "skipped")
        {
            return ApprovalReconciliationOutcome::Executed {
                summary: format!(
                    "reconciled from durable bootstrap-checkpoint.json: {}",
                    rec.summary
                ),
            };
        }
        return ApprovalReconciliationOutcome::StillUncertain {
            diagnostic: format!(
                "bootstrap-checkpoint.json record for op={operation_id} failed strict manifest binding or status check"
            ),
        };
    }

    // 3. Crash window between external host mutation and durable evidence/checkpoint write:
    //    probe deterministically verifiable local host state ONLY when canonical_payload matches
    //    manifest.payload_sha256.
    if !canonical_payload.is_empty()
        && sha256_hex(canonical_payload.as_bytes()) == manifest.payload_sha256
    {
        match op_kind {
            BootstrapHostOpKind::ConfigureIngressNetwork => {
                // P2 #5: Verify live `<state_dir>/host.toml` SHA-256 directly against the
                // approved post-write digest (`resulting_host_toml_sha256`) persisted at proposal
                // creation time (NEVER reconstructing expected state from the already-mutated
                // live file!).
                if let Ok(req) =
                    serde_json::from_str::<ConfigureIngressNetworkPayload>(canonical_payload)
                    && let Some(expected_post_sha) = req
                        .resulting_host_toml_sha256
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    && let Ok(raw) = fs::read_to_string(state_dir.join("host.toml"))
                    && sha256_hex(raw.as_bytes()).eq_ignore_ascii_case(expected_post_sha)
                    && let Ok(live) = HostConfig::from_toml_str(&raw)
                {
                    return ApprovalReconciliationOutcome::Executed {
                        summary: format!(
                            "reconciled from live host.toml SHA-256 ({expected_post_sha}): op={operation_id} (ui_bind={}, ops_repo={})",
                            live.ingress.ui_bind, live.observability.ops_repo
                        ),
                    };
                }
            }
            BootstrapHostOpKind::ConfigureProjectTestFlight => {
                if let Ok(req) =
                    serde_json::from_str::<ConfigureProjectTestFlightPayload>(canonical_payload)
                    && let Ok((live_cfg, _raw, live_rev)) =
                        read_projects_toml_raw_and_rev(state_dir)
                    && manifest.registry_revision.as_deref() != Some(live_rev.as_str())
                    && live_cfg
                        .projects
                        .iter()
                        .find(|p| p.project_id == req.project_id.trim())
                        .and_then(|p| p.testflight.as_ref())
                        == Some(&req.testflight)
                {
                    return ApprovalReconciliationOutcome::Executed {
                        summary: format!(
                            "reconciled from live projects.toml TestFlight state: op={operation_id} (project={}, rev={live_rev})",
                            req.project_id.trim()
                        ),
                    };
                }
            }
            // Spec #10: NEVER reconcile `host.import_github_app` from `host.toml` identifiers alone!
            // Without matching durable `approval-evidence/<op_id>.json` or `bootstrap-checkpoint.json`
            // proving BOTH Keychain items + host.toml succeeded for this exact `operation_id`,
            // ALWAYS remain `StillUncertain`.
            BootstrapHostOpKind::ImportGitHubApp => {}
            _ => {}
        }
    }

    ApprovalReconciliationOutcome::StillUncertain {
        diagnostic: format!(
            "no durable evidence, checkpoint, or conclusive post-mutation host state found for op={operation_id} ({}); keeping uncertain_reconciling",
            manifest.operation
        ),
    }
}

fn read_bootstrap_approval_evidence(
    state_dir: &Path,
    operation_id: &str,
) -> Option<ApprovalExecutionEvidence> {
    let trimmed = operation_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return None;
    }
    let path = state_dir
        .join("approval-evidence")
        .join(format!("{trimmed}.json"));
    let raw = fs::read_to_string(&path).ok()?;
    let ev: ApprovalExecutionEvidence = serde_json::from_str(&raw).ok()?;
    (ev.operation_id == operation_id).then_some(ev)
}

// ---------------------------------------------------------------------------
// Internal Validation, File I/O, Shredding & Checkpoint Helpers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn finalize_verify_result(
    ctx: &ApprovalExecutionContext<'_>,
    step_id: &str,
    stage: &str,
    op_kind: BootstrapHostOpKind,
    mode: &str,
    res: Result<HostOpVerifyResult, String>,
    mutates_host_state: bool,
    b1_verified_substrate: Option<(&str, &str, &str)>,
    now_ms: i64,
) -> ApprovalExecutionOutcome {
    match res {
        Ok(verify) if verify.verified => {
            let clean_details = scrub_json_value(&verify.details);
            let summary = format!("op={} {}", ctx.operation_id, scrub_secrets(&verify.summary));
            if let Err(err) = persist_post_mutation_records(
                ctx,
                step_id,
                stage,
                op_kind,
                "verified",
                mode,
                Some(clean_details),
                &ctx.manifest.target,
                "verified",
                &summary,
                b1_verified_substrate,
                now_ms,
            ) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: operation succeeded, but failed to persist durable checkpoint/evidence: {err}",
                        ctx.operation_id
                    ),
                };
            }
            ApprovalExecutionOutcome::Executed { summary }
        }
        Ok(verify) if verify.waiting_human => {
            let plan = verify
                .manual_instructions
                .as_ref()
                .map(|m| json!({ "manual_instructions": scrub_secrets(m) }));
            let clean_details = scrub_json_value(&verify.details);
            let clean_summary = scrub_secrets(&verify.summary);
            let _ = record_bootstrap_checkpoint(
                ctx,
                step_id,
                stage,
                op_kind,
                "waiting_human",
                mode,
                plan,
                Some(clean_details),
                Some(clean_summary.clone()),
                now_ms,
            );
            let reason = match verify.manual_instructions {
                Some(cmd) => format!(
                    "op={}: {} | manual_instructions: {}",
                    ctx.operation_id,
                    clean_summary,
                    scrub_secrets(&cmd)
                ),
                None => format!("op={}: {clean_summary}", ctx.operation_id),
            };
            ApprovalExecutionOutcome::Failed { reason }
        }
        Ok(verify) => {
            if mutates_host_state {
                let clean = scrub_secrets(&verify.summary);
                let _ = record_bootstrap_checkpoint(
                    ctx,
                    step_id,
                    stage,
                    op_kind,
                    "failed",
                    mode,
                    None,
                    None,
                    Some(clean.clone()),
                    now_ms,
                );
                ApprovalExecutionOutcome::Uncertain {
                    reason: format!("op={}: {clean}", ctx.operation_id),
                }
            } else {
                fail_and_checkpoint(ctx, step_id, stage, op_kind, mode, verify.summary, now_ms)
            }
        }
        Err(err) => {
            if mutates_host_state {
                let clean = scrub_secrets(&err);
                let _ = record_bootstrap_checkpoint(
                    ctx,
                    step_id,
                    stage,
                    op_kind,
                    "failed",
                    mode,
                    None,
                    None,
                    Some(clean.clone()),
                    now_ms,
                );
                ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: mutating host operation encountered an ambiguous failure: {clean}",
                        ctx.operation_id
                    ),
                }
            } else {
                fail_and_checkpoint(ctx, step_id, stage, op_kind, mode, err, now_ms)
            }
        }
    }
}

fn fail_and_checkpoint(
    ctx: &ApprovalExecutionContext<'_>,
    step_id: &str,
    stage: &str,
    op_kind: BootstrapHostOpKind,
    mode: &str,
    reason: String,
    now_ms: i64,
) -> ApprovalExecutionOutcome {
    let clean_reason = scrub_secrets(&reason);
    let _ = record_bootstrap_checkpoint(
        ctx,
        step_id,
        stage,
        op_kind,
        "failed",
        mode,
        None,
        None,
        Some(clean_reason.clone()),
        now_ms,
    );
    ApprovalExecutionOutcome::Failed {
        reason: format!("op={}: {clean_reason}", ctx.operation_id),
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_post_mutation_records(
    ctx: &ApprovalExecutionContext<'_>,
    step_id: &str,
    stage: &str,
    op_kind: BootstrapHostOpKind,
    status: &str,
    mode: &str,
    verify_val: Option<Value>,
    evidence_target_label: &str,
    evidence_resulting_state: &str,
    summary: &str,
    b1_verified_substrate: Option<(&str, &str, &str)>,
    now_ms: i64,
) -> Result<(), String> {
    record_bootstrap_checkpoint(
        ctx,
        step_id,
        stage,
        op_kind,
        status,
        mode,
        None,
        verify_val,
        None,
        now_ms,
    )?;
    if let Some(state_dir) = ctx.state.state_dir.as_deref() {
        record_bootstrap_checkpoint_file(
            state_dir,
            ctx,
            step_id,
            stage,
            status,
            summary,
            b1_verified_substrate,
            now_ms,
        )?;
        record_bootstrap_evidence(ctx, state_dir, evidence_target_label, evidence_resulting_state)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_bootstrap_checkpoint(
    ctx: &ApprovalExecutionContext<'_>,
    step_id: &str,
    stage: &str,
    op_kind: BootstrapHostOpKind,
    status: &str,
    mode: &str,
    plan_val: Option<Value>,
    verify_val: Option<Value>,
    error_message: Option<String>,
    now_ms: i64,
) -> Result<(), String> {
    let row = BootstrapStepRow {
        step_id: step_id.to_string(),
        stage: stage.to_string(),
        op_kind: op_kind.canonical_name().to_string(),
        status: status.to_string(),
        mode: mode.to_string(),
        session_id: Some(ctx.manifest.session_id.clone()),
        last_approval_id: Some(ctx.manifest.approval_id.clone()),
        plan_json: plan_val
            .map(|v| scrub_json_value(&v))
            .and_then(|v| serde_json::to_string(&v).ok()),
        verify_json: verify_val
            .map(|v| scrub_json_value(&v))
            .and_then(|v| serde_json::to_string(&v).ok()),
        error_message: error_message.map(|s| scrub_secrets(&s)),
        updated_at_ms: now_ms,
    };
    let guard = ctx
        .state
        .ledger
        .lock()
        .map_err(|_| "runs-ledger mutex poisoned".to_string())?;
    guard
        .upsert_bootstrap_step(&row)
        .map_err(|e| format!("upsert bootstrap_steps '{step_id}': {e}"))
}

#[allow(clippy::too_many_arguments)]
fn record_bootstrap_checkpoint_file(
    state_dir: &Path,
    ctx: &ApprovalExecutionContext<'_>,
    step_id: &str,
    stage: &str,
    status: &str,
    summary: &str,
    b1_verified_substrate: Option<(&str, &str, &str)>,
    now_ms: i64,
) -> Result<(), String> {
    let mut cp = read_bootstrap_checkpoint_file(state_dir)?
        .unwrap_or_else(|| BootstrapCheckpointFile {
            version: 1,
            ..Default::default()
        });
    cp.version = 1;
    cp.updated_at_ms = now_ms;
    if stage == "B2" {
        if status == "skipped" {
            cp.b2_skipped = true;
        } else if status == "verified" {
            cp.b2_skipped = false;
        }
    }
    if let Some((image_ref, digest_hex, egress_network)) = b1_verified_substrate {
        cp.verified_bootstrap_image = Some(image_ref.to_string());
        cp.verified_bootstrap_image_digest = Some(format!("sha256:{digest_hex}"));
        if is_valid_bootstrap_egress_network(egress_network) {
            cp.verified_bootstrap_egress_network = Some(egress_network.to_string());
        }
    }
    cp.operations.insert(
        ctx.operation_id.to_string(),
        BootstrapCheckpointOpRecord {
            operation_id: ctx.operation_id.to_string(),
            approval_id: ctx.manifest.approval_id.clone(),
            operation: ctx.manifest.operation.clone(),
            target: ctx.manifest.target.clone(),
            payload_sha256: ctx.manifest.payload_sha256.clone(),
            diff_sha256: ctx.manifest.diff_sha256.clone(),
            step_id: step_id.to_string(),
            stage: stage.to_string(),
            status: status.to_string(),
            summary: scrub_secrets(summary),
            recorded_at_ms: now_ms,
        },
    );
    write_bootstrap_checkpoint_file_atomic_0600(state_dir, &cp)
}

fn set_bootstrap_checkpoint_b2_skipped(
    state_dir: &Path,
    b2_skipped: bool,
    now_ms: i64,
) -> Result<(), String> {
    let mut cp = read_bootstrap_checkpoint_file(state_dir)?.unwrap_or_else(|| {
        BootstrapCheckpointFile {
            version: 1,
            ..Default::default()
        }
    });
    cp.version = 1;
    cp.b2_skipped = b2_skipped;
    cp.updated_at_ms = now_ms;
    write_bootstrap_checkpoint_file_atomic_0600(state_dir, &cp)
}

fn record_bootstrap_evidence(
    ctx: &ApprovalExecutionContext<'_>,
    state_dir: &Path,
    target_label: &str,
    resulting_state: &str,
) -> Result<(), String> {
    let evidence = ApprovalExecutionEvidence {
        operation_id: ctx.operation_id.to_string(),
        approval_id: ctx.manifest.approval_id.clone(),
        operation: ctx.manifest.operation.clone(),
        target: ctx.manifest.target.clone(),
        payload_sha256: ctx.manifest.payload_sha256.clone(),
        diff_sha256: ctx.manifest.diff_sha256.clone(),
        project_id: target_label.to_string(),
        previous_registry_revision: ctx
            .manifest
            .registry_revision
            .clone()
            .unwrap_or_else(|| "none".into()),
        resulting_registry_revision: resulting_state.to_string(),
        reconciled_repos: Vec::new(),
        recorded_at_ms: current_unix_ms(),
    };
    write_approval_evidence_standalone(state_dir, &evidence)
}

fn build_stage_summaries(rows: &[BootstrapStepRow]) -> Vec<BootstrapStageStatusDto> {
    ORDERED_STAGES
        .iter()
        .map(|&(stage_id, name, optional)| {
            if stage_id == "B4" {
                let b4_rows: Vec<&BootstrapStepRow> =
                    rows.iter().filter(|r| r.stage == "B4").collect();
                let direct_b4 = b4_rows.iter().find(|r| r.step_id == "B4").copied();
                let any_failed = b4_rows.iter().any(|r| r.status == "failed");
                let all_core_verified = B4_REQUIRED_STEP_IDS.iter().all(|req_id| {
                    b4_rows
                        .iter()
                        .any(|r| r.step_id == *req_id && r.status == "verified")
                });
                let any_activity = !b4_rows.is_empty();
                let status = if any_failed {
                    "failed"
                } else if all_core_verified
                    || direct_b4.is_some_and(|r| r.status == "verified")
                {
                    "completed"
                } else if any_activity {
                    "in_progress"
                } else {
                    "pending"
                };
                let latest = b4_rows.iter().max_by_key(|r| r.updated_at_ms).copied();
                let completed_substeps: Vec<&str> = b4_rows
                    .iter()
                    .filter(|r| r.status == "verified")
                    .map(|r| r.step_id.as_str())
                    .collect();
                let verify_json = if b4_rows.is_empty() {
                    None
                } else {
                    Some(json!({
                        "completed_substeps": completed_substeps,
                        "required_substeps": B4_REQUIRED_STEP_IDS,
                    }))
                };
                return BootstrapStageStatusDto {
                    stage: stage_id.to_string(),
                    name: name.to_string(),
                    optional,
                    status: status.to_string(),
                    updated_at_ms: latest.map(|r| r.updated_at_ms),
                    verify_json,
                    error_message: b4_rows
                        .iter()
                        .find_map(|r| r.error_message.clone()),
                };
            }

            // For B0, B1, B2, B3, B5 match the canonical stage row (`step_id == stage_id`),
            // ignoring `post_b5:*` optional TestFlight rows for B5 status rollup.
            let matched = rows
                .iter()
                .find(|r| r.step_id == stage_id)
                .or_else(|| {
                    if stage_id == "B5" {
                        None
                    } else {
                        rows.iter().find(|r| r.stage == stage_id)
                    }
                });

            match matched {
                Some(row) => {
                    let mapped_status = match row.status.as_str() {
                        "verified" => "completed",
                        "skipped" => "skipped",
                        "failed" => "failed",
                        "in_progress" | "waiting_human" => "in_progress",
                        _ => "pending",
                    };
                    BootstrapStageStatusDto {
                        stage: stage_id.to_string(),
                        name: name.to_string(),
                        optional,
                        status: mapped_status.to_string(),
                        updated_at_ms: Some(row.updated_at_ms),
                        verify_json: row
                            .verify_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok()),
                        error_message: row.error_message.clone(),
                    }
                }
                None => BootstrapStageStatusDto {
                    stage: stage_id.to_string(),
                    name: name.to_string(),
                    optional,
                    status: "pending".to_string(),
                    updated_at_ms: None,
                    verify_json: None,
                    error_message: None,
                },
            }
        })
        .collect()
}

fn row_to_step_dto(row: BootstrapStepRow) -> BootstrapStepStatusDto {
    BootstrapStepStatusDto {
        step_id: row.step_id,
        stage: row.stage,
        op_kind: row.op_kind,
        status: row.status,
        mode: row.mode,
        session_id: row.session_id,
        last_approval_id: row.last_approval_id,
        plan_json: row
            .plan_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok()),
        verify_json: row
            .verify_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok()),
        error_message: row.error_message,
        updated_at_ms: row.updated_at_ms,
    }
}

/// Strictly require a SHA-256 pinned image reference (`<repo>@sha256:<64 lowercase hex>`).
/// Rejects unpinned tags (e.g. `:latest`, `:v1`) fail-closed (Spec §5.2, §5.4).
pub fn parse_pinned_image_digest(image_ref: &str) -> Result<String, String> {
    let trimmed = image_ref.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err("image_ref must be a non-empty digest-pinned OCI image reference".into());
    }
    let Some((repo, digest_part)) = trimmed.split_once("@sha256:") else {
        return Err(format!(
            "unpinned bootstrap image '{trimmed}' rejected: image_ref MUST be pinned by '@sha256:<64-hex-digest>' (unpinned tags are forbidden)"
        ));
    };
    if repo.trim().is_empty() {
        return Err("image_ref repository portion before '@sha256:' must not be empty".into());
    }
    if digest_part.len() != 64 || !digest_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid SHA-256 digest '{digest_part}' in image_ref: expected exactly 64 lowercase hex characters"
        ));
    }
    Ok(digest_part.to_string())
}

/// Pure truthfulness evaluator for Stage B4 `host.verify_softnet_and_temporal_pin` (#15).
///
/// Even when `pin_temporal == false`, NEVER report B4 Temporal pin verified / `Executed` if
/// Temporal is not actually pinned in `brew list --pinned` — return `waiting_human: true` with
/// explicit `brew pin temporal` manual instructions instead!
pub fn evaluate_softnet_and_temporal_pin_outcome(
    softnet_str: &str,
    pin_temporal: bool,
    temporal_pinned: bool,
) -> Result<HostOpVerifyResult, String> {
    if !temporal_pinned {
        if pin_temporal {
            return Err("temporal is not listed in `brew list --pinned`".into());
        }
        return Ok(HostOpVerifyResult {
            verified: false,
            waiting_human: true,
            summary: format!(
                "softnet root:wheel 04755 verified at '{softnet_str}', but Temporal Homebrew formula is not pinned (`pin_temporal=false`); run `brew pin temporal` in Terminal or re-run with `pin_temporal: true`"
            ),
            manual_instructions: Some("brew pin temporal".to_string()),
            details: json!({
                "softnet_path": softnet_str,
                "softnet_suid_ok": true,
                "pin_temporal": false,
                "temporal_pinned": false,
            }),
        });
    }

    Ok(HostOpVerifyResult {
        verified: true,
        waiting_human: false,
        summary: format!(
            "verified softnet root:wheel 4755 at '{softnet_str}' and temporal brew pin=true"
        ),
        manual_instructions: None,
        details: json!({
            "softnet_path": softnet_str,
            "softnet_suid_ok": true,
            "pin_temporal": pin_temporal,
            "temporal_pinned": true,
        }),
    })
}

/// Format the guided Terminal command for interactive Codex device authentication, propagating
/// `--state-dir` with strict POSIX single-quoting so custom state directories always write
/// credentials to the exact directory the helper monitors (#16).
pub fn format_codex_device_auth_command(state_dir: &Path) -> Result<String, String> {
    let quoted_dir = shell_single_quote(&state_dir.to_string_lossy())?;
    Ok(format!(
        "tsf auth bootstrap --state-dir {quoted_dir} --login-codex --codex-device-auth"
    ))
}

fn format_softnet_sudo_command(softnet_path: &str) -> Result<String, String> {
    let validated = validate_allowlisted_softnet_path(softnet_path)?;
    let quoted = shell_single_quote(&validated.to_string_lossy())?;
    Ok(format!(
        "sudo chown root:wheel {quoted} && sudo chmod 4755 {quoted}"
    ))
}

pub fn format_signer_sudo_instructions(
    req: &SetupSigningKeychainPayload,
    state_dir: Option<&Path>,
    operation_id: Option<&str>,
    payload_sha256: Option<&str>,
    p12_sha256: Option<&str>,
) -> Result<String, String> {
    format_signer_sudo_instructions_with_test_dir(
        req,
        state_dir,
        operation_id,
        payload_sha256,
        p12_sha256,
        None,
    )
}

fn format_signer_sudo_instructions_with_test_dir(
    req: &SetupSigningKeychainPayload,
    state_dir: Option<&Path>,
    operation_id: Option<&str>,
    payload_sha256: Option<&str>,
    p12_sha256: Option<&str>,
    allowed_test_dir: Option<&Path>,
) -> Result<String, String> {
    let user = req.signing_user.trim();
    let kc = req.signing_keychain_path.trim();
    validate_isolated_signing_keychain_path_with_test_dir(user, kc, allowed_test_dir)?;
    let project_id = req.project_id.trim();
    let team_id = req.team_id.trim();
    let signing_identity = req.signing_identity.trim();
    let payload_sha = payload_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let temp_p12 = req
        .temp_p12_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(p12) = temp_p12 {
        validate_safe_abs_path("temp_p12_path", p12)?;
    }

    let q_user = shell_single_quote(user)?;

    // Spec #13: Before approval is executed (when no real `operation_id` exists yet), NEVER emit
    // a runnable shell command with a bogus placeholder operation ID! Return a clear non-executable
    // preview telling the operator to approve the card first so the real bound command (with the
    // real `operation_id`, `payload_sha256`, and live `.p12` digest/certificate verification) is
    // generated when the step enters `waiting_human`.
    let Some(op_id) = operation_id.map(str::trim).filter(|s| !s.is_empty()) else {
        let p12_note = match (temp_p12, p12_sha256.map(str::trim).filter(|s| !s.is_empty())) {
            (Some(p12), Some(sha)) => format!(
                " Will import '{p12}' (pinned sha256:{sha}), verify its certificate fingerprint in '{kc}', and zero-shred the temporary .p12 only after a matching fresh receipt is verified."
            ),
            (Some(p12), None) => format!(
                " Will import '{p12}', verify its certificate fingerprint in '{kc}', and zero-shred the temporary .p12 only after a matching fresh receipt is verified."
            ),
            (None, _) => format!(" Will verify signing identity '{signing_identity}' (team '{team_id}') in '{kc}'."),
        };
        return Ok(format!(
            "Preview only (not executable yet): approve this proposal card to generate the bound `sudo -u {q_user}` Terminal command with the real operation_id and payload_sha256 ({payload_sha}). The step will enter `waiting_human` with the runnable command; run it in Terminal, then re-verify.{p12_note}"
        ));
    };

    let q_kc = shell_single_quote(kc)?;
    let q_project = shell_single_quote(project_id)?;
    let q_team = shell_single_quote(team_id)?;
    let q_ident = shell_single_quote(signing_identity)?;
    let q_op_id = shell_single_quote(op_id)?;
    let q_payload_sha = shell_single_quote(payload_sha)?;

    let receipt_path = match state_dir {
        Some(sd) => signing_keychain_receipt_path(sd, project_id, kc),
        None => signing_keychain_receipt_path(
            Path::new("$HOME/Library/Application Support/temporal-software-factory"),
            project_id,
            kc,
        ),
    };
    let receipt_dir = receipt_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let q_receipt_dir = shell_single_quote(&receipt_dir.to_string_lossy())?;
    let q_receipt_path = shell_single_quote(&receipt_path.to_string_lossy())?;

    let mut steps = Vec::new();
    // Round-6 P2 #6: Match `scripts/setup-ios-release-staging.sh:294-300` — create the isolated
    // signer Keychain if it does not exist yet (mode 0600, autolock disabled), or unlock it
    // when already present. Strictly POSIX `/bin/sh` + macOS `/bin/zsh` compatible.
    steps.push(format!(
        "{{ KC_DIR=$(dirname {q_kc}) && sudo -u {q_user} mkdir -p \"$KC_DIR\" && if ! sudo -u {q_user} test -f {q_kc}; then {{ printf 'Signing Keychain password: '; stty -echo; IFS= read -r KC_PASS; stty echo; printf '\\n'; }} && sudo -u {q_user} /usr/bin/security create-keychain -p \"$KC_PASS\" {q_kc} && sudo -u {q_user} chmod 0600 {q_kc} && sudo -u {q_user} /usr/bin/security set-keychain-settings {q_kc} && sudo -u {q_user} /usr/bin/security unlock-keychain -p \"$KC_PASS\" {q_kc} && unset KC_PASS; else sudo -u {q_user} /usr/bin/security unlock-keychain {q_kc}; fi; }}"
    ));
    if let Some(p12) = temp_p12 {
        let expected_p12_sha = p12_sha256
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                "temp_p12_path requires a valid 64-hex pinned p12_sha256 before generating signing import instructions".to_string()
            })?
            .to_ascii_lowercase();
        let q_expected_p12_sha = shell_single_quote(&expected_p12_sha)?;
        let q_p12 = shell_single_quote(p12)?;
        // Spec #6 & #8 (Round-5), Round-6 P2 #6, Round-7 P1 #4 & P2 #5, Round-8 P1 #2 & P2 #4,
        // Round-9 P1 #2:
        // 1. Wrap entire signing command in a subshell `( set -eu; umask 077; ... )` so
        //    `trap shred_staged_p12 EXIT INT TERM` fires IMMEDIATELY on ANY intermediate failure.
        // 2. Create a `root:wheel` `0700` staging directory via macOS-safe
        //    `sudo /usr/bin/mktemp -d /tmp/tsf-p12-stage.XXXXXX`, copy the `.p12` to
        //    `STAGED_P12="$STAGED_DIR/cert.p12"`, lock it `root:wheel` `0400`, and grant macOS
        //    per-user ACLs (`chmod +a "user:<signer> allow read"` on `$STAGED_P12` and
        //    `chmod +a "user:<signer> allow search"` on `$STAGED_DIR`) — ZERO group/world access
        //    so ONLY `root` and the exact `<signer>` user (never other `staff` users!) can access
        //    the staged `.p12`, and `<signer>` is strictly read-only!
        // 3. AFTER locking `root:wheel` `0400` + ACL: hash `$STAGED_P12` as root, verify exact
        //    match against `expected_p12_sha`, run `sudo -u <signer> /usr/bin/security import`,
        //    extract `CERT_SHA1` from `$STAGED_P12` via `sudo /usr/bin/openssl pkcs12 -in`, and
        //    verify `$CERT_SHA1` appears directly in `security find-identity -v -p codesigning`.
        // 4. Call `shred_staged_p12` EXPLICITLY BEFORE writing the verification receipt JSON —
        //    failing loudly if `dd` zero-overwrite, `rm -rf "$STAGED_DIR"`, or `sudo /bin/test`
        //    fails (NEVER ignoring cleanup failure or emitting a receipt with an unshredded .p12!),
        //    while keeping `trap shred_staged_p12 EXIT INT TERM` as defense-in-depth!
        steps.push(format!(
            "STAGED_DIR=$(sudo /usr/bin/mktemp -d /tmp/tsf-p12-stage.XXXXXX) && STAGED_P12=\"$STAGED_DIR/cert.p12\" && shred_staged_p12() {{ if [ -n \"${{STAGED_DIR:-}}\" ]; then if [ -n \"${{STAGED_P12:-}}\" ] && sudo /bin/test -f \"$STAGED_P12\"; then P12_SIZE=$(sudo /usr/bin/stat -f%z \"$STAGED_P12\") || return 1; if [ \"$P12_SIZE\" -gt 0 ]; then sudo /bin/chmod -N \"$STAGED_P12\" 2>/dev/null || true; sudo /bin/chmod 0600 \"$STAGED_P12\" || return 1; sudo /bin/dd if=/dev/zero of=\"$STAGED_P12\" bs=1 count=\"$P12_SIZE\" conv=notrunc status=none || return 1; fi; elif [ -n \"${{STAGED_P12:-}}\" ]; then sudo /bin/test ! -e \"$STAGED_P12\" || return 1; fi; sudo /bin/rm -rf \"$STAGED_DIR\" || return 1; sudo /bin/test ! -e \"$STAGED_DIR\" || return 1; STAGED_DIR=\"\"; STAGED_P12=\"\"; fi; }} && trap shred_staged_p12 EXIT INT TERM && sudo /usr/sbin/chown root:wheel \"$STAGED_DIR\" && sudo /bin/chmod 0700 \"$STAGED_DIR\" && sudo /bin/cp {q_p12} \"$STAGED_P12\" && sudo /usr/sbin/chown root:wheel \"$STAGED_P12\" && sudo /bin/chmod 0400 \"$STAGED_P12\" && sudo /bin/chmod +a \"user:{user} allow read\" \"$STAGED_P12\" && sudo /bin/chmod +a \"user:{user} allow search\" \"$STAGED_DIR\""
        ));
        steps.push(format!(
            "P12_SHA=$(sudo /usr/bin/shasum -a 256 \"$STAGED_P12\" | awk '{{print $1}}' | tr '[:upper:]' '[:lower:]') && {{ [ \"$P12_SHA\" = {q_expected_p12_sha} ] || {{ echo \"ERROR: .p12 SHA-256 mismatch\"; exit 1; }}; }}"
        ));
        steps.push(format!(
            "sudo -u {q_user} /usr/bin/security import \"$STAGED_P12\" -k {q_kc} -T /usr/bin/codesign -T /usr/bin/security"
        ));
        steps.push(
            "{ printf 'P12 password: '; stty -echo; IFS= read -r P12_PASS; stty echo; printf '\\n'; } && CERT_SHA1=$(printf '%s\\n' \"$P12_PASS\" | sudo /usr/bin/openssl pkcs12 -in \"$STAGED_P12\" -clcerts -nokeys -passin stdin | /usr/bin/openssl x509 -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr '[:lower:]' '[:upper:]') && unset P12_PASS && test \"${#CERT_SHA1}\" -eq 40"
                .to_string(),
        );
        steps.push(format!(
            "sudo -u {q_user} /usr/bin/security find-identity -v -p codesigning {q_kc} | awk -v fp=\"$CERT_SHA1\" -v id={q_ident} -v team={q_team} 'index(toupper($0), fp) && index($0, id) && index($0, team) {{found=1; exit}} END {{exit !found}}'"
        ));
        steps.push("shred_staged_p12".to_string());
        steps.push(format!(
            "mkdir -p {q_receipt_dir} && printf '{{\"project_id\":%s,\"keychain_path\":%s,\"signer_user\":%s,\"signing_identity\":%s,\"team_id\":%s,\"identity_fingerprint\":%s,\"operation_id\":%s,\"payload_sha256\":%s,\"p12_sha256\":%s,\"verified_at_ms\":%s}}\\n' \"$(printf '%s' {q_project} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_kc} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_user} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_ident} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_team} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' \"$CERT_SHA1\" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_op_id} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_payload_sha} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' \"$P12_SHA\" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(python3 -c 'import time;print(int(time.time()*1000))')\" > {q_receipt_path} && chmod 0644 {q_receipt_path}"
        ));
    } else {
        steps.push(format!(
            "mkdir -p {q_receipt_dir} && FP=$(sudo -u {q_user} /usr/bin/security find-identity -v -p codesigning {q_kc} | awk -v id={q_ident} -v team={q_team} 'index($0, id) && index($0, team) {{print toupper($2); exit}}') && test \"${{#FP}}\" -eq 40 && printf '{{\"project_id\":%s,\"keychain_path\":%s,\"signer_user\":%s,\"signing_identity\":%s,\"team_id\":%s,\"identity_fingerprint\":%s,\"operation_id\":%s,\"payload_sha256\":%s,\"p12_sha256\":null,\"verified_at_ms\":%s}}\\n' \"$(printf '%s' {q_project} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_kc} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_user} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_ident} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_team} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' \"$FP\" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_op_id} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(printf '%s' {q_payload_sha} | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')\" \"$(python3 -c 'import time;print(int(time.time()*1000))')\" > {q_receipt_path} && chmod 0644 {q_receipt_path}"
        ));
    }
    Ok(format!("( set -eu; umask 077; {} )", steps.join(" && ")))
}

/// Strict host path validator shared across BOTH wizard HTTP endpoints and agent-originated
/// proposals (#10): rejects non-absolute paths, `..` traversal, all control characters, quotes,
/// and shell metacharacters.
pub fn validate_safe_abs_path(field: &str, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\\' | '(' | ')' | '{' | '}' | '*' | '?' | '[' | ']'
                )
        })
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "{field} '{raw}' must be a safe absolute path without '..', quotes, shell metacharacters, or control characters"
        ));
    }
    Ok(())
}

/// Validate a shreddable secret file path (`.p12`, `.pem`, `.p8`): safe absolute path, required
/// extension, canonical parent directory, and rejects symlinks / non-regular / hardlinked files (#8).
fn validate_shreddable_secret_path(
    field: &str,
    raw: &str,
    expected_ext: &str,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    validate_safe_abs_path(field, trimmed)?;
    let path = PathBuf::from(trimmed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{field} '{raw}' must include a valid file name"))?;
    if !file_name
        .to_ascii_lowercase()
        .ends_with(&expected_ext.to_ascii_lowercase())
    {
        return Err(format!(
            "{field} '{raw}' must have the expected '{expected_ext}' file extension"
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{field} '{raw}' must have a parent directory"))?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "{field} parent directory '{}' cannot be resolved: {e}",
            parent.display()
        )
    })?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{field} '{raw}' must not be a symlink (refusing symlink secret target)"
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "{field} '{raw}' must be a regular file (refusing special file/directory)"
                ));
            }
            if meta.nlink() > 1 {
                return Err(format!(
                    "{field} '{raw}' must not be a hardlinked file (nlink={})",
                    meta.nlink()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "{field} '{raw}' cannot be inspected via lstat: {err}"
            ));
        }
    }
    Ok(canon_parent.join(file_name))
}

fn verify_shred_path_in_approved_preview(
    ctx: &ApprovalExecutionContext<'_>,
    approved_diff_text: Option<&str>,
    field: &str,
    raw_path: &str,
    expected_ext: &str,
) -> Result<PinnedShredTarget, String> {
    let trimmed = raw_path.trim();
    let Some(diff) = approved_diff_text else {
        return Err(format!(
            "refusing to shred {field} '{trimmed}': approved manifest preview diff_text is missing"
        ));
    };
    let actual_diff_sha = sha256_hex(diff.as_bytes());
    if actual_diff_sha != ctx.manifest.diff_sha256 {
        return Err(format!(
            "refusing to shred {field} '{trimmed}': approved diff_text hash mismatch"
        ));
    }
    let canonical_target = validate_shreddable_secret_path(field, trimmed, expected_ext)?;
    let targets = parse_shred_target_lines(diff);
    let Some(matched) = targets
        .into_iter()
        .find(|t| t.canonical_path == canonical_target)
    else {
        return Err(format!(
            "refusing to shred {field} '{trimmed}': exact pinned SHRED_TARGET line was not explicitly bound in the approved manifest preview"
        ));
    };
    Ok(matched)
}

fn verify_agy_sources_in_approved_preview(
    ctx: &ApprovalExecutionContext<'_>,
    approved_diff_text: Option<&str>,
    agy_token_src: Option<&str>,
    agy_scope_src: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME unavailable for AGY credential path verification".to_string())?;
    let (tok, scope) = resolve_agy_credential_sources(&home, agy_token_src, agy_scope_src)?;
    let Some(diff) = approved_diff_text else {
        return Err(
            "refusing AGY credential capture: approved manifest preview diff_text is missing"
                .into(),
        );
    };
    let actual_diff_sha = sha256_hex(diff.as_bytes());
    if actual_diff_sha != ctx.manifest.diff_sha256 {
        return Err(
            "refusing AGY credential capture: approved diff_text hash mismatch".into(),
        );
    }
    let expected_tok_line = format!("AGY_TOKEN_SRC: {}", tok.display());
    let expected_scope_line = format!("AGY_SCOPE_SRC: {}", scope.display());
    let has_tok = diff.lines().any(|l| l == expected_tok_line);
    let has_scope = diff.lines().any(|l| l == expected_scope_line);
    if !has_tok || !has_scope {
        return Err(
            "refusing AGY credential capture: exact canonical AGY source paths were not explicitly bound in the approved manifest preview"
                .into(),
        );
    }
    Ok((tok, scope))
}

fn read_regular_file_nofollow(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, (u64, u64)), String> {
    let lstat = fs::symlink_metadata(path)
        .map_err(|e| format!("lstat '{}': {e}", path.display()))?;
    if lstat.file_type().is_symlink() {
        return Err(format!("refusing to read symlink '{}'", path.display()));
    }
    if !lstat.file_type().is_file() {
        return Err(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open '{}' (O_NOFOLLOW): {e}", path.display()))?;
    let fstat = file
        .metadata()
        .map_err(|e| format!("fstat '{}': {e}", path.display()))?;
    if !fstat.file_type().is_file() {
        return Err(format!(
            "refusing to read non-regular file descriptor '{}'",
            path.display()
        ));
    }
    if fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
        return Err(format!(
            "file '{}' changed identity between lstat and open",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    let mut limited = std::io::Read::take(&mut file, (max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok((buf, (fstat.dev(), fstat.ino())))
}

fn validate_init_keychain_payload(req: &InitKeychainAndSigningPayload) -> Result<(), String> {
    if let Some(ref name) = req.committer_name
        && name.trim().is_empty()
    {
        return Err("committer_name must not be empty when specified".into());
    }
    if let Some(ref email) = req.committer_email
        && (email.trim().is_empty() || !email.contains('@'))
    {
        return Err("committer_email must be a valid email address when specified".into());
    }
    if let Some(ref repo) = req.ops_repo {
        validate_owner_repo("ops_repo", repo)?;
    }
    for ip in &req.san_ips {
        ip.trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid IP address '{ip}' in san_ips"))?;
    }
    Ok(())
}

fn validate_verify_github_ssh_payload(
    req: &VerifyGitHubSshSigningKeyPayload,
    state_dir: Option<&Path>,
) -> Result<(), String> {
    // Spec #9: Forbid caller-supplied `expected_public_key` bypass! Verification ALWAYS reads
    // `<state_dir>/ssh-signing.pub` (or a validated `.pub` file confined inside `state_dir`).
    if req.expected_public_key.is_some() {
        return Err(
            "caller-supplied expected_public_key is forbidden; verification always reads <state_dir>/ssh-signing.pub"
                .into(),
        );
    }
    if let Some(ref p) = req.public_key_path {
        if let Some(sd) = state_dir {
            validate_ssh_public_key_path(sd, p)?;
        } else {
            validate_safe_abs_path("public_key_path", p)?;
            if !p.trim().to_ascii_lowercase().ends_with(".pub") {
                return Err("public_key_path must have a '.pub' extension".into());
            }
        }
    }
    Ok(())
}

fn validate_ssh_public_key_path(state_dir: &Path, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    validate_safe_abs_path("public_key_path", trimmed)?;
    let path = PathBuf::from(trimmed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "public_key_path must include a valid filename".to_string())?;
    if !file_name.to_ascii_lowercase().ends_with(".pub") {
        return Err("public_key_path must have a '.pub' extension".into());
    }
    let canon_state = fs::canonicalize(state_dir)
        .map_err(|e| format!("resolve state_dir '{}': {e}", state_dir.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| "public_key_path must have a parent directory".to_string())?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|_| "public_key_path must reside inside the host state directory".to_string())?;
    if !canon_parent.starts_with(&canon_state) {
        return Err(
            "public_key_path must be confined strictly inside the host state directory (arbitrary host file reads are forbidden)"
                .into(),
        );
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(
                    "public_key_path must be a non-symlink regular file inside the host state directory"
                        .into(),
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("inspect public_key_path: {err}")),
    }
    Ok(canon_parent.join(file_name))
}

fn validate_install_and_start_services_payload(
    req: &InstallAndStartServicesPayload,
) -> Result<(), String> {
    if let Some(ref p) = req.temporal_profile
        && p.trim().is_empty()
    {
        return Err("temporal_profile must not be empty".into());
    }
    if let Some(ref a) = req.temporal_address
        && a.trim().is_empty()
    {
        return Err("temporal_address must not be empty".into());
    }
    if let Some(ref p) = req.launch_agents_dir {
        validate_safe_abs_path("launch_agents_dir", p)?;
    }
    if let Some(ref p) = req.logs_dir {
        validate_safe_abs_path("logs_dir", p)?;
    }
    if let Some(ref p) = req.temporal_config_path {
        validate_safe_abs_path("temporal_config_path", p)?;
    }
    Ok(())
}

fn validate_import_github_app_payload(req: &ImportGitHubAppPayload) -> Result<(), String> {
    let owner = req.owner.trim();
    if owner.is_empty()
        || owner.contains('/')
        || owner.chars().any(char::is_whitespace)
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid GitHub owner '{}'; must be a concrete non-empty owner/org login",
            req.owner
        ));
    }
    let slug = req.app_slug.trim();
    if slug.is_empty() || slug.chars().any(char::is_whitespace) {
        return Err("app_slug must be a non-empty GitHub App slug".into());
    }
    if req.app_id == 0 {
        return Err("app_id must be > 0".into());
    }
    if req.installation_id == 0 {
        return Err("installation_id must be > 0".into());
    }
    validate_shreddable_secret_path("pem_path", &req.pem_path, ".pem")?;
    Ok(())
}

fn validate_configure_cli_auth_payload(
    req: &ConfigureCliAuthPayload,
) -> Result<(&'static str, &'static str), String> {
    let (stage, step_id) = match req.stage.as_deref().map(str::trim) {
        None | Some("") | Some("B2") | Some("b2") => ("B2", "B2"),
        Some("B4") | Some("b4") => ("B4", "B4:configure_cli_auth"),
        Some(other) => {
            return Err(format!(
                "invalid stage '{other}' for host.configure_cli_auth; expected 'B2' or 'B4'"
            ));
        }
    };
    if req.skip && stage != "B2" {
        return Err(format!(
            "host.configure_cli_auth rejects skip=true for stage '{stage}' (skip is only permitted for stage 'B2')"
        ));
    }
    for p in &req.providers {
        if !matches!(
            p.trim().to_ascii_lowercase().as_str(),
            "codex" | "agy" | "claude"
        ) {
            return Err(format!(
                "unsupported CLI provider '{p}'; expected 'codex', 'agy', or optional 'claude'"
            ));
        }
    }
    if !req.skip && req.providers.is_empty() {
        return Err(
            "host.configure_cli_auth requires at least one provider in 'providers' unless skip=true"
                .into(),
        );
    }
    if req.agy_token_src.is_some() || req.agy_scope_src.is_some() {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "HOME unavailable for AGY credential path validation".to_string())?;
        if let Some(ref p) = req.agy_token_src {
            validate_agy_credential_source_path(&home, "agy_token_src", p)?;
        }
        if let Some(ref p) = req.agy_scope_src {
            validate_agy_credential_source_path(&home, "agy_scope_src", p)?;
        }
    }
    Ok((stage, step_id))
}

fn validate_setup_signing_keychain_payload_with_test_dir(
    req: &SetupSigningKeychainPayload,
    allowed_test_dir: Option<&Path>,
) -> Result<(), String> {
    if req.project_id.trim().is_empty() {
        return Err("project_id must not be empty".into());
    }
    validate_isolated_signing_keychain_path_with_test_dir(
        req.signing_user.trim(),
        req.signing_keychain_path.trim(),
        allowed_test_dir,
    )?;
    if let Some(ref p12) = req.temp_p12_path {
        validate_shreddable_secret_path("temp_p12_path", p12, ".p12")?;
    }
    if req.signing_identity.trim().is_empty() || req.team_id.trim().is_empty() {
        return Err("signing_identity and team_id must not be empty".into());
    }
    for key in req.profiles.keys() {
        if !ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(key) {
            return Err(format!(
                "signing keychain profile key '{key}' must be a valid reverse-DNS CFBundleIdentifier"
            ));
        }
    }
    Ok(())
}

fn validate_import_asc_key_payload(req: &ImportAscKeyPayload) -> Result<(), String> {
    let project = req.project_id.trim();
    if project.is_empty() || project.contains('/') || project.chars().any(char::is_whitespace) {
        return Err(format!("invalid project_id '{}'", req.project_id));
    }
    if req.key_id.trim().is_empty() || req.issuer_id.trim().is_empty() {
        return Err("key_id and issuer_id must not be empty".into());
    }
    validate_shreddable_secret_path("p8_path", &req.p8_path, ".p8")?;
    let app_id = req.asc_app_id.trim();
    if app_id.is_empty() || !app_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "asc_app_id '{}' is required and must be a non-empty numeric App Store Connect app ID",
            req.asc_app_id
        ));
    }
    Ok(())
}

fn validate_configure_testflight_payload(
    req: &ConfigureProjectTestFlightPayload,
) -> Result<(), String> {
    let project_id = req.project_id.trim();
    if project_id.is_empty() {
        return Err("project_id must not be empty".into());
    }
    // Critical Spec §5.6 invariant: EVERY profile key must be a reverse-DNS CFBundleIdentifier!
    req.testflight
        .validate_profile_bundle_ids(project_id)
        .map_err(|e| e.to_string())?;
    if req.testflight.enabled
        && !ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(req.testflight.bundle_id.trim())
    {
        return Err(format!(
            "project '{project_id}' testflight.bundle_id '{}' must be a valid reverse-DNS CFBundleIdentifier",
            req.testflight.bundle_id
        ));
    }
    validate_isolated_signing_user(&req.testflight.signing_user)?;
    if let Some(ref kc_path) = req.testflight.signing_keychain_path {
        validate_isolated_signing_account_and_keychain(&req.testflight.signing_user, kc_path)?;
    }
    // Validate full ProjectTestFlightConfig invariants using ProjectsConfig validator wrapper.
    let probe_entry = tsf_policy::config::ProjectEntry {
        project_id: project_id.to_string(),
        enabled: true,
        autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
        max_timeout_minutes: 30,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: tsf_policy::config::ScheduledTicketPolicy::Intake,
        repos: vec![tsf_policy::config::ProjectRepoEntry {
            owner: "placeholder-owner".into(),
            name: "placeholder-repo".into(),
            role: tsf_policy::config::RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: Some(req.testflight.clone()),
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
    };
    let wrapper = ProjectsConfig {
        version: 1,
        projects: vec![probe_entry],
    };
    wrapper.validate().map_err(|e| e.to_string())
}

fn preview_testflight_projects_toml_diff(
    req: &ConfigureProjectTestFlightPayload,
    state_dir: Option<&Path>,
) -> Result<(String, Option<String>), (StatusCode, String)> {
    let Some(sd) = state_dir else {
        let Some(rev) = req
            .expected_registry_revision
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            return Err((
                StatusCode::CONFLICT,
                "projects.toml registry_revision is required for release.configure_project_testflight"
                    .into(),
            ));
        };
        return Ok((
            format!(
                "+ configure [projects.testflight] for '{}' (profiles={:?})\n",
                req.project_id.trim(),
                req.testflight.profiles.keys().collect::<Vec<_>>()
            ),
            Some(rev),
        ));
    };
    let projects_path = sd.join("projects.toml");
    if !projects_path.exists() {
        return Err((
            StatusCode::NOT_FOUND,
            format!("projects.toml not found in '{}'", sd.display()),
        ));
    }
    let (mut cfg, before_raw, current_rev) = read_projects_toml_raw_and_rev(sd)?;
    if let Some(ref exp) = req.expected_registry_revision
        && exp != &current_rev
    {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "projects.toml registry_revision mismatch: expected '{exp}', current '{current_rev}'"
            ),
        ));
    }
    let Some(project) = cfg
        .projects
        .iter_mut()
        .find(|p| p.project_id == req.project_id.trim())
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!(
                "project '{}' not found in projects.toml",
                req.project_id.trim()
            ),
        ));
    };
    project.testflight = Some(req.testflight.clone());
    let after_toml = cfg
        .to_toml_string()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid projects.toml: {e}")))?;
    let diff = render_projects_toml_canonical_diff(&before_raw, &after_toml);
    let diff = if diff.is_empty() {
        format!(
            "# [projects.testflight] already up to date for '{}'\n",
            req.project_id.trim()
        )
    } else {
        diff
    };
    Ok((diff, Some(current_rev)))
}

/// Run best-effort `launchctl bootout` followed by fail-closed `launchctl bootstrap` +
/// `launchctl kickstart -k` (P2 #5).
///
/// Running `launchctl bootout <domain>/<label>` before `launchctl bootstrap` ensures an
/// already-loaded LaunchAgent whose plist changed (e.g., updated `TEMPORAL_CONFIG_FILE` or
/// `--profile`) is cleanly unloaded and reloaded from the new plist instead of retaining stale
/// environment or arguments. Both `bootstrap` and `kickstart -k` MUST then succeed.
pub fn bootstrap_and_kickstart_launch_agent(
    launchctl_bin: &Path,
    domain: &str,
    label: &str,
    plist_path: &Path,
) -> Result<(), String> {
    let target = format!("{domain}/{label}");
    let plist_str = plist_path.display().to_string();
    // Best-effort bootout so any previously loaded plist with stale env/argv is unloaded first;
    // non-zero exit is expected when the agent was not previously loaded, whereas a spawn failure
    // fails closed immediately.
    let _bootout = Command::new(launchctl_bin)
        .args(["bootout", &target])
        .output()
        .map_err(|e| format!("launchctl bootout '{target}': {e}"))?;

    let bootstrap = Command::new(launchctl_bin)
        .args(["bootstrap", domain, &plist_str])
        .output()
        .map_err(|e| format!("launchctl bootstrap '{domain}' '{plist_str}': {e}"))?;
    if !bootstrap.status.success() {
        let stderr = String::from_utf8_lossy(&bootstrap.stderr).trim().to_string();
        return Err(format!(
            "launchctl bootstrap '{domain}' '{plist_str}' failed (exit {:?}): {stderr}",
            bootstrap.status.code()
        ));
    }
    let kickstart = Command::new(launchctl_bin)
        .args(["kickstart", "-k", &target])
        .output()
        .map_err(|e| format!("launchctl kickstart {target}: {e}"))?;
    if !kickstart.status.success() {
        return Err(format!(
            "launchctl kickstart '{target}' failed: {}",
            String::from_utf8_lossy(&kickstart.stderr).trim()
        ));
    }
    Ok(())
}

/// Re-read `<state_dir>/host.toml` and verify BOTH that its exact SHA-256 digest matches
/// `expected_sha256` AND that it parses/validates as a [`HostConfig`] (P1 #1).
pub fn verify_host_toml_readback_digest(
    state_dir: &Path,
    expected_sha256: &str,
) -> Result<HostConfig, String> {
    let raw = fs::read_to_string(state_dir.join("host.toml"))
        .map_err(|e| format!("post-condition read failed: {e}"))?;
    let actual_sha = sha256_hex(raw.as_bytes());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(format!(
            "post-condition host.toml SHA-256 digest mismatch: expected '{expected_sha256}', read back '{actual_sha}'"
        ));
    }
    HostConfig::from_toml_str(&raw).map_err(|e| format!("post-condition validation failed: {e}"))
}

async fn acquire_host_config_flock_async(state_dir: &Path) -> Result<HostConfigFlockGuard, String> {
    let dir = state_dir.to_path_buf();
    tokio::task::spawn_blocking(move || HostConfigFlockGuard::acquire(&dir))
        .await
        .map_err(|e| format!("failed to join host.toml flock task: {e}"))?
}

fn revalidate_policy_revision_under_host_lock(
    state_dir: &Path,
    expected_policy_revision: &str,
) -> Result<(), String> {
    let live_rev = compute_bootstrap_policy_revision(Some(state_dir))
        .map_err(|e| format!("failed to compute live bootstrap policy_revision inside host.toml lock: {e}"))?;
    if live_rev != expected_policy_revision {
        return Err(format!(
            "bootstrap policy_revision mismatch inside host.toml lock: manifest expects '{expected_policy_revision}', live host policy is '{live_rev}'"
        ));
    }
    Ok(())
}

/// Atomically write `<state_dir>/host.toml` with `0600` permissions (temp + fsync + rename).
pub fn write_host_config_atomic_0600(state_dir: &Path, cfg: &HostConfig) -> Result<(), String> {
    cfg.validate().map_err(|e| e.to_string())?;
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("create state_dir '{}': {e}", state_dir.display()))?;
    let rendered =
        toml::to_string_pretty(cfg).map_err(|e| format!("serialize host.toml: {e}"))?;
    let path = state_dir.join("host.toml");
    let nonce = random_hex(6).map(|z| z.to_string()).unwrap_or_else(|_| "0".into());
    let tmp = state_dir.join(format!(".host.toml.tmp.{}.{nonce}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("open temp host.toml: {e}"))?;
    f.write_all(rendered.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write temp host.toml: {e}"))?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 temp host.toml: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("rename host.toml: {e}"))?;
    Ok(())
}

fn ensure_projects_config_0600(state_dir: &Path) -> Result<(), String> {
    let path = state_dir.join("projects.toml");
    if path.exists() {
        return Ok(());
    }
    let cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    let rendered = cfg
        .to_toml_string()
        .map_err(|e| format!("render default projects.toml: {e}"))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("create projects.toml: {e}"))?;
    f.write_all(rendered.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write projects.toml: {e}"))?;
    Ok(())
}

/// Overwrite a non-symlink regular file with zeros using `O_NOFOLLOW`, `fstat` verification,
/// `sync_all()`, and unlink (Spec §5.4, #4/#8).
pub fn zero_shred_file(path: &Path) -> Result<(), std::io::Error> {
    zero_shred_file_with_pinned_identity(path, None)
}

/// Alias for [`zero_shred_file`] (Spec §5.4, #4/#8).
pub fn shred_and_remove_file(path: &Path) -> Result<(), std::io::Error> {
    zero_shred_file_with_pinned_identity(path, None)
}

fn zero_shred_file_with_pinned_identity(
    path: &Path,
    expected_pinned: Option<&PinnedShredTarget>,
) -> Result<(), std::io::Error> {
    let lstat = fs::symlink_metadata(path)?;
    if lstat.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to shred symlink '{}'", path.display()),
        ));
    }
    if !lstat.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to shred non-regular file '{}'", path.display()),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let fstat = file.metadata()?;
    if !fstat.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to shred non-regular file descriptor '{}'",
                path.display()
            ),
        ));
    }
    if fstat.nlink() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to shred hardlinked file '{}' (nlink={})",
                path.display(),
                fstat.nlink()
            ),
        ));
    }
    if fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to shred '{}': file identity changed between lstat and open",
                path.display()
            ),
        ));
    }
    if let Some(pin) = expected_pinned {
        if fstat.dev() != pin.dev || fstat.ino() != pin.ino {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to shred '{}': file device/inode ({},{}) does not match approved pinned identity ({},{})",
                    path.display(),
                    fstat.dev(),
                    fstat.ino(),
                    pin.dev,
                    pin.ino
                ),
            ));
        }
        const MAX_PINNED_SHRED_VERIFY_BYTES: u64 = 4 * 1024 * 1024;
        let mut current_bytes = Zeroizing::new(Vec::new());
        let mut limited =
            std::io::Read::take(&mut file, MAX_PINNED_SHRED_VERIFY_BYTES.saturating_add(1));
        limited.read_to_end(&mut current_bytes)?;
        if current_bytes.len() as u64 > MAX_PINNED_SHRED_VERIFY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to shred '{}': file size exceeds pinned digest verification cap",
                    path.display()
                ),
            ));
        }
        let actual_sha = sha256_hex(current_bytes.as_slice());
        if actual_sha != pin.sha256 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to shred '{}': file content sha256 changed since proposal approval",
                    path.display()
                ),
            ));
        }
        file.seek(SeekFrom::Start(0))?;
    }
    let len = fstat.len() as usize;
    if len > 0 {
        let chunk = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            file.write_all(&chunk[..n])?;
            remaining -= n;
        }
        file.sync_all()?;
    }
    drop(file);
    fs::remove_file(path)?;
    Ok(())
}

/// Copy an allowlisted user-home AGY credential file using ancestor symlink rejection,
/// `O_NOFOLLOW | O_RDONLY`, `fstat` regular-file verification, and `0600` `O_NOFOLLOW` write (#5).
fn copy_secret_file_0600_nofollow(home: &Path, src: &Path, dst: &Path) -> Result<(), String> {
    let validated_src =
        validate_agy_credential_source_path(home, "agy_secret_src", &src.to_string_lossy())?;
    let (raw_bytes, _) = read_regular_file_nofollow(&validated_src, 1_048_576)
        .map_err(|e| format!("read secret source '{}': {e}", validated_src.display()))?;
    let bytes = Zeroizing::new(raw_bytes);
    if let Ok(meta) = fs::symlink_metadata(dst)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular destination '{}'",
            dst.display()
        ));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
        .map_err(|e| format!("open '{}' (O_NOFOLLOW): {e}", dst.display()))?;
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write '{}': {e}", dst.display()))?;
    drop(f);
    fs::set_permissions(dst, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 '{}': {e}", dst.display()))?;
    Ok(())
}

fn write_temporal_profile(
    path: &Path,
    profile: &str,
    address: &str,
    namespace: &str,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create temporal config dir: {e}"))?;
    }
    let mut root: toml::Table = if path.exists() {
        let raw = fs::read_to_string(path).map_err(|e| format!("read temporal.toml: {e}"))?;
        toml::from_str(&raw).map_err(|e| format!("parse temporal.toml: {e}"))?
    } else {
        toml::Table::new()
    };
    let profiles = root
        .entry("profile")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let profiles_table = profiles
        .as_table_mut()
        .ok_or_else(|| "'profile' in temporal.toml is not a table".to_string())?;
    let mut entry = toml::Table::new();
    entry.insert("address".into(), toml::Value::String(address.to_string()));
    entry.insert("namespace".into(), toml::Value::String(namespace.to_string()));
    profiles_table.insert(profile.to_string(), toml::Value::Table(entry));
    let rendered =
        toml::to_string_pretty(&root).map_err(|e| format!("render temporal.toml: {e}"))?;
    fs::write(path, rendered).map_err(|e| format!("write temporal.toml: {e}"))
}

fn validate_owner_repo(field: &str, raw: &str) -> Result<(), String> {
    let mut parts = raw.trim().split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(o), Some(r), None) if !o.trim().is_empty() && !r.trim().is_empty() => Ok(()),
        _ => Err(format!("{field} '{raw}' must be in '<owner>/<repo>' format")),
    }
}

fn canonical_json_string<T: Serialize>(v: &T) -> Result<String, (StatusCode, String)> {
    serde_json::to_string(v)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("serialize payload: {e}")))
}

fn validation_evidence_digest(op: BootstrapHostOpKind, canonical_payload: &str, note: &str) -> String {
    let evidence = json!({
        "operation": op.canonical_name(),
        "payload_sha256": sha256_hex(canonical_payload.as_bytes()),
        "validation": note,
    });
    let bytes = serde_json::to_vec(&evidence).unwrap_or_default();
    sha256_hex(&bytes)
}

fn resolve_expected_ssh_pub_key(
    state_dir: &Path,
    req: &VerifyGitHubSshSigningKeyPayload,
) -> Result<String, String> {
    // Spec #9: NEVER allow caller-supplied `expected_public_key` to bypass reading the host's
    // factory signing key from `<state_dir>/ssh-signing.pub`!
    if req.expected_public_key.is_some() {
        return Err(
            "caller-supplied expected_public_key is forbidden; verification always reads <state_dir>/ssh-signing.pub"
                .into(),
        );
    }
    let path = match req.public_key_path.as_deref() {
        Some(raw) => validate_ssh_public_key_path(state_dir, raw)?,
        None => validate_ssh_public_key_path(
            state_dir,
            &state_dir.join("ssh-signing.pub").display().to_string(),
        )?,
    };
    let (raw_bytes, _) = read_regular_file_nofollow(&path, 4096)
        .map_err(|e| format!("failed to read SSH signing public key: {e}"))?;
    let raw = String::from_utf8(raw_bytes)
        .map_err(|_| "SSH signing public key file is not valid UTF-8".to_string())?;
    parse_and_validate_openssh_public_key(&raw)
}

/// Strictly parse and validate a single-line OpenSSH public key (RFC 4253 / RFC 8709) (#11).
///
/// Rejects private key PEM markers, multi-line files, oversized inputs (> 4096 bytes), unknown
/// key algorithms, invalid base64, and decoded key blobs whose leading length-prefixed wire
/// algorithm string does not match the outer key type. Returns ONLY canonical `<alg> <base64>`.
pub fn parse_and_validate_openssh_public_key(raw: &str) -> Result<String, String> {
    const MAX_SSH_PUB_KEY_BYTES: usize = 4096;
    if raw.len() > MAX_SSH_PUB_KEY_BYTES {
        return Err("SSH signing public key exceeds 4096 byte limit".into());
    }
    let upper = raw.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") || upper.contains("-----BEGIN ") || upper.contains("-----END ")
    {
        return Err("refusing private key or PEM block where OpenSSH public key is expected".into());
    }
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 {
        return Err("SSH signing public key must contain exactly one non-empty key line".into());
    }
    let line = lines[0];
    if line.chars().any(char::is_control) {
        return Err("SSH signing public key contains forbidden control characters".into());
    }
    let mut parts = line.split_whitespace();
    let Some(alg) = parts.next() else {
        return Err("SSH signing public key is empty".into());
    };
    let Some(b64_blob) = parts.next() else {
        return Err("SSH signing public key is missing base64 key blob".into());
    };
    if !matches!(
        alg,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    ) {
        // Spec #9: NEVER interpolate any file token into error diagnostics!
        return Err("unsupported or malformed OpenSSH public key format".into());
    }
    let blob = decode_strict_base64(b64_blob)
        .map_err(|_| "invalid base64 encoding in OpenSSH public key blob".to_string())?;
    verify_openssh_rfc4253_blob(alg, &blob)?;
    Ok(format!("{alg} {b64_blob}"))
}

fn read_ssh_wire_bytes<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], String> {
    if cursor.saturating_add(4) > buf.len() {
        return Err("truncated RFC 4253 length prefix in OpenSSH public key blob".into());
    }
    let len = u32::from_be_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]) as usize;
    *cursor += 4;
    if cursor.saturating_add(len) > buf.len() {
        return Err("truncated RFC 4253 field in OpenSSH public key blob".into());
    }
    let slice = &buf[*cursor..*cursor + len];
    *cursor += len;
    Ok(slice)
}

fn verify_openssh_rfc4253_blob(alg: &str, blob: &[u8]) -> Result<(), String> {
    let mut cursor = 0usize;
    let wire_alg = read_ssh_wire_bytes(blob, &mut cursor)?;
    if wire_alg != alg.as_bytes() {
        return Err(
            "OpenSSH public key blob algorithm header does not match declared key type".into(),
        );
    }
    match alg {
        "ssh-ed25519" => {
            let pk = read_ssh_wire_bytes(blob, &mut cursor)?;
            if pk.len() != 32 {
                return Err("invalid ssh-ed25519 public key length (expected 32 bytes)".into());
            }
        }
        "ssh-rsa" => {
            let exp = read_ssh_wire_bytes(blob, &mut cursor)?;
            let modulus = read_ssh_wire_bytes(blob, &mut cursor)?;
            if exp.is_empty() || modulus.len() < 128 {
                return Err("invalid ssh-rsa public key parameters".into());
            }
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let expected_curve = alg.strip_prefix("ecdsa-sha2-").unwrap_or("");
            let curve = read_ssh_wire_bytes(blob, &mut cursor)?;
            let point = read_ssh_wire_bytes(blob, &mut cursor)?;
            if curve != expected_curve.as_bytes() || point.is_empty() {
                return Err("invalid ECDSA public key curve or point".into());
            }
        }
        "sk-ssh-ed25519@openssh.com" => {
            let pk = read_ssh_wire_bytes(blob, &mut cursor)?;
            let app = read_ssh_wire_bytes(blob, &mut cursor)?;
            if pk.len() != 32 || app.is_empty() {
                return Err("invalid sk-ssh-ed25519 public key blob".into());
            }
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let curve = read_ssh_wire_bytes(blob, &mut cursor)?;
            let point = read_ssh_wire_bytes(blob, &mut cursor)?;
            let app = read_ssh_wire_bytes(blob, &mut cursor)?;
            if curve != b"nistp256" || point.is_empty() || app.is_empty() {
                return Err("invalid sk-ecdsa-sha2-nistp256 public key blob".into());
            }
        }
        _ => return Err("unsupported OpenSSH public key algorithm".into()),
    }
    if cursor != blob.len() {
        return Err("unexpected trailing bytes in OpenSSH public key blob".into());
    }
    Ok(())
}

fn decode_strict_base64(input: &str) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(());
    }
    let val = |b: u8| -> Result<u8, ()> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(());
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(());
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn default_testflight_config() -> ProjectTestFlightConfig {
    ProjectTestFlightConfig {
        enabled: false,
        trigger: tsf_policy::config::ReleaseStagingTrigger::default(),
        signing_user: "tsf-signer".into(),
        team_id: String::new(),
        asc_app_id: String::new(),
        bundle_id: String::new(),
        scheme: String::new(),
        signing_mode: tsf_policy::config::AppleSigningMode::Manual,
        internal_only: true,
        internal_group_ids: Vec::new(),
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        profiles: BTreeMap::new(),
        asc_key_id: None,
        asc_issuer_id: None,
        asc_key_keychain_account: None,
        signing_identity: "Apple Distribution".into(),
        signing_keychain_path: None,
        export_method: "app-store-connect".into(),
    }
}

// ---------------------------------------------------------------------------
// Live Host Probes (Zero-Token Passive CLI Detection + Local Ingress Health)
// ---------------------------------------------------------------------------

fn detect_clis_passive(state_dir: Option<&Path>) -> Vec<DetectedCliDto> {
    let agy_bin = std::env::var("TSF_AGY_BIN").unwrap_or_else(|_| DEFAULT_AGY_BIN.to_string());
    let agy_version = probe_binary_version(&agy_bin, &["--version"]);
    let agy_auth = state_dir
        .is_some_and(|sd| check_agy_credentials(sd).status == CheckStatus::Pass);

    let codex_version = probe_binary_version(DEFAULT_CODEX_BIN, &["--version"]);
    let codex_auth = state_dir
        .is_some_and(|sd| check_codex_credentials(sd).status == CheckStatus::Pass);

    let claude_version = probe_binary_version("claude", &["--version"]);

    vec![
        DetectedCliDto {
            harness: "agy".to_string(),
            binary_present: agy_version.is_some(),
            version: agy_version,
            auth_present: agy_auth,
            active_in_routing: true,
            routing_role: "primary_planning_and_coding (gemini-4-neon-high)".to_string(),
            informational_only: false,
        },
        DetectedCliDto {
            harness: "codex".to_string(),
            binary_present: codex_version.is_some(),
            version: codex_version,
            auth_present: codex_auth,
            active_in_routing: true,
            routing_role: "cross_family_brake_and_decision_arbiter (gpt-6.3-astra)".to_string(),
            informational_only: false,
        },
        DetectedCliDto {
            harness: "claude".to_string(),
            binary_present: claude_version.is_some(),
            version: claude_version,
            auth_present: false,
            active_in_routing: false,
            routing_role: "optional_opt_in_retired_from_default_routing".to_string(),
            informational_only: true,
        },
    ]
}

fn probe_binary_version(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        let err_text = String::from_utf8_lossy(&out.stderr);
        let err_line = err_text.lines().next().unwrap_or("").trim();
        Some(if err_line.is_empty() {
            "installed".to_string()
        } else {
            err_line.to_string()
        })
    } else {
        Some(line.to_string())
    }
}

fn probe_orbstack_running() -> bool {
    check_orbstack_runtime().status == CheckStatus::Pass
}

fn detect_en0_ipv4() -> Option<String> {
    let out = Command::new("/usr/sbin/ipconfig")
        .args(["getifaddr", "en0"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
    ip.parse::<IpAddr>().ok().map(|_| ip)
}
