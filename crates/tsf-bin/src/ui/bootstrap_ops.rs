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
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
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
    ASC_JWT_DEFAULT_TTL_SECS, AppStoreConnectClient, StoredAscKey, asc_keychain_account,
    mint_asc_jwt,
};
use tsf_adapters::console_auth::ensure_console_tls_identity;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_rendered_unlocked};
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_SOFTNET_PATH, DEFAULT_SSD_FLOOR_GIB, DEFAULT_SWAG_WEBHOOK_URL,
    HostCheckResult, check_agy_credentials, check_codex_credentials, check_free_ssd_floor,
    check_release_staging_signing, check_softnet_suid, check_temporal_endpoint,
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
use tsf_adapters::signing::{SshCommitSigner, generate_ed25519_signing_key};
use tsf_policy::config::{
    CapacityHostConfig, GitHubAppConfig, GitHubHostConfig, HostConfig, IngressHostConfig,
    ObservabilityHostConfig, ProjectTestFlightConfig, ProjectsConfig, SigningHostConfig,
    TemporalHostConfig,
};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalDecisionRequest, ApprovalManifest, AttachmentMode,
    CallerAuthority, ConsoleOperation, ProposalKind, ProposalOrigin, RequiredAuthority,
    SessionExecutionMode, SessionProfile, SessionProposalDto,
};
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

use crate::auth::{DEFAULT_AGY_BIN, DEFAULT_CODEX_BIN, DEFAULT_SSH_SIGNING_ACCOUNT};
use crate::doctor_host::{HostDoctorOptions, collect_host_checks};
use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::console_routes::{
    ApprovalExecutionContext, ApprovalExecutionEvidence, ApprovalExecutionOutcome,
    json_no_store, map_session_ledger_err, read_projects_toml_raw_and_rev,
    render_projects_toml_canonical_diff, require_authority, resolve_approval_core,
    write_approval_evidence_standalone, write_approval_evidence_unlocked,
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
pub struct BootstrapProbeRequest {
    #[serde(default)]
    pub ssd_floor_gib: Option<u64>,
    #[serde(default)]
    pub tart_base_image: Option<String>,
    #[serde(default)]
    pub bootstrap_image: Option<String>,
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
pub struct VerifyBootstrapSubstratePayload {
    pub image_ref: String,
    #[serde(default)]
    pub expected_digest_sha256: Option<String>,
    #[serde(default = "default_true")]
    pub pull_if_missing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifySoftnetAndTemporalPinPayload {
    #[serde(default)]
    pub softnet_path: Option<String>,
    #[serde(default = "default_true")]
    pub pin_temporal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigureIngressNetworkPayload {
    pub bind_host: String,
    #[serde(default = "default_ui_bind_port")]
    pub bind_port: u16,
    #[serde(default = "default_webhook_bind_port")]
    pub webhook_port: u16,
    pub lan_ip: String,
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub mirror_nas_host: Option<String>,
    #[serde(default)]
    pub trusted_webhook_proxies: Option<Vec<String>>,
    #[serde(default)]
    pub ops_repo: Option<String>,
    #[serde(default)]
    pub committer_name: Option<String>,
    #[serde(default)]
    pub committer_email: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
pub struct VerifyGitHubSshSigningKeyPayload {
    #[serde(default)]
    pub public_key_path: Option<String>,
    #[serde(default)]
    pub expected_public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct ImportAscKeyPayload {
    pub project_id: String,
    pub key_id: String,
    pub issuer_id: String,
    pub p8_path: String,
    #[serde(default)]
    pub asc_app_id: Option<String>,
    #[serde(default = "default_true")]
    pub shred_source: bool,
    #[serde(default)]
    pub skip_asc_probe: bool,
    #[serde(default)]
    pub asc_api_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigureProjectTestFlightPayload {
    pub project_id: String,
    pub testflight: ProjectTestFlightConfig,
    #[serde(default)]
    pub expected_registry_revision: Option<String>,
}

const fn default_true() -> bool {
    true
}

const fn default_ui_bind_port() -> u16 {
    7334
}

const fn default_webhook_bind_port() -> u16 {
    7335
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
    fn probe_status<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        opts: &'a BootstrapProbeRequest,
    ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>>;

    fn verify_bootstrap_substrate<'a>(
        &'a self,
        req: &'a VerifyBootstrapSubstratePayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>>;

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
    ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, String>>;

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

    #[allow(clippy::too_many_arguments)]
    fn import_asc_key_secret<'a>(
        &'a self,
        state_dir: &'a Path,
        project_id: &'a str,
        keychain_account: &'a str,
        payload_bytes: &'a [u8],
        asc_app_id: Option<&'a str>,
        skip_probe: bool,
        asc_api_base_url: Option<&'a str>,
        stored_key: &'a StoredAscKey,
    ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, String>>;
}

/// Live Mac Studio implementation of [`BootstrapHostOpBackend`].
#[derive(Debug, Default)]
pub struct LiveHostOpBackend;

impl BootstrapHostOpBackend for LiveHostOpBackend {
    fn probe_status<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        opts: &'a BootstrapProbeRequest,
    ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>> {
        Box::pin(async move {
            let ssd_floor_gib = opts.ssd_floor_gib.unwrap_or(DEFAULT_SSD_FLOOR_GIB);
            let doctor_opts = HostDoctorOptions {
                state_dir: state_dir.map(Path::to_path_buf),
                softnet_path: None,
                gh_bin: None,
                tart_bin: None,
                tart_base_image: opts.tart_base_image.clone(),
                ssd_floor_gib: Some(ssd_floor_gib),
                temporal_address: None,
                temporal_config_path: None,
                verify_live: false,
                github_api_base_url: None,
                swag_webhook_url: DEFAULT_SWAG_WEBHOOK_URL.to_string(),
                json: true,
            };

            let mut doctor_checks = collect_host_checks(&doctor_opts)
                .await
                .unwrap_or_else(|err| {
                    vec![HostCheckResult {
                        name: "doctor_collect".into(),
                        status: CheckStatus::Fail,
                        detail: err.to_string(),
                    }]
                });

            let host_toml_present = state_dir.is_some_and(|sd| sd.join("host.toml").is_file());
            let keychain_present = state_dir.is_some_and(|sd| sd.join("tsf.keychain-db").is_file());
            let orbstack_ready = probe_orbstack_running();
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

            let ingress_health_ok = probe_local_ingress_health(7334).await;
            let ingress_sock_exists = state_dir
                .is_some_and(|sd| default_ingress_control_socket_path(sd).exists());
            let existing_host_detected =
                ingress_health_ok || (host_toml_present && ingress_sock_exists);

            let temporal_ok = doctor_checks
                .iter()
                .any(|c| c.name == "temporal_endpoint" && c.status == CheckStatus::Pass);
            let tart_base_image_ready = doctor_checks
                .iter()
                .any(|c| c.name == "tart_base_image" && c.status == CheckStatus::Pass);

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
            doctor_checks.push(HostCheckResult {
                name: "orbstack".into(),
                status: if orbstack_ready {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                detail: if orbstack_ready {
                    "OrbStack / Docker daemon healthy".into()
                } else {
                    "OrbStack / Docker daemon unavailable".into()
                },
            });
            doctor_checks.push(HostCheckResult {
                name: "ingress_health".into(),
                status: if ingress_health_ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                detail: if ingress_health_ok {
                    "https://127.0.0.1:7334/ui/health reachable".into()
                } else {
                    "https://127.0.0.1:7334/ui/health unreachable".into()
                },
            });

            // Passive 0-token CLI detection aligned to NeonAstraHighV2.
            let detected_clis = detect_clis_passive(state_dir);
            let codex_ready = detected_clis
                .iter()
                .any(|c| c.harness == "codex" && c.auth_present);
            let agy_ready = detected_clis
                .iter()
                .any(|c| c.harness == "agy" && c.auth_present);
            let agent_providers_ready = codex_ready || agy_ready;

            // Infrastructure readiness is 100% independent of CLI provider auth!
            let infrastructure_ready = host_toml_present
                && keychain_present
                && temporal_ok
                && ingress_health_ok
                && orbstack_ready
                && softnet_ready
                && ssd_ok;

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
                pinned_bootstrap_image: opts.bootstrap_image.clone(),
                tart_base_image_ready,
            })
        })
    }

    fn verify_bootstrap_substrate<'a>(
        &'a self,
        req: &'a VerifyBootstrapSubstratePayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let pinned_digest = parse_pinned_image_digest(&req.image_ref)?;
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
                    .map_err(|e| format!("failed to run docker pull: {e}"))?;
                if !pull.status.success() {
                    return Err(format!(
                        "docker pull '{}' failed: {}",
                        req.image_ref,
                        String::from_utf8_lossy(&pull.stderr).trim()
                    ));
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
                .map_err(|e| format!("failed to inspect bootstrap image: {e}"))?;
            if !inspect.status.success() {
                return Err(format!(
                    "bootstrap image '{}' not present locally: {}",
                    req.image_ref,
                    String::from_utf8_lossy(&inspect.stderr).trim()
                ));
            }
            let stdout = String::from_utf8_lossy(&inspect.stdout);
            let digests: Vec<String> = serde_json::from_str(stdout.trim()).unwrap_or_default();
            let digest_suffix = format!("@sha256:{pinned_digest}");
            let matched = digests.iter().any(|d| d.ends_with(&digest_suffix));
            if !matched {
                return Err(format!(
                    "bootstrap image '{}' digest mismatch: expected sha256:{pinned_digest}, found {:?}",
                    req.image_ref, digests
                ));
            }

            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "OrbStack healthy and bootstrap image '{}' digest sha256:{pinned_digest} verified",
                    req.image_ref
                ),
                manual_instructions: None,
                details: json!({
                    "orbstack_running": true,
                    "image_ref": req.image_ref,
                    "verified_digest_sha256": format!("sha256:{pinned_digest}"),
                }),
            })
        })
    }

    fn verify_softnet_and_temporal_pin<'a>(
        &'a self,
        req: &'a VerifySoftnetAndTemporalPinPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let softnet_path = req
                .softnet_path
                .as_deref()
                .unwrap_or(DEFAULT_SOFTNET_PATH);
            let check = check_softnet_suid(Path::new(softnet_path));
            if check.status != CheckStatus::Pass {
                let cmd = format_softnet_sudo_command(softnet_path);
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: format!(
                        "softnet SUID verification pending ({}); run in Terminal: {cmd}",
                        check.detail
                    ),
                    manual_instructions: Some(cmd),
                    details: json!({
                        "softnet_path": softnet_path,
                        "softnet_suid_ok": false,
                        "check_detail": check.detail,
                        "temporal_pinned": false,
                    }),
                });
            }

            // NEVER invoke sudo. `brew pin temporal` is unprivileged.
            let mut temporal_pinned = false;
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
                let list_out = Command::new("brew")
                    .args(["list", "--pinned"])
                    .output()
                    .map_err(|e| format!("failed to run `brew list --pinned`: {e}"))?;
                let pinned_list = String::from_utf8_lossy(&list_out.stdout);
                temporal_pinned = pinned_list.lines().any(|l| l.trim() == "temporal");
                if !temporal_pinned {
                    return Err("temporal is not listed in `brew list --pinned`".into());
                }
            }

            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "verified softnet root:wheel 4755 at '{softnet_path}' and temporal brew pin={temporal_pinned}"
                ),
                manual_instructions: None,
                details: json!({
                    "softnet_path": softnet_path,
                    "softnet_suid_ok": true,
                    "temporal_pinned": temporal_pinned,
                }),
            })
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
            let pub_file = state_dir.join("ssh-signing.pub");
            fs::write(&pub_file, format!("{ssh_pub}\n"))
                .map_err(|e| format!("write ssh-signing.pub: {e}"))?;
            let _ = fs::set_permissions(&pub_file, fs::Permissions::from_mode(0o644));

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
            let expected_pub = resolve_expected_ssh_pub_key(state_dir, req)?;
            let expected_blob = normalize_ssh_pub_key(&expected_pub)
                .ok_or_else(|| "invalid OpenSSH public key format".to_string())?;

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
                    && normalize_ssh_pub_key(key_str).as_deref() == Some(expected_blob.as_str())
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

            let instructions = format!(
                "Upload your SSH signing public key at https://github.com/settings/ssh/new (Key type: Signing Key), then retry verification. Public key: {expected_pub}"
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
    ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, String>> {
        Box::pin(async move {
            let owner_key = owner.trim().to_ascii_lowercase();
            let pem_account = format!("github-app-pem-{owner_key}");
            let webhook_account = format!("github-webhook-secret-{owner_key}");
            let bin_path = std::env::current_exe()
                .map_err(|e| format!("resolve current tsf binary path: {e}"))?;
            let kc = FactoryKeychain::in_dir(state_dir);
            kc.init().map_err(|e| format!("keychain init failed: {e}"))?;
            kc.set_generic_password(&pem_account, pem_bytes, &[bin_path.as_path()])
                .map_err(|e| format!("store GitHub App PEM in Keychain: {e}"))?;
            kc.set_generic_password(&webhook_account, webhook_secret, &[bin_path.as_path()])
                .map_err(|e| format!("store GitHub App webhook secret in Keychain: {e}"))?;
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
                        let mut cmd = Command::new(DEFAULT_CODEX_BIN);
                        cmd.arg("login");
                        if req.codex_device_auth {
                            cmd.arg("--device-auth");
                        }
                        cmd.env("CODEX_HOME", &auth_dir)
                            .env_remove("OPENAI_API_KEY")
                            .env_remove("CODEX_API_KEY");
                        let status = cmd
                            .status()
                            .map_err(|e| format!("failed to launch codex login: {e}"))?;
                        if !status.success() {
                            return Err(format!("codex login exited with status {status}"));
                        }
                        let summary = tsf_adapters::codex_auth::inspect_codex_auth_summary(state_dir)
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
                    "agy" => {
                        let home = std::env::var_os("HOME")
                            .map(PathBuf::from)
                            .ok_or_else(|| "HOME unavailable".to_string())?;
                        let token_src = req.agy_token_src.as_deref().map(PathBuf::from).unwrap_or_else(
                            || {
                                home.join(".gemini")
                                    .join("antigravity-cli")
                                    .join("antigravity-oauth-token")
                            },
                        );
                        let scope_src = req.agy_scope_src.as_deref().map(PathBuf::from).unwrap_or_else(
                            || {
                                let xdg = home
                                    .join(".config")
                                    .join("antigravity")
                                    .join("credential-user-scope");
                                let mac = home
                                    .join("Library")
                                    .join("Application Support")
                                    .join("antigravity")
                                    .join("credential-user-scope");
                                if xdg.is_file() || !mac.is_file() {
                                    xdg
                                } else {
                                    mac
                                }
                            },
                        );
                        let dest_dir = state_dir.join("auth").join("agy-runner");
                        fs::create_dir_all(&dest_dir)
                            .map_err(|e| format!("create agy-runner dir: {e}"))?;
                        let _ = fs::set_permissions(&dest_dir, fs::Permissions::from_mode(0o700));
                        copy_secret_file_0600(&token_src, &dest_dir.join("antigravity-oauth-token"))?;
                        copy_secret_file_0600(&scope_src, &dest_dir.join("credential-user-scope"))?;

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

            // 1. Write Temporal factory profile
            let temporal_cfg_path = match &req.temporal_config_path {
                Some(p) => PathBuf::from(p),
                None => {
                    let home = std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .ok_or_else(|| "HOME unavailable".to_string())?;
                    home.join(".config")
                        .join("temporalio")
                        .join("temporal.toml")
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
            };
            let specs = all_factory_launch_agents(&la_cfg);
            let installed = install_launch_agents(&agents_dir, &specs)
                .map_err(|e| format!("install LaunchAgents: {e}"))?;

            // 4. Typed launchctl bootstrap/kickstart for each LaunchAgent
            let uid = unsafe { libc::geteuid() };
            let domain = format!("gui/{uid}");
            for (spec, plist_path) in specs.iter().zip(installed.iter()) {
                let target = format!("{domain}/{}", spec.label);
                let _ = Command::new("/bin/launchctl")
                    .args(["bootstrap", &domain, &plist_path.display().to_string()])
                    .output();
                let kickstart = Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", &target])
                    .output()
                    .map_err(|e| format!("launchctl kickstart {target}: {e}"))?;
                if !kickstart.status.success() {
                    return Err(format!(
                        "launchctl kickstart '{target}' failed: {}",
                        String::from_utf8_lossy(&kickstart.stderr).trim()
                    ));
                }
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

            // 6. Verify infrastructure_ready independently of agent_providers_ready
            let probe = self
                .probe_status(Some(state_dir), &BootstrapProbeRequest::default())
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
        _state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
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
            let security_bin = std::env::var_os("TSF_SECURITY_BIN")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(tsf_adapters::host_checks::DEFAULT_SECURITY_BIN));
            let check = check_release_staging_signing(&req.project_id, &tf, &security_bin);
            if check.status != CheckStatus::Pass {
                let manual = format_signer_sudo_instructions(req);
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: format!("isolated release signing Keychain not ready: {}", check.detail),
                    manual_instructions: Some(manual),
                    details: json!({
                        "project_id": req.project_id,
                        "signing_user": req.signing_user,
                        "signing_keychain_path": req.signing_keychain_path,
                        "verified": false,
                        "detail": check.detail,
                    }),
                });
            }
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: check.detail.clone(),
                manual_instructions: None,
                details: json!({
                    "project_id": req.project_id,
                    "signing_user": req.signing_user,
                    "signing_keychain_path": req.signing_keychain_path,
                    "verified": true,
                    "detail": check.detail,
                }),
            })
        })
    }

    fn import_asc_key_secret<'a>(
        &'a self,
        state_dir: &'a Path,
        _project_id: &'a str,
        keychain_account: &'a str,
        payload_bytes: &'a [u8],
        asc_app_id: Option<&'a str>,
        skip_probe: bool,
        asc_api_base_url: Option<&'a str>,
        stored_key: &'a StoredAscKey,
    ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, String>> {
        Box::pin(async move {
            let mut asc_probe_ok = false;
            if !skip_probe
                && let Some(app_id) = asc_app_id.map(str::trim).filter(|s| !s.is_empty())
            {
                let mut client = AppStoreConnectClient::from_stored_key(stored_key.clone())
                    .map_err(|e| format!("construct AppStoreConnectClient: {e}"))?;
                if let Some(base_url) = asc_api_base_url.map(str::trim).filter(|s| !s.is_empty()) {
                    client = client.with_api_base_url(base_url);
                }
                let now_secs = tsf_adapters::time::current_unix_secs();
                client
                    .verify_app_access(app_id, now_secs)
                    .await
                    .map_err(|e| {
                        format!(
                            "live App Store Connect verification for asc_app_id '{app_id}' failed: {e}"
                        )
                    })?;
                asc_probe_ok = true;
            }

            let bin_path = std::env::current_exe()
                .map_err(|e| format!("resolve current tsf binary path: {e}"))?;
            let kc = FactoryKeychain::in_dir(state_dir);
            kc.init().map_err(|e| format!("keychain init failed: {e}"))?;
            kc.set_generic_password(keychain_account, payload_bytes, &[bin_path.as_path()])
                .map_err(|e| format!("store ASC key in Keychain: {e}"))?;

            Ok(AscKeyImportResult {
                keychain_account: keychain_account.to_string(),
                asc_probe_ok,
            })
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

    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.upsert_bootstrap_step(&row)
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

    let prepared = match validate_and_prepare_bootstrap_proposal(
        op_kind,
        &req.canonical_payload,
        state.state_dir.as_deref(),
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
    Json(req): Json<ApprovalDecisionRequest>,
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
        let _ = guard.attach_session(&AttachSessionParams {
            session_id: sess.session_id.clone(),
            device_id: caller.device_id.clone(),
            mode: AttachmentMode::Writer,
            takeover: true,
            expected_writer_revision: Some(req.writer_revision),
            caller_authority: caller.authority,
            now_ms: current_unix_ms(),
        });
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

fn validate_and_prepare_bootstrap_proposal(
    op: BootstrapHostOpKind,
    raw_payload: &Value,
    state_dir: Option<&Path>,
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
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(
                op,
                &canonical_payload,
                &format!("verified pinned sha256:{pinned}"),
            );
            Ok(PreparedBootstrapProposal {
                stage: "B1".into(),
                step_id: "B1".into(),
                default_target: "host".into(),
                canonical_payload,
                diff_text: format!(
                    "+ verify OrbStack runtime & pinned bootstrap image {} (sha256:{pinned})\n",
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
            let softnet_path = parsed
                .softnet_path
                .as_deref()
                .unwrap_or(DEFAULT_SOFTNET_PATH);
            validate_safe_abs_path("softnet_path", softnet_path)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let manual_cmd = format_softnet_sudo_command(softnet_path);
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated softnet verification request");
            Ok(PreparedBootstrapProposal {
                stage: "B4".into(),
                step_id: op.default_step_id().into(),
                default_target: "host".into(),
                canonical_payload,
                diff_text: format!(
                    "# Manual sudo command (run in Terminal if not yet set):\n# {manual_cmd}\n+ verify softnet SUID root:wheel 4755 at {softnet_path}\n+ pin_temporal={}\n",
                    parsed.pin_temporal
                ),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: Some(manual_cmd),
            })
        }
        BootstrapHostOpKind::ConfigureIngressNetwork => {
            let parsed: ConfigureIngressNetworkPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.configure_ingress_network payload: {e}")))?;
            let candidate_cfg = build_candidate_ingress_host_config(&parsed, state_dir)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let after_toml = toml::to_string_pretty(&candidate_cfg)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("render host.toml: {e}")))?;
            let before_toml = state_dir
                .and_then(|sd| fs::read_to_string(sd.join("host.toml")).ok())
                .unwrap_or_default();
            let diff_text = render_projects_toml_canonical_diff(&before_toml, &after_toml);
            let diff_text = if diff_text.is_empty() {
                format!("# host.toml ingress already matches target\n+ ui_bind = \"{}\"\n", candidate_cfg.ingress.ui_bind)
            } else {
                diff_text
            };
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
            if let Some(ref p) = parsed.public_key_path {
                validate_safe_abs_path("public_key_path", p)
                    .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            }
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
                diff_text: format!(
                    "+ [github.apps.{owner_norm}]\n+ app_slug = \"{}\"\n+ app_id = {}\n+ installation_id = {}\n+ delete_pem = {}\n",
                    parsed.app_slug.trim(),
                    parsed.app_id,
                    parsed.installation_id,
                    parsed.delete_pem
                ),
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
                format!(
                    "+ configure CLI provider auth for {:?} (DBUS_SESSION_BUS_ADDRESS unset for agy)\n",
                    parsed.providers
                )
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
            let parsed: InstallAndStartServicesPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid host.install_and_start_services payload: {e}")))?;
            if let Some(ref p) = parsed.temporal_profile
                && p.trim().is_empty()
            {
                return Err((StatusCode::BAD_REQUEST, "temporal_profile must not be empty".into()));
            }
            if let Some(ref a) = parsed.temporal_address
                && a.trim().is_empty()
            {
                return Err((StatusCode::BAD_REQUEST, "temporal_address must not be empty".into()));
            }
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated B5 service install/start");
            Ok(PreparedBootstrapProposal {
                stage: "B5".into(),
                step_id: "B5".into(),
                default_target: "host:services".into(),
                canonical_payload,
                diff_text: "+ write Temporal factory profile, init runs-ledger.db, install/start LaunchAgents (temporal, ingress, worker), reconcile Temporal, verify infrastructure_ready\n".into(),
                validation_evidence_sha256: evidence,
                registry_revision: None,
                manual_instructions: None,
            })
        }
        BootstrapHostOpKind::SetupSigningKeychain => {
            let parsed: SetupSigningKeychainPayload = serde_json::from_value(payload_or_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid release.setup_signing_keychain payload: {e}")))?;
            validate_setup_signing_keychain_payload(&parsed)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
            let manual = format_signer_sudo_instructions(&parsed);
            let canonical_payload = canonical_json_string(&parsed)?;
            let evidence = validation_evidence_digest(op, &canonical_payload, "validated isolated signing keychain setup");
            Ok(PreparedBootstrapProposal {
                stage: "B5".into(),
                step_id: op.default_step_id().into(),
                default_target: format!("release:signing:{}", parsed.project_id.trim()),
                canonical_payload,
                diff_text: format!(
                    "# Manual sudo -u {} command if signing identity not yet imported:\n# {manual}\n+ verify signing identity '{}' (team '{}') at {}\n",
                    parsed.signing_user,
                    parsed.signing_identity,
                    parsed.team_id,
                    parsed.signing_keychain_path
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
                diff_text: format!(
                    "+ import ASC ES256 key '{}' (issuer '{}') for project '{}' into Keychain (shred_source={})\n",
                    parsed.key_id.trim(),
                    parsed.issuer_id.trim(),
                    parsed.project_id.trim(),
                    parsed.shred_source
                ),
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
        policy_revision: None,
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

    let payload_val: Value = match serde_json::from_str(ctx.canonical_payload) {
        Ok(v) => v,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: invalid canonical_payload JSON: {err}", ctx.operation_id),
            };
        }
    };

    // Determine whether this proposal came from an agent turn or the deterministic wizard.
    let mode = {
        let guard = ctx.state.ledger.lock().expect("runs-ledger mutex");
        let is_agent_turn = guard
            .list_session_proposals(&ctx.manifest.session_id)
            .ok()
            .and_then(|props| {
                props
                    .into_iter()
                    .find(|p| p.proposal_id == ctx.manifest.proposal_id)
            })
            .is_some_and(|p| p.origin == ProposalOrigin::AgentTurn);
        if is_agent_turn {
            "agent_assisted"
        } else {
            "deterministic"
        }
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
                    record_bootstrap_checkpoint(
                        &ctx,
                        "B0",
                        "B0",
                        op_kind,
                        "verified",
                        mode,
                        None,
                        Some(details),
                        None,
                        now_ms,
                    );
                    record_bootstrap_evidence(&ctx, "host", "verified");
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
            if let Err(msg) = parse_pinned_image_digest(&req.image_ref) {
                return fail_and_checkpoint(&ctx, "B1", "B1", op_kind, mode, msg, now_ms);
            }
            let res = ctx
                .state
                .bootstrap_backend
                .verify_bootstrap_substrate(&req)
                .await;
            finalize_verify_result(&ctx, "B1", "B1", op_kind, mode, res, now_ms)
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
            // Post-condition: re-read & validate written host.toml
            let raw = match fs::read_to_string(state_dir.join("host.toml")) {
                Ok(r) => r,
                Err(e) => {
                    return ApprovalExecutionOutcome::Uncertain {
                        reason: format!(
                            "op={}: wrote host.toml but post-condition read failed: {e}",
                            ctx.operation_id
                        ),
                    };
                }
            };
            if let Err(e) = HostConfig::from_toml_str(&raw) {
                return ApprovalExecutionOutcome::Uncertain {
                    reason: format!(
                        "op={}: wrote host.toml but post-condition validation failed: {e}",
                        ctx.operation_id
                    ),
                };
            }
            let verify_details = json!({
                "ui_bind": cfg.ingress.ui_bind,
                "webhook_bind": cfg.ingress.webhook_bind,
                "lan_ip": req.lan_ip.trim(),
                "allowed_cidrs": cfg.ingress.ui_allowed_cidrs,
                "trusted_webhook_proxies": cfg.ingress.trusted_webhook_proxies,
                "webhook_url": req.webhook_url,
                "mirror_nas_host": req.mirror_nas_host,
                "host_toml_mode": "0600",
            });
            record_bootstrap_checkpoint(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                "verified",
                mode,
                None,
                Some(verify_details),
                None,
                now_ms,
            );
            record_bootstrap_evidence(&ctx, "host:host.toml", "verified");
            ApprovalExecutionOutcome::Executed {
                summary: format!(
                    "op={} updated host.toml ingress (ui_bind={}, allowed_cidrs={:?})",
                    ctx.operation_id, cfg.ingress.ui_bind, cfg.ingress.ui_allowed_cidrs
                ),
            }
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
            let res = ctx
                .state
                .bootstrap_backend
                .init_keychain_and_signing(state_dir, &req)
                .await;
            finalize_verify_result(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                mode,
                res,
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
            let pem_path = PathBuf::from(&req.pem_path);
            let pem_bytes = match fs::read(&pem_path) {
                Ok(b) => Zeroizing::new(b),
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

            let mut host_cfg = match load_or_parameterized_host_config(state_dir, None, None, None)
            {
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

            let mut pem_shredded = false;
            if req.delete_pem {
                if let Err(e) = shred_and_remove_file(&pem_path) {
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
            record_bootstrap_checkpoint(
                &ctx,
                op_kind.default_step_id(),
                "B4",
                op_kind,
                "verified",
                mode,
                None,
                Some(verify_details),
                None,
                now_ms,
            );
            record_bootstrap_evidence(&ctx, &format!("github-app:{owner_key}"), "verified");
            ApprovalExecutionOutcome::Executed {
                summary: format!(
                    "op={} imported GitHub App '{}' (owner={}, app_id={}, pem_shredded={pem_shredded})",
                    ctx.operation_id,
                    req.app_slug.trim(),
                    owner_key,
                    req.app_id
                ),
            }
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
                record_bootstrap_checkpoint(
                    &ctx,
                    step_id,
                    stage,
                    op_kind,
                    "skipped",
                    mode,
                    None,
                    Some(verify_details),
                    None,
                    now_ms,
                );
                record_bootstrap_evidence(&ctx, "host:cli-auth", "skipped");
                return ApprovalExecutionOutcome::Executed {
                    summary: format!(
                        "op={} skipped CLI provider auth for 0-CLI deterministic bootstrap ({stage})",
                        ctx.operation_id
                    ),
                };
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
            let res = ctx
                .state
                .bootstrap_backend
                .configure_cli_auth(state_dir, &req)
                .await;
            finalize_verify_result(&ctx, step_id, stage, op_kind, mode, res, now_ms)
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
            let res = ctx
                .state
                .bootstrap_backend
                .install_and_start_services(state_dir, &req)
                .await;
            finalize_verify_result(&ctx, "B5", "B5", op_kind, mode, res, now_ms)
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
            if let Err(msg) = validate_setup_signing_keychain_payload(&req) {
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
            let mut res = ctx
                .state
                .bootstrap_backend
                .verify_release_signing_keychain(state_dir, &req)
                .await;

            // Security fix (Spec §5.4): zero-shred temporary .p12 copy instead of plain rm -f.
            if let Ok(ref mut verify) = res
                && verify.verified
                && let Some(ref p12_str) = req.temp_p12_path
            {
                let p12_path = Path::new(p12_str);
                if p12_path.exists() {
                    if let Err(e) = shred_and_remove_file(p12_path) {
                        return ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: signing Keychain verified, but failed to zero-shred temporary .p12 '{}': {e}",
                                ctx.operation_id,
                                p12_path.display()
                            ),
                        };
                    }
                    if let Some(obj) = verify.details.as_object_mut() {
                        obj.insert("temp_p12_shredded".into(), json!(true));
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
            let p8_path = PathBuf::from(&req.p8_path);
            let raw_bytes = match fs::read(&p8_path) {
                Ok(b) => Zeroizing::new(b),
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
                    req.asc_app_id.as_deref(),
                    req.skip_asc_probe,
                    req.asc_api_base_url.as_deref(),
                    &stored_key,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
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
            };

            let mut source_shredded = false;
            if req.shred_source {
                if let Err(e) = shred_and_remove_file(&p8_path) {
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
                "keychain_account": import_res.keychain_account,
                "asc_probe_ok": import_res.asc_probe_ok,
                "source_shredded": source_shredded,
            });
            record_bootstrap_checkpoint(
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
            );
            record_bootstrap_evidence(
                &ctx,
                &format!("release:asc-key:{}", req.project_id.trim()),
                "verified",
            );
            ApprovalExecutionOutcome::Executed {
                summary: format!(
                    "op={} imported ES256 ASC key '{}' for '{}' (account={}, source_shredded={source_shredded})",
                    ctx.operation_id,
                    req.key_id.trim(),
                    req.project_id.trim(),
                    import_res.keychain_account
                ),
            }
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

            let state_dir_owned = state_dir.to_path_buf();
            let manifest_rev = ctx.manifest.registry_revision.clone();
            let op_id = ctx.operation_id.to_string();
            let approval_id = ctx.manifest.approval_id.clone();
            let op_name = ctx.manifest.operation.clone();
            let target = ctx.manifest.target.clone();
            let payload_sha256 = ctx.manifest.payload_sha256.clone();
            let diff_sha256 = ctx.manifest.diff_sha256.clone();
            let req_clone = req.clone();

            let write_res = tokio::task::spawn_blocking(move || -> Result<(String, Vec<String>), String> {
                let lock = RegistryFlockGuard::acquire(&state_dir_owned)?;
                let (mut cfg, _raw, current_rev) =
                    read_projects_toml_raw_and_rev(&state_dir_owned).map_err(|(_, m)| m)?;
                if let Some(ref exp_rev) = manifest_rev
                    && exp_rev != &current_rev
                {
                    return Err(format!(
                        "projects.toml registry_revision mismatch: expected '{exp_rev}', current '{current_rev}'"
                    ));
                }
                let Some(project) = cfg
                    .projects
                    .iter_mut()
                    .find(|p| p.project_id == req_clone.project_id.trim())
                else {
                    return Err(format!(
                        "project '{}' not found in projects.toml",
                        req_clone.project_id.trim()
                    ));
                };
                project.testflight = Some(req_clone.testflight.clone());
                let after_toml = cfg
                    .to_toml_string()
                    .map_err(|e| format!("render projects.toml: {e}"))?;
                let new_rev = format!("sha256:{}", sha256_hex(after_toml.as_bytes()));
                write_projects_toml_rendered_unlocked(&state_dir_owned, &after_toml, &lock)?;

                // Post-condition: re-parse projects.toml and verify bundle IDs
                let reparsed = ProjectsConfig::from_toml_str(
                    &fs::read_to_string(state_dir_owned.join("projects.toml"))
                        .map_err(|e| format!("re-read projects.toml: {e}"))?,
                )
                .map_err(|e| format!("re-parse projects.toml: {e}"))?;
                let tf_verified = reparsed
                    .projects
                    .iter()
                    .find(|p| p.project_id == req_clone.project_id.trim())
                    .and_then(|p| p.testflight.as_ref())
                    .ok_or_else(|| "testflight block missing after write".to_string())?;
                tf_verified
                    .validate_profile_bundle_ids(req_clone.project_id.trim())
                    .map_err(|e| e.to_string())?;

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
                write_approval_evidence_unlocked(&state_dir_owned, &evidence, &lock)?;
                let profile_keys: Vec<String> = tf_verified.profiles.keys().cloned().collect();
                Ok((new_rev, profile_keys))
            })
            .await;

            match write_res {
                Ok(Ok((new_rev, profile_keys))) => {
                    let verify_details = json!({
                        "project_id": req.project_id.trim(),
                        "registry_revision": new_rev,
                        "profile_bundle_ids": profile_keys,
                        "enabled": req.testflight.enabled,
                    });
                    record_bootstrap_checkpoint(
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
                    );
                    ApprovalExecutionOutcome::Executed {
                        summary: format!(
                            "op={} configured [projects.testflight] for '{}' ({new_rev}, profiles={:?})",
                            ctx.operation_id,
                            req.project_id.trim(),
                            profile_keys
                        ),
                    }
                }
                Ok(Err(err)) => fail_and_checkpoint(
                    &ctx,
                    op_kind.default_step_id(),
                    "B5",
                    op_kind,
                    mode,
                    err,
                    now_ms,
                ),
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

// ---------------------------------------------------------------------------
// Internal Validation, File I/O, Shredding & Checkpoint Helpers
// ---------------------------------------------------------------------------

fn finalize_verify_result(
    ctx: &ApprovalExecutionContext<'_>,
    step_id: &str,
    stage: &str,
    op_kind: BootstrapHostOpKind,
    mode: &str,
    res: Result<HostOpVerifyResult, String>,
    now_ms: i64,
) -> ApprovalExecutionOutcome {
    match res {
        Ok(verify) if verify.verified => {
            let clean_details = scrub_json_value(&verify.details);
            record_bootstrap_checkpoint(
                ctx,
                step_id,
                stage,
                op_kind,
                "verified",
                mode,
                None,
                Some(clean_details),
                None,
                now_ms,
            );
            record_bootstrap_evidence(ctx, &ctx.manifest.target, "verified");
            ApprovalExecutionOutcome::Executed {
                summary: format!("op={} {}", ctx.operation_id, scrub_secrets(&verify.summary)),
            }
        }
        Ok(verify) if verify.waiting_human => {
            let plan = verify
                .manual_instructions
                .as_ref()
                .map(|m| json!({ "manual_instructions": scrub_secrets(m) }));
            let clean_details = scrub_json_value(&verify.details);
            let clean_summary = scrub_secrets(&verify.summary);
            record_bootstrap_checkpoint(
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
        Ok(verify) => fail_and_checkpoint(
            ctx,
            step_id,
            stage,
            op_kind,
            mode,
            verify.summary,
            now_ms,
        ),
        Err(err) => fail_and_checkpoint(ctx, step_id, stage, op_kind, mode, err, now_ms),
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
    record_bootstrap_checkpoint(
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
) {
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
    if let Ok(guard) = ctx.state.ledger.lock() {
        let _ = guard.upsert_bootstrap_step(&row);
    }
}

fn record_bootstrap_evidence(
    ctx: &ApprovalExecutionContext<'_>,
    target_label: &str,
    resulting_state: &str,
) {
    let Some(state_dir) = ctx.state.state_dir.as_deref() else {
        return;
    };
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
    let _ = write_approval_evidence_standalone(state_dir, &evidence);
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

fn format_softnet_sudo_command(softnet_path: &str) -> String {
    format!("sudo chown root:wheel '{softnet_path}' && sudo chmod 4755 '{softnet_path}'")
}

fn format_signer_sudo_instructions(req: &SetupSigningKeychainPayload) -> String {
    format!(
        "sudo -u '{}' security unlock-keychain '{}' && sudo -u '{}' security find-identity -v -p codesigning '{}'",
        req.signing_user.trim(),
        req.signing_keychain_path.trim(),
        req.signing_user.trim(),
        req.signing_keychain_path.trim(),
    )
}

fn validate_safe_abs_path(field: &str, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains('\'')
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "{field} '{raw}' must be a safe absolute path without '..', quotes, or control characters"
        ));
    }
    Ok(())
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
    let pem = req.pem_path.trim();
    if pem.is_empty() || pem.contains('\0') {
        return Err("pem_path must be a non-empty file path".into());
    }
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
    Ok((stage, step_id))
}

fn validate_setup_signing_keychain_payload(req: &SetupSigningKeychainPayload) -> Result<(), String> {
    if req.project_id.trim().is_empty() {
        return Err("project_id must not be empty".into());
    }
    let user = req.signing_user.trim();
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid signing_user '{}'", req.signing_user));
    }
    let kc = req.signing_keychain_path.trim();
    if kc.is_empty() || kc.contains('\0') {
        return Err("signing_keychain_path must not be empty".into());
    }
    if kc.ends_with("login.keychain") || kc.ends_with("login.keychain-db") {
        return Err(
            "refusing operator login Keychain; signing_keychain_path must be an isolated signing Keychain (ADR-0015)"
                .into(),
        );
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
    if req.p8_path.trim().is_empty() || req.p8_path.contains('\0') {
        return Err("p8_path must be a non-empty path to an ES256 PKCS#8 .p8 file".into());
    }
    if let Some(ref app_id) = req.asc_app_id {
        let trimmed = app_id.trim();
        if !trimmed.is_empty() && !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("asc_app_id '{app_id}' must be numeric"));
        }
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
    if let Some(ref kc_path) = req.testflight.signing_keychain_path
        && (kc_path.ends_with("login.keychain") || kc_path.ends_with("login.keychain-db"))
    {
        return Err(
            "refusing operator login Keychain in testflight.signing_keychain_path (ADR-0015)"
                .into(),
        );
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
        }],
        public_sanitization: None,
        testflight: Some(req.testflight.clone()),
        feature_planning: None,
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
        return Ok((
            format!(
                "+ configure [projects.testflight] for '{}' (profiles={:?})\n",
                req.project_id.trim(),
                req.testflight.profiles.keys().collect::<Vec<_>>()
            ),
            req.expected_registry_revision.clone(),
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

fn build_candidate_ingress_host_config(
    req: &ConfigureIngressNetworkPayload,
    state_dir: Option<&Path>,
) -> Result<HostConfig, String> {
    let bind_ip: IpAddr = req
        .bind_host
        .trim()
        .parse()
        .map_err(|_| format!("invalid bind_host IP '{}'", req.bind_host))?;
    let _lan_ip: IpAddr = req
        .lan_ip
        .trim()
        .parse()
        .map_err(|_| format!("invalid lan_ip IP '{}'", req.lan_ip))?;
    if req.bind_port == 0 || req.webhook_port == 0 {
        return Err("bind_port and webhook_port must be > 0".into());
    }
    if req.bind_port == req.webhook_port {
        return Err("bind_port and webhook_port must be distinct".into());
    }
    if req.allowed_cidrs.is_empty() {
        return Err("allowed_cidrs must contain at least one valid CIDR".into());
    }
    CidrAllowlist::from_strings(&req.allowed_cidrs)
        .map_err(|e| format!("invalid allowed_cidrs: {e}"))?;

    if let Some(ref url) = req.webhook_url {
        let trimmed = url.trim();
        if !trimmed.is_empty()
            && !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        {
            return Err(format!(
                "webhook_url '{url}' must start with 'https://' or 'http://'"
            ));
        }
    }

    let mut proxies: Vec<String> = if let Some(ref explicit) = req.trusted_webhook_proxies {
        if explicit.is_empty() {
            return Err("trusted_webhook_proxies must not be empty when specified".into());
        }
        for p in explicit {
            p.trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid trusted_webhook_proxies IP '{p}'"))?;
        }
        explicit.iter().map(|s| s.trim().to_string()).collect()
    } else {
        vec!["127.0.0.1".to_string()]
    };

    if let Some(ref nas) = req.mirror_nas_host {
        let trimmed = nas.trim();
        if !trimmed.is_empty() {
            trimmed
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid mirror_nas_host IP '{nas}'"))?;
            if !proxies.iter().any(|p| p == trimmed) {
                proxies.push(trimmed.to_string());
            }
        }
    }

    let mut cfg = match state_dir {
        Some(sd) => load_or_parameterized_host_config(
            sd,
            req.committer_name.as_deref(),
            req.committer_email.as_deref(),
            req.ops_repo.as_deref(),
        )?,
        None => parameterized_neutral_host_config(
            req.committer_name.as_deref(),
            req.committer_email.as_deref(),
            req.ops_repo.as_deref(),
        )?,
    };

    let format_addr = |ip: IpAddr, port: u16| match ip {
        IpAddr::V4(_) => format!("{ip}:{port}"),
        IpAddr::V6(_) => format!("[{ip}]:{port}"),
    };
    cfg.ingress.ui_bind = format_addr(bind_ip, req.bind_port);
    cfg.ingress.webhook_bind = format_addr(bind_ip, req.webhook_port);
    cfg.ingress.ui_allowed_cidrs = req
        .allowed_cidrs
        .iter()
        .map(|c| c.trim().to_string())
        .collect();
    cfg.ingress.trusted_webhook_proxies = proxies;

    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

/// Build a completely neutral, parameterized [`HostConfig`] with ZERO hardcoded personal IPs,
/// MAC addresses, NAS addresses, domains, or GitHub owners/repos (Spec §5.4).
fn parameterized_neutral_host_config(
    committer_name: Option<&str>,
    committer_email: Option<&str>,
    ops_repo: Option<&str>,
) -> Result<HostConfig, String> {
    let ops_repo_val = ops_repo
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local-operator/tsf-ops");
    validate_owner_repo("ops_repo", ops_repo_val)?;
    let cfg = HostConfig {
        version: 1,
        temporal: TemporalHostConfig {
            profile: "factory".into(),
        },
        ingress: IngressHostConfig {
            webhook_bind: "127.0.0.1:7335".into(),
            ui_bind: "127.0.0.1:7334".into(),
            trusted_webhook_proxies: vec!["127.0.0.1".into()],
            ui_allowed_cidrs: vec!["127.0.0.0/8".into()],
        },
        capacity: CapacityHostConfig {
            total_ram_gib: 128,
            host_reserve_gib: 32,
            linux_pool_gib: 48,
            macos_slot_gib: 24,
            macos_slots: 1,
            tart_base_image: "tsf-macos-base".into(),
            runner_cache_ceiling_gib: 40,
            run_archive_ceiling_gib: 10,
            free_ssd_floor_gib: 80,
            max_concurrent_agy: 2,
            max_concurrent_claude: 2,
            max_concurrent_codex: 2,
            reserve_pct_agy_gemini: 15,
            reserve_pct_claude_max: 0,
            reserve_pct_agy_3p: 0,
            reserve_pct_codex_chatgpt: 0,
        },
        signing: SigningHostConfig {
            committer_name: committer_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("TSF Operator")
                .into(),
            committer_email: committer_email
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("operator@localhost.invalid")
                .into(),
            ssh_signing_keychain_account: DEFAULT_SSH_SIGNING_ACCOUNT.into(),
            codesign_cert_sha1: String::new(),
        },
        github: GitHubHostConfig {
            apps: BTreeMap::new(),
        },
        observability: ObservabilityHostConfig {
            ops_repo: ops_repo_val.into(),
            desktop_notifications: true,
            otlp_endpoint: None,
        },
        lsp_plugins: None,
    };
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn load_or_parameterized_host_config(
    state_dir: &Path,
    committer_name: Option<&str>,
    committer_email: Option<&str>,
    ops_repo: Option<&str>,
) -> Result<HostConfig, String> {
    let path = state_dir.join("host.toml");
    if path.exists() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("read '{}': {e}", path.display()))?;
        let mut cfg = HostConfig::from_toml_str(&raw).map_err(|e| e.to_string())?;
        if let Some(name) = committer_name.map(str::trim).filter(|s| !s.is_empty()) {
            cfg.signing.committer_name = name.to_string();
        }
        if let Some(email) = committer_email.map(str::trim).filter(|s| !s.is_empty()) {
            cfg.signing.committer_email = email.to_string();
        }
        if let Some(repo) = ops_repo.map(str::trim).filter(|s| !s.is_empty()) {
            validate_owner_repo("ops_repo", repo)?;
            cfg.observability.ops_repo = repo.to_string();
        }
        Ok(cfg)
    } else {
        parameterized_neutral_host_config(committer_name, committer_email, ops_repo)
    }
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

/// Overwrite file contents with zeros, fsync, and unlink (Spec §5.4).
pub fn shred_and_remove_file(path: &Path) -> Result<(), std::io::Error> {
    let len = fs::metadata(path)?.len() as usize;
    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        let chunk = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            file.write_all(&chunk[..n])?;
            remaining -= n;
        }
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}

fn copy_secret_file_0600(src: &Path, dst: &Path) -> Result<(), String> {
    let bytes = Zeroizing::new(
        fs::read(src).map_err(|e| format!("read secret source '{}': {e}", src.display()))?,
    );
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| format!("open '{}': {e}", dst.display()))?;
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
    if let Some(ref explicit) = req.expected_public_key {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let path = req
        .public_key_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("ssh-signing.pub"));
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("read SSH signing public key '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("SSH signing public key '{}' is empty", path.display()));
    }
    Ok(trimmed.to_string())
}

fn normalize_ssh_pub_key(raw: &str) -> Option<String> {
    let mut parts = raw.split_whitespace();
    let alg = parts.next()?;
    let blob = parts.next()?;
    Some(format!("{alg} {blob}"))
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
    if let Ok(out) = Command::new("orb").args(["status"]).output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .to_ascii_lowercase()
            .contains("running")
    {
        return true;
    }
    Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success())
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

async fn probe_local_ingress_health(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_millis(500), tokio::net::TcpStream::connect(addr))
            .await
    else {
        return false;
    };
    // Perform a quick TLS handshake on loopback only to verify `:7334/ui/health` responds 200.
    let verifier = Arc::new(LoopbackHealthProbeVerifier);
    let tls_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let Ok(server_name) = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()) else {
        return false;
    };
    let Ok(Ok(mut tls)) =
        tokio::time::timeout(Duration::from_millis(750), connector.connect(server_name, stream))
            .await
    else {
        return false;
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let req = format!("GET /ui/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if tls.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(750), tls.read(&mut buf)).await
    else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

#[derive(Debug)]
struct LoopbackHealthProbeVerifier;

impl rustls::client::danger::ServerCertVerifier for LoopbackHealthProbeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}
