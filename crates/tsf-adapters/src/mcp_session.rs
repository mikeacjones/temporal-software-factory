//! Dedicated `tsf-mcp-session` stdio JSON-RPC 2.0 MCP server for Interactive Agent Sessions
//! (Spec §1.2–§1.4, §2.3–§2.4, ADR-0017).
//!
//! Security & authority invariants:
//! - Enforces the exact 4-profile trust allowlist (`host_onboarding`/`host_bootstrap`,
//!   `repo_onboarding`, `pipeline_authoring`, `project_assist`) fail-closed on both
//!   `tools/list` and `tools/call`.
//! - Confines `session_read_file`, `session_search_code`, and `session_git_diff` strictly to
//!   the canonicalized `workspace_root` (rejecting `..`, absolute paths, NUL bytes, and
//!   symlinks escaping `workspace_root`).
//! - `session_propose_action` ONLY creates durable `interactive_proposals` (`origin='agent_turn'`,
//!   `turn_id` bound) + 15-minute `interactive_approvals` rows in `RunsLedger` — it NEVER
//!   executes host mutations directly.
//! - Scrubs secrets from every tool response and persisted proposal/event via `scrub_secrets`
//!   and `scrub_json_value`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::ci_migration::CiMigrationPlan;
use tsf_policy::config::{
    AutonomyMode, HostConfig, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoConfig, RepoRole,
};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ProposalKind, ProposalOrigin, RequiredAuthority,
    SessionEventKind, SessionProfile,
};
use tsf_policy::execution_plan::RunnerPlatformDescriptor;
use tsf_policy::identity::GitHostId;

use crate::ci_workflow_editor::{
    OpenCiMigrationPrPayload, ReconcileRequiredChecksPayload, apply_verified_ci_migration_edits,
    canonicalize_open_ci_migration_pr_payload, canonicalize_reconcile_required_checks_payload,
    compute_ci_migration_pr_policy_revision, compute_ci_migration_pr_validation_evidence,
    compute_reconcile_required_checks_policy_revision,
    compute_reconcile_required_checks_validation_evidence,
    has_verified_live_tsf_check_brake_parity, is_forbidden_tsf_check_context,
    render_reconcile_required_checks_diff, validate_ci_workflow_edit_path,
    verify_unambiguous_retiring_ci_check_context,
};
use crate::ci_workflow_parser::{
    SharedOnboardingCiPlanOptions, inspect_host_platforms_for_onboarding_blocking,
    inspect_host_platforms_from_registry_blocking, lookup_registered_project_fail_closed,
    plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    read_committed_git_blob_bounded_at_commit,
    resolve_effective_publish_base_checks_with_registered,
};
use crate::onboarding_receipt::{
    LiveHostPlatformsAndBudgets, VerifyOnboardingDryRunReceiptParams,
    compute_canonical_config_pr_validation_evidence, compute_onboarding_extra_files_sha256,
    empty_onboarding_extra_files_sha256, resolve_project_primary_git_host, validate_project_repos_github_only,
    verify_onboarding_dry_run_receipt_shared,
};
use crate::runner_backend::RunnerBackendRegistry;
use crate::crypto::sha256_hex;
use crate::gh_operator::GhCliOperatorClient;
use crate::github_inception::{
    ProjectsRegistryReadError, read_projects_registry_raw_and_revision,
};
use crate::gh_rulesets::{
    GhCliRulesetClient, ReconcileRepoProtectionsRequest, RepoProtectionReport,
    compute_required_checks_snapshot_sha256,
};
use crate::host_checks::{
    compute_enrollment_validation_evidence_with_companions, render_toml_unified_diff,
    sanitize_host_check_summary_code, validate_onboarding_configs_evidence,
    validate_project_entry_testflight,
};
use crate::keychain::random_hex;
use crate::ledger::RunsLedger;
use crate::ledger_sessions::{
    CreateProposalAndApprovalParams, SessionLedgerError, scrub_json_value, scrub_secrets,
};
use crate::time::current_unix_ms;

/// MCP protocol version advertised during JSON-RPC `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Canonical principal string bound to `RequiredAuthority::LocalUds` approval manifests
/// (matching `AuthenticatedCaller::local_uds().principal()` = `"device:dev_local_uds"`).
pub const LOCAL_UDS_OPERATOR_PRINCIPAL: &str = "device:dev_local_uds";

/// Container-visible mount path for the per-turn host-brokered `tsf-mcp-session` Unix domain socket.
pub const CONTAINER_MCP_BROKER_SOCKET_PATH: &str = "/run/tsf-mcp/broker.sock";

/// Maximum file bytes returned by `session_read_file` (`64 KiB`).
pub const MAX_SESSION_READ_FILE_BYTES: usize = 64 * 1024;

/// Maximum git diff bytes returned by `session_git_diff` (`64 KiB`).
pub const MAX_SESSION_GIT_DIFF_BYTES: usize = 64 * 1024;

/// Maximum code search matches returned by `session_search_code`.
pub const MAX_SESSION_SEARCH_RESULTS: usize = 100;

/// Maximum per-file size scanned by `session_search_code` (`512 KiB`).
const MAX_SEARCH_FILE_BYTES: u64 = 512 * 1024;

// Canonical tool names exposed by `tsf-mcp-session`.
pub const TOOL_SESSION_READ_FILE: &str = "session_read_file";
pub const TOOL_SESSION_SEARCH_CODE: &str = "session_search_code";
pub const TOOL_SESSION_GIT_STATUS: &str = "session_git_status";
pub const TOOL_SESSION_GIT_DIFF: &str = "session_git_diff";
pub const TOOL_SESSION_GET_OPS_STATUS: &str = "session_get_ops_status";
pub const TOOL_SESSION_GET_DOCTOR: &str = "session_get_doctor";
pub const TOOL_SESSION_GET_WATCHES: &str = "session_get_watches";
pub const TOOL_SESSION_GET_RELEASES: &str = "session_get_releases";
pub const TOOL_SESSION_GET_FEATURES: &str = "session_get_features";
pub const TOOL_SESSION_RUN_VALIDATION: &str = "session_run_validation";
pub const TOOL_SESSION_PROPOSE_ACTION: &str = "session_propose_action";
pub const TOOL_SESSION_REQUEST_QUESTION: &str = "session_request_question";

/// Complete catalog of all 12 `tsf-mcp-session` tools.
pub const ALL_SESSION_MCP_TOOLS: [&str; 12] = [
    TOOL_SESSION_READ_FILE,
    TOOL_SESSION_SEARCH_CODE,
    TOOL_SESSION_GIT_STATUS,
    TOOL_SESSION_GIT_DIFF,
    TOOL_SESSION_GET_OPS_STATUS,
    TOOL_SESSION_GET_DOCTOR,
    TOOL_SESSION_GET_WATCHES,
    TOOL_SESSION_GET_RELEASES,
    TOOL_SESSION_GET_FEATURES,
    TOOL_SESSION_RUN_VALIDATION,
    TOOL_SESSION_PROPOSE_ACTION,
    TOOL_SESSION_REQUEST_QUESTION,
];

/// JSON-RPC 2.0 error code for a tool call disallowed by the session's active trust profile.
pub const JSONRPC_ERR_PROFILE_DENIED: i64 = -32003;
/// JSON-RPC 2.0 error code for a workspace confinement / path traversal violation.
pub const JSONRPC_ERR_PATH_CONFINEMENT: i64 = -32004;
/// JSON-RPC 2.0 error code for invalid params (`-32602`).
pub const JSONRPC_ERR_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 error code for method not found (`-32601`).
pub const JSONRPC_ERR_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 error code for parse error (`-32700`).
pub const JSONRPC_ERR_PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 error code for internal/tool execution failure (`-32603`).
pub const JSONRPC_ERR_INTERNAL: i64 = -32603;

#[derive(Debug, Error)]
pub enum McpSessionError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid profile '{0}'")]
    InvalidProfile(String),
}

/// Parse a session trust profile string, accepting both canonical `host_onboarding` and
/// `host_bootstrap` alias.
pub fn parse_session_profile_str(raw: &str) -> Option<SessionProfile> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "host_onboarding" | "host_bootstrap" => Some(SessionProfile::HostOnboarding),
        "repo_onboarding" => Some(SessionProfile::RepoOnboarding),
        "pipeline_authoring" => Some(SessionProfile::PipelineAuthoring),
        "project_assist" => Some(SessionProfile::ProjectAssist),
        _ => None,
    }
}

/// Exact 4-profile trust allowlist for `tsf-mcp-session` (Spec §1.2, §1.4).
///
/// - `HostOnboarding` (`host_bootstrap`): zero repo filesystem/git access; only host ops/doctor,
///   config validation, typed proposals, and operator questions.
/// - `RepoOnboarding`: disposable checkout read/search/git, config validation, config proposals,
///   and operator questions (zero host doctor/ops/watches/releases/features).
/// - `PipelineAuthoring`: disposable checkout read/search/git, ops/watches/releases/features,
///   config validation, config proposals, and operator questions (zero host doctor).
/// - `ProjectAssist`: disposable checkout read/search/git, ops/doctor/watches/releases/features,
///   escalation proposals, and operator questions (zero config validation).
pub const fn allowed_tools_for_profile(profile: SessionProfile) -> &'static [&'static str] {
    match profile {
        SessionProfile::HostOnboarding => &[
            TOOL_SESSION_GET_OPS_STATUS,
            TOOL_SESSION_GET_DOCTOR,
            TOOL_SESSION_RUN_VALIDATION,
            TOOL_SESSION_PROPOSE_ACTION,
            TOOL_SESSION_REQUEST_QUESTION,
        ],
        SessionProfile::RepoOnboarding => &[
            TOOL_SESSION_READ_FILE,
            TOOL_SESSION_SEARCH_CODE,
            TOOL_SESSION_GIT_STATUS,
            TOOL_SESSION_GIT_DIFF,
            TOOL_SESSION_RUN_VALIDATION,
            TOOL_SESSION_PROPOSE_ACTION,
            TOOL_SESSION_REQUEST_QUESTION,
        ],
        SessionProfile::PipelineAuthoring => &[
            TOOL_SESSION_READ_FILE,
            TOOL_SESSION_SEARCH_CODE,
            TOOL_SESSION_GIT_STATUS,
            TOOL_SESSION_GIT_DIFF,
            TOOL_SESSION_GET_OPS_STATUS,
            TOOL_SESSION_GET_WATCHES,
            TOOL_SESSION_GET_RELEASES,
            TOOL_SESSION_GET_FEATURES,
            TOOL_SESSION_RUN_VALIDATION,
            TOOL_SESSION_PROPOSE_ACTION,
            TOOL_SESSION_REQUEST_QUESTION,
        ],
        SessionProfile::ProjectAssist => &[
            TOOL_SESSION_READ_FILE,
            TOOL_SESSION_SEARCH_CODE,
            TOOL_SESSION_GIT_STATUS,
            TOOL_SESSION_GIT_DIFF,
            TOOL_SESSION_GET_OPS_STATUS,
            TOOL_SESSION_GET_DOCTOR,
            TOOL_SESSION_GET_WATCHES,
            TOOL_SESSION_GET_RELEASES,
            TOOL_SESSION_GET_FEATURES,
            TOOL_SESSION_PROPOSE_ACTION,
            TOOL_SESSION_REQUEST_QUESTION,
        ],
    }
}

/// Returns `true` iff `tool_name` is permitted under `profile`.
pub fn is_tool_allowed_for_profile(profile: SessionProfile, tool_name: &str) -> bool {
    allowed_tools_for_profile(profile).contains(&tool_name)
}

/// Returns `true` iff `proposal_kind` is permitted under `profile`.
pub const fn is_proposal_kind_allowed_for_profile(
    profile: SessionProfile,
    kind: ProposalKind,
) -> bool {
    match profile {
        SessionProfile::HostOnboarding => {
            matches!(kind, ProposalKind::HostOperation | ProposalKind::ConfigChange)
        }
        SessionProfile::RepoOnboarding | SessionProfile::PipelineAuthoring => {
            matches!(kind, ProposalKind::ConfigChange)
        }
        SessionProfile::ProjectAssist => {
            matches!(
                kind,
                ProposalKind::ConfigChange | ProposalKind::FeatureCheckpoint
            )
        }
    }
}

/// Strict per-profile operation catalog allowlist for `session_propose_action` (Spec §1.2, §5.4).
///
/// - `HostOnboarding`: ONLY the 12 typed host bootstrap operations (`bootstrap.*` and their
///   canonical Spec §5.4 `host.*` / `release.*` identifiers).
/// - `RepoOnboarding`: ONLY `onboarding.open_config_pr` and `onboarding.enroll`.
/// - `PipelineAuthoring`: ONLY `pipeline.open_pr` and `projects.settings.patch`.
/// - `ProjectAssist`: ONLY `workitem.create_issue` and `workitem.open_pr`.
pub const fn allowed_operations_for_profile(profile: SessionProfile) -> &'static [&'static str] {
    match profile {
        SessionProfile::HostOnboarding => &[
            "bootstrap.probe_prerequisites",
            "bootstrap.verify_bootstrap_substrate",
            "bootstrap.verify_softnet_and_temporal_pin",
            "bootstrap.configure_ingress_network",
            "bootstrap.init_keychain_and_signing",
            "bootstrap.verify_github_ssh_signing_key",
            "bootstrap.import_github_app",
            "bootstrap.configure_cli_auth",
            "bootstrap.install_and_start_services",
            "bootstrap.setup_signing_keychain",
            "bootstrap.import_asc_key",
            "bootstrap.configure_project_testflight",
            "host.probe_prerequisites",
            "host.verify_bootstrap_substrate",
            "host.verify_softnet_and_temporal_pin",
            "host.configure_ingress_network",
            "host.init_keychain_and_signing",
            "host.verify_github_ssh_signing_key",
            "host.import_github_app",
            "host.configure_cli_auth",
            "host.install_and_start_services",
            "release.setup_signing_keychain",
            "release.import_asc_key",
            "release.configure_project_testflight",
        ],
        SessionProfile::RepoOnboarding => &[
            "onboarding.open_config_pr",
            "onboarding.enroll",
            "onboarding.open_ci_migration_pr",
            "onboarding.reconcile_required_checks",
        ],
        SessionProfile::PipelineAuthoring => &["pipeline.open_pr", "projects.settings.patch"],
        SessionProfile::ProjectAssist => &["workitem.create_issue", "workitem.open_pr"],
    }
}

/// Returns `true` iff `operation` is explicitly allowlisted for `profile`.
pub fn is_operation_allowed_for_profile(profile: SessionProfile, operation: &str) -> bool {
    let op = operation.trim();
    allowed_operations_for_profile(profile).contains(&op)
}

/// Immutable context binding one `tsf-mcp-session` instance to a session, turn, and trust profile.
#[derive(Debug, Clone)]
pub struct McpSessionContext {
    pub session_id: String,
    pub turn_id: Option<String>,
    pub profile: SessionProfile,
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub workspace_root: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub authorized_principal: String,
}

impl McpSessionContext {
    pub fn new(
        session_id: impl Into<String>,
        profile: SessionProfile,
        authorized_principal: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            turn_id: None,
            profile,
            project_id: None,
            repo: None,
            workspace_root: None,
            state_dir: None,
            authorized_principal: authorized_principal.into(),
        }
    }

    pub fn with_turn_id(mut self, turn_id: impl Into<String>) -> Self {
        self.turn_id = Some(turn_id.into());
        self
    }

    pub fn with_project_id(mut self, project_id: impl Into<String>) -> Self {
        self.project_id = Some(project_id.into());
        self
    }

    pub fn with_repo(mut self, repo: impl Into<String>) -> Self {
        self.repo = Some(repo.into());
        self
    }

    pub fn with_workspace_root(mut self, workspace_root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(workspace_root.into());
        self
    }

    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }
}

/// Reason an interactive turn cooperatively yielded capacity while awaiting operator input
/// (`approval.requested` or `question.requested`, Spec §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnYieldReason {
    ApprovalRequested,
    QuestionRequested,
}

impl TurnYieldReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovalRequested => "approval_requested",
            Self::QuestionRequested => "question_requested",
        }
    }
}

/// Cooperative turn-yield notification handle fired by [`McpSessionHostBroker`] immediately after
/// persisting `approval.requested` (`session_propose_action`) or `question.requested`
/// (`session_request_question`) so the disposable container stops and releases Runner RAM + CLI
/// slots immediately without waiting for operator response.
#[derive(Clone, Default)]
pub struct TurnYieldSignal {
    reason: Arc<Mutex<Option<TurnYieldReason>>>,
    notify: Arc<Notify>,
}

impl TurnYieldSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trigger(&self, reason: TurnYieldReason) {
        if let Ok(mut guard) = self.reason.lock()
            && guard.is_none()
        {
            *guard = Some(reason);
        }
        self.notify.notify_waiters();
    }

    pub fn reason(&self) -> Option<TurnYieldReason> {
        self.reason.lock().ok().and_then(|g| *g)
    }

    pub fn is_yielded(&self) -> bool {
        self.reason().is_some()
    }

    pub async fn yielded(&self) -> TurnYieldReason {
        loop {
            if let Some(r) = self.reason() {
                return r;
            }
            let notified = self.notify.notified();
            if let Some(r) = self.reason() {
                return r;
            }
            notified.await;
        }
    }
}

/// Injectable live `dry_run: true` GitHub Rulesets & Immutable Releases preview provider
/// used when synthesizing `onboarding.enroll` / `projects.enroll` proposals in `tsf-mcp-session`.
///
/// Both wizard and MCP enrollment paths enforce the exact same `validation_evidence_sha256`
/// covering pinned `.tsf.toml`, validated `ProjectEntry`, dry-run `projects.toml` merge,
/// disposable Runner `[preflight]+[[checks]]` receipt, AND live `dry_run: true` GitHub Rulesets
/// preview (failing closed if no live rulesets preview succeeds).
pub trait OnboardingRulesetsPreviewProvider: Send + Sync {
    fn preview_rulesets(
        &self,
        entry: &ProjectEntry,
        app_ids_by_owner: &BTreeMap<String, u64>,
    ) -> Result<Vec<RepoProtectionReport>, String>;

    /// Inspect live default-branch required status checks (pinned to `github.com`) so
    /// `onboarding.reconcile_required_checks` binds the exact reviewed protection snapshot
    /// SHA-256 identically in both MCP and the Operator console wizard (P1 #2).
    fn inspect_required_status_checks(
        &self,
        _owner: &str,
        _repo: &str,
        _default_branch: &str,
    ) -> Result<tsf_policy::console_contracts_v2::RequiredStatusChecksSnapshot, String> {
        Err(
            "required_status_checks inspection is not supported by this rulesets preview provider"
                .into(),
        )
    }
}

/// Default live rulesets preview provider backed by [`GhCliRulesetClient`] (`dry_run: true`).
#[derive(Debug, Default, Clone)]
pub struct DefaultOnboardingRulesetsPreviewProvider {
    gh_bin: Option<PathBuf>,
}

impl DefaultOnboardingRulesetsPreviewProvider {
    pub fn new() -> Self {
        Self { gh_bin: None }
    }

    pub fn with_gh_bin(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: Some(gh_bin.into()),
        }
    }
}

impl OnboardingRulesetsPreviewProvider for DefaultOnboardingRulesetsPreviewProvider {
    fn preview_rulesets(
        &self,
        entry: &ProjectEntry,
        app_ids_by_owner: &BTreeMap<String, u64>,
    ) -> Result<Vec<RepoProtectionReport>, String> {
        // Round-11 P1-1: Validate EVERY repository (primary + all companions) targets GitHub
        // before invoking GitHub-specific rulesets preview APIs!
        validate_project_repos_github_only(entry)?;
        let client = match self.gh_bin.as_deref() {
            Some(bin) => GhCliRulesetClient::new(bin),
            None => GhCliRulesetClient::resolve_default(),
        };
        let mut reports = Vec::with_capacity(entry.repos.len());
        let mut errors = Vec::new();
        for repo_entry in &entry.repos {
            let Some((owner, name)) = repo_entry.effective_owner_and_name() else {
                errors.push(format!(
                    "repository '{}' is missing valid owner/name for rulesets preview",
                    repo_entry.full_name()
                ));
                continue;
            };
            let app_integration_id = app_ids_by_owner
                .get(&owner.to_ascii_lowercase())
                .copied();
            match client.reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
                owner: owner.to_string(),
                repo: name.to_string(),
                role: repo_entry.role,
                autonomy_mode: entry.autonomy_mode,
                app_integration_id,
                merge_method: tsf_policy::config::MergeMethod::default(),
                dry_run: true,
            }) {
                Ok(report) => reports.push(report),
                Err(err) => errors.push(format!(
                    "dry-run GitHub rulesets/immutable-releases preview failed for '{}': {err}",
                    repo_entry.full_name()
                )),
            }
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        reports.sort_by(|a, b| a.repo.cmp(&b.repo));
        Ok(reports)
    }

    fn inspect_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
    ) -> Result<tsf_policy::console_contracts_v2::RequiredStatusChecksSnapshot, String> {
        let client = match self.gh_bin.as_deref() {
            Some(bin) => GhCliRulesetClient::for_github_com(bin),
            None => GhCliRulesetClient::for_github_com(
                GhCliRulesetClient::resolve_default().gh_bin(),
            ),
        };
        client
            .inspect_default_branch_required_status_checks(owner, repo, default_branch)
            .map_err(|e| format!("failed inspecting live default-branch required checks: {e}"))
    }
}

/// Verified live default-branch `HEAD` commit SHA and `.tsf.toml` contents for a
/// `CompanionWorking` repository during MCP `onboarding.enroll` proposal synthesis (P1 #5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCompanionRepo {
    pub head_sha: String,
    pub tsf_toml_raw: String,
    pub tsf_toml_sha256: String,
}

/// Provider fetching and verifying each `CompanionWorking` repository's live default-branch HEAD
/// and `.tsf.toml` so MCP `onboarding.enroll` validates and cryptographically binds companion repos
/// identically to the deterministic onboarding wizard (P1 #5).
pub trait OnboardingCompanionRepoVerifier: Send + Sync {
    fn verify_companion_repo(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<VerifiedCompanionRepo, String>;

    /// Optionally query the live remote repository's authoritative default branch (e.g. from
    /// GitHub API `repos/{owner}/{repo}` `default_branch`) so `onboarding.enroll_project` can
    /// verify persisted V2 CI migration plans against live remote default-branch state even if
    /// local inspection metadata is stale (Round-20 Standards P1-1).
    fn resolve_live_default_branch(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> Result<Option<String>, String> {
        Ok(None)
    }

    /// Query BOTH the live remote repository's authoritative `default_branch` AND its current
    /// default-branch 40-hex `HEAD` commit SHA so MCP `onboarding.open_config_pr` AND
    /// `onboarding.enroll` both reject drifted default branches OR superseded HEAD commits BEFORE
    /// creating an Approval card (Round-21 Standards P2-1 & P2-2, Round-22 Standards P2-4).
    ///
    /// Returns `Ok(None)` when the verifier does not implement complete `(branch, head_sha)` live
    /// verification; V2 authorization paths fail closed on `Ok(None)` instead of accepting an
    /// unverified branch or partial `(branch, None)` result!
    fn resolve_live_default_branch_and_head(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> Result<Option<(String, String)>, String> {
        Ok(None)
    }
}

/// Production [`OnboardingCompanionRepoVerifier`] backed by the authenticated host `gh` CLI.
#[derive(Debug, Default, Clone)]
pub struct DefaultOnboardingCompanionRepoVerifier {
    gh_bin: Option<PathBuf>,
}

impl DefaultOnboardingCompanionRepoVerifier {
    pub fn new() -> Self {
        Self { gh_bin: None }
    }

    pub fn with_gh_bin(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: Some(gh_bin.into()),
        }
    }

    fn operator_client(&self) -> GhCliOperatorClient {
        match self.gh_bin.as_deref() {
            Some(bin) => GhCliOperatorClient::new(
                bin,
                tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN,
            ),
            None => GhCliOperatorClient::resolve_default(),
        }
    }
}

/// Percent-encode a Git branch/ref name for safe interpolation into GitHub REST API URL paths
/// (`repos/{owner}/{repo}/git/ref/heads/{encoded_branch}`), preserving `/` delimiters while
/// percent-encoding every non-unreserved byte (notably `#`, `%`, `?`, spaces, etc.) (P1 #4).
pub fn percent_encode_git_ref_path(branch: &str) -> String {
    let mut encoded = String::with_capacity(branch.len());
    for byte in branch.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            encoded.push(*byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Build the exact percent-encoded GitHub REST API endpoint for a branch ref
/// (`repos/{owner}/{repo}/git/ref/heads/{encoded_branch}`).
pub fn github_git_ref_head_endpoint(owner: &str, repo: &str, branch: &str) -> String {
    let encoded_branch = percent_encode_git_ref_path(branch);
    format!("repos/{owner}/{repo}/git/ref/heads/{encoded_branch}")
}

/// Extract GitHub's `default_branch` from a `repos/{owner}/{repo}` JSON object WITHOUT calling
/// `.trim()`, rejecting empty, whitespace-padded (including U+00A0), or unsafe Git branch names
/// fail-closed (P2 #7).
pub fn extract_exact_github_default_branch(
    owner: &str,
    repo: &str,
    repo_json: &Value,
) -> Result<String, String> {
    let raw = repo_json
        .get("default_branch")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("GitHub repo '{owner}/{repo}' response missing default_branch"))?;
    if !is_safe_git_branch_name(raw) {
        return Err(format!(
            "GitHub repo '{owner}/{repo}' returned invalid default_branch '{raw}'"
        ));
    }
    Ok(raw.to_string())
}

/// Verify a GitHub `repos/{owner}/{repo}/git/ref/heads/{encoded_branch}` JSON response against
/// exact `refs/heads/{expected_branch}`, require `object.type == "commit"` (when present), and
/// return the lowercased 40-hex commit SHA (P1 #4, P2 #7, P2 #8).
pub fn parse_and_verify_github_git_ref_head(
    owner: &str,
    repo: &str,
    expected_branch: &str,
    ref_json: &Value,
) -> Result<String, String> {
    let expected_full_ref = format!("refs/heads/{expected_branch}");
    let actual_ref = ref_json
        .as_object()
        .and_then(|obj| obj.get("ref"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "GitHub ref response for '{owner}/{repo}@{expected_branch}' is not a single ref object matching '{expected_full_ref}'"
            )
        })?;
    if actual_ref != expected_full_ref {
        return Err(format!(
            "GitHub ref mismatch for '{owner}/{repo}': expected '{expected_full_ref}', got '{actual_ref}'"
        ));
    }
    if let Some(obj_type) = ref_json
        .get("object")
        .and_then(|o| o.get("type"))
        .and_then(Value::as_str)
        && obj_type != "commit"
    {
        return Err(format!(
            "GitHub default branch ref '{expected_full_ref}' for '{owner}/{repo}' has unexpected object.type '{obj_type}'"
        ));
    }
    let sha = ref_json
        .get("object")
        .and_then(|o| o.get("sha"))
        .and_then(Value::as_str)
        .filter(|s| is_valid_40_hex_sha_mcp(s))
        .ok_or_else(|| {
            format!(
                "GitHub default branch '{owner}/{repo}@{expected_branch}' missing valid 40-hex HEAD sha"
            )
        })?;
    Ok(sha.to_ascii_lowercase())
}

impl OnboardingCompanionRepoVerifier for DefaultOnboardingCompanionRepoVerifier {
    fn verify_companion_repo(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<VerifiedCompanionRepo, String> {
        let client = self.operator_client();
        let repo_json = client
            .fetch_repo_metadata_json(owner, repo)
            .map_err(|e| format!("failed to inspect companion repo '{owner}/{repo}': {e}"))?;
        let default_branch = extract_exact_github_default_branch(owner, repo, &repo_json)?;

        let ref_endpoint = github_git_ref_head_endpoint(owner, repo, &default_branch);
        let ref_json = client
            .fetch_git_ref_head_json(owner, repo, &ref_endpoint)
            .map_err(|e| {
                format!(
                    "failed to fetch companion ref '{owner}/{repo}@{default_branch}': {e}"
                )
            })?;
        let live_head_sha =
            parse_and_verify_github_git_ref_head(owner, repo, &default_branch, &ref_json)?;

        let raw_tsf_toml = client
            .fetch_file_raw_at_ref(owner, repo, ".tsf.toml", &live_head_sha)
            .map_err(|e| {
                format!(
                    "failed to read companion .tsf.toml at '{owner}/{repo}@{live_head_sha}': {e}"
                )
            })?;
        RepoConfig::from_toml_str(&raw_tsf_toml).map_err(|e| {
            format!("companion .tsf.toml at '{owner}/{repo}@{live_head_sha}' failed validation: {e}")
        })?;
        let tsf_toml_sha256 = sha256_hex(raw_tsf_toml.as_bytes());
        Ok(VerifiedCompanionRepo {
            head_sha: live_head_sha,
            tsf_toml_raw: raw_tsf_toml,
            tsf_toml_sha256,
        })
    }

    fn resolve_live_default_branch(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Option<String>, String> {
        let client = self.operator_client();
        let repo_json = client
            .fetch_repo_metadata_json(owner, repo)
            .map_err(|e| format!("failed to inspect live repo '{owner}/{repo}': {e}"))?;
        let default_branch = extract_exact_github_default_branch(owner, repo, &repo_json)?;
        Ok(Some(default_branch))
    }

    fn resolve_live_default_branch_and_head(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Option<(String, String)>, String> {
        let client = self.operator_client();
        let repo_json = client
            .fetch_repo_metadata_json(owner, repo)
            .map_err(|e| format!("failed to inspect live repo '{owner}/{repo}': {e}"))?;
        let default_branch = extract_exact_github_default_branch(owner, repo, &repo_json)?;
        let ref_endpoint = github_git_ref_head_endpoint(owner, repo, &default_branch);
        let ref_json = client
            .fetch_git_ref_head_json(owner, repo, &ref_endpoint)
            .map_err(|e| {
                format!("failed to fetch live ref '{owner}/{repo}@{default_branch}': {e}")
            })?;
        let live_head_sha =
            parse_and_verify_github_git_ref_head(owner, repo, &default_branch, &ref_json)?;
        Ok(Some((default_branch, live_head_sha)))
    }
}

/// Dedicated `tsf-mcp-session` stdio JSON-RPC 2.0 MCP server.
pub struct McpSessionServer {
    ctx: McpSessionContext,
    ledger: Arc<Mutex<RunsLedger>>,
    yield_signal: Option<TurnYieldSignal>,
    rulesets_preview_provider: Arc<dyn OnboardingRulesetsPreviewProvider>,
    companion_repo_verifier: Arc<dyn OnboardingCompanionRepoVerifier>,
    runner_registry: Option<(Arc<RunnerBackendRegistry>, BTreeMap<String, CapacityGroupBudget>)>,
    docker_bin_override: Option<PathBuf>,
    static_platforms_override: Option<Vec<RunnerPlatformDescriptor>>,
}

impl McpSessionServer {
    pub fn new(ctx: McpSessionContext, ledger: Arc<Mutex<RunsLedger>>) -> Self {
        Self {
            ctx,
            ledger,
            yield_signal: None,
            rulesets_preview_provider: Arc::new(DefaultOnboardingRulesetsPreviewProvider::new()),
            companion_repo_verifier: Arc::new(DefaultOnboardingCompanionRepoVerifier::new()),
            runner_registry: None,
            docker_bin_override: None,
            static_platforms_override: None,
        }
    }

    /// Attach a live [`RunnerBackendRegistry`] + capacity group budgets so CI migration planning
    /// inspects live Execution platforms via `RunnerBackend::inspect()` (P1-1, P1-2).
    pub fn with_runner_registry(
        mut self,
        registry: Arc<RunnerBackendRegistry>,
        capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    ) -> Self {
        self.runner_registry = Some((registry, capacity_groups));
        self
    }

    /// Override the `docker` binary path used when probing live host Execution platforms (tests).
    pub fn with_docker_bin_override(mut self, docker_bin: impl Into<PathBuf>) -> Self {
        self.docker_bin_override = Some(docker_bin.into());
        self
    }

    /// Override live host Execution platform descriptors for verification in unit/mock tests
    /// (Round-7 P2-2).
    pub fn with_static_platforms_override(
        mut self,
        platforms: Vec<RunnerPlatformDescriptor>,
    ) -> Self {
        self.static_platforms_override = Some(platforms);
        self
    }

    /// Attach a cooperative [`TurnYieldSignal`] fired immediately after persisting
    /// `approval.requested` or `question.requested`.
    pub fn with_yield_signal(mut self, signal: TurnYieldSignal) -> Self {
        self.yield_signal = Some(signal);
        self
    }

    /// Inject a custom [`OnboardingRulesetsPreviewProvider`] for live `dry_run: true`
    /// GitHub Rulesets previews during `onboarding.enroll` / `projects.enroll` synthesis.
    pub fn with_rulesets_preview_provider(
        mut self,
        provider: Arc<dyn OnboardingRulesetsPreviewProvider>,
    ) -> Self {
        self.rulesets_preview_provider = provider;
        self
    }

    /// Inject a custom [`OnboardingCompanionRepoVerifier`] for verifying `CompanionWorking`
    /// repositories during `onboarding.enroll` / `projects.enroll` synthesis (P1 #5).
    pub fn with_companion_repo_verifier(
        mut self,
        verifier: Arc<dyn OnboardingCompanionRepoVerifier>,
    ) -> Self {
        self.companion_repo_verifier = verifier;
        self
    }

    pub fn context(&self) -> &McpSessionContext {
        &self.ctx
    }

    /// Serve line-delimited JSON-RPC 2.0 MCP messages over async stdio streams until EOF.
    pub async fn serve_stdio<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), McpSessionError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<Value>(trimmed) {
                Ok(req) => self.handle_jsonrpc_request(&req),
                Err(err) => Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_ERR_PARSE_ERROR,
                    format!("invalid JSON-RPC payload: {err}"),
                    Some(json!({ "code": "parse_error" })),
                )),
            };
            if let Some(resp) = response {
                let mut encoded = serde_json::to_string(&resp)?;
                encoded.push('\n');
                writer.write_all(encoded.as_bytes()).await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    /// Serve line-delimited JSON-RPC 2.0 MCP messages over blocking stdio (`std::io::stdin` /
    /// `std::io::stdout`) until EOF.
    pub fn serve_stdio_blocking<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), McpSessionError>
    where
        R: std::io::BufRead,
        W: std::io::Write,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<Value>(trimmed) {
                Ok(req) => self.handle_jsonrpc_request(&req),
                Err(err) => Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_ERR_PARSE_ERROR,
                    format!("invalid JSON-RPC payload: {err}"),
                    Some(json!({ "code": "parse_error" })),
                )),
            };
            if let Some(resp) = response {
                let mut encoded = serde_json::to_string(&resp)?;
                encoded.push('\n');
                writer.write_all(encoded.as_bytes())?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    /// Dispatch a single JSON-RPC 2.0 request value. Returns `None` for notifications (no `id`).
    pub fn handle_jsonrpc_request(&self, req: &Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = match req.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                return id.map(|id_val| {
                    jsonrpc_error(
                        id_val,
                        JSONRPC_ERR_INVALID_PARAMS,
                        "missing string 'method' field".to_string(),
                        Some(json!({ "code": "invalid_request" })),
                    )
                });
            }
        };

        // JSON-RPC notifications (no `id` field) produce no response.
        let id_val = id?;

        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => Some(jsonrpc_result(
                id_val,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "tsf-mcp-session",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "session": {
                        "session_id": self.ctx.session_id,
                        "turn_id": self.ctx.turn_id,
                        "profile": self.ctx.profile.as_db_str(),
                    }
                }),
            )),
            "ping" => Some(jsonrpc_result(id_val, json!({}))),
            "tools/list" => {
                let tools: Vec<Value> = allowed_tools_for_profile(self.ctx.profile)
                    .iter()
                    .map(|name| tool_descriptor_json(name))
                    .collect();
                Some(jsonrpc_result(id_val, json!({ "tools": tools })))
            }
            "tools/call" => Some(self.handle_tools_call(id_val, &params)),
            other => Some(jsonrpc_error(
                id_val,
                JSONRPC_ERR_METHOD_NOT_FOUND,
                format!("unsupported JSON-RPC method '{other}'"),
                Some(json!({ "code": "method_not_found", "method": other })),
            )),
        }
    }

    fn handle_tools_call(&self, id: Value, params: &Value) -> Value {
        let Some(tool_name) = params
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return jsonrpc_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "tools/call requires non-empty string 'name'".to_string(),
                Some(json!({ "code": "invalid_params" })),
            );
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

        // Fail closed on unknown tools OR tools outside this session's active profile.
        if !ALL_SESSION_MCP_TOOLS.contains(&tool_name) {
            return jsonrpc_error(
                id,
                JSONRPC_ERR_METHOD_NOT_FOUND,
                format!("unknown session MCP tool '{tool_name}'"),
                Some(json!({
                    "code": "unknown_tool",
                    "tool": tool_name,
                    "profile": self.ctx.profile.as_db_str(),
                })),
            );
        }

        let call_id = random_hex(6)
            .map(|h| format!("call_{}", h.as_str()))
            .unwrap_or_else(|_| format!("call_{}", current_unix_ms()));
        let started = Instant::now();
        let now_ms = current_unix_ms();

        if !is_tool_allowed_for_profile(self.ctx.profile, tool_name) {
            self.record_tool_event(
                SessionEventKind::ToolCompleted,
                &json!({
                    "turn_id": self.ctx.turn_id,
                    "call_id": call_id,
                    "tool_name": tool_name,
                    "status": "denied",
                    "duration_ms": 0,
                    "result_summary": format!(
                        "tool '{tool_name}' is not allowed for profile '{}'",
                        self.ctx.profile.as_db_str()
                    ),
                }),
                now_ms,
            );
            return jsonrpc_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                format!(
                    "tool '{tool_name}' is not allowed for session profile '{}'",
                    self.ctx.profile.as_db_str()
                ),
                Some(json!({
                    "code": "profile_tool_denied",
                    "tool": tool_name,
                    "profile": self.ctx.profile.as_db_str(),
                })),
            );
        }

        let args_summary = summarize_scrubbed_json(&args, 512);
        self.record_tool_event(
            SessionEventKind::ToolStarted,
            &json!({
                "turn_id": self.ctx.turn_id,
                "call_id": call_id,
                "tool_name": tool_name,
                "source": "tsf_mcp",
                "args_summary": args_summary,
            }),
            now_ms,
        );

        let result = match tool_name {
            TOOL_SESSION_READ_FILE => self.tool_read_file(&args),
            TOOL_SESSION_SEARCH_CODE => self.tool_search_code(&args),
            TOOL_SESSION_GIT_STATUS => self.tool_git_status(),
            TOOL_SESSION_GIT_DIFF => self.tool_git_diff(&args),
            TOOL_SESSION_GET_OPS_STATUS => self.tool_get_ops_status(),
            TOOL_SESSION_GET_DOCTOR => self.tool_get_doctor(),
            TOOL_SESSION_GET_WATCHES => self.tool_get_watches(&args),
            TOOL_SESSION_GET_RELEASES => self.tool_get_releases(&args),
            TOOL_SESSION_GET_FEATURES => self.tool_get_features(&args),
            TOOL_SESSION_RUN_VALIDATION => self.tool_run_validation(&args),
            TOOL_SESSION_PROPOSE_ACTION => self.tool_propose_action(&args),
            TOOL_SESSION_REQUEST_QUESTION => self.tool_request_question(&args),
            _ => Err(ToolCallFailure::new(
                JSONRPC_ERR_METHOD_NOT_FOUND,
                "unknown_tool",
                format!("unknown tool '{tool_name}'"),
            )),
        };

        let duration_ms = started.elapsed().as_millis() as i64;
        let finished_ms = current_unix_ms();

        match result {
            Ok(payload) => {
                let scrubbed = scrub_json_value(&payload);
                let result_summary = summarize_scrubbed_json(&scrubbed, 512);
                self.record_tool_event(
                    SessionEventKind::ToolCompleted,
                    &json!({
                        "turn_id": self.ctx.turn_id,
                        "call_id": call_id,
                        "tool_name": tool_name,
                        "status": "ok",
                        "duration_ms": duration_ms,
                        "result_summary": result_summary,
                    }),
                    finished_ms,
                );
                let text = serde_json::to_string(&scrubbed).unwrap_or_else(|_| "{}".to_string());
                jsonrpc_result(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": text,
                            }
                        ],
                        "structuredContent": scrubbed,
                        "isError": false,
                    }),
                )
            }
            Err(err) => {
                let clean_msg = scrub_secrets(&err.message);
                let status = if err.jsonrpc_code == JSONRPC_ERR_PROFILE_DENIED
                    || err.jsonrpc_code == JSONRPC_ERR_PATH_CONFINEMENT
                {
                    "denied"
                } else {
                    "error"
                };
                self.record_tool_event(
                    SessionEventKind::ToolCompleted,
                    &json!({
                        "turn_id": self.ctx.turn_id,
                        "call_id": call_id,
                        "tool_name": tool_name,
                        "status": status,
                        "duration_ms": duration_ms,
                        "result_summary": clean_msg,
                    }),
                    finished_ms,
                );
                jsonrpc_error(
                    id,
                    err.jsonrpc_code,
                    clean_msg,
                    Some(json!({
                        "code": err.error_code,
                        "tool": tool_name,
                        "profile": self.ctx.profile.as_db_str(),
                    })),
                )
            }
        }
    }

    fn record_tool_event(&self, kind: SessionEventKind, payload: &Value, now_ms: i64) {
        if let Ok(guard) = self.ledger.lock() {
            let _ = guard.append_session_event(
                &self.ctx.session_id,
                self.ctx.turn_id.as_deref(),
                kind,
                payload,
                now_ms,
            );
        }
    }

    fn require_workspace_root(&self) -> Result<PathBuf, ToolCallFailure> {
        let configured = self.ctx.workspace_root.as_deref();
        if let Some(root) = configured
            && workspace_has_checked_out_repo(root)
        {
            return fs::canonicalize(root).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_PATH_CONFINEMENT,
                    "workspace_root_invalid",
                    format!("failed to canonicalize workspace_root: {e}"),
                )
            });
        }
        // P2 #4: Pre-enrollment `repo_onboarding` sessions without a checked-out repo workspace
        // fall back to the pinned read-only inspection snapshot persisted under
        // `<state_dir>/onboarding-workspaces/<repo_hash>/<pinned_sha>/`.
        if self.ctx.profile == SessionProfile::RepoOnboarding
            && let Some(pinned_ws) = self.resolve_onboarding_pinned_workspace()
        {
            return fs::canonicalize(&pinned_ws).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_PATH_CONFINEMENT,
                    "workspace_root_invalid",
                    format!("failed to canonicalize onboarding pinned workspace: {e}"),
                )
            });
        }
        let Some(root) = configured else {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_PATH_CONFINEMENT,
                "workspace_not_configured",
                "workspace_root is not configured for this session",
            ));
        };
        fs::canonicalize(root).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_PATH_CONFINEMENT,
                "workspace_root_invalid",
                format!("failed to canonicalize workspace_root: {e}"),
            )
        })
    }

    fn resolve_onboarding_pinned_workspace(&self) -> Option<PathBuf> {
        let state_dir = self.ctx.state_dir.as_deref()?;
        let (session_repo, session_pinned_sha) = {
            let guard = self.ledger.lock().ok()?;
            match guard.get_interactive_session(&self.ctx.session_id).ok()? {
                Some(s) => (s.repo, s.pinned_sha),
                None => (None, None),
            }
        };
        let repo_slug = self.ctx.repo.as_deref().or(session_repo.as_deref())?;
        let parsed = ProjectRepoEntry::parse_slug(repo_slug, RepoRole::Primary).ok()?;
        let pinned_sha = session_pinned_sha.as_deref()?;
        let candidate =
            onboarding_pinned_workspace_dir(state_dir, &parsed.owner, &parsed.name, pinned_sha)?;
        if candidate.is_dir() {
            touch_onboarding_snapshot_access(&candidate);
            Some(candidate)
        } else {
            None
        }
    }

    fn tool_read_file(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        #[derive(Deserialize)]
        struct ReadFileArgs {
            path: String,
            #[serde(default)]
            start_line: Option<usize>,
            #[serde(default)]
            end_line: Option<usize>,
            #[serde(default)]
            max_bytes: Option<usize>,
        }
        let parsed: ReadFileArgs = serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                format!("invalid session_read_file arguments: {e}"),
            )
        })?;
        let canonical_root = self.require_workspace_root()?;
        let target = resolve_confined_workspace_path(&canonical_root, &parsed.path, false)?;
        let meta = fs::metadata(&target).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INTERNAL,
                "read_failed",
                format!("failed to stat '{}': {e}", parsed.path),
            )
        })?;
        if !meta.is_file() {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "not_a_file",
                format!("path '{}' is not a regular file", parsed.path),
            ));
        }

        let max_bytes = parsed
            .max_bytes
            .unwrap_or(MAX_SESSION_READ_FILE_BYTES)
            .clamp(1, MAX_SESSION_READ_FILE_BYTES);
        let raw_bytes = fs::read(&target).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INTERNAL,
                "read_failed",
                format!("failed to read '{}': {e}", parsed.path),
            )
        })?;
        let full_text = String::from_utf8_lossy(&raw_bytes);

        let lines: Vec<&str> = full_text.lines().collect();
        let total_lines = lines.len();
        let start = parsed.start_line.unwrap_or(1).max(1);
        let end = parsed.end_line.unwrap_or(total_lines).min(total_lines);

        let sliced = if total_lines == 0 || start > end {
            String::new()
        } else {
            lines[(start - 1)..end].join("\n")
        };

        let scrubbed = scrub_secrets(&sliced);
        let (content, truncated) = truncate_utf8(&scrubbed, max_bytes);

        Ok(json!({
            "path": parsed.path,
            "start_line": start,
            "end_line": end,
            "total_lines": total_lines,
            "truncated": truncated,
            "content": content,
        }))
    }

    fn tool_search_code(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        #[derive(Deserialize)]
        struct SearchArgs {
            query: String,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            max_results: Option<usize>,
        }
        let parsed: SearchArgs = serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                format!("invalid session_search_code arguments: {e}"),
            )
        })?;
        let needle = parsed.query.trim();
        if needle.is_empty() {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "search query must be non-empty",
            ));
        }
        let canonical_root = self.require_workspace_root()?;
        let search_base = match parsed.path.as_deref().map(str::trim) {
            None | Some("") | Some(".") => canonical_root.clone(),
            Some(rel) => resolve_confined_workspace_path(&canonical_root, rel, true)?,
        };
        let max_results = parsed
            .max_results
            .unwrap_or(50)
            .clamp(1, MAX_SESSION_SEARCH_RESULTS);

        let mut matches = Vec::new();
        let mut truncated = false;
        search_directory_confined(
            &canonical_root,
            &search_base,
            needle,
            max_results,
            &mut matches,
            &mut truncated,
        );

        Ok(json!({
            "query": scrub_secrets(needle),
            "matches": matches,
            "match_count": matches.len(),
            "truncated": truncated,
        }))
    }

    fn tool_git_status(&self) -> Result<Value, ToolCallFailure> {
        let canonical_root = self.require_workspace_root()?;
        let out = Command::new("git")
            .arg("-C")
            .arg(&canonical_root)
            .args(["status", "--porcelain=v1", "-b"])
            .output()
            .map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "git_exec_failed",
                    format!("failed to invoke git status: {e}"),
                )
            })?;
        if !out.status.success() {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INTERNAL,
                "git_status_failed",
                scrub_secrets(String::from_utf8_lossy(&out.stderr).trim()),
            ));
        }
        let raw = scrub_secrets(&String::from_utf8_lossy(&out.stdout));
        let mut branch = None;
        let mut entries = Vec::new();
        for line in raw.lines() {
            if let Some(b) = line.strip_prefix("## ") {
                branch = Some(b.trim().to_string());
            } else if !line.trim().is_empty() {
                entries.push(line.to_string());
            }
        }
        Ok(json!({
            "branch": branch,
            "clean": entries.is_empty(),
            "entries": entries,
        }))
    }

    fn tool_git_diff(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        #[derive(Deserialize, Default)]
        struct GitDiffArgs {
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            base_ref: Option<String>,
            #[serde(default)]
            staged: bool,
            #[serde(default)]
            max_bytes: Option<usize>,
        }
        let parsed: GitDiffArgs = serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                format!("invalid session_git_diff arguments: {e}"),
            )
        })?;
        let canonical_root = self.require_workspace_root()?;

        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(&canonical_root).arg("diff");
        if parsed.staged {
            cmd.arg("--cached");
        }
        if let Some(base_ref) = parsed.base_ref.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            if base_ref.starts_with('-')
                || base_ref.contains('\0')
                || !base_ref
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~' | '^'))
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_git_ref",
                    format!("unsafe base_ref '{base_ref}'"),
                ));
            }
            cmd.arg(base_ref);
        }
        if let Some(rel_path) = parsed.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let confined = resolve_confined_workspace_path(&canonical_root, rel_path, true)?;
            let stripped = confined
                .strip_prefix(&canonical_root)
                .map_err(|_| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_PATH_CONFINEMENT,
                        "path_outside_workspace",
                        format!("path '{rel_path}' escapes workspace root"),
                    )
                })?
                .to_path_buf();
            cmd.arg("--").arg(stripped);
        }

        let out = cmd.output().map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INTERNAL,
                "git_exec_failed",
                format!("failed to invoke git diff: {e}"),
            )
        })?;
        if !out.status.success() {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INTERNAL,
                "git_diff_failed",
                scrub_secrets(String::from_utf8_lossy(&out.stderr).trim()),
            ));
        }

        let max_bytes = parsed
            .max_bytes
            .unwrap_or(MAX_SESSION_GIT_DIFF_BYTES)
            .clamp(1, MAX_SESSION_GIT_DIFF_BYTES);
        let scrubbed = scrub_secrets(&String::from_utf8_lossy(&out.stdout));
        let (diff, truncated) = truncate_utf8(&scrubbed, max_bytes);

        Ok(json!({
            "diff": diff,
            "truncated": truncated,
            "empty": diff.is_empty(),
        }))
    }

    fn tool_get_ops_status(&self) -> Result<Value, ToolCallFailure> {
        let (total_runs, active_turns, open_sessions, pending_approvals) = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            let total_runs: i64 = guard
                .conn
                .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
                .unwrap_or(0);
            let active_turns: i64 = guard
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM interactive_turns WHERE state IN ('queued','running')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let open_sessions: i64 = guard
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM interactive_sessions WHERE state != 'closed'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let pending_approvals: i64 = guard
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM interactive_approvals WHERE status = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            (total_runs, active_turns, open_sessions, pending_approvals)
        };

        Ok(json!({
            "service_healthy": true,
            "routing_policy_version": ACTIVE_ROUTING_POLICY_VERSION,
            "total_runs": total_runs,
            "active_interactive_turns": active_turns,
            "open_sessions": open_sessions,
            "pending_approvals": pending_approvals,
            "checked_at_ms": current_unix_ms(),
        }))
    }

    fn tool_get_doctor(&self) -> Result<Value, ToolCallFailure> {
        let ledger_integrity = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            guard
                .check_integrity_and_foreign_keys()
                .map(|(status, fk_errs)| (status == "ok" && fk_errs.is_empty(), status))
                .unwrap_or((false, "error".to_string()))
        };

        let (summary, host_checks) = crate::host_checks::collect_sync_host_readiness_checks(
            self.ctx.state_dir.as_deref(),
            ledger_integrity.0,
        );

        let mut checks: Vec<Value> = host_checks
            .iter()
            .map(|c| {
                let is_provider = crate::host_checks::is_agent_provider_check_name(&c.name);
                json!({
                    "name": c.name,
                    "status": c.status,
                    "category": if is_provider { "agent_provider" } else { "infrastructure" },
                    "summary_code": sanitize_host_check_summary_code(c),
                    "informational_only": is_provider,
                })
            })
            .collect();

        if let Some(state_dir) = &self.ctx.state_dir {
            let projects_toml = state_dir.join("projects.toml");
            let projects_ok = fs::read_to_string(&projects_toml)
                .ok()
                .and_then(|raw| ProjectsConfig::from_toml_str(&raw).ok())
                .is_some();
            checks.push(json!({
                "name": "projects-registry",
                "status": if projects_ok { "pass" } else { "warn" },
                "category": "infrastructure",
                "summary_code": if projects_ok { "ok" } else { "missing_config" },
                "informational_only": false,
            }));
        }

        checks.push(json!({
            "name": "claude-cli-optional",
            "status": "skip",
            "category": "agent_provider",
            "summary_code": "skipped",
            "informational_only": true,
        }));

        Ok(json!({
            "infrastructure_ready": summary.infrastructure_ready,
            "agent_providers_ready": summary.agent_providers_ready,
            "temporal_ok": summary.temporal_ok,
            "keychain_ok": summary.keychain_ok,
            "active_providers": summary.active_providers,
            "routing_policy_version": ACTIVE_ROUTING_POLICY_VERSION,
            "checks": checks,
            "checked_at_ms": current_unix_ms(),
        }))
    }

    fn resolve_bound_session_scope(&self) -> (Option<String>, Option<String>) {
        // An explicit empty/whitespace `ctx.project_id = Some("")` MUST stay unbound (fail closed)
        // rather than silently inheriting a ledger value.
        let explicit_empty_project = self
            .ctx
            .project_id
            .as_deref()
            .is_some_and(|s| s.trim().is_empty());
        let mut project_id = self
            .ctx
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut repo = self
            .ctx
            .repo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if ((!explicit_empty_project && project_id.is_none()) || repo.is_none())
            && let Ok(guard) = self.ledger.lock()
            && let Ok(Some(session)) = guard.get_interactive_session(&self.ctx.session_id)
        {
            if !explicit_empty_project && project_id.is_none() {
                project_id = session
                    .project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
            if repo.is_none() {
                repo = session
                    .repo
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
        }
        (project_id, repo)
    }

    /// Enforce fail-closed project scoping on read tools (`session_get_watches`,
    /// `session_get_releases`, `session_get_features`).
    ///
    /// Project-scoped profiles (`RepoOnboarding`, `PipelineAuthoring`, `ProjectAssist`) MUST
    /// carry a bound `project_id` — NEVER fall back to caller-supplied project or unfiltered reads!
    fn resolve_scoped_project_arg(&self, args: &Value) -> Result<Option<String>, ToolCallFailure> {
        let arg_project = args
            .get("project")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let arg_project_id = args
            .get("project_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let (Some(p1), Some(p2)) = (arg_project, arg_project_id)
            && p1 != p2
        {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "conflicting 'project' and 'project_id' arguments",
            ));
        }
        let requested = arg_project.or(arg_project_id);
        let (bound_project, _) = self.resolve_bound_session_scope();

        if let Some(bound) = bound_project {
            if let Some(req) = requested
                && req != bound
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "cross_project_access_denied",
                    format!(
                        "project '{req}' is denied for session bound to project '{bound}'"
                    ),
                ));
            }
            Ok(Some(bound))
        } else if is_project_scoped_profile(self.ctx.profile) {
            Err(ToolCallFailure::new(
                JSONRPC_ERR_PROFILE_DENIED,
                "project_binding_required",
                format!(
                    "session profile '{}' requires a bound project_id",
                    self.ctx.profile.as_db_str()
                ),
            ))
        } else {
            Ok(requested.map(str::to_string))
        }
    }

    fn tool_get_watches(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        let project = self.resolve_scoped_project_arg(args)?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(50)
            .clamp(1, 200);

        let (cursors, assessments) = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            let cursors = guard
                .list_upstream_watch_cursors(project.as_deref())
                .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "ledger_error", e.to_string()))?;
            let assessments = guard
                .list_upstream_watch_assessments(project.as_deref(), limit)
                .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "ledger_error", e.to_string()))?;
            (cursors, assessments)
        };

        Ok(json!({
            "cursors": cursors,
            "assessments": assessments,
        }))
    }

    fn tool_get_releases(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        let project = self.resolve_scoped_project_arg(args)?;
        let version = args
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(50)
            .clamp(1, 200);

        let releases = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            guard
                .list_release_staging_records_filtered(project.as_deref(), version, limit)
                .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "ledger_error", e.to_string()))?
        };

        Ok(json!({ "releases": releases }))
    }

    fn tool_get_features(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        let project = self.resolve_scoped_project_arg(args)?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(50)
            .clamp(1, 200);

        let features = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            guard
                .list_feature_requests(project.as_deref(), limit)
                .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "ledger_error", e.to_string()))?
        };

        Ok(json!({ "features": features }))
    }

    /// Compute the deterministic [`CiMigrationPlan`] for this `repo_onboarding` session's pinned
    /// workspace using the EXACT SAME shared planner (`plan_onboarding_ci_migration_for_workspace`)
    /// invoked by the deterministic Operator console wizard (Spec §4.1, ADR-0022).
    pub fn plan_onboarding_ci_migration(
        &self,
        repo_toml: &str,
        options: &SharedOnboardingCiPlanOptions,
    ) -> Result<CiMigrationPlan, ToolCallFailure> {
        // Round-7 P2-1, Round-8 P2-2, & Round-10 P2-2/P2-4: Read `(repo, pinned_sha)` from
        // `RunsLedger` fail-closed (NEVER `.ok()`) and resolve the workspace through the single
        // shared `resolve_pinned_onboarding_workspace` helper for `RepoOnboarding` sessions so
        // unpinned non-Git workspaces can NEVER be inspected!
        let (session_repo, session_pinned_sha) = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned while reading session pinned_sha",
                )
            })?;
            let session = guard
                .get_interactive_session(&self.ctx.session_id)
                .map_err(|err| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "ledger_error",
                        scrub_secrets(&format!(
                            "failed to read interactive session '{}' from runs-ledger: {err}",
                            self.ctx.session_id
                        )),
                    )
                })?;
            match session {
                Some(s) => (s.repo, s.pinned_sha),
                None => (None, None),
            }
        };
        // Round-11 P2-2: Resolve effective repository slug ONCE (`self.ctx.repo` falling back to
        // `session_repo`) and reuse it identically for BOTH workspace resolution AND registered
        // project lookup!
        let resolved_repo_slug = self.ctx.repo.as_deref().or(session_repo.as_deref());
        let canonical_root = if self.ctx.profile == SessionProfile::RepoOnboarding {
            let pinned_sha = session_pinned_sha.as_deref().ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_PATH_CONFINEMENT,
                    "workspace_not_pinned",
                    "repo_onboarding ci_migration_plan requires a session pinned_sha (40-hex commit SHA)",
                )
            })?;
            let repo_slug = resolved_repo_slug.ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_PATH_CONFINEMENT,
                    "workspace_not_pinned",
                    "repo_onboarding ci_migration_plan requires a bound repository slug",
                )
            })?;
            let parsed = ProjectRepoEntry::parse_slug(repo_slug, RepoRole::Primary).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_repo_slug",
                    format!("invalid repo slug '{repo_slug}': {e}"),
                )
            })?;
            let (owner, name) = parsed.effective_owner_and_name().ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_repo_slug",
                    format!("invalid repo slug '{repo_slug}'"),
                )
            })?;
            resolve_pinned_onboarding_workspace_for_ci_plan(
                self.ctx.workspace_root.as_deref(),
                self.ctx.state_dir.as_deref(),
                owner,
                name,
                pinned_sha,
            )?
        } else {
            self.require_workspace_root()?
        };
        let repo_cfg = RepoConfig::from_toml_str(repo_toml).map_err(|err| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_tsf_toml",
                scrub_secrets(&format!("invalid .tsf.toml: {err}")),
            )
        })?;
        let host_context = if let Some((ref registry, ref capacity_groups)) = self.runner_registry {
            inspect_host_platforms_from_registry_blocking(registry, capacity_groups.clone())
                .map_err(|err| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "host_platforms_unavailable",
                        scrub_secrets(&err),
                    )
                })?
        } else {
            inspect_host_platforms_for_onboarding_blocking(
                self.ctx.state_dir.as_deref(),
                self.docker_bin_override.clone(),
                None,
                None,
            )
            .map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "host_platforms_unavailable",
                    scrub_secrets(&err),
                )
            })?
        };
        // Round-5 P2-2 & Round-11 P2-2: Provider-qualified, fail-closed registered project lookup
        // using the exact same `resolved_repo_slug` used for workspace resolution!
        let registered_project = match self.ctx.state_dir.as_deref().zip(resolved_repo_slug) {
            Some((sd, repo_slug)) => {
                lookup_registered_project_fail_closed(sd, &GitHostId::github(), repo_slug)
                    .map_err(|err| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INTERNAL,
                            "projects_registry_error",
                            scrub_secrets(&err),
                        )
                    })?
            }
            None => None,
        };
        let mut effective_options = options.clone();
        // Round-16 Standards P2-1 & Round-17 Standards P2-1: ALWAYS resolve the host-owned
        // authoritative repository default branch and reconcile fail-closed against any
        // caller-supplied `options.repo_default_branch` so callers can NEVER override `"main"`
        // with `"develop"`!
        let inspected_default_branch = resolved_repo_slug
            .zip(session_pinned_sha.as_deref())
            .and_then(|(repo_slug, pinned_sha)| {
                let (owner, name) = repo_slug.split_once('/')?;
                resolve_authoritative_default_branch(
                    self.ctx.state_dir.as_deref(),
                    Some(&canonical_root),
                    owner,
                    name,
                    pinned_sha,
                )
            });
        effective_options.repo_default_branch =
            crate::ci_workflow_parser::reconcile_authoritative_repo_default_branch(
                inspected_default_branch.as_deref(),
                effective_options.repo_default_branch.as_deref(),
            )
            .map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "default_branch_mismatch",
                    scrub_secrets(&err),
                )
            })?;
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
            &canonical_root,
            session_pinned_sha.as_deref(),
            &repo_cfg,
            &host_context,
            &effective_options,
            registered_project.as_ref(),
        )
        .map_err(|err| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "ci_migration_plan_failed",
                scrub_secrets(&err.to_string()),
            )
        })
    }

    fn tool_run_validation(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        #[derive(Deserialize)]
        struct ValidationArgs {
            target_kind: String,
            content: String,
            #[serde(default)]
            options: Option<SharedOnboardingCiPlanOptions>,
        }
        let parsed: ValidationArgs = serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                format!("invalid session_run_validation arguments: {e}"),
            )
        })?;
        let mut errors = Vec::new();
        let kind = parsed.target_kind.trim().to_ascii_lowercase();
        match kind.as_str() {
            "repo_config" | "repo_tsf_toml" | "tsf_toml" => {
                if let Err(err) = RepoConfig::from_toml_str(&parsed.content) {
                    errors.push(scrub_secrets(&err.to_string()));
                }
            }
            "projects_config" | "projects_toml" | "host_projects_toml" => {
                if let Err(err) = ProjectsConfig::from_toml_str(&parsed.content) {
                    errors.push(scrub_secrets(&err.to_string()));
                }
            }
            "host_config" | "host_toml" => {
                if let Err(err) = HostConfig::from_toml_str(&parsed.content) {
                    errors.push(scrub_secrets(&err.to_string()));
                }
            }
            "ci_migration_plan" => {
                if self.ctx.profile == SessionProfile::HostOnboarding {
                    return Err(ToolCallFailure::new(
                        JSONRPC_ERR_PROFILE_DENIED,
                        "profile_denied",
                        "target_kind 'ci_migration_plan' is not allowed for host_onboarding",
                    ));
                }
                let opts = parsed.options.unwrap_or_default();
                match self.plan_onboarding_ci_migration(&parsed.content, &opts) {
                    Ok(plan) => {
                        return Ok(json!({
                            "valid": true,
                            "target_kind": kind,
                            "validation_evidence_sha256": plan.coverage_matrix_sha256,
                            "coverage_matrix_sha256": plan.coverage_matrix_sha256,
                            "ci_migration_plan": plan,
                            "errors": [],
                        }));
                    }
                    Err(err) => {
                        errors.push(scrub_secrets(&err.message));
                    }
                }
            }
            other => {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "unsupported_validation_target",
                    format!(
                        "unsupported target_kind '{other}'; expected repo_config, projects_config, host_config, or ci_migration_plan"
                    ),
                ));
            }
        }

        let valid = errors.is_empty();
        let evidence = valid.then(|| {
            let material = format!("{kind}\n{}", parsed.content);
            sha256_hex(material.as_bytes())
        });
        Ok(json!({
            "valid": valid,
            "target_kind": kind,
            "validation_evidence_sha256": evidence,
            "errors": errors,
        }))
    }

    fn tool_propose_action(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        self.tool_propose_action_inner(args)
            .map_err(|err| sanitize_propose_action_error(&self.ctx.session_id, err))
    }

    fn tool_propose_action_inner(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        #[derive(Deserialize)]
        struct ProposeActionArgs {
            proposal_kind: ProposalKind,
            operation: String,
            target: String,
            summary: String,
            #[serde(alias = "payload")]
            canonical_payload: Value,
            #[serde(default)]
            base_sha: Option<String>,
            #[serde(default)]
            diff_text: Option<String>,
            /// Accepted on the wire for backwards compatibility but NEVER trusted on agent-created
            /// proposals (always stored as `None` so only server-verified evidence authorizes execution).
            #[serde(default, rename = "validation_evidence_sha256")]
            _untrusted_validation_evidence_sha256: Option<String>,
            #[serde(default)]
            registry_revision: Option<String>,
            #[serde(default)]
            policy_revision: Option<String>,
        }
        let parsed: ProposeActionArgs = serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                format!("invalid session_propose_action arguments: {e}"),
            )
        })?;

        // Fail closed on non-object payloads (JSON strings, arrays, scalars) so target/project/repo
        // and autonomy checks can NEVER be bypassed via JSON-encoded strings.
        if !parsed.canonical_payload.is_object() {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "payload_must_be_object",
                "session_propose_action requires 'canonical_payload' to be a JSON object",
            ));
        }

        if !is_proposal_kind_allowed_for_profile(self.ctx.profile, parsed.proposal_kind) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_PROFILE_DENIED,
                "proposal_kind_denied_for_profile",
                format!(
                    "proposal_kind '{}' is not allowed for profile '{}'",
                    parsed.proposal_kind.as_db_str(),
                    self.ctx.profile.as_db_str()
                ),
            ));
        }

        let Some(turn_id) = self
            .ctx
            .turn_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "missing_turn_id",
                "session_propose_action requires an active turn_id bound to the MCP session",
            ));
        };

        let operation = parsed.operation.trim().to_string();
        let target = parsed.target.trim().to_string();
        if operation.is_empty() || target.is_empty() {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "operation and target must be non-empty",
            ));
        }

        // Strict per-profile operation catalog allowlist.
        if !is_operation_allowed_for_profile(self.ctx.profile, &operation) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_PROFILE_DENIED,
                "operation_denied_for_profile",
                format!(
                    "operation '{operation}' is not in the allowed catalog for profile '{}'",
                    self.ctx.profile.as_db_str()
                ),
            ));
        }

        // Strict target & payload scope enforcement.
        let (bound_project, bound_repo) = self.resolve_bound_session_scope();
        validate_proposal_target_and_payload_scope(
            self.ctx.profile,
            &target,
            &parsed.canonical_payload,
            bound_project.as_deref(),
            bound_repo.as_deref(),
        )?;

        // Graduation to `autonomous_squash` is strictly CLI-only and forbidden in any proposal payload/diff.
        if payload_contains_autonomous_squash(&parsed.canonical_payload)
            || parsed
                .diff_text
                .as_deref()
                .is_some_and(|d| d.to_ascii_lowercase().contains("autonomous_squash"))
        {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_PROFILE_DENIED,
                "autonomy_graduation_cli_only",
                "autonomy_mode = 'autonomous_squash' is strictly CLI-only and forbidden in session proposals",
            ));
        }

        let mut scrubbed_payload_val = scrub_json_value(&parsed.canonical_payload);

        let mut effective_base_sha = parsed.base_sha;
        let mut effective_diff_text = parsed.diff_text;
        let mut effective_validation_evidence_sha256: Option<String> = None;
        let mut effective_registry_revision = parsed.registry_revision;
        let mut effective_policy_revision = parsed
            .policy_revision
            .or_else(|| Some(format!("v3:{ACTIVE_ROUTING_POLICY_VERSION}")));

        // P1 #2 & Round-8 P2 #9/#10: Configuration PRs (`onboarding.open_config_pr`,
        // `config.open_pr`, `pipeline.open_pr`) MUST ALWAYS pass structured payload validation and
        // metadata synthesis — NEVER skipping synthesis for unstructured payloads like
        // `{"file": ".tsf.toml"}`! Check non-primary repo restriction first so `public_release`
        // repos always fail with `public_release_repo_forbidden`.
        let is_config_pr_op = matches!(
            operation.as_str(),
            "onboarding.open_config_pr" | "config.open_pr" | "pipeline.open_pr"
        );
        let is_enroll_op = matches!(operation.as_str(), "onboarding.enroll" | "projects.enroll");
        let is_ci_migration_pr_op = operation == "onboarding.open_ci_migration_pr";
        let is_reconcile_checks_op = operation == "onboarding.reconcile_required_checks";
        let mut execution_github_hostname_for_approval: Option<&'static str> = None;
        let mut explicit_canonical_payload: Option<String> = None;
        if is_config_pr_op
            && let Some(candidate_slug) = self
                .ctx
                .repo
                .as_deref()
                .or_else(|| extract_repo_slug_from_config_pr_target(&target))
        {
            ensure_repo_not_non_primary_in_projects_toml(
                self.ctx.state_dir.as_deref(),
                candidate_slug,
            )?;
        }

        let mut effective_target = target;
        if is_ci_migration_pr_op {
            if scrubbed_payload_val.get("github_hostname").is_some() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_ci_migration_pr_payload",
                    "agent onboarding.open_ci_migration_pr payload must not specify server-controlled field 'github_hostname'",
                ));
            }
            let payload: OpenCiMigrationPrPayload =
                serde_json::from_value(scrubbed_payload_val.clone()).map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_ci_migration_pr_payload",
                        format!("invalid onboarding.open_ci_migration_pr payload: {e}"),
                    )
                })?;
            if payload.edits.is_empty() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "empty_ci_workflow_edits",
                    "onboarding.open_ci_migration_pr requires at least one CiWorkflowEdit",
                ));
            }
            for edit in &payload.edits {
                validate_ci_workflow_edit_path(edit.path()).map_err(|e| {
                    ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, e.code(), e.to_string())
                })?;
            }
            let parsed_repo = ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary)
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_repo",
                        format!("invalid repository slug '{}': {e}", payload.repo),
                    )
                })?;
            if !is_safe_git_branch_name(&payload.default_branch) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_default_branch",
                    format!("unsafe default_branch '{}'", payload.default_branch),
                ));
            }
            let base_sha = payload.base_sha.trim().to_ascii_lowercase();
            if base_sha.len() != 40 || !base_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_base_sha",
                    "base_sha must be a 40-hex commit SHA",
                ));
            }
            let Some(state_dir) = self.ctx.state_dir.as_deref() else {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "missing_state_dir",
                    "host state_dir is required for onboarding.open_ci_migration_pr",
                ));
            };
            // Round 10/11 P1-1 & P1-2: Acquire `HostConfigFlockGuard -> RegistryFlockGuard ->
            // DryRunReceiptFlockGuard` in strict global lock order and hold ALL THREE locks across
            // host.toml load, registry lookup, receipt verification, live platform/capacity check,
            // AND proposal persistence!
            let _host_lock = crate::host_checks::HostConfigFlockGuard::acquire(state_dir)
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "host_config_lock_failed",
                        format!("failed acquiring HostConfigFlockGuard: {e}"),
                    )
                })?;
            let host_cfg = crate::ci_workflow_editor::load_locked_host_config_fail_closed(
                state_dir,
                &_host_lock,
            )
            .map_err(|(code, msg)| ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, code, msg))?;
            let _registry_lock = crate::github_inception::RegistryFlockGuard::acquire(state_dir)
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "registry_lock_failed",
                        format!("failed acquiring RegistryFlockGuard: {e}"),
                    )
                })?;
            let full_slug = parsed_repo.full_name();
            let registered_project = lookup_registered_project_fail_closed(
                state_dir,
                &GitHostId::github(),
                &full_slug,
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "projects_registry_unavailable", e)
            })?
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "project_not_enrolled",
                    format!(
                        "repository '{full_slug}' must be enrolled as a primary GitHub project before proposing onboarding.open_ci_migration_pr"
                    ),
                )
            })?;
            if !registered_project.enabled {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "project_disabled_or_paused",
                    format!(
                        "project '{}' is disabled or paused; re-enable it before retiring GitHub Actions CI",
                        registered_project.project_id
                    ),
                ));
            }
            if !registered_project.ci.publish_base_checks {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "publish_base_checks_disabled",
                    format!(
                        "project '{}' has [projects.ci].publish_base_checks = false; enable base-branch tsf/check publication before retiring GitHub Actions CI",
                        registered_project.project_id
                    ),
                ));
            }
            if !state_dir.join("onboarding-dry-run").exists() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "missing_verified_dry_run_receipt_v2",
                    format!(
                        "no verified OnboardingDryRunCheckReceiptV2 and CiMigrationPlan found for '{full_slug}@{base_sha}'"
                    ),
                ));
            }
            let _receipt_lock = crate::onboarding_receipt::DryRunReceiptFlockGuard::acquire_shared(
                state_dir,
                &parsed_repo.owner,
                &parsed_repo.name,
                &base_sha,
            )
            .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "receipt_lock_failed", e))?;
            let (plan_artifact, receipt_v2) =
                crate::onboarding_receipt::read_verified_onboarding_receipt_and_plan_v2_locked(
                    state_dir,
                    &GitHostId::github(),
                    &parsed_repo.owner,
                    &parsed_repo.name,
                    &base_sha,
                    &_receipt_lock,
                )
                .map_err(|e| {
                    ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "receipt_read_failed", e)
                })?
                .ok_or_else(|| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "missing_verified_dry_run_receipt_v2",
                        format!(
                            "no verified OnboardingDryRunCheckReceiptV2 and CiMigrationPlan found for '{full_slug}@{base_sha}'"
                        ),
                    )
                })?;
            let pinned_ws = resolve_shared_pinned_onboarding_workspace_for_host(
                self.ctx.workspace_root.as_deref(),
                Some(state_dir),
                &GitHostId::github(),
                &parsed_repo.owner,
                &parsed_repo.name,
                &base_sha,
                true,
            )
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "missing_pinned_workspace",
                    format!(
                        "cannot locate pinned git workspace containing commit '{base_sha}' for '{full_slug}'"
                    ),
                )
            })?;
            let empty_extra_sha = empty_onboarding_extra_files_sha256();
            if !receipt_v2
                .extra_files_sha256
                .eq_ignore_ascii_case(&empty_extra_sha)
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "unmerged_extra_files_overlay_in_receipt",
                    format!(
                        "dry-run receipt v2 for '{full_slug}@{base_sha}' contains an unmerged extra_files overlay; re-run dry-run against committed files before retiring CI"
                    ),
                ));
            }
            // P1 #5: Verify committed `.tsf.toml` at `base_sha` matches `receipt_v2.tsf_toml_sha256`!
            let committed_tsf = read_committed_git_blob_bounded_at_commit(
                &pinned_ws,
                &base_sha,
                ".tsf.toml",
                Some(crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES),
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "tsf_toml_read_failed", e)
            })?
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_missing",
                    format!("'.tsf.toml' is not committed at pinned commit '{base_sha}'"),
                )
            })?;
            let committed_tsf_sha = sha256_hex(&committed_tsf);
            if !committed_tsf_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_mismatch",
                    format!(
                        "committed '.tsf.toml' SHA-256 ('{committed_tsf_sha}') at '{base_sha}' does not match verified dry-run receipt SHA-256 ('{}')",
                        receipt_v2.tsf_toml_sha256
                    ),
                ));
            }
            let committed_tsf_str = std::str::from_utf8(&committed_tsf).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_invalid",
                    format!("committed '.tsf.toml' is not valid UTF-8: {e}"),
                )
            })?;
            let committed_repo_cfg = RepoConfig::from_toml_str(committed_tsf_str).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_invalid",
                    format!("committed '.tsf.toml' is invalid: {e}"),
                )
            })?;
            let live_platforms = if let Some(ref static_p) = self.static_platforms_override {
                static_p.clone()
            } else if let Some((ref registry, ref capacity_groups)) = self.runner_registry
                && crate::ci_workflow_editor::attached_registry_matches_host_config(
                    registry,
                    &host_cfg,
                    Some(capacity_groups),
                )
            {
                inspect_host_platforms_from_registry_blocking(registry, capacity_groups.clone())
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "runner_platform_missing_or_drifted",
                            e,
                        )
                    })?
                    .platforms
            } else {
                let budget = tsf_policy::capacity::CapacityBudget::from(&host_cfg);
                let registry = crate::runner_backend::RunnerBackendRegistry::from_host_config(
                    &host_cfg,
                    self.docker_bin_override.clone(),
                    None,
                    None,
                );
                inspect_host_platforms_from_registry_blocking(&registry, budget.capacity_groups)
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "runner_platform_missing_or_drifted",
                            e,
                        )
                    })?
                    .platforms
            };
            crate::ci_workflow_editor::validate_plan_branch_and_host_platforms(
                &plan_artifact,
                &receipt_v2,
                &payload.default_branch,
                &host_cfg,
                &registered_project,
                &committed_repo_cfg,
                &live_platforms,
            )
            .map_err(|(code, msg)| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, code, msg)
            })?;
            let required_check_groups =
                crate::ci_workflow_editor::collect_required_check_groups_for_edits(
                    &plan_artifact.plan,
                    &payload.edits,
                );
            let brake_ok = {
                let guard = self.ledger.lock().map_err(|_| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "ledger_lock_poisoned",
                        "runs-ledger mutex poisoned",
                    )
                })?;
                has_verified_live_tsf_check_brake_parity(
                    &guard,
                    &registered_project.project_id,
                    &full_slug,
                    receipt_v2.verified_at_ms,
                    &base_sha,
                    &receipt_v2.tsf_toml_sha256,
                    &required_check_groups,
                )
                .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "ledger_error", e))?
            };
            if !brake_ok {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "missing_live_tsf_check_brake_parity",
                    format!(
                        "project '{}' ('{full_slug}') has no verified post-receipt live PR + BaseBranch passing Published 'tsf/check' Brake publication for '{base_sha}'",
                        registered_project.project_id
                    ),
                ));
            }
            let mut all_workflow_paths: BTreeSet<String> = payload
                .edits
                .iter()
                .map(|e| e.path().to_string())
                .collect();
            for inv in &plan_artifact.plan.inventory {
                all_workflow_paths.insert(inv.path.clone());
            }
            let mut blobs = BTreeMap::new();
            for wf_path in &all_workflow_paths {
                let raw = read_committed_git_blob_bounded_at_commit(
                    &pinned_ws,
                    &base_sha,
                    wf_path,
                    Some(crate::ci_workflow_parser::MAX_CI_WORKFLOW_BYTES as u64),
                )
                .map_err(|e| {
                    ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "workflow_read_failed", e)
                })?
                .ok_or_else(|| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "missing_workflow_blob",
                        format!("workflow '{wf_path}' not found at pinned commit '{base_sha}'"),
                    )
                })?;
                blobs.insert(wf_path.clone(), raw);
            }
            let (canonical_struct, canonical_json) = canonicalize_open_ci_migration_pr_payload(
                &payload,
                &plan_artifact.plan.coverage_matrix_sha256,
                &receipt_v2.dry_run_checks_sha256,
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "invalid_ci_migration_pr_payload", e)
            })?;
            let outcome = apply_verified_ci_migration_edits(
                &plan_artifact.plan,
                &receipt_v2,
                &blobs,
                &canonical_struct.edits,
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, e.code(), e.to_string())
            })?;

            effective_target = format!("ci-migration:{full_slug}@{}", canonical_struct.default_branch);
            effective_base_sha = Some(base_sha.clone());
            effective_diff_text = Some(outcome.combined_unified_diff.clone());
            effective_validation_evidence_sha256 = Some(compute_ci_migration_pr_validation_evidence(
                &full_slug,
                &canonical_struct.default_branch,
                &base_sha,
                &plan_artifact.plan.coverage_matrix_sha256,
                &receipt_v2.dry_run_checks_sha256,
                &outcome.combined_diff_sha256,
            ));
            effective_policy_revision = Some(compute_ci_migration_pr_policy_revision(
                &full_slug,
                &canonical_struct.default_branch,
            ));
            explicit_canonical_payload = Some(canonical_json);
            execution_github_hostname_for_approval = Some("github.com");
        } else if is_reconcile_checks_op {
            if scrubbed_payload_val.get("github_hostname").is_some()
                || scrubbed_payload_val
                    .get("reviewed_protection_snapshot_sha256")
                    .is_some()
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_reconcile_required_checks_payload",
                    "agent onboarding.reconcile_required_checks payload must not specify server-controlled fields 'github_hostname' or 'reviewed_protection_snapshot_sha256'",
                ));
            }
            let payload: ReconcileRequiredChecksPayload =
                serde_json::from_value(scrubbed_payload_val.clone()).map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_reconcile_required_checks_payload",
                        format!("invalid onboarding.reconcile_required_checks payload: {e}"),
                    )
                })?;
            if payload.edits.is_empty() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "empty_ci_workflow_edits",
                    "onboarding.reconcile_required_checks requires planned CiWorkflowEdit entries proving which CI jobs are retiring",
                ));
            }
            for edit in &payload.edits {
                validate_ci_workflow_edit_path(edit.path()).map_err(|e| {
                    ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, e.code(), e.to_string())
                })?;
            }
            let parsed_repo = ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary)
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_repo",
                        format!("invalid repository slug '{}': {e}", payload.repo),
                    )
                })?;
            if !is_safe_git_branch_name(&payload.default_branch) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_default_branch",
                    format!("unsafe default_branch '{}'", payload.default_branch),
                ));
            }
            let base_sha = payload.base_sha.trim().to_ascii_lowercase();
            if base_sha.len() != 40 || !base_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_base_sha",
                    "base_sha must be a 40-hex commit SHA",
                ));
            }
            let clean_contexts: Vec<String> = payload
                .contexts_to_remove
                .iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if clean_contexts.is_empty() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "empty_contexts_to_remove",
                    "contexts_to_remove must contain at least one required status check context",
                ));
            }
            if clean_contexts
                .iter()
                .any(|c| is_forbidden_tsf_check_context(c))
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "cannot_remove_tsf_check",
                    "refusing to remove any TSF-owned 'tsf/*' context from required status checks",
                ));
            }
            let Some(state_dir) = self.ctx.state_dir.as_deref() else {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "missing_state_dir",
                    "host state_dir is required for onboarding.reconcile_required_checks",
                ));
            };
            // Round 10/11 P1-1 & P1-2: Acquire `HostConfigFlockGuard -> RegistryFlockGuard ->
            // DryRunReceiptFlockGuard` in strict global lock order and hold ALL THREE locks across
            // host.toml load, registry lookup, receipt verification, live platform/capacity check,
            // AND proposal persistence!
            let _host_lock = crate::host_checks::HostConfigFlockGuard::acquire(state_dir)
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "host_config_lock_failed",
                        format!("failed acquiring HostConfigFlockGuard: {e}"),
                    )
                })?;
            let host_cfg = crate::ci_workflow_editor::load_locked_host_config_fail_closed(
                state_dir,
                &_host_lock,
            )
            .map_err(|(code, msg)| ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, code, msg))?;
            let _registry_lock = crate::github_inception::RegistryFlockGuard::acquire(state_dir)
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "registry_lock_failed",
                        format!("failed acquiring RegistryFlockGuard: {e}"),
                    )
                })?;
            let full_slug = parsed_repo.full_name();
            let registered_project = lookup_registered_project_fail_closed(
                state_dir,
                &GitHostId::github(),
                &full_slug,
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "projects_registry_unavailable", e)
            })?
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "project_not_enrolled",
                    format!(
                        "repository '{full_slug}' must be enrolled as a primary GitHub project before reconciling required checks"
                    ),
                )
            })?;
            if !registered_project.enabled {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "project_disabled_or_paused",
                    format!(
                        "project '{}' is disabled or paused; re-enable it before reconciling required checks",
                        registered_project.project_id
                    ),
                ));
            }
            if !registered_project.ci.publish_base_checks {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "publish_base_checks_disabled",
                    format!(
                        "project '{}' has [projects.ci].publish_base_checks = false; enable base-branch tsf/check publication before reconciling required checks",
                        registered_project.project_id
                    ),
                ));
            }
            if !state_dir.join("onboarding-dry-run").exists() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "missing_verified_dry_run_receipt_v2",
                    format!(
                        "no verified OnboardingDryRunCheckReceiptV2 and CiMigrationPlan found for '{full_slug}@{base_sha}'"
                    ),
                ));
            }
            let _receipt_lock = crate::onboarding_receipt::DryRunReceiptFlockGuard::acquire_shared(
                state_dir,
                &parsed_repo.owner,
                &parsed_repo.name,
                &base_sha,
            )
            .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "receipt_lock_failed", e))?;
            let (plan_artifact, receipt_v2) =
                crate::onboarding_receipt::read_verified_onboarding_receipt_and_plan_v2_locked(
                    state_dir,
                    &GitHostId::github(),
                    &parsed_repo.owner,
                    &parsed_repo.name,
                    &base_sha,
                    &_receipt_lock,
                )
                .map_err(|e| {
                    ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "receipt_read_failed", e)
                })?
                .ok_or_else(|| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "missing_verified_dry_run_receipt_v2",
                        format!(
                            "no verified OnboardingDryRunCheckReceiptV2 and CiMigrationPlan found for '{full_slug}@{base_sha}'"
                        ),
                    )
                })?;
            let pinned_ws = resolve_shared_pinned_onboarding_workspace_for_host(
                self.ctx.workspace_root.as_deref(),
                Some(state_dir),
                &GitHostId::github(),
                &parsed_repo.owner,
                &parsed_repo.name,
                &base_sha,
                true,
            )
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "missing_pinned_workspace",
                    format!(
                        "cannot locate pinned git workspace containing commit '{base_sha}' for '{full_slug}'"
                    ),
                )
            })?;
            let empty_extra_sha = empty_onboarding_extra_files_sha256();
            if !receipt_v2
                .extra_files_sha256
                .eq_ignore_ascii_case(&empty_extra_sha)
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "unmerged_extra_files_overlay_in_receipt",
                    format!(
                        "dry-run receipt v2 for '{full_slug}@{base_sha}' contains an unmerged extra_files overlay; re-run dry-run against committed files before reconciling required checks"
                    ),
                ));
            }
            let committed_tsf = read_committed_git_blob_bounded_at_commit(
                &pinned_ws,
                &base_sha,
                ".tsf.toml",
                Some(crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES),
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "tsf_toml_read_failed", e)
            })?
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_missing",
                    format!("'.tsf.toml' is not committed at pinned commit '{base_sha}'"),
                )
            })?;
            let committed_tsf_sha = sha256_hex(&committed_tsf);
            if !committed_tsf_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_mismatch",
                    format!(
                        "committed '.tsf.toml' SHA-256 ('{committed_tsf_sha}') at '{base_sha}' does not match verified dry-run receipt SHA-256 ('{}')",
                        receipt_v2.tsf_toml_sha256
                    ),
                ));
            }
            let committed_tsf_str = std::str::from_utf8(&committed_tsf).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_invalid",
                    format!("committed '.tsf.toml' is not valid UTF-8: {e}"),
                )
            })?;
            let committed_repo_cfg = RepoConfig::from_toml_str(committed_tsf_str).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "committed_tsf_toml_invalid",
                    format!("committed '.tsf.toml' is invalid: {e}"),
                )
            })?;
            let live_platforms = if let Some(ref static_p) = self.static_platforms_override {
                static_p.clone()
            } else if let Some((ref registry, ref capacity_groups)) = self.runner_registry
                && crate::ci_workflow_editor::attached_registry_matches_host_config(
                    registry,
                    &host_cfg,
                    Some(capacity_groups),
                )
            {
                inspect_host_platforms_from_registry_blocking(registry, capacity_groups.clone())
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "runner_platform_missing_or_drifted",
                            e,
                        )
                    })?
                    .platforms
            } else {
                let budget = tsf_policy::capacity::CapacityBudget::from(&host_cfg);
                let registry = crate::runner_backend::RunnerBackendRegistry::from_host_config(
                    &host_cfg,
                    self.docker_bin_override.clone(),
                    None,
                    None,
                );
                inspect_host_platforms_from_registry_blocking(&registry, budget.capacity_groups)
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "runner_platform_missing_or_drifted",
                            e,
                        )
                    })?
                    .platforms
            };
            crate::ci_workflow_editor::validate_plan_branch_and_host_platforms(
                &plan_artifact,
                &receipt_v2,
                &payload.default_branch,
                &host_cfg,
                &registered_project,
                &committed_repo_cfg,
                &live_platforms,
            )
            .map_err(|(code, msg)| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, code, msg)
            })?;
            let required_check_groups =
                crate::ci_workflow_editor::collect_required_check_groups_for_edits(
                    &plan_artifact.plan,
                    &payload.edits,
                );
            // P1 #3 + Round 3 P1-4 + Round 11 P1-5/P1-6: Require BOTH post-receipt live PR
            // (bound to verified `.tsf.toml` SHA-256 & required Check groups) AND `BaseBranch`
            // (zero newer/tied unpublished or published failures!) passing `tsf/check`!
            let brake_ok = {
                let guard = self.ledger.lock().map_err(|_| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "ledger_lock_poisoned",
                        "runs-ledger mutex poisoned",
                    )
                })?;
                has_verified_live_tsf_check_brake_parity(
                    &guard,
                    &registered_project.project_id,
                    &full_slug,
                    receipt_v2.verified_at_ms,
                    &base_sha,
                    &receipt_v2.tsf_toml_sha256,
                    &required_check_groups,
                )
                .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "ledger_error", e))?
            };
            if !brake_ok {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "missing_live_tsf_check_brake_parity",
                    format!(
                        "project '{}' ('{full_slug}') has no verified post-receipt live PR + BaseBranch passing Published 'tsf/check' Brake publication for '{base_sha}'",
                        registered_project.project_id
                    ),
                ));
            }
            let mut all_workflow_paths: BTreeSet<String> = payload
                .edits
                .iter()
                .map(|e| e.path().to_string())
                .collect();
            for inv in &plan_artifact.plan.inventory {
                all_workflow_paths.insert(inv.path.clone());
            }
            let mut blobs = BTreeMap::new();
            for wf_path in &all_workflow_paths {
                let raw = read_committed_git_blob_bounded_at_commit(
                    &pinned_ws,
                    &base_sha,
                    wf_path,
                    Some(crate::ci_workflow_parser::MAX_CI_WORKFLOW_BYTES as u64),
                )
                .map_err(|e| {
                    ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "workflow_read_failed", e)
                })?
                .ok_or_else(|| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "missing_workflow_blob",
                        format!("workflow '{wf_path}' not found at pinned commit '{base_sha}'"),
                    )
                })?;
                blobs.insert(wf_path.clone(), raw);
            }
            // P1 #2: Inspect live default-branch protection snapshot and bind its exact SHA-256
            // into the immutable Approval card payload, diff, and validation evidence!
            let pre_snap = self
                .rulesets_preview_provider
                .inspect_required_status_checks(
                    &parsed_repo.owner,
                    &parsed_repo.name,
                    &payload.default_branch,
                )
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "required_checks_inspection_failed",
                        e,
                    )
                })?;
            let reviewed_snapshot_sha =
                compute_required_checks_snapshot_sha256(&pre_snap).map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "required_checks_snapshot_hash_failed",
                        e.to_string(),
                    )
                })?;
            let (canonical_struct, canonical_json) =
                canonicalize_reconcile_required_checks_payload(
                    &payload,
                    &registered_project.project_id,
                    &reviewed_snapshot_sha,
                )
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_reconcile_required_checks_payload",
                        e,
                    )
                })?;
            let edit_outcome = apply_verified_ci_migration_edits(
                &plan_artifact.plan,
                &receipt_v2,
                &blobs,
                &canonical_struct.edits,
            )
            .map_err(|e| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, e.code(), e.to_string())
            })?;
            for ctx in &canonical_struct.contexts_to_remove {
                if let Err((code, msg)) = verify_unambiguous_retiring_ci_check_context(
                    ctx,
                    &edit_outcome.retired_job_display_names,
                    &edit_outcome.surviving_job_display_names,
                    &edit_outcome.unresolved_dynamic_surviving_jobs,
                    &edit_outcome.surviving_reusable_workflow_prefixes,
                ) {
                    return Err(ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, code, msg));
                }
            }

            effective_target = format!(
                "required-checks:{full_slug}@{}",
                canonical_struct.default_branch
            );
            effective_base_sha = Some(base_sha.clone());
            effective_diff_text = Some(render_reconcile_required_checks_diff(
                &full_slug,
                &canonical_struct.default_branch,
                &base_sha,
                &canonical_struct.reviewed_protection_snapshot_sha256,
                &canonical_struct.contexts_to_remove,
            ));
            effective_validation_evidence_sha256 = Some(
                compute_reconcile_required_checks_validation_evidence(
                    &full_slug,
                    &canonical_struct.default_branch,
                    &base_sha,
                    &plan_artifact.plan.coverage_matrix_sha256,
                    &receipt_v2.dry_run_checks_sha256,
                    &canonical_struct.reviewed_protection_snapshot_sha256,
                    &canonical_struct.contexts_to_remove,
                ),
            );
            effective_policy_revision = Some(compute_reconcile_required_checks_policy_revision(
                &full_slug,
                &canonical_struct.default_branch,
            ));
            explicit_canonical_payload = Some(canonical_json);
            execution_github_hostname_for_approval = Some("github.com");
        } else if is_config_pr_op || is_enroll_op {
            let session_pinned_sha: Option<String> = {
                let guard = self.ledger.lock().map_err(|_| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "ledger_lock_poisoned",
                        "runs-ledger mutex poisoned",
                    )
                })?;
                guard
                    .get_interactive_session(&self.ctx.session_id)
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INTERNAL,
                            "session_lookup_failed",
                            e.to_string(),
                        )
                    })?
                    .and_then(|s| s.pinned_sha)
            };
            // Round-7 P2-2 & Round-8 P2-4: Build a lazy live host-platform + capacity-budget prober
            // from the server's configured `RunnerBackendRegistry` or `host.toml` + `docker_bin_override`
            // so v2 dry-run receipt verification revalidates `platform_id`, `platform_revision`,
            // `image_revision`, AND full `resolve_execution_plan` against live capacity budgets!
            let probe_live_platforms = || -> Result<LiveHostPlatformsAndBudgets, String> {
                if let Some(ref static_p) = self.static_platforms_override {
                    Ok((static_p.clone(), None))
                } else if let Some((ref registry, ref capacity_groups)) = self.runner_registry {
                    let ctx = inspect_host_platforms_from_registry_blocking(
                        registry,
                        capacity_groups.clone(),
                    )?;
                    Ok((ctx.platforms, Some(ctx.capacity_groups)))
                } else {
                    let ctx = inspect_host_platforms_for_onboarding_blocking(
                        self.ctx.state_dir.as_deref(),
                        self.docker_bin_override.clone(),
                        None,
                        None,
                    )?;
                    Ok((ctx.platforms, Some(ctx.capacity_groups)))
                }
            };
            if is_config_pr_op {
                // Round-5 P1-1: ALWAYS pass the live `rulesets_preview_provider` (matching the
                // production console's live `RulesetProtectionReconciler` and `synthesize_enroll_proposal_metadata`)
                // so production `McpSessionServer::new(...)` computes identical rulesets preview &
                // registry merge evidence to the Operator console!
                let synthesized = synthesize_config_pr_proposal_metadata(
                    self.ctx.profile,
                    &operation,
                    &effective_target,
                    &mut scrubbed_payload_val,
                    effective_base_sha.as_deref(),
                    session_pinned_sha.as_deref(),
                    self.ctx.state_dir.as_deref(),
                    self.ctx.workspace_root.as_deref(),
                    Some(self.rulesets_preview_provider.as_ref()),
                    Some(self.companion_repo_verifier.as_ref()),
                    Some(&probe_live_platforms),
                )?;
                effective_target = synthesized.canonical_target;
                effective_base_sha = Some(synthesized.base_sha);
                effective_diff_text = Some(synthesized.diff_text);
                effective_validation_evidence_sha256 =
                    Some(synthesized.validation_evidence_sha256);
                effective_policy_revision = Some(synthesized.policy_revision);
            } else {
                // P2 #9: Synthesize real `validation_evidence_sha256`, live `registry_revision`,
                // canonical `projects.toml` unified diff, and `policy_revision` for
                // `onboarding.enroll` / `projects.enroll` (failing closed if no passing dry-run
                // receipt exists or if `ProjectEntry` / TestFlight validation fails!).
                let synthesized = synthesize_enroll_proposal_metadata(
                    &operation,
                    &effective_target,
                    &mut scrubbed_payload_val,
                    effective_base_sha.as_deref(),
                    session_pinned_sha.as_deref(),
                    effective_registry_revision.as_deref(),
                    self.ctx.state_dir.as_deref(),
                    self.ctx.workspace_root.as_deref(),
                    self.rulesets_preview_provider.as_ref(),
                    self.companion_repo_verifier.as_ref(),
                    Some(&probe_live_platforms),
                )?;
                effective_target = synthesized.canonical_target;
                effective_base_sha = Some(synthesized.base_sha);
                effective_diff_text = Some(synthesized.diff_text);
                effective_validation_evidence_sha256 =
                    Some(synthesized.validation_evidence_sha256);
                effective_registry_revision = Some(synthesized.registry_revision);
                effective_policy_revision = Some(synthesized.policy_revision);
            }
        }

        let canonical_payload = explicit_canonical_payload.unwrap_or_else(|| {
            serde_json::to_string(&scrubbed_payload_val).unwrap_or_else(|_| "{}".to_string())
        });

        let required_authority =
            required_authority_for_proposal(self.ctx.profile, parsed.proposal_kind, &operation);
        // P2 #3: Operations requiring `LocalUds` authority (`onboarding.open_config_pr`,
        // `config.open_pr`, `pipeline.open_pr`, `host.*`, `release.*`, etc.) MUST be bound to the
        // Local Mac UDS operator principal (`"device:dev_local_uds"`) even when proposed inside a
        // remote-created `pipeline_authoring` session, so the Local Mac UDS operator can approve
        // and execute them while remote callers remain blocked with `403 local_uds_required`.
        let authorized_principal = if required_authority == RequiredAuthority::LocalUds {
            LOCAL_UDS_OPERATOR_PRINCIPAL.to_string()
        } else {
            self.ctx.authorized_principal.clone()
        };
        let now_ms = current_unix_ms();

        // NEVER execute host mutations directly — ONLY persist proposal + 15-minute ApprovalManifest!
        // NEVER trust caller/agent-supplied `validation_evidence_sha256` (only server-verified evidence).
        let (proposal, manifest) = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            guard
                .create_proposal_with_approval_and_hostname(
                    &CreateProposalAndApprovalParams {
                        session_id: self.ctx.session_id.clone(),
                        turn_id: Some(turn_id.to_string()),
                        origin: ProposalOrigin::AgentTurn,
                        proposal_kind: parsed.proposal_kind,
                        operation,
                        target: effective_target,
                        base_sha: effective_base_sha,
                        diff_text: effective_diff_text,
                        canonical_payload,
                        validation_evidence_sha256: effective_validation_evidence_sha256,
                        registry_revision: effective_registry_revision,
                        policy_revision: effective_policy_revision,
                        summary: parsed.summary,
                        authorized_principal,
                        required_authority,
                        now_ms,
                    },
                    execution_github_hostname_for_approval,
                )
                .map_err(|e| match e {
                    SessionLedgerError::Conflict(msg) | SessionLedgerError::NotFound(msg) => {
                        ToolCallFailure::new(
                            JSONRPC_ERR_PROFILE_DENIED,
                            "turn_not_active",
                            msg,
                        )
                    }
                    other => ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "proposal_persist_failed",
                        other.to_string(),
                    ),
                })?
        };

        if let Some(ref sig) = self.yield_signal {
            sig.trigger(TurnYieldReason::ApprovalRequested);
        }

        // P1 #2: Keep full canonical unified `diff_text` (including unrelated `projects.toml` lines)
        // and the single-use `ApprovalManifest.nonce` strictly inside `RunsLedger` for the local
        // human operator's Approval card; return ONLY a sanitized summary to the model!
        Ok(json!({
            "executed": false,
            "status": "pending_operator_approval",
            "proposal_id": proposal.proposal_id,
            "approval_id": manifest.approval_id,
            "operation": manifest.operation,
            "target": manifest.target,
            "required_authority": manifest.required_authority,
            "diff_sha256": manifest.diff_sha256,
            "validation_evidence_sha256": proposal.validation_evidence_sha256,
            "expires_at_ms": manifest.expires_at_ms,
        }))
    }

    fn tool_request_question(&self, args: &Value) -> Result<Value, ToolCallFailure> {
        #[derive(Deserialize)]
        struct QuestionArgs {
            title: String,
            instructions_md: String,
            #[serde(default)]
            input_kind: Option<String>,
            #[serde(default)]
            options: Vec<String>,
            #[serde(default)]
            command_copy_text: Option<String>,
            #[serde(default)]
            verify_op_kind: Option<String>,
        }
        let parsed: QuestionArgs = serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                format!("invalid session_request_question arguments: {e}"),
            )
        })?;

        let input_kind = parsed
            .input_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("text");
        if !matches!(
            input_kind,
            "choice" | "text" | "human_terminal_step" | "human_browser_step" | "file_path"
        ) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_input_kind",
                format!("unsupported input_kind '{input_kind}'"),
            ));
        }

        let request_id = random_hex(8)
            .map(|h| format!("qst_{}", h.as_str()))
            .unwrap_or_else(|_| format!("qst_{}", current_unix_ms()));
        let now_ms = current_unix_ms();
        let payload = scrub_json_value(&json!({
            "request_id": request_id,
            "input_kind": input_kind,
            "title": parsed.title,
            "instructions_md": parsed.instructions_md,
            "options": parsed.options,
            "command_copy_text": parsed.command_copy_text,
            "verify_op_kind": parsed.verify_op_kind,
        }));

        let event = {
            let guard = self.ledger.lock().map_err(|_| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                )
            })?;
            // Fence against closed sessions and non-active turns (Round-6 P2 #13).
            if let Some(tid) = self
                .ctx
                .turn_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                guard
                    .ensure_turn_active_for_spawn(&self.ctx.session_id, tid)
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_PROFILE_DENIED,
                            "turn_not_active",
                            format!("cannot request operator question on inactive/closed turn: {e}"),
                        )
                    })?;
            } else {
                let sess = guard
                    .get_interactive_session(&self.ctx.session_id)
                    .map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INTERNAL,
                            "session_lookup_failed",
                            e.to_string(),
                        )
                    })?
                    .ok_or_else(|| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_PROFILE_DENIED,
                            "session_not_found",
                            format!("session '{}' not found", self.ctx.session_id),
                        )
                    })?;
                if sess.state == tsf_policy::console_contracts::SessionState::Closed
                    || sess.closed_at_ms.is_some()
                {
                    return Err(ToolCallFailure::new(
                        JSONRPC_ERR_PROFILE_DENIED,
                        "session_closed",
                        format!("session '{}' is closed", self.ctx.session_id),
                    ));
                }
            }
            let evt = guard
                .append_session_event(
                    &self.ctx.session_id,
                    self.ctx.turn_id.as_deref(),
                    SessionEventKind::QuestionRequested,
                    &payload,
                    now_ms,
                )
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INTERNAL,
                        "question_persist_failed",
                        e.to_string(),
                    )
                })?;
            let _ = guard.conn.execute(
                "UPDATE interactive_sessions SET state = 'waiting_input', updated_at_ms = ?2
                 WHERE session_id = ?1 AND state != 'closed'",
                params![self.ctx.session_id, now_ms],
            );
            evt
        };

        if let Some(ref sig) = self.yield_signal {
            sig.trigger(TurnYieldReason::QuestionRequested);
        }

        Ok(json!({
            "request_id": request_id,
            "event_seq": event.seq,
            "event_id": event.event_id,
            "status": "waiting_input",
        }))
    }
}

/// P1 #2: Map EVERY `ToolCallFailure` produced by `McpSessionServer::tool_propose_action` onto
/// an allowlisted static `(error_code, safe_message)` pair while logging the detailed scrubbed
/// diagnostic locally via `tracing::warn!`.
///
/// Guarantees ZERO host filesystem paths, ZERO raw TOML parser excerpts, ZERO `io::Error` path
/// strings, and ZERO unrelated config values can ever leak to the model in JSON-RPC error
/// responses or `tool.completed` summaries.
fn sanitize_propose_action_error(session_id: &str, err: ToolCallFailure) -> ToolCallFailure {
    let scrubbed_detail = scrub_secrets(&err.message);
    tracing::warn!(
        session_id = %session_id,
        error_code = err.error_code,
        jsonrpc_code = err.jsonrpc_code,
        detail = %scrubbed_detail,
        "session_propose_action rejected"
    );
    let (code, safe_msg): (&'static str, &'static str) = match err.error_code {
        "invalid_params" => (
            "invalid_params",
            "invalid_params: proposal arguments failed schema validation",
        ),
        "payload_must_be_object" => (
            "payload_must_be_object",
            "payload_must_be_object: canonical_payload must be a JSON object",
        ),
        "proposal_kind_denied_for_profile" => (
            "proposal_kind_denied_for_profile",
            "proposal_kind_denied_for_profile: proposal kind is not permitted for this session profile",
        ),
        "missing_turn_id" => (
            "missing_turn_id",
            "missing_turn_id: active turn_id is required",
        ),
        "operation_denied_for_profile" => (
            "operation_denied_for_profile",
            "operation_denied_for_profile: operation is not permitted for this session profile",
        ),
        "target_scope_denied" => (
            "target_scope_denied",
            "target_scope_denied: proposal target or payload is outside session scope",
        ),
        "project_binding_required" => (
            "project_binding_required",
            "project_binding_required: session requires a bound project or repository",
        ),
        "autonomy_graduation_cli_only" => (
            "autonomy_graduation_cli_only",
            "autonomy_graduation_cli_only: autonomous_squash graduation is strictly CLI-only",
        ),
        "public_release_repo_forbidden" => (
            "public_release_repo_forbidden",
            "public_release_repo_forbidden: configuration and onboarding proposals are forbidden on non-primary repositories",
        ),
        "projects_registry_read_failed" => (
            "projects_registry_read_failed",
            "projects_registry_read_failed: host registry could not be read",
        ),
        "projects_registry_invalid" => (
            "projects_registry_invalid",
            "projects_registry_invalid: host registry could not be validated",
        ),
        "projects_registry_unavailable" => (
            "projects_registry_unavailable",
            "projects_registry_unavailable: host registry could not be validated",
        ),
        "policy_revision_error" => (
            "policy_revision_error",
            "policy_revision_error: host configuration could not be validated",
        ),
        "invalid_config_pr_payload" => (
            "invalid_config_pr_payload",
            "invalid_config_pr_payload: configuration PR payload failed schema validation",
        ),
        "empty_config_pr_payload" => (
            "empty_config_pr_payload",
            "empty_config_pr_payload: configuration PR payload must include at least one allowed file",
        ),
        "invalid_extra_files_path" => (
            "invalid_extra_files_path",
            "invalid_extra_files_path: payload contains a disallowed configuration file path",
        ),
        "invalid_default_branch" => (
            "invalid_default_branch",
            "invalid_default_branch: default branch name is invalid",
        ),
        "default_branch_mismatch" => (
            "default_branch_mismatch",
            "default_branch_mismatch: default branch does not match verified repository HEAD",
        ),
        "default_branch_unverified" => (
            "default_branch_unverified",
            "default_branch_unverified: default branch could not be verified",
        ),
        "target_mismatch" => (
            "target_mismatch",
            "target_mismatch: proposal target does not match payload target",
        ),
        "base_sha_mismatch" => (
            "base_sha_mismatch",
            "base_sha_mismatch: base_sha does not match payload base_sha",
        ),
        "base_sha_pin_drift" => (
            "base_sha_pin_drift",
            "base_sha_pin_drift: base_sha drifted from session pinned_sha",
        ),
        "invalid_base_sha" => (
            "invalid_base_sha",
            "invalid_base_sha: base_sha must be a valid 40-character hex commit SHA",
        ),
        "missing_tsf_toml" => (
            "missing_tsf_toml",
            "missing_tsf_toml: required .tsf.toml was not found at pinned workspace",
        ),
        "workspace_not_pinned" => (
            "workspace_not_pinned",
            "workspace_not_pinned: repository checkout or pinned snapshot at base_sha is required",
        ),
        "invalid_tsf_toml" => (
            "invalid_tsf_toml",
            "invalid_tsf_toml: candidate .tsf.toml failed schema validation",
        ),
        "tsf_toml_sha256_mismatch" => (
            "tsf_toml_sha256_mismatch",
            "tsf_toml_sha256_mismatch: declared .tsf.toml digest does not match content",
        ),
        "invalid_project_entry" => (
            "invalid_project_entry",
            "invalid_project_entry: candidate project entry failed validation",
        ),
        "invalid_enroll_payload" => (
            "invalid_enroll_payload",
            "invalid_enroll_payload: enrollment payload failed schema validation",
        ),
        "invalid_testflight_config" => (
            "invalid_testflight_config",
            "invalid_testflight_config: TestFlight configuration failed validation",
        ),
        "dry_run_receipt_required" => (
            "dry_run_receipt_required",
            "dry_run_receipt_required: passing disposable runner dry-run receipt is required",
        ),
        "project_not_enrolled" => (
            "project_not_enrolled",
            "project_not_enrolled: repository is not enrolled as a primary project",
        ),
        "project_ceiling_exceeded" => (
            "project_ceiling_exceeded",
            "project_ceiling_exceeded: committed .tsf.toml exceeds registered project ceiling",
        ),
        "project_already_enrolled" => (
            "project_already_enrolled",
            "project_already_enrolled: project is already enrolled in host registry",
        ),
        "registry_revision_mismatch" => (
            "registry_revision_mismatch",
            "registry_revision_mismatch: registry_revision does not match live host registry",
        ),
        "registry_conflict" => (
            "registry_conflict",
            "registry_conflict: host registry path is a symlink or conflicted with a concurrent update",
        ),
        "rulesets_preview_failed" => (
            "rulesets_preview_failed",
            "rulesets_preview_failed: dry-run GitHub rulesets preview could not be completed",
        ),
        "empty_config_diff" => (
            "empty_config_diff",
            "empty_config_diff: candidate files produce an empty diff",
        ),
        "empty_enroll_diff" => (
            "empty_enroll_diff",
            "empty_enroll_diff: candidate enrollment produces an empty registry diff",
        ),
        "path_outside_workspace" => (
            "path_outside_workspace",
            "path_outside_workspace: requested path is outside the confined workspace",
        ),
        "state_dir_required" => (
            "state_dir_required",
            "state_dir_required: host state directory is not configured",
        ),
        "turn_not_active" => (
            "turn_not_active",
            "turn_not_active: session turn is not active",
        ),
        "ledger_lock_poisoned" => (
            "ledger_lock_poisoned",
            "ledger_lock_poisoned: session ledger is temporarily unavailable",
        ),
        "session_lookup_failed" => (
            "session_lookup_failed",
            "session_lookup_failed: session lookup failed",
        ),
        "proposal_persist_failed" => (
            "proposal_persist_failed",
            "proposal_persist_failed: proposal could not be persisted",
        ),
        "enroll_payload_serialize_failed" => (
            "enroll_payload_serialize_failed",
            "enroll_payload_serialize_failed: validated enrollment payload could not be serialized",
        ),
        "publish_base_checks_mismatch" => (
            "publish_base_checks_mismatch",
            "publish_base_checks_mismatch: candidate project_entry publish_base_checks conflicts with registered project policy",
        ),
        "missing_project_entry" => (
            "missing_project_entry",
            "missing_project_entry: onboarding.open_config_pr requires a reviewed project_entry",
        ),
        "config_file_too_large" => (
            "config_file_too_large",
            "config_file_too_large: configuration file exceeds maximum allowed size (1 MiB)",
        ),
        "project_disabled_or_paused" => (
            "project_disabled_or_paused",
            "project_disabled_or_paused: project is disabled or paused; re-enable it before proposing this action",
        ),
        "plan_default_branch_mismatch" => (
            "plan_default_branch_mismatch",
            "plan_default_branch_mismatch: verified CI migration plan default_branch does not match target default_branch",
        ),
        "runner_platform_missing_or_drifted" => (
            "runner_platform_missing_or_drifted",
            "runner_platform_missing_or_drifted: verified dry-run runner platform is missing or drifted in host.toml; re-run onboarding dry-run",
        ),
        _ => (
            "proposal_validation_failed",
            "proposal_validation_failed: payload failed schema validation",
        ),
    };
    ToolCallFailure::new(err.jsonrpc_code, code, safe_msg)
}

/// Derive required authority for a proposal created by an interactive agent turn (Spec §1.2, §3.1).
pub fn required_authority_for_proposal(
    profile: SessionProfile,
    kind: ProposalKind,
    operation: &str,
) -> RequiredAuthority {
    if matches!(
        profile,
        SessionProfile::HostOnboarding | SessionProfile::RepoOnboarding
    ) || kind == ProposalKind::HostOperation
    {
        return RequiredAuthority::LocalUds;
    }
    let op = operation.trim().to_ascii_lowercase();
    if op.starts_with("host.")
        || op.starts_with("bootstrap.")
        || op.starts_with("onboarding.")
        || op.starts_with("pipeline.")
        || op.starts_with("projects.")
        || op.starts_with("config.")
        || op.starts_with("config_pr.")
        || op.starts_with("release.setup_")
        || op.starts_with("release.import_")
        || op.starts_with("release.configure_")
        || op.starts_with("release.publish_public")
    {
        RequiredAuthority::LocalUds
    } else {
        RequiredAuthority::AnyPaired
    }
}

const fn is_project_scoped_profile(profile: SessionProfile) -> bool {
    matches!(
        profile,
        SessionProfile::RepoOnboarding
            | SessionProfile::PipelineAuthoring
            | SessionProfile::ProjectAssist
    )
}

/// Return `true` iff `target` is strictly confined to the `host_onboarding` scope:
/// `"host"` or `"host:<component>"` where `<component>` is non-empty, contains no `".."`
/// traversal or NUL bytes, and uses only ASCII alphanumerics plus `.`, `_`, or `-`.
pub fn is_valid_host_onboarding_target(target: &str) -> bool {
    if target.contains('\0') || target.contains("..") {
        return false;
    }
    target == "host"
        || target.strip_prefix("host:").is_some_and(|comp| {
            !comp.is_empty()
                && comp
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        })
}

fn validate_proposal_target_and_payload_scope(
    profile: SessionProfile,
    target: &str,
    payload: &Value,
    bound_project: Option<&str>,
    bound_repo: Option<&str>,
) -> Result<(), ToolCallFailure> {
    if !payload.is_object() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "payload_must_be_object",
            "session_propose_action requires 'canonical_payload' to be a JSON object",
        ));
    }
    if target.contains('\0') || target.contains("..") {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PROFILE_DENIED,
            "target_scope_denied",
            "proposal target contains forbidden path traversal or NUL bytes",
        ));
    }
    match profile {
        SessionProfile::HostOnboarding => {
            if !is_valid_host_onboarding_target(target) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "target_scope_denied",
                    format!(
                        "host_onboarding proposal target '{target}' must be 'host' or 'host:<component>'"
                    ),
                ));
            }
            Ok(())
        }
        SessionProfile::RepoOnboarding => {
            if bound_project.is_none() && bound_repo.is_none() {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "project_binding_required",
                    "session profile 'repo_onboarding' requires a bound repo or project_id to propose actions",
                ));
            }
            let matches_bound = |candidate: Option<&str>| -> bool {
                let Some(b) = candidate else {
                    return false;
                };
                target == b
                    || target
                        .strip_prefix(b)
                        .and_then(|rest| rest.strip_prefix(':'))
                        .is_some_and(|sub| !sub.is_empty() && !sub.contains("..") && !sub.contains('\0'))
                    || target
                        .strip_prefix(b)
                        .and_then(|rest| rest.strip_prefix('@'))
                        .is_some_and(|branch| {
                            !branch.is_empty()
                                && !branch.contains("..")
                                && !branch.contains('\0')
                                && !branch.chars().any(char::is_whitespace)
                        })
                    || target
                        .strip_prefix("ci-migration:")
                        .or_else(|| target.strip_prefix("required-checks:"))
                        .and_then(|rest| rest.strip_prefix(b))
                        .and_then(|rest| rest.strip_prefix('@'))
                        .is_some_and(|branch| {
                            !branch.is_empty()
                                && !branch.contains("..")
                                && !branch.contains('\0')
                                && !branch.chars().any(char::is_whitespace)
                        })
                    || target
                        .strip_suffix(b)
                        .and_then(|prefix| prefix.strip_suffix(':'))
                        .is_some_and(|proj| {
                            !proj.is_empty()
                                && !proj.contains('/')
                                && !proj.contains("..")
                                && !proj.contains('\0')
                                && !proj.chars().any(char::is_whitespace)
                        })
            };
            if !matches_bound(bound_project) && !matches_bound(bound_repo) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "target_scope_denied",
                    format!(
                        "proposal target '{target}' does not match session-bound project ({bound_project:?}) or repo ({bound_repo:?})"
                    ),
                ));
            }
            validate_payload_value_scope_recursive(payload, bound_project, bound_repo)?;
            Ok(())
        }
        SessionProfile::PipelineAuthoring | SessionProfile::ProjectAssist => {
            let Some(bound_proj) = bound_project else {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "project_binding_required",
                    format!(
                        "session profile '{}' requires a bound project_id to propose actions",
                        profile.as_db_str()
                    ),
                ));
            };
            let matches_bound = |candidate: Option<&str>| -> bool {
                let Some(b) = candidate else {
                    return false;
                };
                target == b
                    || target
                        .strip_prefix(b)
                        .and_then(|rest| rest.strip_prefix(':'))
                        .is_some_and(|sub| !sub.is_empty() && !sub.contains("..") && !sub.contains('\0'))
                    || target
                        .strip_prefix(b)
                        .and_then(|rest| rest.strip_prefix('@'))
                        .is_some_and(|branch| {
                            !branch.is_empty()
                                && !branch.contains("..")
                                && !branch.contains('\0')
                                && !branch.chars().any(char::is_whitespace)
                        })
                    || target
                        .strip_prefix("ci-migration:")
                        .or_else(|| target.strip_prefix("required-checks:"))
                        .and_then(|rest| rest.strip_prefix(b))
                        .and_then(|rest| rest.strip_prefix('@'))
                        .is_some_and(|branch| {
                            !branch.is_empty()
                                && !branch.contains("..")
                                && !branch.contains('\0')
                                && !branch.chars().any(char::is_whitespace)
                        })
                    || target
                        .strip_suffix(b)
                        .and_then(|prefix| prefix.strip_suffix(':'))
                        .is_some_and(|proj| {
                            !proj.is_empty()
                                && !proj.contains('/')
                                && !proj.contains("..")
                                && !proj.contains('\0')
                                && !proj.chars().any(char::is_whitespace)
                        })
            };
            if !matches_bound(Some(bound_proj)) && !matches_bound(bound_repo) {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "target_scope_denied",
                    format!(
                        "proposal target '{target}' does not match session-bound project ({bound_project:?}) or repo ({bound_repo:?})"
                    ),
                ));
            }
            validate_payload_value_scope_recursive(payload, Some(bound_proj), bound_repo)?;
            Ok(())
        }
    }
}

fn validate_payload_value_scope_recursive(
    val: &Value,
    bound_project: Option<&str>,
    bound_repo: Option<&str>,
) -> Result<(), ToolCallFailure> {
    match val {
        Value::Object(obj) => {
            if let Some(bp) = bound_project {
                for key in ["project_id", "project"] {
                    if let Some(p) = obj
                        .get(key)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && p != bp
                    {
                        return Err(ToolCallFailure::new(
                            JSONRPC_ERR_PROFILE_DENIED,
                            "target_scope_denied",
                            format!(
                                "proposal payload '{key}'='{p}' does not match session-bound project '{bp}'"
                            ),
                        ));
                    }
                }
            }
            if let Some(r) = obj
                .get("repo")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Some(bound) = bound_repo
                && !r.eq_ignore_ascii_case(bound)
            {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "target_scope_denied",
                    format!(
                        "proposal payload 'repo'='{r}' does not match session-bound repo '{bound}'"
                    ),
                ));
            }
            for child in obj.values() {
                validate_payload_value_scope_recursive(child, bound_project, bound_repo)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_payload_value_scope_recursive(item, bound_project, bound_repo)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

struct SynthesizedConfigPrMetadata {
    canonical_target: String,
    base_sha: String,
    diff_text: String,
    validation_evidence_sha256: String,
    policy_revision: String,
}

#[derive(Debug, Deserialize)]
struct McpConfigPrPayload {
    repo: String,
    default_branch: String,
    base_sha: String,
    #[serde(default)]
    tsf_toml: Option<String>,
    #[serde(default)]
    tsf_toml_sha256: Option<String>,
    #[serde(default)]
    project_entry: Option<ProjectEntry>,
    #[serde(default)]
    extra_files: BTreeMap<String, String>,
}

fn is_valid_40_hex_sha_mcp(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Deterministic path for a persisted read-only pre-enrollment onboarding checkout snapshot:
/// `<state_dir>/onboarding-workspaces/<sha256(owner/repo)>/<pinned_sha>/`.
pub fn onboarding_pinned_workspace_dir(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    let sha = pinned_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha_mcp(&sha) {
        return None;
    }
    let owner_norm = owner.trim().to_ascii_lowercase();
    let repo_norm = repo.trim().to_ascii_lowercase();
    if owner_norm.is_empty() || repo_norm.is_empty() {
        return None;
    }
    let repo_hash = sha256_hex(format!("{owner_norm}/{repo_norm}").as_bytes());
    Some(
        state_dir
            .join("onboarding-workspaces")
            .join(repo_hash)
            .join(sha),
    )
}

/// Sidecar metadata path (`<state_dir>/onboarding-workspaces/<repo_hash>/<sha>.meta.json`)
/// recording the verified repository `default_branch` captured during `onboarding/inspect`
/// (kept outside the checkout directory so it never pollutes repository files, Round-7 P2 #10).
pub fn onboarding_pinned_workspace_meta_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    let dir = onboarding_pinned_workspace_dir(state_dir, owner, repo, pinned_sha)?;
    let parent = dir.parent()?;
    let sha = dir.file_name()?.to_str()?;
    Some(parent.join(format!("{sha}.meta.json")))
}

/// Companion metadata path (`<sha>.meta.json`) persisted alongside `<state_dir>/onboarding-dry-run-workflows/.../<sha>`
/// capturing the host-inspected `default_branch` at dry-run time (Round-39 Standards P2-1).
/// Used for cache-only planning/reconciliation while enrollment STILL independently requires live
/// default-branch verification.
pub fn onboarding_dry_run_workflows_meta_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    let dir = onboarding_dry_run_workflows_dir(state_dir, owner, repo, pinned_sha)?;
    let parent = dir.parent()?;
    let sha = dir.file_name()?.to_str()?;
    Some(parent.join(format!("{sha}.meta.json")))
}

/// Deterministic path for a persisted read-only pre-enrollment onboarding checkout snapshot
/// qualified by `git_host`:
/// - `github`: `<state_dir>/onboarding-workspaces/<sha256(owner/repo)>/<pinned_sha>/` (legacy compatible)
/// - non-GitHub hosts: `<state_dir>/onboarding-workspaces/<sha256(git_host:owner/repo)>/<pinned_sha>/`
pub fn onboarding_pinned_workspace_dir_for_host(
    state_dir: &Path,
    git_host: &tsf_policy::identity::GitHostId,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    if *git_host == tsf_policy::identity::GitHostId::github() {
        return onboarding_pinned_workspace_dir(state_dir, owner, repo, pinned_sha);
    }
    let sha = pinned_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha_mcp(&sha) {
        return None;
    }
    let owner_norm = owner.trim().to_ascii_lowercase();
    let repo_norm = repo.trim().to_ascii_lowercase();
    if owner_norm.is_empty() || repo_norm.is_empty() {
        return None;
    }
    let host_norm = git_host.as_str().trim().to_ascii_lowercase();
    let key_hash = sha256_hex(format!("{host_norm}:{owner_norm}/{repo_norm}").as_bytes());
    Some(
        state_dir
            .join("onboarding-workspaces")
            .join(key_hash)
            .join(sha),
    )
}

/// Sidecar metadata path (`<sha>.meta.json`) qualified by `git_host` (Spec P1-1).
pub fn onboarding_pinned_workspace_meta_path_for_host(
    state_dir: &Path,
    git_host: &tsf_policy::identity::GitHostId,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    let dir = onboarding_pinned_workspace_dir_for_host(state_dir, git_host, owner, repo, pinned_sha)?;
    let parent = dir.parent()?;
    let sha = dir.file_name()?.to_str()?;
    Some(parent.join(format!("{sha}.meta.json")))
}

/// Returns `Some(true)` if `<sha>.meta.json` exists and its `git_host` (defaulting unlabelled
/// legacy metadata to `"github"`) matches `expected_git_host`, `Some(false)` if it exists with
/// a different `git_host` (or corrupt JSON), and `None` if `<sha>.meta.json` does not exist.
fn onboarding_meta_matches_git_host(
    meta_path: &Path,
    expected_git_host: &tsf_policy::identity::GitHostId,
) -> Option<bool> {
    let raw = match fs::read_to_string(meta_path) {
        Ok(r) => r,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(false),
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Some(false);
    };
    let meta_host = val
        .get("git_host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("github");
    Some(meta_host.eq_ignore_ascii_case(expected_git_host.as_str()))
}

/// Shared host-owned repository default branch resolver used identically across MCP and wizard
/// onboarding flows (Round-7 P2 #10, Round-8 P2 #10, Round-17 Standards P2-1, Round-39 Standards P2-1),
/// in strict freshness order:
/// 1. Fresh pinned onboarding snapshot metadata (`<sha>.meta.json`) captured during `onboarding/inspect`
/// 2. Fresh dry-run workflow cache metadata (`<sha>.meta.json`) captured during `onboarding/dry-run`
/// 3. Host bare mirror (`<state_dir>/mirrors/<owner>/<repo>.git` `HEAD` symref)
/// 4. Checked-out `workspace_root` git `refs/remotes/origin/HEAD` (or attached `HEAD`) symref
pub fn resolve_authoritative_default_branch(
    state_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Option<String> {
    resolve_authoritative_default_branch_for_host(
        state_dir,
        workspace_root,
        &tsf_policy::identity::GitHostId::github(),
        owner,
        repo,
        base_sha,
    )
}

/// Provider-qualified variant of [`resolve_authoritative_default_branch`] enforcing `git_host`
/// isolation so non-GitHub previews (e.g. `forgejo-local`) NEVER consume GitHub or legacy
/// unlabelled `<sha>.meta.json` or GitHub bare mirror metadata (Spec P1-1).
pub fn resolve_authoritative_default_branch_for_host(
    state_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    expected_git_host: &tsf_policy::identity::GitHostId,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Option<String> {
    let is_github = *expected_git_host == tsf_policy::identity::GitHostId::github();
    if let Some(sd) = state_dir {
        // 1. Prefer FRESH pinned onboarding inspection metadata matching `expected_git_host`.
        let mut meta_candidates = Vec::new();
        if let Some(p) =
            onboarding_pinned_workspace_meta_path_for_host(sd, expected_git_host, owner, repo, base_sha)
        {
            meta_candidates.push(p);
        }
        if !is_github
            && let Some(p) = onboarding_pinned_workspace_meta_path(sd, owner, repo, base_sha)
        {
            meta_candidates.push(p);
        }
        if let Some(p) = onboarding_dry_run_workflows_meta_path(sd, owner, repo, base_sha) {
            meta_candidates.push(p);
        }
        for meta_path in meta_candidates {
            if onboarding_meta_matches_git_host(&meta_path, expected_git_host) != Some(true) {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&meta_path)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
                && let Some(branch) = val
                    .get("default_branch")
                    .and_then(Value::as_str)
                    .filter(|s| *s == s.trim() && !s.is_empty() && is_safe_git_branch_name(s))
            {
                return Some(branch.to_string());
            }
        }

        // 2. Host bare mirror HEAD symref (legacy `mirrors/<owner>/<repo>.git` is GitHub-scoped).
        if is_github
            && let Ok(mirror) =
                crate::git_mirror::BareMirrorStore::in_state_dir(sd).repo_mirror_path(owner, repo)
            && mirror.exists()
            && let Ok(out) = Command::new("git")
                .arg("--git-dir")
                .arg(&mirror)
                .args(["symbolic-ref", "--short", "HEAD"])
                .output()
            && out.status.success()
            && let Ok(branch) = String::from_utf8(out.stdout)
        {
            let trimmed = branch.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() && trimmed == trimmed.trim() && is_safe_git_branch_name(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }

    if let Some(ws) = workspace_root
        && crate::ci_workflow_parser::is_git_repo_or_bare_mirror(ws)
    {
        if let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(ws)
            .args(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
            .output()
            && out.status.success()
            && let Ok(sym) = String::from_utf8(out.stdout)
        {
            let line = sym.trim_end_matches(['\r', '\n']);
            let branch = line.strip_prefix("origin/").unwrap_or(line);
            if !branch.is_empty() && branch == branch.trim() && is_safe_git_branch_name(branch) {
                return Some(branch.to_string());
            }
        }
        if let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(ws)
            .args(["symbolic-ref", "--short", "HEAD"])
            .output()
            && out.status.success()
            && let Ok(branch) = String::from_utf8(out.stdout)
        {
            let line = branch.trim_end_matches(['\r', '\n']);
            if !line.is_empty() && line == line.trim() && is_safe_git_branch_name(line) {
                return Some(line.to_string());
            }
        }
    }

    None
}

fn workspace_has_checked_out_repo(root: &Path) -> bool {
    // Round-9 P2-2 & Round-34 Standards P2-2: Require a real Git checkout OR bare Git mirror
    // (`is_git_repo_or_bare_mirror`) so arbitrary non-Git directories never shadow pinned snapshots
    // while bare mirrors work identically across MCP and Console!
    root.is_dir() && crate::ci_workflow_parser::is_git_repo_or_bare_mirror(root)
}

fn git_repo_contains_commit(repo_root: &Path, sha: &str) -> bool {
    Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null", "cat-file", "-e", &format!("{sha}^{{commit}}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Single canonical pinned workspace resolver shared across `plan_onboarding_ci_migration`,
/// `onboarding.open_config_pr`, and `onboarding.enroll` (Round-10 P2-2/P2-4, Round-11 P2-1).
///
/// Requires a full 40-hex `pinned_sha` and resolves strictly to:
/// 1. A real Git checkout (`workspace_root` containing `.git`) that actually contains commit
///    `pinned_sha` (`git cat-file -e <sha>^{commit}`), OR
/// 2. The pinned read-only inspection snapshot at
///    `<state_dir>/onboarding-workspaces/<repo_hash>/<pinned_sha>/`.
///
/// NEVER falls back to an unpinned non-Git `workspace_root` directory or an unrelated Git checkout!
/// Deterministic path for persisted SHA-specific dry-run committed CI workflows under
/// `<state_dir>/onboarding-dry-run-workflows/<repo_hash>/<sha>` (Round-32 Standards P2-2,
/// Round-37 Standards P2-2: shared between `tsf-adapters` MCP and `tsf-bin` Console/wizard).
pub fn onboarding_dry_run_workflows_dir(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    let sha = pinned_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha_mcp(&sha) {
        return None;
    }
    let owner_clean = owner.trim().to_ascii_lowercase();
    let repo_clean = repo.trim().to_ascii_lowercase();
    if owner_clean.is_empty()
        || repo_clean.is_empty()
        || owner_clean.contains('/')
        || repo_clean.contains('/')
        || owner_clean.contains("..")
        || repo_clean.contains("..")
    {
        return None;
    }
    let repo_slug = format!("{owner_clean}/{repo_clean}");
    let repo_hash = sha256_hex(repo_slug.as_bytes());
    Some(
        state_dir
            .join("onboarding-dry-run-workflows")
            .join(&repo_hash[..16])
            .join(&sha),
    )
}

/// Unified authoritative pinned-workspace resolver shared identically by MCP, Console, and Wizard
/// (Round-38 Standards P2-1):
/// 1. `workspace_root`, ONLY if it is a Git checkout or bare mirror containing `pinned_sha`.
/// 2. Host bare Git mirror (`BareMirrorStore`), ONLY if present AND containing `pinned_sha`
///    (committed Git blobs take priority over cached copies; stale mirrors lacking `pinned_sha`
///    cleanly fall through!).
/// 3. Persisted SHA-specific `/inspect` snapshot under `<state_dir>/onboarding-workspaces/...`.
/// 4. If `allow_dry_run_workflow_cache` is `true`: persisted SHA-specific dry-run workflow cache
///    under `<state_dir>/onboarding-dry-run-workflows/...` (for CI planning & receipt workflow
///    re-inspection; repo config/enrollment file reads pass `false`).
pub fn resolve_shared_pinned_onboarding_workspace(
    workspace_root: Option<&Path>,
    state_dir: Option<&Path>,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
    allow_dry_run_workflow_cache: bool,
) -> Option<PathBuf> {
    resolve_shared_pinned_onboarding_workspace_for_host(
        workspace_root,
        state_dir,
        &tsf_policy::identity::GitHostId::github(),
        owner,
        repo,
        pinned_sha,
        allow_dry_run_workflow_cache,
    )
}

/// Provider-qualified variant of [`resolve_shared_pinned_onboarding_workspace`] enforcing
/// `git_host` isolation on pinned workspaces, bare mirrors, and `<sha>.meta.json` sidecars
/// (Spec P1-1):
/// - Legacy unlabelled `<sha>.meta.json` and `BareMirrorStore` are strictly GitHub-scoped.
/// - Non-GitHub hosts resolve provider-namespaced workspaces (`onboarding_pinned_workspace_dir_for_host`)
///   or a legacy workspace ONLY when its `<sha>.meta.json` explicitly declares matching `git_host`.
pub fn resolve_shared_pinned_onboarding_workspace_for_host(
    workspace_root: Option<&Path>,
    state_dir: Option<&Path>,
    expected_git_host: &tsf_policy::identity::GitHostId,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
    allow_dry_run_workflow_cache: bool,
) -> Option<PathBuf> {
    let sha = pinned_sha.trim();
    if !is_valid_40_hex_sha_mcp(sha) {
        return None;
    }
    let is_github = *expected_git_host == tsf_policy::identity::GitHostId::github();
    if let Some(ws) = workspace_root
        && crate::ci_workflow_parser::is_git_repo_or_bare_mirror(ws)
        && git_repo_contains_commit(ws, sha)
    {
        return Some(ws.to_path_buf());
    }
    if is_github
        && let Some(sd) = state_dir
        && let Ok(mirror) =
            crate::git_mirror::BareMirrorStore::in_state_dir(sd).repo_mirror_path(owner, repo)
        && mirror.is_dir()
        && crate::ci_workflow_parser::is_git_repo_or_bare_mirror(&mirror)
        && git_repo_contains_commit(&mirror, sha)
    {
        return Some(mirror);
    }
    if let Some(sd) = state_dir {
        if let Some(host_pinned) =
            onboarding_pinned_workspace_dir_for_host(sd, expected_git_host, owner, repo, sha)
            && host_pinned.is_dir()
        {
            let meta_ok = onboarding_pinned_workspace_meta_path_for_host(
                sd,
                expected_git_host,
                owner,
                repo,
                sha,
            )
            .and_then(|mp| onboarding_meta_matches_git_host(&mp, expected_git_host))
            .unwrap_or(true);
            if meta_ok {
                touch_onboarding_snapshot_access(&host_pinned);
                return Some(host_pinned);
            }
        }
        // For non-GitHub hosts, allow a legacy `<repo_hash>/<sha>` snapshot ONLY when its
        // `<sha>.meta.json` explicitly binds `git_host == expected_git_host`.
        if !is_github
            && let Some(legacy_pinned) = onboarding_pinned_workspace_dir(sd, owner, repo, sha)
            && legacy_pinned.is_dir()
            && let Some(meta_path) = onboarding_pinned_workspace_meta_path(sd, owner, repo, sha)
            && onboarding_meta_matches_git_host(&meta_path, expected_git_host) == Some(true)
        {
            touch_onboarding_snapshot_access(&legacy_pinned);
            return Some(legacy_pinned);
        }
    }
    if allow_dry_run_workflow_cache
        && let Some(sd) = state_dir
        && let Some(wf_cache) = onboarding_dry_run_workflows_dir(sd, owner, repo, sha)
        && wf_cache.is_dir()
    {
        let meta_match = onboarding_dry_run_workflows_meta_path(sd, owner, repo, sha)
            .and_then(|mp| onboarding_meta_matches_git_host(&mp, expected_git_host));
        let allowed = if is_github {
            meta_match.unwrap_or(true)
        } else {
            meta_match == Some(true)
        };
        if allowed {
            return Some(wf_cache);
        }
    }
    None
}

fn resolve_pinned_onboarding_workspace(
    workspace_root: Option<&Path>,
    state_dir: Option<&Path>,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Result<PathBuf, ToolCallFailure> {
    let sha = pinned_sha.trim();
    if !is_valid_40_hex_sha_mcp(sha) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "workspace_not_pinned",
            format!("repo_onboarding requires a full 40-hex pinned_sha (got '{pinned_sha}')"),
        ));
    }
    if let Some(resolved) = resolve_shared_pinned_onboarding_workspace(
        workspace_root,
        state_dir,
        owner,
        repo,
        sha,
        false,
    ) {
        return fs::canonicalize(&resolved).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_PATH_CONFINEMENT,
                "workspace_root_invalid",
                format!("failed to canonicalize pinned onboarding workspace: {e}"),
            )
        });
    }
    Err(ToolCallFailure::new(
        JSONRPC_ERR_PATH_CONFINEMENT,
        "workspace_not_pinned",
        format!(
            "pinned repo_onboarding session for '{owner}/{repo}@{sha}' requires a Git checkout containing '{sha}', host bare mirror containing '{sha}', or the session's pinned inspection snapshot"
        ),
    ))
}

/// Resolve an authoritative pinned workspace for CI workflow inspection / migration planning
/// (Round-37 Standards P2-2 & Round-38 Standards P2-1), sharing the exact same precedence as
/// Console & Wizard via [`resolve_shared_pinned_onboarding_workspace`].
fn resolve_pinned_onboarding_workspace_for_ci_plan(
    workspace_root: Option<&Path>,
    state_dir: Option<&Path>,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Result<PathBuf, ToolCallFailure> {
    let sha = pinned_sha.trim();
    if !is_valid_40_hex_sha_mcp(sha) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "workspace_not_pinned",
            format!("repo_onboarding requires a full 40-hex pinned_sha (got '{pinned_sha}')"),
        ));
    }
    if let Some(resolved) = resolve_shared_pinned_onboarding_workspace(
        workspace_root,
        state_dir,
        owner,
        repo,
        sha,
        true,
    ) {
        return fs::canonicalize(&resolved).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_PATH_CONFINEMENT,
                "workspace_root_invalid",
                format!("failed to canonicalize pinned onboarding CI workspace: {e}"),
            )
        });
    }
    Err(ToolCallFailure::new(
        JSONRPC_ERR_PATH_CONFINEMENT,
        "workspace_not_pinned",
        format!(
            "pinned repo_onboarding session for '{owner}/{repo}@{sha}' requires a Git checkout containing '{sha}', host bare mirror containing '{sha}', pinned inspection snapshot, or dry-run workflow cache"
        ),
    ))
}

fn extract_repo_slug_from_config_pr_target(target: &str) -> Option<&str> {
    let trimmed = target.trim();
    let stripped = trimmed.strip_prefix("repo:").unwrap_or(trimmed);
    let slug = stripped
        .split_once('@')
        .map(|(s, _)| s)
        .or_else(|| stripped.split_once(':').map(|(s, _)| s))
        .unwrap_or(stripped)
        .trim();
    if slug.contains('/') { Some(slug) } else { None }
}

/// Record a best-effort last-access marker for a pinned onboarding workspace snapshot outside the
/// read-only `<pinned_sha>/` tree (sibling `.accessed-<sha>` file in `<repo_hash>/`) so LRU
/// retention keeps recently accessed snapshots without polluting `session_list_files` (P2 #4).
pub fn touch_onboarding_snapshot_access(snapshot_dir: &Path) {
    let Some(sha) = snapshot_dir.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let Some(repo_dir) = snapshot_dir.parent() else {
        return;
    };
    if !is_valid_40_hex_sha_mcp(sha) {
        return;
    }
    let marker = repo_dir.join(format!(".accessed-{}", sha.to_ascii_lowercase()));
    let _ = fs::write(marker, b"");
}

/// Return all lowercase 40-hex `pinned_sha` values currently referenced by any non-closed
/// interactive session in `ledger` (optionally scoped to `repo_slug`, case-insensitive, plus any
/// non-closed session whose `repo` is unset). Used so reinspection NEVER deletes a pinned
/// snapshot still needed by an active onboarding session (P2 #4).
pub fn active_pinned_shas_for_repo(
    ledger: &RunsLedger,
    repo_slug: &str,
) -> Result<BTreeSet<String>, String> {
    let mut stmt = ledger
        .conn
        .prepare(
            "SELECT DISTINCT LOWER(TRIM(pinned_sha))
             FROM interactive_sessions
             WHERE state != 'closed'
               AND pinned_sha IS NOT NULL
               AND TRIM(pinned_sha) != ''
               AND (repo IS NULL OR LOWER(TRIM(repo)) = LOWER(TRIM(?1)))",
        )
        .map_err(|e| format!("failed to prepare active pinned_sha query: {e}"))?;
    let rows = stmt
        .query_map(params![repo_slug], |row| row.get::<_, String>(0))
        .map_err(|e| format!("failed to query active pinned_sha values: {e}"))?;
    let mut out = BTreeSet::new();
    for row in rows {
        let sha = row.map_err(|e| format!("failed to read active pinned_sha row: {e}"))?;
        if is_valid_40_hex_sha_mcp(&sha) {
            out.insert(sha);
        }
    }
    Ok(out)
}

/// Inspect `<state_dir>/runs-ledger.db` (if present) and return active non-closed sessions'
/// `pinned_sha` values for `repo_slug`. Returns `Ok(None)` ONLY when `runs-ledger.db` does not
/// exist yet on a clean host; returns `Err(...)` if the DB exists but cannot be opened/queried so
/// callers fail safe and skip pruning rather than risking deleting an active snapshot (P2 #4).
pub fn active_pinned_shas_in_state_dir(
    state_dir: &Path,
    repo_slug: &str,
) -> Result<Option<BTreeSet<String>>, String> {
    let db_path = state_dir.join("runs-ledger.db");
    match fs::symlink_metadata(&db_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed to stat '{}' to check active onboarding snapshots: {e}",
                db_path.display()
            ));
        }
        Ok(_) => {}
    }
    let ledger = RunsLedger::open(&db_path).map_err(|e| {
        format!(
            "failed to open '{}' to check active onboarding snapshots: {e}",
            db_path.display()
        )
    })?;
    active_pinned_shas_for_repo(&ledger, repo_slug).map(Some)
}

/// Compute the deterministic schema-only `validation_evidence_sha256` digest for
/// `pipeline.open_pr` (`SessionProfile::PipelineAuthoring` on an already-enrolled primary repo)
/// when no optional disposable Runner dry-run receipt was produced (Spec §6.3, P2 #5).
pub fn compute_pipeline_schema_validation_evidence_sha256(
    repo: &str,
    base_sha: &str,
    tsf_toml_sha256: &str,
    extra_files_sha256: &str,
) -> String {
    let material = format!(
        "schema-validated:v1:{}:{}:{}:{}",
        repo.trim().to_ascii_lowercase(),
        base_sha.trim().to_ascii_lowercase(),
        tsf_toml_sha256.trim().to_ascii_lowercase(),
        extra_files_sha256.trim().to_ascii_lowercase(),
    );
    sha256_hex(material.as_bytes())
}

/// Fail-closed loader for `<state_dir>/projects.toml` (P1 #3, P2 #4):
/// - Routes through canonical [`read_projects_registry_raw_and_revision`] (`symlink_metadata` +
///   `O_NOFOLLOW`) so ANY symlink (valid OR dangling) fails closed with `"registry_conflict"`
///   instead of following symlinks or returning generic unavailable errors!
/// - Returns `Ok(None)` ONLY when `projects.toml` truly does not exist (`ErrorKind::NotFound`).
/// - Fails closed on ANY other I/O error (`PermissionDenied`, directory instead of regular file)
///   or TOML parse error.
fn load_projects_toml_fail_closed(
    state_dir: &Path,
) -> Result<Option<ProjectsConfig>, ToolCallFailure> {
    let projects_path = state_dir.join("projects.toml");
    let snap = read_projects_registry_raw_and_revision(state_dir).map_err(|err| match err {
        ProjectsRegistryReadError::Symlink { path } => ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "registry_conflict",
            format!(
                "refusing to follow or overwrite symlink at '{}'",
                path.display()
            ),
        ),
        ProjectsRegistryReadError::Io { path, source } => ToolCallFailure::new(
            JSONRPC_ERR_INTERNAL,
            "projects_registry_read_failed",
            format!(
                "failed to read '{}' to verify repo role before config PR proposal: {source}",
                path.display()
            ),
        ),
    })?;
    let Some(bytes) = snap.bytes else {
        return Ok(None);
    };
    let raw = String::from_utf8(bytes).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INTERNAL,
            "projects_registry_read_failed",
            format!(
                "invalid UTF-8 in '{}' to verify repo role before config PR proposal: {e}",
                projects_path.display()
            ),
        )
    })?;
    let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INTERNAL,
            "projects_registry_invalid",
            format!(
                "failed to parse '{}' to verify repo role before config PR proposal: {e}",
                projects_path.display()
            ),
        )
    })?;
    Ok(Some(cfg))
}

/// Fail-closed ADR-0011 guard: configuration PRs (`.tsf.toml`, `.tsf/watches/*`, `AGENTS.md`) MUST NEVER
/// target any repository registered in `<state_dir>/projects.toml` with a non-`Primary` role
/// (especially `RepoRole::PublicRelease`), even if the caller omitted `project_entry`.
fn ensure_repo_not_non_primary_in_projects_toml(
    state_dir: Option<&Path>,
    full_slug: &str,
) -> Result<(), ToolCallFailure> {
    let Some(sd) = state_dir else {
        return Ok(());
    };
    let Some(cfg) = load_projects_toml_fail_closed(sd)? else {
        return Ok(());
    };
    for project in &cfg.projects {
        for repo in &project.repos {
            if repo.full_name().eq_ignore_ascii_case(full_slug) && repo.role != RepoRole::Primary {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PROFILE_DENIED,
                    "public_release_repo_forbidden",
                    format!(
                        "repository '{full_slug}' is registered with role '{:?}' in project '{}'; ADR-0011 forbids .tsf.toml / configuration PRs in non-primary or public_release repositories",
                        repo.role, project.project_id
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Look up the registered `ProjectEntry` for an already-enrolled `Primary` repository in
/// `<state_dir>/projects.toml`, failing closed on any registry read/parse/access error (P1 #1).
fn find_registered_primary_project_in_projects_toml(
    state_dir: Option<&Path>,
    full_slug: &str,
) -> Result<Option<ProjectEntry>, ToolCallFailure> {
    let Some(sd) = state_dir else {
        return Ok(None);
    };
    let Some(cfg) = load_projects_toml_fail_closed(sd)? else {
        return Ok(None);
    };
    Ok(cfg
        .projects
        .into_iter()
        .find(|p| {
            p.repos.iter().any(|r| {
                r.effective_git_host_id() == GitHostId::github()
                    && r.full_name().eq_ignore_ascii_case(full_slug)
                    && r.role == RepoRole::Primary
            })
        }))
}

/// Strict shared Git branch-name validator used identically by both `tsf-mcp-session` and
/// `onboarding_routes` (P2 #6, enforcing `git check-ref-format --branch` per-component rules):
/// - non-empty, no leading/trailing whitespace, max 128 bytes
/// - rejects reserved ref name `HEAD` (matching `git check-ref-format --branch HEAD`)
/// - allowed ASCII charset `[A-Za-z0-9._/#-]` only (no control chars, whitespace, `~`, `^`, `:`, `\`, etc.)
/// - no leading `-` and no trailing `.`
/// - no `..`, `//`, or `@{`
/// - EVERY `/`-separated path segment MUST be non-empty, MUST NOT start with `.`, MUST NOT end
///   with `.lock`, and MUST NOT contain `..` or `@{` (rejecting `topic/.hidden`,
///   `topic.lock/part`, `.hidden`, `a/b.lock/c`, etc.).
pub fn is_safe_git_branch_name(branch: &str) -> bool {
    let b = branch.trim();
    if b.is_empty()
        || b != branch
        || b == "HEAD"
        || b.len() > 128
        || b.starts_with('-')
        || b.ends_with('.')
        || b.contains("..")
        || b.contains("//")
        || b.contains("@{")
        || b.bytes().any(|ch| ch.is_ascii_control())
    {
        return false;
    }
    if !b
        .bytes()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.' | b'/' | b'#'))
    {
        return false;
    }
    b.split('/').all(|seg| {
        !seg.is_empty()
            && !seg.starts_with('.')
            && !seg.ends_with(".lock")
            && !seg.contains("..")
            && !seg.contains("@{")
    })
}

fn validate_mcp_config_pr_extra_path(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed != path || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(format!("unsafe config PR file path '{path}'"));
    }
    // Check raw `/`-delimited segments BEFORE `Path::components()` (which silently normalizes
    // interior `.` and `//` segments like `.tsf/watches/./a` or `.tsf//watches/a`, P1 #1).
    let mut raw_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".git") {
            return Err(format!(
                "config PR file path '{path}' contains forbidden or non-normalized path segment '{seg}'"
            ));
        }
        raw_segments.push(seg);
    }
    let rel = Path::new(trimmed);
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path component in '{path}'"))?;
                if s.is_empty() || s == "." || s == ".." || s.eq_ignore_ascii_case(".git") {
                    return Err(format!("forbidden path segment '{s}' in '{path}'"));
                }
                parts.push(s.to_string());
            }
            _ => {
                return Err(format!(
                    "config PR file path '{path}' must be relative without '..' or '.'"
                ));
            }
        }
    }
    if parts.is_empty() || parts.len() != raw_segments.len() || parts.join("/") != trimmed {
        return Err(format!(
            "config PR file path '{path}' is not in canonical normalized relative form"
        ));
    }
    if parts.len() == 1 && parts[0].eq_ignore_ascii_case(".tsf.toml") {
        return Err(
            "'.tsf.toml' is reserved for the validated tsf_toml field and is forbidden in extra_files"
                .into(),
        );
    }
    let allowed = (parts.len() == 1 && parts[0] == "AGENTS.md")
        || (parts.len() >= 3 && parts[0] == ".tsf" && parts[1] == "watches");
    if !allowed {
        return Err(format!(
            "config PR extra_files path '{path}' is outside allowlisted paths (.tsf/watches/*, AGENTS.md)"
        ));
    }
    Ok(rel.to_path_buf())
}

/// Validate every key in `extra_files`, rejecting unsafe/non-normalized paths AND duplicate or
/// case-insensitive colliding paths (protecting macOS/APFS checkouts from overwrite collisions,
/// P1 #1).
fn validate_mcp_config_pr_extra_files(extra_files: &BTreeMap<String, String>) -> Result<(), String> {
    let mut seen_folded = BTreeSet::new();
    for rel_path in extra_files.keys() {
        validate_mcp_config_pr_extra_path(rel_path)?;
        let folded = rel_path.to_lowercase();
        if !seen_folded.insert(folded) {
            return Err(format!(
                "duplicate or case-colliding config PR extra_files path '{rel_path}'"
            ));
        }
    }
    Ok(())
}

fn read_confined_workspace_file(
    workspace_root: &Path,
    rel_path: &str,
) -> Result<Option<String>, String> {
    let canonical_root = workspace_root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize workspace_root: {e}"))?;
    let mut cur = canonical_root.clone();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                let seg_str = seg.to_str().ok_or_else(|| {
                    format!("non-UTF-8 path component in '{rel_path}' while reading workspace file")
                })?;
                // Round-14 Standards P2-1: Verify exact on-disk component casing via `fs::read_dir`
                // so `agents.md` NEVER masquerades as `AGENTS.md` on case-insensitive APFS!
                if !crate::ci_workflow_parser::dir_has_exact_case_entry(&cur, seg_str)? {
                    return Ok(None);
                }
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing symlink component '{}' while computing config PR diff",
                                rel_path
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(format!("failed to stat '{rel_path}': {e}")),
                }
            }
            _ => {
                return Err(format!(
                    "unsafe path '{rel_path}' while reading workspace file"
                ));
            }
        }
    }
    let canonical_file = cur
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize '{rel_path}': {e}"))?;
    if !canonical_file.starts_with(&canonical_root) {
        return Err(format!("path '{rel_path}' escapes workspace_root"));
    }
    // Round-15 Standards P2-2: Enforce the shared 1 MiB config file size limit identically across
    // snapshot-backed MCP reads and wizard reads!
    let meta = fs::metadata(&canonical_file)
        .map_err(|e| format!("failed to stat '{rel_path}' in workspace: {e}"))?;
    if meta.len() > crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES {
        return Err(format!(
            "configuration file '{rel_path}' ({} bytes) exceeds maximum allowed size ({} bytes)",
            meta.len(),
            crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES
        ));
    }
    let raw = fs::read_to_string(&canonical_file)
        .map_err(|e| format!("failed to read '{rel_path}' in workspace: {e}"))?;
    Ok(Some(raw))
}

/// Read a confined file at the exact pinned commit `pinned_sha` (Round-11 P2-1):
/// - When `workspace_root` is a Git repository (`.git` exists), reads the exact committed Git blob
///   at `<pinned_sha>:<rel_path>` via `git ls-tree` + `git cat-file blob`, rejecting symlinks
///   (`120000`) and non-blob entries and ignoring dirty working-tree modifications or a moved `HEAD`!
/// - When `workspace_root` is an immutable pinned onboarding snapshot directory, delegates to
///   [`read_confined_workspace_file`].
fn read_pinned_workspace_file(
    workspace_root: &Path,
    pinned_sha: &str,
    rel_path: &str,
) -> Result<Option<String>, String> {
    if !crate::ci_workflow_parser::is_git_repo_or_bare_mirror(workspace_root) {
        let trimmed = rel_path.trim();
        if trimmed.is_empty()
            || trimmed != rel_path
            || trimmed.starts_with('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
        {
            return Err(format!("unsafe path '{rel_path}' while reading pinned workspace file"));
        }
        for comp in Path::new(rel_path).components() {
            if !matches!(comp, Component::Normal(_)) {
                return Err(format!(
                    "unsafe path '{rel_path}' while reading pinned workspace file"
                ));
            }
        }
        return read_confined_workspace_file(workspace_root, rel_path);
    }
    // Round-12 P2-1 & Round-15 Standards P2-2: Reuse the single shared bounded committed Git blob
    // reader with the shared 1 MiB configuration file limit so MCP, wizard, and snapshot creation
    // read byte-identical blobs and enforce identical size bounds!
    crate::ci_workflow_parser::read_committed_git_text_bounded_at_commit(
        workspace_root,
        pinned_sha,
        rel_path,
        Some(crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES),
    )
}

fn render_mcp_file_canonical_diff(rel_path: &str, before: Option<&str>, after: &str) -> String {
    if let Some(old) = before
        && old == after
    {
        return String::new();
    }
    if before.is_none() && after.is_empty() {
        return format!(
            "diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel_path}\n@@ -0,0 +0,0 @@\n"
        );
    }
    let before_str = before.unwrap_or("");
    let before_lines: Vec<&str> = before_str.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let mut out = String::new();
    if before.is_none() {
        out.push_str("--- /dev/null\n");
    } else {
        out.push_str(&format!("--- a/{rel_path}\n"));
    }
    out.push_str(&format!("+++ b/{rel_path}\n"));
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        if before_lines.is_empty() { 0 } else { 1 },
        before_lines.len(),
        if after_lines.is_empty() { 0 } else { 1 },
        after_lines.len()
    ));
    for line in before_lines {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in after_lines {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn render_mcp_config_pr_canonical_diff(
    existing_files: &BTreeMap<String, Option<String>>,
    tsf_toml: Option<&str>,
    extra_files: &BTreeMap<String, String>,
) -> String {
    let mut targets: BTreeMap<&str, &str> = BTreeMap::new();
    if let Some(after) = tsf_toml {
        targets.insert(".tsf.toml", after);
    }
    for (rel_path, after) in extra_files {
        targets.insert(rel_path.as_str(), after.as_str());
    }
    let mut out = String::new();
    for (rel_path, after) in targets {
        let before = existing_files.get(rel_path).and_then(|opt| opt.as_deref());
        let part = render_mcp_file_canonical_diff(rel_path, before, after);
        if !part.is_empty() {
            out.push_str(&part);
        }
    }
    out
}

fn compute_mcp_extra_files_sha256(extra_files: &BTreeMap<String, String>) -> String {
    compute_onboarding_extra_files_sha256(extra_files)
}

#[allow(clippy::too_many_arguments)]
fn verify_mcp_dry_run_receipt(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    expected_tsf_toml_sha256: &str,
    repo_cfg: &RepoConfig,
    expected_extra_files_sha256: Option<&str>,
    expected_publish_base_checks: Option<bool>,
    expected_git_host: Option<&GitHostId>,
    expected_repo_default_branch: Option<&str>,
    pinned_workspace_override: Option<&Path>,
    probe_live_default_branch: Option<&dyn Fn() -> Result<Option<String>, String>>,
    probe_live_platforms: Option<&dyn Fn() -> Result<LiveHostPlatformsAndBudgets, String>>,
) -> Result<String, String> {
    // Round-30 Standards P1-2: Prefer the caller's already-resolved pinned workspace/Git checkout
    // (falling back to the cached onboarding snapshot only when not explicitly supplied)!
    let pinned_ws = pinned_workspace_override
        .map(Path::to_path_buf)
        .or_else(|| {
            onboarding_pinned_workspace_dir(state_dir, owner, repo, expected_base_sha)
                .filter(|p| p.is_dir())
        });
    // Round-9 P2-3: Pass the deferred live platform prober directly into
    // `verify_onboarding_dry_run_receipt_shared` so v2 requirement detection AND live platform
    // revalidation occur atomically under the receipt lock with zero TOCTOU race!
    let verified = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256,
        repo_cfg,
        expected_extra_files_sha256,
        expected_publish_base_checks,
        expected_plan: None,
        pinned_workspace_root: pinned_ws.as_deref(),
        live_host_platforms: None,
        live_capacity_groups: None,
        live_host_probe: probe_live_platforms,
        expected_git_host,
        expected_repo_default_branch,
        live_default_branch_probe: probe_live_default_branch,
    })?;
    // P1-2: Return canonical versioned evidence commitment (equals v1_digest for v1, and
    // commits v1+v2+coverage_matrix+plan under `tsf-dry-run-evidence-v2` for Phase 4 v2!).
    Ok(verified.evidence_commitment_sha256)
}

fn compute_mcp_config_pr_policy_revision(
    state_dir: Option<&Path>,
    repo_slug: &str,
    default_branch: &str,
    project_entry: Option<&ProjectEntry>,
) -> Result<String, String> {
    let mut app_ids = BTreeMap::new();
    if let Some(dir) = state_dir {
        let host_path = dir.join("host.toml");
        match fs::symlink_metadata(&host_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("failed to stat {}: {e}", host_path.display())),
            Ok(_) => {
                let raw = fs::read_to_string(&host_path)
                    .map_err(|e| format!("failed to read {}: {e}", host_path.display()))?;
                let host_cfg = HostConfig::from_toml_str(&raw)
                    .map_err(|e| format!("failed to parse {}: {e}", host_path.display()))?;
                app_ids = host_cfg.github.app_ids_by_owner();
            }
        }
    }
    if let Some(entry) = project_entry {
        let mut repo_bindings: Vec<Value> = entry
            .repos
            .iter()
            .map(|r| {
                let app_id = r
                    .effective_owner_and_name()
                    .and_then(|(owner, _)| app_ids.get(&owner.to_ascii_lowercase()).copied());
                json!({
                    "repo": r.full_name().to_ascii_lowercase(),
                    "role": r.role,
                    "app_integration_id": app_id,
                })
            })
            .collect();
        repo_bindings.sort_by(|a, b| a["repo"].as_str().cmp(&b["repo"].as_str()));
        let material = json!({
            "version": "tsf-enrollment-policy-v1",
            "autonomy_mode": entry.autonomy_mode,
            "repos": repo_bindings,
        });
        let bytes = serde_json::to_vec(&material)
            .map_err(|e| format!("failed to serialize policy revision: {e}"))?;
        Ok(format!("sha256:{}", sha256_hex(&bytes)))
    } else {
        let owner = repo_slug
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let app_id = app_ids.get(&owner).copied();
        let material = format!(
            "tsf-config-pr-policy-v1\nrepo={}\ndefault_branch={}\napp_id={:?}\n",
            repo_slug.trim().to_ascii_lowercase(),
            default_branch.trim(),
            app_id,
        );
        Ok(format!("sha256:{}", sha256_hex(material.as_bytes())))
    }
}

/// Shared live remote default-branch + HEAD SHA verifier invoked during V2 receipt verification
/// for BOTH `onboarding.open_config_pr` and `onboarding.enroll` (Round-21 Standards P2-1 & P2-2,
/// Round-22 Standards P2-4). Requires BOTH a non-empty live `default_branch` AND a valid 40-hex
/// live `HEAD` matching `expected_base_sha`, failing closed when unavailable!
fn verify_live_default_branch_and_head_for_base_sha(
    verifier: &dyn OnboardingCompanionRepoVerifier,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
) -> Result<Option<String>, String> {
    let Some((live_branch, live_head_sha)) =
        verifier.resolve_live_default_branch_and_head(owner, repo)?
    else {
        return Err(format!(
            "live remote default-branch & HEAD verifier returned unavailable for '{owner}/{repo}'"
        ));
    };
    let branch_trimmed = live_branch.trim();
    if branch_trimmed.is_empty() || !is_safe_git_branch_name(branch_trimmed) {
        return Err(format!(
            "live remote verifier returned invalid default_branch '{live_branch}' for '{owner}/{repo}'"
        ));
    }
    let sha_trimmed = live_head_sha.trim();
    if !is_valid_40_hex_sha_mcp(sha_trimmed) {
        return Err(format!(
            "live remote verifier returned invalid 40-hex HEAD sha '{live_head_sha}' for '{owner}/{repo}@{branch_trimmed}'"
        ));
    }
    if !sha_trimmed.eq_ignore_ascii_case(expected_base_sha) {
        return Err(format!(
            "live default-branch '{branch_trimmed}' HEAD '{sha_trimmed}' superseded expected base_sha '{expected_base_sha}'"
        ));
    }
    Ok(Some(branch_trimmed.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn synthesize_config_pr_proposal_metadata(
    profile: SessionProfile,
    operation: &str,
    target: &str,
    payload_val: &mut Value,
    arg_base_sha: Option<&str>,
    session_pinned_sha: Option<&str>,
    state_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    rulesets_preview_provider: Option<&dyn OnboardingRulesetsPreviewProvider>,
    companion_repo_verifier: Option<&dyn OnboardingCompanionRepoVerifier>,
    probe_live_platforms: Option<&dyn Fn() -> Result<LiveHostPlatformsAndBudgets, String>>,
) -> Result<SynthesizedConfigPrMetadata, ToolCallFailure> {
    // Server-controlled execution host pinning MUST never be spoofed by untrusted agent payloads.
    if payload_val.get("github_hostname").is_some() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "forbidden_payload_field",
            format!("agent {operation} payload must not specify server-controlled field 'github_hostname'"),
        ));
    }
    let parsed: McpConfigPrPayload = serde_json::from_value(payload_val.clone()).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_config_pr_payload",
            format!("invalid {operation} canonical_payload: {e}"),
        )
    })?;

    let parsed_repo = ProjectRepoEntry::parse_slug(&parsed.repo, RepoRole::Primary).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_repo_slug",
            format!("invalid repo '{}' in {operation} payload: {e}", parsed.repo),
        )
    })?;
    let full_slug = parsed_repo.full_name();
    // P1 #2: Check live `<state_dir>/projects.toml` across ALL projects BEFORE trusting the
    // request (even when `project_entry` is omitted): NEVER allow configuration PRs targeting any
    // non-`Primary` (especially `public_release`) repository!
    ensure_repo_not_non_primary_in_projects_toml(state_dir, &full_slug)?;

    // Round-8 P2 #10: Do NOT silently trim leading/trailing whitespace on `default_branch`
    // (must match `console_routes.rs`'s strict `is_safe_git_branch_name` check verbatim!).
    if parsed.default_branch != parsed.default_branch.trim()
        || !is_safe_git_branch_name(&parsed.default_branch)
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_default_branch",
            format!(
                "unsafe or whitespace-padded default_branch '{}' in {operation} payload",
                parsed.default_branch
            ),
        ));
    }
    let verified_default_branch = parsed.default_branch.as_str();

    let base_sha = parsed.base_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha_mcp(&base_sha) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_base_sha",
            format!(
                "{operation} requires a valid 40-hex base_sha (got '{}')",
                parsed.base_sha
            ),
        ));
    }
    if let Some(arg_sha) = arg_base_sha.map(str::trim).filter(|s| !s.is_empty())
        && !arg_sha.eq_ignore_ascii_case(&base_sha)
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "base_sha_mismatch",
            format!(
                "argument base_sha '{arg_sha}' does not match payload base_sha '{base_sha}'"
            ),
        ));
    }
    // Round-6 P2 #1: Reject drift from the ledger session's `pinned_sha` when present!
    if let Some(pinned) = session_pinned_sha.map(str::trim).filter(|s| !s.is_empty())
        && !pinned.eq_ignore_ascii_case(&base_sha)
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "base_sha_pin_drift",
            format!(
                "proposal base_sha '{base_sha}' drifted from session pinned_sha '{pinned}'"
            ),
        ));
    }

    // Round-7 P2 #10 & Round-8 P2 #10: Verify payload `default_branch` against authoritative
    // repository default branch (fresh pinned onboarding snapshot metadata > host bare mirror
    // HEAD > workspace git origin/HEAD / HEAD) strictly CASE-SENSITIVELY, and FAIL CLOSED when
    // no authoritative metadata exists (NEVER trust an unverified caller-supplied branch!).
    let Some(authoritative_branch) = resolve_authoritative_default_branch(
        state_dir,
        workspace_root,
        &parsed_repo.owner,
        &parsed_repo.name,
        &base_sha,
    ) else {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "default_branch_unverified",
            format!(
                "cannot verify default_branch '{verified_default_branch}' for '{full_slug}'@{base_sha}: no authoritative repository default-branch metadata found"
            ),
        ));
    };
    if verified_default_branch != authoritative_branch {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "default_branch_mismatch",
            format!(
                "payload default_branch '{verified_default_branch}' does not match repository default branch '{authoritative_branch}' (comparison is case-sensitive)"
            ),
        ));
    }

    // Round-6 P2 #2: Verify manifest target matches repo (case-insensitive) and default_branch
    // (strictly CASE-SENSITIVE!) and derive canonical `<owner>/<repo>@<verified_default_branch>`.
    let t = target.trim();
    let target_ok = if t.eq_ignore_ascii_case(&full_slug)
        || t.eq_ignore_ascii_case(&format!("{full_slug}:.tsf.toml"))
    {
        true
    } else if let Some((lhs, rhs)) = t.split_once('@') {
        let repo_part = lhs.strip_prefix("repo:").unwrap_or(lhs);
        repo_part.eq_ignore_ascii_case(&full_slug) && rhs == verified_default_branch
    } else {
        false
    };
    if !target_ok {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "target_mismatch",
            format!(
                "proposal target '{target}' must match '{full_slug}', '{full_slug}@{verified_default_branch}', or '{full_slug}:.tsf.toml' (branch comparison is case-sensitive)"
            ),
        ));
    }
    let canonical_target = format!("{full_slug}@{verified_default_branch}");

    // Reject `.tsf.toml`, non-normalized paths (`.`, `..`, `//`), unsafe/unallowlisted paths,
    // and duplicate / case-colliding paths inside `extra_files` (P1 #1).
    validate_mcp_config_pr_extra_files(&parsed.extra_files).map_err(|err| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_extra_files_path",
            err,
        )
    })?;

    if operation == "onboarding.open_config_pr" && parsed.tsf_toml.is_none() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "missing_tsf_toml",
            "onboarding.open_config_pr requires 'tsf_toml' in canonical_payload",
        ));
    }
    if parsed.tsf_toml.is_none() && parsed.extra_files.is_empty() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "empty_config_pr_payload",
            format!("{operation} payload must include 'tsf_toml' and/or 'extra_files'"),
        ));
    }

    if let Some(ref entry) = parsed.project_entry {
        if entry.autonomy_mode == AutonomyMode::AutonomousSquash {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_PROFILE_DENIED,
                "autonomy_graduation_cli_only",
                "autonomy_mode = 'autonomous_squash' is strictly CLI-only and forbidden in session proposals",
            ));
        }
        if entry.repos.iter().any(|r| {
            r.full_name().eq_ignore_ascii_case(&full_slug) && r.role != RepoRole::Primary
        }) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_PROFILE_DENIED,
                "public_release_repo_forbidden",
                format!(
                    "project_entry registers '{full_slug}' as a non-primary/public_release repository; ADR-0011 forbids configuration PRs there"
                ),
            ));
        }
        let primary = entry
            .repos
            .iter()
            .find(|r| r.role == RepoRole::Primary)
            .ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_project_entry",
                    "project_entry must include a primary repository",
                )
            })?;
        if !primary.full_name().eq_ignore_ascii_case(&full_slug) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_project_entry",
                format!(
                    "project_entry primary repo '{}' does not match '{full_slug}'",
                    primary.full_name()
                ),
            ));
        }
    }

    // Round-16 Standards P2-2: Enforce the shared 1 MiB limit on proposed `.tsf.toml` AND every
    // proposed `extra_files` payload before creating an approval proposal!
    if let Some(ref tsf_raw) = parsed.tsf_toml
        && (tsf_raw.len() as u64) > crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "config_file_too_large",
            format!(
                "proposed .tsf.toml ({} bytes) exceeds maximum allowed size ({} bytes)",
                tsf_raw.len(),
                crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES
            ),
        ));
    }
    for (rel_path, content) in &parsed.extra_files {
        if (content.len() as u64) > crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "config_file_too_large",
                format!(
                    "proposed extra file '{rel_path}' ({} bytes) exceeds maximum allowed size ({} bytes)",
                    content.len(),
                    crate::ci_workflow_parser::MAX_ONBOARDING_CONFIG_FILE_BYTES
                ),
            ));
        }
    }

    let extra_sha = compute_mcp_extra_files_sha256(&parsed.extra_files);
    let validation_evidence_sha256 = if let Some(ref tsf_raw) = parsed.tsf_toml {
        let repo_cfg = RepoConfig::from_toml_str(tsf_raw).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_tsf_toml",
                format!(".tsf.toml validation error: {e}"),
            )
        })?;
        // Round-5 P1 #1: Whenever `<owner>/<repo>` is registered in `<state_dir>/projects.toml`,
        // ALWAYS enforce `repo_cfg.validate_against_project(&registered_project)` regardless of
        // whether a passing dry-run receipt exists or whether `project_entry` was supplied!
        let registered_project =
            find_registered_primary_project_in_projects_toml(state_dir, &full_slug)?;
        if let Some(ref registered_entry) = registered_project {
            repo_cfg.validate_against_project(registered_entry).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_tsf_toml",
                    format!(
                        "cross-config validation against registered project '{}' failed: {e}",
                        registered_entry.project_id
                    ),
                )
            })?;
        }
        if let Some(ref entry) = parsed.project_entry {
            repo_cfg.validate_against_project(entry).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_project_entry",
                    format!("cross-config validation error: {e}"),
                )
            })?;
        }
        let tsf_toml_sha256 = sha256_hex(tsf_raw.as_bytes());
        if let Some(ref declared) = parsed.tsf_toml_sha256
            && !declared.trim().eq_ignore_ascii_case(&tsf_toml_sha256)
        {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "tsf_toml_sha256_mismatch",
                format!(
                    "payload tsf_toml_sha256 '{}' does not match computed '{tsf_toml_sha256}'",
                    declared
                ),
            ));
        }
        if let Some(obj) = payload_val.as_object_mut() {
            obj.insert("tsf_toml_sha256".to_string(), json!(tsf_toml_sha256));
        }
        // Round-6 P2-1: For Phase 4 `onboarding.open_config_pr` (`version >= 2`), REQUIRE a
        // reviewed `project_entry` (matching `POST /local/v1/onboarding/open-config-pr`) so
        // publication policy, rulesets preview, and dry-run registry merge evidence are ALWAYS
        // cryptographically bound!
        if operation == "onboarding.open_config_pr"
            && repo_cfg.version >= 2
            && parsed.project_entry.is_none()
        {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "missing_project_entry",
                "onboarding.open_config_pr with .tsf.toml version >= 2 requires a reviewed project_entry so publication policy, rulesets preview, and registry merge evidence are bound",
            ));
        }
        // Round-5 P2-1 & Round-6 P2-1: Reconcile `publish_base_checks` across BOTH draft
        // `project_entry` AND any registered `ProjectEntry` fail-closed; on `onboarding.open_config_pr`
        // without either entry (legacy v1), default to `Some(false)` so base-branch coverage is
        // NEVER silently credited without a reviewed Project!
        let expected_publish_base_checks = if parsed.project_entry.is_some()
            || registered_project.is_some()
        {
            let resolved = resolve_effective_publish_base_checks_with_registered(
                None,
                parsed.project_entry.as_ref(),
                registered_project.as_ref(),
            )
            .map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "publish_base_checks_mismatch",
                    err,
                )
            })?;
            Some(resolved)
        } else if operation == "onboarding.open_config_pr" {
            Some(false)
        } else {
            None
        };
        // Round-24 Standards P1-1: Validate ALL repository providers (`git_host`) on BOTH
        // `parsed.project_entry` AND `registered_project` BEFORE choosing between dry-run receipt
        // evidence and schema-only `pipeline.open_pr` evidence!
        if let Some(entry) = parsed.project_entry.as_ref() {
            validate_project_repos_github_only(entry).map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_project_entry",
                    err,
                )
            })?;
        }
        if let Some(entry) = registered_project.as_ref() {
            validate_project_repos_github_only(entry).map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_project_entry",
                    err,
                )
            })?;
        }
        let expected_git_host = match parsed
            .project_entry
            .as_ref()
            .or(registered_project.as_ref())
        {
            Some(entry) => resolve_project_primary_git_host(entry).map_err(|err| {
                ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "invalid_project_entry", err)
            })?,
            None => GitHostId::github(),
        };
        let probe_live_default_branch = || -> Result<Option<String>, String> {
            match companion_repo_verifier {
                Some(verifier) => verify_live_default_branch_and_head_for_base_sha(
                    verifier,
                    &parsed_repo.owner,
                    &parsed_repo.name,
                    &base_sha,
                ),
                None => Ok(None),
            }
        };
        let resolved_pinned_ws = resolve_pinned_onboarding_workspace_for_ci_plan(
            workspace_root,
            state_dir,
            &parsed_repo.owner,
            &parsed_repo.name,
            &base_sha,
        )
        .ok();
        let dry_run_result = match state_dir {
            Some(sd) => verify_mcp_dry_run_receipt(
                sd,
                &parsed_repo.owner,
                &parsed_repo.name,
                &base_sha,
                &tsf_toml_sha256,
                &repo_cfg,
                Some(&extra_sha),
                expected_publish_base_checks,
                Some(&expected_git_host),
                Some(verified_default_branch),
                resolved_pinned_ws.as_deref(),
                Some(&probe_live_default_branch),
                probe_live_platforms,
            ),
            None => Err(format!(
                "cannot verify disposable Runner dry-run receipt for '{full_slug}@{base_sha}' (state_dir not configured); run disposable dry-run validation first"
            )),
        };

        match dry_run_result {
            Ok(checks_sha) => {
                // P2-1 & Round-4 P2-4: Compute live rulesets preview + dry-run registry merge
                // evidence when a preview provider + state_dir are configured, then bind through
                // the EXACT SAME `compute_canonical_config_pr_validation_evidence` as the
                // deterministic Operator console wizard (`onboarding_routes.rs`) and approval
                // execution (`console_routes.rs`)!
                let rulesets_and_registry_evidence = if let (
                    Some(entry),
                    Some(provider),
                    Some(sd),
                ) = (
                    parsed.project_entry.as_ref(),
                    rulesets_preview_provider,
                    state_dir,
                ) {
                    // Round-11 P1-1: Reject any non-GitHub primary or companion repo BEFORE
                    // routing through GitHub rulesets preview!
                    validate_project_repos_github_only(entry).map_err(|err| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "invalid_project_entry",
                            err,
                        )
                    })?;
                    let app_ids = load_live_app_ids_by_owner_mcp(Some(sd)).map_err(|err| {
                        ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "policy_revision_error", err)
                    })?;
                    let mut previews = provider.preview_rulesets(entry, &app_ids).map_err(|err| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "rulesets_preview_failed",
                            format!("rulesets preview failed for {operation}: {err}"),
                        )
                    })?;
                    previews.sort_by(|a, b| a.repo.cmp(&b.repo));
                    let mut cfg = match read_projects_registry_raw_and_revision(sd) {
                        Ok(snap) => match snap.bytes.as_deref() {
                            Some(raw) => {
                                let text = std::str::from_utf8(raw).map_err(|e| {
                                    ToolCallFailure::new(
                                        JSONRPC_ERR_INTERNAL,
                                        "registry_conflict",
                                        format!("invalid UTF-8 in projects.toml: {e}"),
                                    )
                                })?;
                                ProjectsConfig::from_toml_str(text).map_err(|e| {
                                    ToolCallFailure::new(
                                        JSONRPC_ERR_INTERNAL,
                                        "registry_conflict",
                                        format!("invalid projects.toml: {e}"),
                                    )
                                })?
                            }
                            None => ProjectsConfig {
                                version: 1,
                                projects: Vec::new(),
                            },
                        },
                        Err(err) => {
                            return Err(ToolCallFailure::new(
                                JSONRPC_ERR_INVALID_PARAMS,
                                "registry_conflict",
                                err.to_string(),
                            ));
                        }
                    };
                    if cfg.projects.iter().any(|p| p.project_id == entry.project_id) {
                        return Err(ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "registry_conflict",
                            format!(
                                "project '{}' is already enrolled in projects.toml",
                                entry.project_id
                            ),
                        ));
                    }
                    cfg.projects.push(entry.clone());
                    let merged_toml = cfg.to_toml_string().map_err(|e| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "invalid_project_entry",
                            format!("dry-run projects.toml merge validation error: {e}"),
                        )
                    })?;
                    let reg_sha = sha256_hex(merged_toml.as_bytes());
                    let base = validate_onboarding_configs_evidence(
                        tsf_raw,
                        Some(entry),
                        Some(&previews),
                        Some(&reg_sha),
                    )
                    .map_err(|errs| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "invalid_project_entry",
                            errs.join("; "),
                        )
                    })?;
                    Some(base)
                } else {
                    None
                };

                compute_canonical_config_pr_validation_evidence(
                    &base_sha,
                    Some(tsf_raw),
                    parsed.project_entry.as_ref(),
                    &parsed.extra_files,
                    Some(&checks_sha),
                    rulesets_and_registry_evidence.as_deref(),
                )
                .map_err(|e| {
                    ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_project_entry",
                        e,
                    )
                })?
            }
            Err(dry_run_err) => {
                // Spec §6.3 (P2 #5): For `pipeline.open_pr` in a `pipeline_authoring` session on an
                // already-enrolled primary repository, disposable dry-runs are OPTIONAL; fall back
                // to strict schema + cross-project validation against the registered `ProjectEntry`
                // and emit a tagged deterministic schema-validation evidence digest.
                // `onboarding.open_config_pr` ALWAYS strictly requires a passing dry-run receipt!
                if operation == "pipeline.open_pr" && profile == SessionProfile::PipelineAuthoring {
                    let _sd = state_dir.ok_or_else(|| {
                        ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "project_not_enrolled",
                            format!(
                                "cannot validate pipeline.open_pr against registered project for '{full_slug}' (state_dir not configured)"
                            ),
                        )
                    })?;
                    if registered_project.is_none() {
                        return Err(ToolCallFailure::new(
                            JSONRPC_ERR_INVALID_PARAMS,
                            "project_not_enrolled",
                            format!(
                                "repository '{full_slug}' is not enrolled as a primary project in projects.toml; schema-only pipeline.open_pr requires an already-enrolled primary project ({dry_run_err})"
                            ),
                        ));
                    }
                    compute_pipeline_schema_validation_evidence_sha256(
                        &full_slug,
                        &base_sha,
                        &tsf_toml_sha256,
                        &extra_sha,
                    )
                } else {
                    return Err(ToolCallFailure::new(
                        JSONRPC_ERR_INVALID_PARAMS,
                        "dry_run_receipt_required",
                        dry_run_err,
                    ));
                }
            }
        }
    } else {
        // Round-24 Standards P1-1: Also validate `git_host` when `tsf_toml` is omitted!
        if let Some(entry) = parsed.project_entry.as_ref() {
            validate_project_repos_github_only(entry).map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_project_entry",
                    err,
                )
            })?;
        }
        compute_canonical_config_pr_validation_evidence(
            &base_sha,
            None,
            None,
            &parsed.extra_files,
            None,
            None,
        )
        .map_err(|e| ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "invalid_params", e))?
    };

    let policy_revision = compute_mcp_config_pr_policy_revision(
        state_dir,
        &full_slug,
        &parsed.default_branch,
        parsed.project_entry.as_ref(),
    )
    .map_err(|err| {
        ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "policy_revision_error", err)
    })?;

    // Round-10 P2-4 & Round-11 P2-1: Resolve diff workspace strictly via the single shared
    // `resolve_pinned_onboarding_workspace` helper, propagating workspace resolution errors
    // fail-closed (NEVER `.ok()`!) and reading exact committed blobs at `base_sha` when Git-backed!
    let effective_workspace = resolve_pinned_onboarding_workspace(
        workspace_root,
        state_dir,
        &parsed_repo.owner,
        &parsed_repo.name,
        &base_sha,
    )?;

    let map_pinned_read_err = |err: String| {
        if err.contains("exceeds maximum allowed size") {
            ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "config_file_too_large", err)
        } else {
            ToolCallFailure::new(JSONRPC_ERR_PATH_CONFINEMENT, "path_outside_workspace", err)
        }
    };
    let mut existing_files: BTreeMap<String, Option<String>> = BTreeMap::new();
    if parsed.tsf_toml.is_some() {
        let existing = read_pinned_workspace_file(&effective_workspace, &base_sha, ".tsf.toml")
            .map_err(map_pinned_read_err)?;
        existing_files.insert(".tsf.toml".to_string(), existing);
    }
    for rel_path in parsed.extra_files.keys() {
        let existing = read_pinned_workspace_file(&effective_workspace, &base_sha, rel_path)
            .map_err(map_pinned_read_err)?;
        existing_files.insert(rel_path.clone(), existing);
    }
    let canonical_diff = render_mcp_config_pr_canonical_diff(
        &existing_files,
        parsed.tsf_toml.as_deref(),
        &parsed.extra_files,
    );
    if canonical_diff.is_empty() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "empty_config_diff",
            "candidate config PR files match existing workspace files (empty diff)",
        ));
    }

    Ok(SynthesizedConfigPrMetadata {
        canonical_target,
        base_sha,
        diff_text: canonical_diff,
        validation_evidence_sha256,
        policy_revision,
    })
}

struct SynthesizedEnrollMetadata {
    canonical_target: String,
    base_sha: String,
    diff_text: String,
    validation_evidence_sha256: String,
    registry_revision: String,
    policy_revision: String,
}

fn load_live_app_ids_by_owner_mcp(state_dir: Option<&Path>) -> Result<BTreeMap<String, u64>, String> {
    let mut app_ids = BTreeMap::new();
    if let Some(dir) = state_dir {
        let host_path = dir.join("host.toml");
        match fs::symlink_metadata(&host_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("failed to stat {}: {e}", host_path.display())),
            Ok(_) => {
                let raw = fs::read_to_string(&host_path)
                    .map_err(|e| format!("failed to read {}: {e}", host_path.display()))?;
                let host_cfg = HostConfig::from_toml_str(&raw)
                    .map_err(|e| format!("failed to parse {}: {e}", host_path.display()))?;
                app_ids = host_cfg.github.app_ids_by_owner();
            }
        }
    }
    Ok(app_ids)
}

#[allow(clippy::too_many_arguments)]
fn synthesize_enroll_proposal_metadata(
    operation: &str,
    target: &str,
    payload_val: &mut Value,
    arg_base_sha: Option<&str>,
    session_pinned_sha: Option<&str>,
    caller_registry_revision: Option<&str>,
    state_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    rulesets_preview_provider: &dyn OnboardingRulesetsPreviewProvider,
    companion_repo_verifier: &dyn OnboardingCompanionRepoVerifier,
    probe_live_platforms: Option<&dyn Fn() -> Result<LiveHostPlatformsAndBudgets, String>>,
) -> Result<SynthesizedEnrollMetadata, ToolCallFailure> {
    let entry: ProjectEntry = serde_json::from_value(payload_val.clone()).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_enroll_payload",
            format!("invalid {operation} ProjectEntry canonical_payload: {e}"),
        )
    })?;
    if entry.autonomy_mode == AutonomyMode::AutonomousSquash {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PROFILE_DENIED,
            "autonomy_graduation_cli_only",
            "autonomy_mode = 'autonomous_squash' is strictly CLI-only and forbidden in session proposals",
        ));
    }
    validate_project_entry_testflight(&entry).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_testflight_config",
            format!("{operation} testflight validation failed: {e}"),
        )
    })?;
    let primary_repo = entry
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
        .ok_or_else(|| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_project_entry",
                format!("{operation} ProjectEntry must include a primary repository"),
            )
        })?;
    let full_slug = primary_repo.full_name();
    ensure_repo_not_non_primary_in_projects_toml(state_dir, &full_slug)?;
    if entry.repos.iter().any(|r| {
        r.full_name().eq_ignore_ascii_case(&full_slug) && r.role != RepoRole::Primary
    }) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PROFILE_DENIED,
            "public_release_repo_forbidden",
            format!(
                "project_entry registers '{full_slug}' as a non-primary/public_release repository; ADR-0011 forbids onboarding enrollment there"
            ),
        ));
    }

    let t = target.trim();
    let expected_canonical = format!("{}:{full_slug}", entry.project_id);
    let target_ok = t.eq_ignore_ascii_case(&expected_canonical)
        || t.eq_ignore_ascii_case(&full_slug)
        || t.eq_ignore_ascii_case(&format!("{full_slug}:projects.toml"))
        || t.eq_ignore_ascii_case("projects.toml");
    if !target_ok {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "target_mismatch",
            format!(
                "proposal target '{target}' must match '{expected_canonical}', '{full_slug}', '{full_slug}:projects.toml', or 'projects.toml'"
            ),
        ));
    }
    let canonical_target = expected_canonical;

    let arg_sha_norm = arg_base_sha
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let pinned_sha_norm = session_pinned_sha
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if let (Some(arg_sha), Some(pinned)) = (arg_sha_norm.as_deref(), pinned_sha_norm.as_deref())
        && !arg_sha.eq_ignore_ascii_case(pinned)
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "base_sha_pin_drift",
            format!("proposal base_sha '{arg_sha}' drifted from session pinned_sha '{pinned}'"),
        ));
    }
    let base_sha = arg_sha_norm.or(pinned_sha_norm).ok_or_else(|| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_base_sha",
            format!("{operation} requires a valid 40-hex base_sha"),
        )
    })?;
    if !is_valid_40_hex_sha_mcp(&base_sha) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_base_sha",
            format!("{operation} requires a valid 40-hex base_sha (got '{base_sha}')"),
        ));
    }

    let sd = state_dir.ok_or_else(|| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "state_dir_required",
            format!("{operation} requires host state_dir to verify dry-run receipt and projects.toml"),
        )
    })?;

    // Load live `<state_dir>/projects.toml` fail-closed (rejecting symlinks, including dangling
    // symlinks) and compute CAS `registry_revision` + canonical diff (P2 #4).
    let snap = read_projects_registry_raw_and_revision(sd).map_err(|err| match err {
        ProjectsRegistryReadError::Symlink { path } => ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "registry_conflict",
            format!(
                "refusing to follow or overwrite symlink at {}",
                path.display()
            ),
        ),
        ProjectsRegistryReadError::Io { path, source } => ToolCallFailure::new(
            JSONRPC_ERR_INTERNAL,
            "projects_registry_unavailable",
            format!("failed to read {}: {source}", path.display()),
        ),
    })?;
    let current_rev = snap.revision;
    let (mut cfg, current_raw) = match snap.bytes {
        None => (
            ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            },
            String::new(),
        ),
        Some(bytes) => {
            let raw = String::from_utf8(bytes).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "projects_registry_unavailable",
                    format!("invalid UTF-8 in projects.toml: {e}"),
                )
            })?;
            let parsed_cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INTERNAL,
                    "projects_registry_unavailable",
                    format!("failed to parse projects.toml: {e}"),
                )
            })?;
            (parsed_cfg, raw)
        }
    };
    if let Some(caller_rev) = caller_registry_revision
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && caller_rev != current_rev
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "registry_revision_mismatch",
            format!(
                "caller registry_revision '{caller_rev}' does not match live projects.toml revision '{current_rev}'"
            ),
        ));
    }
    if cfg
        .projects
        .iter()
        .any(|p| p.project_id == entry.project_id)
    {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "project_already_enrolled",
            format!(
                "project '{}' is already enrolled in projects.toml",
                entry.project_id
            ),
        ));
    }
    cfg.projects.push(entry.clone());
    let after_toml = cfg.to_toml_string().map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_project_entry",
            format!("invalid projects.toml after adding '{}': {e}", entry.project_id),
        )
    })?;
    let canonical_diff = render_toml_unified_diff("projects.toml", &current_raw, &after_toml);
    if canonical_diff.is_empty() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "empty_enroll_diff",
            format!("{operation} produced an empty canonical projects.toml diff"),
        ));
    }
    let dry_run_registry_sha = sha256_hex(after_toml.as_bytes());

    // Round-11 P1-1: Validate EVERY repository in `entry.repos` (primary + all companions)
    // targets GitHub BEFORE companion verification, dry-run receipt check, or rulesets preview!
    validate_project_repos_github_only(&entry).map_err(|err| {
        ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "invalid_project_entry", err)
    })?;

    // Round-10 P2-3/P2-4 & Round-11 P2-1: Use canonical `effective_owner_and_name()`, resolve
    // pinned workspace strictly via `resolve_pinned_onboarding_workspace` (propagating errors
    // fail-closed, NEVER `.ok()`!), and read committed `.tsf.toml` at `base_sha`!
    let (primary_owner, primary_name) = primary_repo.effective_owner_and_name().ok_or_else(|| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_project_entry",
            format!(
                "primary repository '{}' is missing valid owner/name",
                primary_repo.full_name()
            ),
        )
    })?;
    let effective_workspace = resolve_pinned_onboarding_workspace(
        workspace_root,
        Some(sd),
        primary_owner,
        primary_name,
        &base_sha,
    )?;

    let tsf_toml_raw = read_pinned_workspace_file(&effective_workspace, &base_sha, ".tsf.toml")
        .map_err(|err| {
            ToolCallFailure::new(JSONRPC_ERR_PATH_CONFINEMENT, "path_outside_workspace", err)
        })?
        .ok_or_else(|| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "missing_tsf_toml",
                format!(
                    "{operation} requires pinned '.tsf.toml' in workspace for '{full_slug}@{base_sha}'"
                ),
            )
        })?;
    let repo_cfg = RepoConfig::from_toml_str(&tsf_toml_raw).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_tsf_toml",
            format!(".tsf.toml validation error: {e}"),
        )
    })?;
    repo_cfg.validate_against_project(&entry).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_project_entry",
            format!("cross-config validation error: {e}"),
        )
    })?;
    let tsf_toml_sha256 = sha256_hex(tsf_toml_raw.as_bytes());

    // P1 #5: Validate ALL `RepoRole::CompanionWorking` repositories and bind sorted
    // `(slug, head_sha, tsf_toml_sha256)` tuples into `validation_evidence_sha256`.
    let mut companion_evidence: Vec<(String, String, String)> = Vec::new();
    for companion_repo in entry
        .repos
        .iter()
        .filter(|r| r.role == RepoRole::CompanionWorking)
    {
        let companion_slug = companion_repo.full_name();
        let (comp_owner, comp_name) =
            companion_repo.effective_owner_and_name().ok_or_else(|| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_project_entry",
                    format!("companion_working repository '{companion_slug}' is missing valid owner/name"),
                )
            })?;
        let verified_companion = companion_repo_verifier
            .verify_companion_repo(comp_owner, comp_name)
            .map_err(|err| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "companion_repo_invalid",
                    format!(
                        "companion_working repository '{companion_slug}' .tsf.toml verification failed: {err}"
                    ),
                )
            })?;
        let companion_head_sha = verified_companion.head_sha.trim().to_ascii_lowercase();
        if !is_valid_40_hex_sha_mcp(&companion_head_sha) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "companion_repo_invalid",
                format!(
                    "companion_working repository '{companion_slug}' returned invalid 40-hex head_sha '{}'",
                    verified_companion.head_sha
                ),
            ));
        }
        let computed_companion_sha = sha256_hex(verified_companion.tsf_toml_raw.as_bytes());
        if !computed_companion_sha.eq_ignore_ascii_case(&verified_companion.tsf_toml_sha256) {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "companion_repo_invalid",
                format!(
                    "companion_working repository '{companion_slug}' .tsf.toml digest mismatch"
                ),
            ));
        }
        let companion_cfg =
            RepoConfig::from_toml_str(&verified_companion.tsf_toml_raw).map_err(|e| {
                ToolCallFailure::new(
                    JSONRPC_ERR_INVALID_PARAMS,
                    "invalid_tsf_toml",
                    format!(
                        "companion_working repository '{companion_slug}' .tsf.toml validation error: {e}"
                    ),
                )
            })?;
        companion_cfg.validate_against_project(&entry).map_err(|e| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_project_entry",
                format!(
                    "companion_working repository '{companion_slug}' cross-config validation error: {e}"
                ),
            )
        })?;
        companion_evidence.push((
            companion_slug.to_ascii_lowercase(),
            companion_head_sha,
            computed_companion_sha,
        ));
    }
    companion_evidence.sort();

    // P1-1: Post-merge enrollment MUST enforce the canonical empty extra-file overlay digest so a
    // dry-run that passed only with an unmerged draft overlay (e.g. draft `AGENTS.md`) can NEVER
    // authorize enrollment of a HEAD missing that file!
    let expected_git_host = resolve_project_primary_git_host(&entry).map_err(|err| {
        ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "invalid_project_entry", err)
    })?;
    // Round-20 Standards P1-1 & Round-21 Standards P2-1/P2-2: Defer live remote default-branch
    // AND HEAD SHA verification into the V2 receipt verification path so missing or legacy-v1
    // receipts do not make unnecessary remote calls, while EVERY Phase 4 V2 enrollment strictly
    // verifies against live remote `default_branch` AND live default-branch `HEAD == base_sha`!
    let probe_live_default_branch = || {
        verify_live_default_branch_and_head_for_base_sha(
            companion_repo_verifier,
            primary_owner,
            primary_name,
            &base_sha,
        )
    };
    let empty_extra_sha = empty_onboarding_extra_files_sha256();
    let dry_run_checks_sha = verify_mcp_dry_run_receipt(
        sd,
        primary_owner,
        primary_name,
        &base_sha,
        &tsf_toml_sha256,
        &repo_cfg,
        Some(&empty_extra_sha),
        Some(entry.ci.publish_base_checks),
        Some(&expected_git_host),
        None,
        Some(&effective_workspace),
        Some(&probe_live_default_branch),
        probe_live_platforms,
    )
    .map_err(|err| ToolCallFailure::new(JSONRPC_ERR_INVALID_PARAMS, "dry_run_receipt_required", err))?;

    let app_ids_by_owner = load_live_app_ids_by_owner_mcp(Some(sd)).map_err(|err| {
        ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "policy_revision_error", err)
    })?;
    let mut preview_reports = rulesets_preview_provider
        .preview_rulesets(&entry, &app_ids_by_owner)
        .map_err(|err| {
            ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "rulesets_preview_failed",
                format!(
                    "{operation} requires live dry-run GitHub rulesets preview before proposal creation: {err}"
                ),
            )
        })?;
    if preview_reports.is_empty() || !preview_reports.iter().all(|r| r.dry_run) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "rulesets_preview_failed",
            format!("{operation} rulesets preview must be non-empty and strictly dry_run=true"),
        ));
    }
    for repo_entry in &entry.repos {
        let expected_repo = repo_entry.full_name();
        if !preview_reports
            .iter()
            .any(|r| r.repo.eq_ignore_ascii_case(&expected_repo))
        {
            return Err(ToolCallFailure::new(
                JSONRPC_ERR_INVALID_PARAMS,
                "rulesets_preview_failed",
                format!(
                    "{operation} rulesets preview is missing report for repository '{expected_repo}'"
                ),
            ));
        }
    }
    preview_reports.sort_by(|a, b| a.repo.cmp(&b.repo));

    let validation_evidence_sha256 = compute_enrollment_validation_evidence_with_companions(
        &tsf_toml_raw,
        &entry,
        &preview_reports,
        &dry_run_registry_sha,
        &dry_run_checks_sha,
        &companion_evidence,
    )
    .map_err(|errs| {
        ToolCallFailure::new(
            JSONRPC_ERR_INVALID_PARAMS,
            "invalid_project_entry",
            errs.join("; "),
        )
    })?;

    let policy_revision =
        compute_mcp_config_pr_policy_revision(Some(sd), &full_slug, "", Some(&entry)).map_err(
            |err| ToolCallFailure::new(JSONRPC_ERR_INTERNAL, "policy_revision_error", err),
        )?;

    // Canonicalize `canonical_payload` to the exact serialized `ProjectEntry`.
    *payload_val = serde_json::to_value(&entry).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_INTERNAL,
            "enroll_payload_serialize_failed",
            format!("failed to serialize validated ProjectEntry: {e}"),
        )
    })?;

    Ok(SynthesizedEnrollMetadata {
        canonical_target,
        base_sha,
        diff_text: canonical_diff,
        validation_evidence_sha256,
        registry_revision: current_rev,
        policy_revision,
    })
}

fn payload_contains_autonomous_squash(val: &Value) -> bool {
    match val {
        Value::String(s) => s.to_ascii_lowercase().contains("autonomous_squash"),
        Value::Array(items) => items.iter().any(payload_contains_autonomous_squash),
        Value::Object(map) => map.iter().any(|(k, v)| {
            (k.eq_ignore_ascii_case("autonomy_mode")
                && v.as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("autonomous_squash")))
                || payload_contains_autonomous_squash(v)
        }),
        _ => false,
    }
}

/// Resolve a workspace-relative path strictly inside `canonical_workspace_root`.
///
/// Rejects:
/// - empty paths (unless `allow_dot` and path is `"."`),
/// - NUL bytes,
/// - absolute paths or Windows/POSIX root prefixes,
/// - any `..` (`Component::ParentDir`) component,
/// - any symlink (or intermediate symlink) whose canonical target escapes `canonical_workspace_root`.
pub fn resolve_confined_workspace_path(
    canonical_workspace_root: &Path,
    rel_path: &str,
    allow_dot: bool,
) -> Result<PathBuf, ToolCallFailure> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "invalid_path",
            "path must be non-empty",
        ));
    }
    if trimmed.contains('\0') {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "path_outside_workspace",
            "path contains NUL byte",
        ));
    }
    if trimmed == "." {
        if allow_dot {
            return Ok(canonical_workspace_root.to_path_buf());
        }
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "invalid_path",
            "path '.' is a directory, not a file",
        ));
    }

    let candidate_rel = Path::new(trimmed);
    if candidate_rel.is_absolute() {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "path_outside_workspace",
            format!("absolute path '{trimmed}' is forbidden"),
        ));
    }
    for comp in candidate_rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ToolCallFailure::new(
                    JSONRPC_ERR_PATH_CONFINEMENT,
                    "path_outside_workspace",
                    format!("path traversal component rejected in '{trimmed}'"),
                ));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    let joined = canonical_workspace_root.join(candidate_rel);
    let canonical_target = fs::canonicalize(&joined).map_err(|e| {
        ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "path_not_found",
            format!("failed to resolve workspace path '{trimmed}': {e}"),
        )
    })?;

    if !canonical_target.starts_with(canonical_workspace_root) {
        return Err(ToolCallFailure::new(
            JSONRPC_ERR_PATH_CONFINEMENT,
            "path_outside_workspace",
            format!("resolved path for '{trimmed}' escapes workspace root"),
        ));
    }

    Ok(canonical_target)
}

#[derive(Debug, Clone, Serialize)]
struct SearchMatch {
    path: String,
    line: usize,
    text: String,
}

fn search_directory_confined(
    canonical_root: &Path,
    current: &Path,
    needle: &str,
    max_results: usize,
    out: &mut Vec<SearchMatch>,
    truncated: &mut bool,
) {
    if out.len() >= max_results {
        *truncated = true;
        return;
    }

    let Ok(meta) = fs::symlink_metadata(current) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }

    if meta.is_file() {
        search_single_file(canonical_root, current, needle, max_results, out, truncated);
        return;
    }

    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name();
            if name == ".git" || name == "target" || name == "node_modules" {
                return None;
            }
            let ft = e.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            Some(e.path())
        })
        .collect();
    children.sort();

    for child in children {
        if out.len() >= max_results {
            *truncated = true;
            break;
        }
        let Ok(canon) = fs::canonicalize(&child) else {
            continue;
        };
        if !canon.starts_with(canonical_root) {
            continue;
        }
        if canon.is_dir() {
            search_directory_confined(canonical_root, &canon, needle, max_results, out, truncated);
        } else if canon.is_file() {
            search_single_file(canonical_root, &canon, needle, max_results, out, truncated);
        }
    }
}

fn search_single_file(
    canonical_root: &Path,
    file_path: &Path,
    needle: &str,
    max_results: usize,
    out: &mut Vec<SearchMatch>,
    truncated: &mut bool,
) {
    let Ok(meta) = fs::metadata(file_path) else {
        return;
    };
    if meta.len() > MAX_SEARCH_FILE_BYTES {
        return;
    }
    let Ok(bytes) = fs::read(file_path) else {
        return;
    };
    if bytes.contains(&0) {
        return;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    let rel = file_path
        .strip_prefix(canonical_root)
        .unwrap_or(file_path)
        .to_string_lossy()
        .to_string();

    for (idx, line) in text.lines().enumerate() {
        if line.contains(needle) {
            if out.len() >= max_results {
                *truncated = true;
                return;
            }
            let clean = scrub_secrets(line);
            let (snippet, _) = truncate_utf8(&clean, 400);
            out.push(SearchMatch {
                path: rel.clone(),
                line: idx + 1,
                text: snippet,
            });
        }
    }
}

/// Structured internal tool failure converted into a JSON-RPC 2.0 error response.
#[derive(Debug, Clone)]
pub struct ToolCallFailure {
    pub jsonrpc_code: i64,
    pub error_code: &'static str,
    pub message: String,
}

impl ToolCallFailure {
    pub fn new(jsonrpc_code: i64, error_code: &'static str, message: impl Into<String>) -> Self {
        Self {
            jsonrpc_code,
            error_code,
            message: message.into(),
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_string(), true)
}

fn summarize_scrubbed_json(val: &Value, max_bytes: usize) -> String {
    let scrubbed = scrub_json_value(val);
    let rendered = serde_json::to_string(&scrubbed).unwrap_or_else(|_| "{}".to_string());
    let (summary, _) = truncate_utf8(&rendered, max_bytes);
    summary
}

fn tool_descriptor_json(name: &str) -> Value {
    let (description, input_schema) = match name {
        TOOL_SESSION_READ_FILE => (
            "Read a UTF-8 file strictly inside the session's confined workspace root (secret-scrubbed).",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 },
                    "max_bytes": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"]
            }),
        ),
        TOOL_SESSION_SEARCH_CODE => (
            "Search UTF-8 source files strictly inside the session's confined workspace root (no symlink escape).",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "path": { "type": "string" },
                    "max_results": { "type": "integer", "minimum": 1 }
                },
                "required": ["query"]
            }),
        ),
        TOOL_SESSION_GIT_STATUS => (
            "Return read-only `git status --porcelain=v1 -b` for the confined workspace.",
            json!({ "type": "object", "properties": {} }),
        ),
        TOOL_SESSION_GIT_DIFF => (
            "Return bounded read-only `git diff` for the confined workspace.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "base_ref": { "type": "string" },
                    "staged": { "type": "boolean" },
                    "max_bytes": { "type": "integer", "minimum": 1 }
                }
            }),
        ),
        TOOL_SESSION_GET_OPS_STATUS => (
            "Return redacted factory operational status and capacity counters from runs-ledger.db.",
            json!({ "type": "object", "properties": {} }),
        ),
        TOOL_SESSION_GET_DOCTOR => (
            "Return redacted host doctor readiness checks (zero credentials or tokens).",
            json!({ "type": "object", "properties": {} }),
        ),
        TOOL_SESSION_GET_WATCHES => (
            "List upstream watch cursors and recent assessments from runs-ledger.db.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1 }
                }
            }),
        ),
        TOOL_SESSION_GET_RELEASES => (
            "List release staging candidates from runs-ledger.db.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "version": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1 }
                }
            }),
        ),
        TOOL_SESSION_GET_FEATURES => (
            "List active and recent Feature Requests from runs-ledger.db.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1 }
                }
            }),
        ),
        TOOL_SESSION_RUN_VALIDATION => (
            "Validate candidate repo_config (.tsf.toml), projects_config (projects.toml), host_config (host.toml), or compute a deterministic ci_migration_plan against pinned CI workflows in-memory without writing disk.",
            json!({
                "type": "object",
                "properties": {
                    "target_kind": {
                        "type": "string",
                        "enum": ["repo_config", "projects_config", "host_config", "ci_migration_plan"]
                    },
                    "content": { "type": "string" },
                    "options": {
                        "type": "object",
                        "description": "Optional planner options (SharedOnboardingCiPlanOptions) when target_kind is 'ci_migration_plan'.",
                        "properties": {
                            "pr_verification_target": {
                                "type": "string",
                                "enum": ["pull_request_head"]
                            },
                            "publish_base_checks": { "type": ["boolean", "null"] },
                            "include_proposed_edits": { "type": "boolean" },
                            "observed_release_minutes": {
                                "type": "object",
                                "additionalProperties": { "type": "integer", "minimum": 0 }
                            },
                            "acknowledgments": {
                                "type": "object",
                                "properties": {
                                    "acknowledge_architecture_change": { "type": "boolean" },
                                    "acknowledged_architecture_jobs": {
                                        "type": "array",
                                        "items": { "type": "string" }
                                    },
                                    "acknowledge_verification_target_change": { "type": "boolean" },
                                    "acknowledged_verification_target_jobs": {
                                        "type": "array",
                                        "items": { "type": "string" }
                                    },
                                    "acknowledge_pr_base_branch_scope": { "type": "boolean" },
                                    "acknowledge_artifact_condition_change": { "type": "boolean" },
                                    "acknowledged_artifact_condition_jobs": {
                                        "type": "array",
                                        "items": { "type": "string" }
                                    },
                                    "workflow_dispatch_dispositions": {
                                        "type": "object",
                                        "additionalProperties": {
                                            "type": "string",
                                            "enum": [
                                                "not_present",
                                                "retain_separate_entry_point",
                                                "explicitly_retired_by_operator"
                                            ]
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "required": ["target_kind", "content"]
            }),
        ),
        TOOL_SESSION_PROPOSE_ACTION => (
            "Create a durable interactive proposal + 15-minute ApprovalManifest in runs-ledger.db (origin='agent_turn'); NEVER executes host mutations directly.",
            json!({
                "type": "object",
                "properties": {
                    "proposal_kind": { "type": "string", "enum": ["config_change", "host_operation", "feature_checkpoint"] },
                    "operation": { "type": "string" },
                    "target": { "type": "string" },
                    "summary": { "type": "string" },
                    "canonical_payload": { "type": "object" },
                    "base_sha": { "type": "string" },
                    "diff_text": { "type": "string" },
                    "validation_evidence_sha256": { "type": "string" },
                    "registry_revision": { "type": "string" },
                    "policy_revision": { "type": "string" }
                },
                "required": ["proposal_kind", "operation", "target", "summary", "canonical_payload"]
            }),
        ),
        TOOL_SESSION_REQUEST_QUESTION => (
            "Emit a question.requested event pausing for structured operator input or a human-only step.",
            json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "instructions_md": { "type": "string" },
                    "input_kind": { "type": "string", "enum": ["choice", "text", "human_terminal_step", "human_browser_step", "file_path"] },
                    "options": { "type": "array", "items": { "type": "string" } },
                    "command_copy_text": { "type": "string" },
                    "verify_op_kind": { "type": "string" }
                },
                "required": ["title", "instructions_md"]
            }),
        ),
        _ => ("", json!({ "type": "object" })),
    };

    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    })
}

// ---------------------------------------------------------------------------
// Per-Turn Host-Brokered `tsf-mcp-session` Unix Domain Socket Bridge
// ---------------------------------------------------------------------------

fn sanitize_broker_socket_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "turn".to_string()
    } else {
        cleaned
    }
}

/// Host-side per-turn Unix domain socket JSON-RPC 2.0 broker for `tsf-mcp-session`.
///
/// Listens on `<state_dir>/run/mcp-session-<turn_id>.sock` (`0600`) and dispatches every incoming
/// container-proxied JSON-RPC request directly against the authoritative host [`RunsLedger`] and
/// immutable [`McpSessionContext`]. Mount ONLY this single socket into `DisposableRunner` (NEVER
/// into `BootstrapContainer`) so containers never need direct SQLite DB mounts.
pub struct McpSessionHostBroker {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl McpSessionHostBroker {
    /// Bind a per-turn Unix domain socket at `<state_dir>/run/mcp-session-<turn_id>.sock` (`0600`)
    /// backed by `ctx` and `ledger` (falling back to a short hashed socket filename under
    /// `<state_dir>/run/` or `/tmp` when the full path would exceed Unix `SUN_LEN`).
    pub fn bind_for_turn(
        state_dir: &Path,
        turn_id: &str,
        ctx: McpSessionContext,
        ledger: Arc<Mutex<RunsLedger>>,
    ) -> Result<Self, McpSessionError> {
        Self::bind_for_turn_with_yield(state_dir, turn_id, ctx, ledger, None)
    }

    /// Bind a per-turn Unix domain socket with an optional cooperative [`TurnYieldSignal`] fired
    /// immediately on `approval.requested` (`session_propose_action`) or `question.requested`
    /// (`session_request_question`) so the disposable container yields capacity right away.
    pub fn bind_for_turn_with_yield(
        state_dir: &Path,
        turn_id: &str,
        ctx: McpSessionContext,
        ledger: Arc<Mutex<RunsLedger>>,
        yield_signal: Option<TurnYieldSignal>,
    ) -> Result<Self, McpSessionError> {
        const MAX_UNIX_SOCK_PATH_BYTES: usize = 100;
        let run_dir = state_dir.join("run");
        fs::create_dir_all(&run_dir)?;
        let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

        let preferred = run_dir.join(format!(
            "mcp-session-{}.sock",
            sanitize_broker_socket_segment(turn_id)
        ));
        let socket_path = if preferred.as_os_str().len() <= MAX_UNIX_SOCK_PATH_BYTES {
            preferred
        } else {
            let hash = sha256_hex(
                format!("{}:{}:{}", state_dir.display(), turn_id, std::process::id()).as_bytes(),
            );
            let short_in_state = run_dir.join(format!("mcp-{}.sock", &hash[..12]));
            if short_in_state.as_os_str().len() <= MAX_UNIX_SOCK_PATH_BYTES {
                short_in_state
            } else {
                PathBuf::from(format!("/tmp/tsf-mcp-{}.sock", &hash[..16]))
            }
        };
        let mut server = McpSessionServer::new(ctx, ledger);
        if let Some(sig) = yield_signal {
            server = server.with_yield_signal(sig);
        }
        Self::bind(socket_path, Arc::new(server))
    }

    /// Bind a host broker at an explicit `socket_path` (`0600`) serving `server`.
    pub fn bind(
        socket_path: PathBuf,
        server: Arc<McpSessionServer>,
    ) -> Result<Self, McpSessionError> {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let srv = Arc::clone(&server);
                                tokio::spawn(async move {
                                    let (read_half, write_half) = stream.into_split();
                                    let _ = srv.serve_stdio(BufReader::new(read_half), write_half).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully stop the accept loop and remove the per-turn socket file.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
        let _ = (&mut self.task).await;
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for McpSessionHostBroker {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
        let _ = fs::remove_file(&self.socket_path);
    }
}

/// Forward line-delimited JSON-RPC 2.0 MCP traffic from container stdio (`reader`/`writer`)
/// across a mounted host [`McpSessionHostBroker`] Unix domain socket without opening any local DB.
pub async fn proxy_stdio_to_broker_socket<R, W>(
    socket_path: &Path,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpSessionError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stream = UnixStream::connect(socket_path).await?;
    let (sock_read, mut sock_write) = stream.into_split();
    let mut sock_reader = BufReader::new(sock_read);

    let to_broker = async move {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            if !line.ends_with('\n') {
                line.push('\n');
            }
            sock_write.write_all(line.as_bytes()).await?;
            sock_write.flush().await?;
        }
        let _ = sock_write.shutdown().await;
        Ok::<(), McpSessionError>(())
    };

    let from_broker = async move {
        let mut line = String::new();
        loop {
            line.clear();
            let n = sock_reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            writer.write_all(line.as_bytes()).await?;
            writer.flush().await?;
        }
        Ok::<(), McpSessionError>(())
    };

    tokio::try_join!(to_broker, from_broker)?;
    Ok(())
}

/// Blocking variant of [`proxy_stdio_to_broker_socket`] forwarding `std::io::BufRead`/`std::io::Write`
/// directly over a mounted host [`McpSessionHostBroker`] Unix domain socket (for `tsf mcp-session --broker-socket`).
pub fn proxy_stdio_to_broker_socket_blocking<R, W>(
    socket_path: &Path,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpSessionError>
where
    R: std::io::BufRead + Send,
    W: std::io::Write + Send,
{
    let stream = std::os::unix::net::UnixStream::connect(socket_path)?;
    let read_stream = stream.try_clone()?;
    let mut write_stream = stream;

    std::thread::scope(|s| {
        let to_broker = s.spawn(move || -> Result<(), McpSessionError> {
            use std::io::Write as _;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    continue;
                }
                if !line.ends_with('\n') {
                    line.push('\n');
                }
                write_stream.write_all(line.as_bytes())?;
                write_stream.flush()?;
            }
            let _ = write_stream.shutdown(std::net::Shutdown::Write);
            Ok(())
        });

        let mut sock_reader = std::io::BufReader::new(read_stream);
        let mut resp_line = String::new();
        loop {
            resp_line.clear();
            let n = std::io::BufRead::read_line(&mut sock_reader, &mut resp_line)?;
            if n == 0 {
                break;
            }
            writer.write_all(resp_line.as_bytes())?;
            writer.flush()?;
        }

        to_broker.join().map_err(|_| {
            McpSessionError::Io(std::io::Error::other("broker stdio writer thread panicked"))
        })??;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_branch_name_validator_rejects_unsafe_inputs_and_accepts_valid_refs() {
        for valid in [
            "main",
            "develop",
            "release/v1.2.3",
            "feature_123/my-branch.v2",
            &"a".repeat(128),
        ] {
            assert!(
                is_safe_git_branch_name(valid),
                "expected valid branch '{valid}' to be accepted"
            );
        }
        let too_long = "a".repeat(129);
        for invalid in [
            "",
            "HEAD",
            " main",
            "main ",
            "-leading-dash",
            ".leading-dot",
            ".hidden",
            "topic/.hidden",
            "a/b/.hidden/c",
            "topic.lock/part",
            "a/b.lock/c",
            "/leading-slash",
            "trailing-dot.",
            "trailing-slash/",
            "refs/heads/main.lock",
            "a..b",
            "a//b",
            "main@{1}",
            "topic/sub@{0}",
            "feat~1",
            "feat^2",
            "feat:colon",
            "feat?q",
            "feat*star",
            "feat[0]",
            "feat\\slash",
            "feat space",
            "feat\x07bell",
            "feat\nnewline",
            "br\u{00e9}nch",
            too_long.as_str(),
        ] {
            assert!(
                !is_safe_git_branch_name(invalid),
                "expected unsafe branch '{invalid:?}' to be rejected"
            );
        }
    }

    #[test]
    fn mcp_extra_files_validator_rejects_normalization_and_case_collisions() {
        assert!(validate_mcp_config_pr_extra_path(".tsf/watches/a.toml").is_ok());
        assert!(validate_mcp_config_pr_extra_path(".tsf/watches/upstream.toml").is_ok());
        assert!(validate_mcp_config_pr_extra_path("AGENTS.md").is_ok());

        for bad in [
            ".tsf/skills/poison.md",
            ".tsf/hooks/run.sh",
            ".tsf/watches",
            ".tsf/other.toml",
            ".tsf/WATCHES/upstream.toml",
            ".tsf/watches/./a",
            ".tsf/watches/./a.toml",
            ".tsf/watches/.",
            ".tsf//watches/a",
            ".tsf/watches/a/",
            "/.tsf/watches/a",
            "./.tsf/watches/a",
            ".tsf/../AGENTS.md",
            ".tsf/.git/config",
            ".tsf.toml",
            ".TSF.TOML",
        ] {
            assert!(
                validate_mcp_config_pr_extra_path(bad).is_err(),
                "expected non-normalized or unsafe path '{bad}' to be rejected"
            );
        }

        let mut collision = BTreeMap::new();
        collision.insert(".tsf/watches/a".to_string(), "one".to_string());
        collision.insert(".tsf/watches/./a".to_string(), "two".to_string());
        assert!(
            validate_mcp_config_pr_extra_files(&collision).is_err(),
            "expected path-normalization collision to be rejected"
        );

        let mut case_collision = BTreeMap::new();
        case_collision.insert(".tsf/watches/a".to_string(), "one".to_string());
        case_collision.insert(".tsf/watches/A".to_string(), "two".to_string());
        assert!(
            validate_mcp_config_pr_extra_files(&case_collision).is_err(),
            "expected case-insensitive collision to be rejected"
        );
    }

    #[test]
    fn mcp_canonical_diff_explicitly_represents_newly_created_empty_files() {
        let mut extra = BTreeMap::new();
        extra.insert("AGENTS.md".to_string(), String::new());

        // Missing at base_sha (`None` or absent) + empty new content -> explicit new-file hunk!
        let missing_existing = BTreeMap::from([("AGENTS.md".to_string(), None)]);
        let diff_new_empty = render_mcp_config_pr_canonical_diff(&missing_existing, None, &extra);
        assert_eq!(
            diff_new_empty,
            "diff --git a/AGENTS.md b/AGENTS.md\nnew file mode 100644\n--- /dev/null\n+++ b/AGENTS.md\n@@ -0,0 +0,0 @@\n"
        );
        assert_eq!(
            render_mcp_config_pr_canonical_diff(&BTreeMap::new(), None, &extra),
            diff_new_empty
        );

        // Pre-existing empty file (`Some("")`) + empty new content -> unchanged (empty diff)!
        let already_empty = BTreeMap::from([("AGENTS.md".to_string(), Some(String::new()))]);
        assert!(render_mcp_config_pr_canonical_diff(&already_empty, None, &extra).is_empty());
    }

    #[test]
    fn codex_p1_4_percent_encodes_default_branch_and_rejects_mismatched_ref() {
        use std::os::unix::fs::PermissionsExt as _;

        assert_eq!(percent_encode_git_ref_path("main"), "main");
        assert_eq!(percent_encode_git_ref_path("release/v1.0"), "release/v1.0");
        assert_eq!(percent_encode_git_ref_path("release#2"), "release%232");
        assert_eq!(
            percent_encode_git_ref_path("feat/100%?a b"),
            "feat/100%25%3Fa%20b"
        );

        let tmp = tempfile::TempDir::new().unwrap();
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        let valid_tsf = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#;
        let tsf_path = tmp.path().join("tsf.toml");
        fs::write(&tsf_path, valid_tsf).unwrap();

        // 1. Exact ref match on percent-encoded `release%232` succeeds (and rejects raw `#`).
        let gh_ok = tmp.path().join("gh-ok.sh");
        fs::write(
            &gh_ok,
            format!(
                r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/companion" ]; then
    echo '{{"default_branch":"release#2"}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/companion/git/ref/heads/release%232" ]; then
    echo '{{"ref":"refs/heads/release#2","object":{{"sha":"{sha}","type":"commit"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "-H" ] && [ "$4" = "repos/mikeacjones/companion/contents/.tsf.toml?ref={sha}" ]; then
    cat '{tsf}'
    exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                sha = sha,
                tsf = tsf_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&gh_ok, fs::Permissions::from_mode(0o755)).unwrap();

        let verified = DefaultOnboardingCompanionRepoVerifier::with_gh_bin(&gh_ok)
            .verify_companion_repo("mikeacjones", "companion")
            .expect("percent-encoded release#2 with exact refs/heads/release#2 MUST succeed");
        assert_eq!(verified.head_sha, sha);

        // 2. Mismatched ref `"refs/heads/release"` MUST be rejected!
        let gh_mismatch = tmp.path().join("gh-mismatch.sh");
        fs::write(
            &gh_mismatch,
            format!(
                r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/companion" ]; then
    echo '{{"default_branch":"release#2"}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/companion/git/ref/heads/release%232" ]; then
    echo '{{"ref":"refs/heads/release","object":{{"sha":"{sha}","type":"commit"}}}}'
    exit 0
fi
exit 1
"#,
                sha = sha
            ),
        )
        .unwrap();
        fs::set_permissions(&gh_mismatch, fs::Permissions::from_mode(0o755)).unwrap();

        let err = DefaultOnboardingCompanionRepoVerifier::with_gh_bin(&gh_mismatch)
            .verify_companion_repo("mikeacjones", "companion")
            .expect_err("mismatched ref refs/heads/release MUST be rejected");
        assert!(
            err.contains("GitHub ref mismatch") && err.contains("refs/heads/release#2"),
            "unexpected error: {err}"
        );

        // 3. P2 #7: GitHub default_branch padded with ASCII space or U+00A0 MUST be rejected
        //    instead of silently trimmed!
        for padded in ["main ", " main", "main\u{00a0}", "\u{00a0}release#2"] {
            let gh_padded = tmp.path().join("gh-padded.sh");
            let json_body = serde_json::json!({ "default_branch": padded }).to_string();
            fs::write(
                &gh_padded,
                format!("#!/bin/sh\necho '{}'\nexit 0\n", json_body.replace('\'', "'\\''")),
            )
            .unwrap();
            fs::set_permissions(&gh_padded, fs::Permissions::from_mode(0o755)).unwrap();
            let padded_err = DefaultOnboardingCompanionRepoVerifier::with_gh_bin(&gh_padded)
                .verify_companion_repo("mikeacjones", "companion")
                .expect_err("P2 #7: padded/NBSP default_branch MUST be rejected without .trim()");
            assert!(
                padded_err.contains("invalid default_branch"),
                "unexpected error for {padded:?}: {padded_err}"
            );
        }
    }

    #[test]
    fn codex_p2_7_mcp_verifier_rejects_missing_gen_when_attempt_generation_positive() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dry_run_dir = tmp.path().join("onboarding-dry-run");
        fs::create_dir_all(&dry_run_dir).unwrap();

        let sha = "1111111111111111111111111111111111111111";
        let valid_tsf = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#;
        let repo_cfg = RepoConfig::from_toml_str(valid_tsf).unwrap();
        let toml_sha = sha256_hex(valid_tsf.as_bytes());
        let receipt_path = dry_run_dir.join(format!("mikeacjones__demo__{sha}.json"));

        // Stamped receipt (`attempt_generation: 2`) WITHOUT `.gen` sidecar -> MUST fail closed!
        let stamped_receipt = json!({
            "repo": "mikeacjones/demo",
            "base_sha": sha,
            "repo_toml_sha256": toml_sha,
            "runner_isolation": "disposable_runner",
            "pool": "linux-standard",
            "preflight_passed": true,
            "checks_passed": true,
            "passed_checks": ["unit"],
            "completed_at_ms": 1750000000000_i64,
            "attempt_generation": 2
        });
        fs::write(
            &receipt_path,
            serde_json::to_string_pretty(&stamped_receipt).unwrap(),
        )
        .unwrap();
        let err = verify_mcp_dry_run_receipt(
            tmp.path(),
            "mikeacjones",
            "demo",
            sha,
            &toml_sha,
            &repo_cfg,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect_err("P2 #7: receipt with attempt_generation=2 and missing .gen MUST be rejected");
        assert!(
            err.contains("attempt_generation 2") && err.contains("missing"),
            "expected missing generation token error, got: {err}"
        );

        // Legacy unstamped receipt (`attempt_generation: 0`) WITHOUT `.gen` -> still accepted.
        let legacy_receipt = json!({
            "repo": "mikeacjones/demo",
            "base_sha": sha,
            "repo_toml_sha256": toml_sha,
            "runner_isolation": "disposable_runner",
            "pool": "linux-standard",
            "preflight_passed": true,
            "checks_passed": true,
            "passed_checks": ["unit"],
            "completed_at_ms": 1750000000000_i64,
            "attempt_generation": 0
        });
        fs::write(
            &receipt_path,
            serde_json::to_string_pretty(&legacy_receipt).unwrap(),
        )
        .unwrap();
        verify_mcp_dry_run_receipt(
            tmp.path(),
            "mikeacjones",
            "demo",
            sha,
            &toml_sha,
            &repo_cfg,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("legacy unstamped receipt (attempt_generation=0) without .gen must remain valid");
    }
}
