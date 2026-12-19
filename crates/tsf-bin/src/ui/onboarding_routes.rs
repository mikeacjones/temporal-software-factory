//! Safe 6-Step Repository Onboarding & Disposable Runner Dry-Run Receipt Producer
//! (`POST /local/v1/onboarding/{inspect,validate,dry-run,open-config-pr,pr-status,enroll,approvals/{id}}`,
//! Spec §6.1–§6.3, Phase 3 / P3F `#124`).
//!
//! Security invariants:
//! - ALL `/local/v1/onboarding/*` endpoints strictly require `CallerAuthority::LocalMacUds`
//!   (`403 local_uds_required` on any remote caller).
//! - Untrusted repository scripts and hooks are NEVER executed on the host shell:
//!   - All host `git` invocations pass `-c core.hooksPath=/dev/null` and `GIT_TERMINAL_PROMPT=0`.
//!   - Dry-run `[preflight]` + `[[checks]]` execute strictly inside a disposable isolated Runner
//!     (OrbStack Docker `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`
//!     or a cloned macOS Tart VM over `softnet`).
//! - Passing dry-run receipts are written atomically (`0600`) via
//!   `write_onboarding_dry_run_check_receipt` for fail-closed verification by
//!   `HostOnboardingDryRunCheckVerifier` before Approval Card #1 and Approval Card #2.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::GitAuth;
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_GH_BIN, DEFAULT_SOFTNET_PATH, check_softnet_suid};
use tsf_adapters::keychain::random_hex;
use tsf_adapters::ledger_sessions::{
    CreateProposalAndApprovalParams, CreateSessionParams, SessionLedgerError, scrub_secrets,
};
use tsf_adapters::runner::DEFAULT_LINUX_RUNNER_IMAGE;
use tsf_policy::config::{
    AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoConfig, RepoRole,
    RunnerPool, ScheduledTicketPolicy,
};
use tsf_policy::console_contracts::{
    ApprovalDecisionRequest, ApprovalManifest, ConflictErrorResponse, ConsoleOperation,
    ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY, ERROR_CODE_LOCAL_UDS_REQUIRED,
    ForbiddenErrorResponse, ProposalKind, ProposalOrigin, RequiredAuthority, SessionExecutionMode,
    SessionProfile, SessionProposalDto, check_operation_authority,
};

use crate::project::resolve_onboard_git_auth;
use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::console_routes::{
    OnboardingDryRunCheckReceipt, OnboardingEnrollProposalRequest,
    build_onboarding_enroll_approval_params, compute_enrollment_policy_revision,
    dry_run_onboarding_registry_merge, handle_resolve_approval, preview_onboarding_rulesets,
    validate_onboarding_configs, write_onboarding_dry_run_check_receipt,
};

/// Maximum captured output retained per preflight/check step (16 KiB after secret scrubbing).
pub const MAX_DRY_RUN_CHECK_OUTPUT_BYTES: usize = 16 * 1024;
/// Maximum timeout allowed for onboarding dry-runs (hard host ceiling: 40 minutes).
pub const MAX_DRY_RUN_TIMEOUT_MINUTES: u32 = 40;
/// Default macOS Tart base image name used for disposable `macos-xcode` onboarding dry-runs.
pub const DEFAULT_ONBOARDING_TART_BASE_IMAGE: &str = "tsf-macos-xcode";

/// Ephemeral `0700` scratch directory deleted automatically on drop (used for isolated
/// read-only inspect clones, dry-run checkouts, and config PR worktrees).
struct ScratchTempDir {
    path: PathBuf,
}

impl ScratchTempDir {
    fn new(prefix: &str) -> Result<Self, String> {
        let suffix = random_hex(12)
            .map_err(|e| format!("failed to generate random scratch directory name: {e}"))?;
        let path = std::env::temp_dir().join(format!(
            "tsf-{prefix}-{}-{}",
            std::process::id(),
            suffix.as_str()
        ));
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create scratch directory {}: {e}", path.display()))?;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Shared validation & HTTP helpers
// ---------------------------------------------------------------------------

fn json_no_store<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn forbidden_response(error: impl Into<String>, code: &'static str) -> Response {
    json_no_store(
        StatusCode::FORBIDDEN,
        &ForbiddenErrorResponse {
            error: error.into(),
            code: code.to_string(),
        },
    )
}

fn conflict_response(error: impl Into<String>, code: impl Into<String>) -> Response {
    json_no_store(
        StatusCode::CONFLICT,
        &ConflictErrorResponse {
            error: error.into(),
            code: code.into(),
            current_writer_device_id: None,
            current_writer_name: None,
            writer_revision: None,
            lease_expires_at_ms: None,
        },
    )
}

fn require_local_onboarding_authority(caller: &AuthenticatedCaller) -> Result<(), Response> {
    check_operation_authority(caller.authority, ConsoleOperation::RepoOnboardingPreEnrollment)
        .map_err(|err| forbidden_response(err.to_string(), err.error_code()))
}

pub(crate) fn is_valid_40_hex_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_safe_git_branch_name(branch: &str) -> bool {
    let b = branch.trim();
    if b.is_empty()
        || b != branch
        || b.len() > 255
        || b.starts_with('-')
        || b.starts_with('/')
        || b.ends_with('/')
        || b.ends_with('.')
        || b.contains("..")
        || b.contains("//")
        || b.contains("@{")
        || b.contains('\\')
    {
        return false;
    }
    b.bytes().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.' | b'/')
    })
}

/// Validate a relative config file path permitted in `onboarding.open_config_pr` / `config.open_pr`.
/// Only `.tsf.toml`, `AGENTS.md`, or files under `.tsf/` with safe relative path components are allowed.
pub(crate) fn validate_config_pr_rel_path(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed != path || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(format!("unsafe config PR file path '{path}'"));
    }
    let rel = Path::new(trimmed);
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path component in '{path}'"))?;
                if s.is_empty() || s == "." || s == ".." || s == ".git" {
                    return Err(format!("forbidden path segment '{s}' in '{path}'"));
                }
                parts.push(s.to_string());
            }
            _ => return Err(format!("config PR file path '{path}' must be relative without '..'")),
        }
    }
    if parts.is_empty() {
        return Err("empty config PR file path".into());
    }
    let allowed = trimmed == ".tsf.toml"
        || trimmed == "AGENTS.md"
        || (parts.len() >= 2 && parts[0] == ".tsf");
    if !allowed {
        return Err(format!(
            "config PR file path '{path}' is outside allowlisted config paths (.tsf.toml, .tsf/*, AGENTS.md)"
        ));
    }
    Ok(rel.to_path_buf())
}

fn parse_strict_repo_slug(raw: &str) -> Result<ProjectRepoEntry, String> {
    let trimmed = raw.trim();
    if trimmed != raw {
        return Err(format!(
            "invalid repository slug '{raw}': leading/trailing whitespace is not permitted"
        ));
    }
    ProjectRepoEntry::parse_slug(trimmed, RepoRole::Primary).map_err(|e| e.to_string())
}

fn default_gh_bin() -> PathBuf {
    let homebrew = PathBuf::from(DEFAULT_GH_BIN);
    if homebrew.exists() {
        homebrew
    } else {
        PathBuf::from("gh")
    }
}

fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Build a safe host `git` command that NEVER runs repository hooks and injects HTTPS bearer auth
/// strictly via `GIT_CONFIG_*` environment variables (never argv or `.git/config`).
fn build_safe_git_command(auth: &GitAuth) -> Command {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.hooksPath=/dev/null"]);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let GitAuth::HttpsBearerToken(token) = auth {
        let encoded = encode_base64_standard(format!("x-access-token:{}", token.as_str()).as_bytes());
        cmd.env("GIT_CONFIG_COUNT", "1");
        cmd.env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraHeader");
        cmd.env(
            "GIT_CONFIG_VALUE_0",
            format!("AUTHORIZATION: basic {encoded}"),
        );
    }
    cmd
}

fn truncate_and_scrub(raw: &str, max_bytes: usize) -> String {
    let scrubbed = scrub_secrets(raw);
    if scrubbed.len() <= max_bytes {
        scrubbed
    } else {
        let end = scrubbed.floor_char_boundary(max_bytes);
        format!("{}\n...[truncated]", &scrubbed[..end])
    }
}

/// Render a deterministic unified diff between `before` and `after` for a single file path.
pub fn render_file_canonical_diff(rel_path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let mut out = String::new();
    if before.is_empty() {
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

fn resolve_live_app_ids_for_onboarding(
    state: &UiConsoleState,
) -> Result<BTreeMap<String, u64>, String> {
    if let Some(dir) = state.state_dir.as_deref() {
        let host_path = dir.join("host.toml");
        match fs::symlink_metadata(&host_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("failed to stat {}: {e}", host_path.display())),
            Ok(_) => {
                let raw = fs::read_to_string(&host_path)
                    .map_err(|e| format!("failed to read {}: {e}", host_path.display()))?;
                let host_cfg = tsf_policy::config::HostConfig::from_toml_str(&raw)
                    .map_err(|e| format!("failed to parse {}: {e}", host_path.display()))?;
                return Ok(host_cfg.github.app_ids_by_owner());
            }
        }
    }
    Ok(state.app_ids_by_owner.clone())
}

fn ensure_deterministic_onboarding_session(
    state: &UiConsoleState,
    caller: &AuthenticatedCaller,
    repo_slug: &str,
    pinned_sha: Option<&str>,
    now_ms: i64,
) -> Result<String, SessionLedgerError> {
    let canonical = repo_slug.trim().to_ascii_lowercase();
    let params = CreateSessionParams {
        profile: SessionProfile::RepoOnboarding,
        project_id: None,
        repo: Some(repo_slug.to_string()),
        workitem_id: None,
        pinned_sha: pinned_sha.map(str::to_string),
        harness: None,
        adapter_mode: "deterministic_wizard".to_string(),
        execution_mode: SessionExecutionMode::DisposableRunner,
        title: format!("Repository Onboarding: {repo_slug}"),
        created_by_device: caller.device_id.clone(),
        caller_authority: caller.authority,
        idempotency_key: Some(format!("onboarding-wizard:{canonical}")),
        now_ms,
    };
    let guard = state.ledger.lock().expect("runs-ledger mutex");
    let (summary, _att) = guard.create_interactive_session(&params)?;
    Ok(summary.session_id)
}

fn resolve_or_ensure_onboarding_session(
    state: &UiConsoleState,
    caller: &AuthenticatedCaller,
    requested_session_id: Option<&str>,
    repo_slug: &str,
    pinned_sha: Option<&str>,
    now_ms: i64,
) -> Result<String, Response> {
    if let Some(sid) = requested_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let existing = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.get_interactive_session(sid)
        };
        match existing {
            Ok(Some(_)) => Ok(sid.to_string()),
            Ok(None) => Err(json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("session '{sid}' not found") }),
            )),
            Err(err) => Err(json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("ledger error: {err}") }),
            )),
        }
    } else {
        ensure_deterministic_onboarding_session(state, caller, repo_slug, pinned_sha, now_ms)
            .map_err(|err| {
                json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("failed to initialize onboarding wizard session: {err}") }),
                )
            })
    }
}

// ---------------------------------------------------------------------------
// Step 1 — Read-Only Inspect (`POST /local/v1/onboarding/inspect`)
// ---------------------------------------------------------------------------

/// Read-only snapshot captured from a scratch clone at `default_branch` `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedRepoSnapshot {
    pub owner: String,
    pub repo: String,
    pub default_branch: String,
    pub pinned_sha: String,
    pub existing_tsf_toml: Option<String>,
    pub detected_stacks: Vec<String>,
}

/// Injectable read-only repository inspector for Step 1 (`POST /local/v1/onboarding/inspect`).
pub trait OnboardingInspector: Send + Sync {
    fn inspect_repo<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>>;
}

/// Production [`OnboardingInspector`] performing a read-only `git clone --depth 1` into an
/// isolated `TempDir` scratch checkout (deleted on drop) with zero host registry/mirror mutations.
#[derive(Debug, Default, Clone)]
pub struct LiveOnboardingInspector {
    gh_bin: Option<PathBuf>,
}

impl LiveOnboardingInspector {
    pub fn new(gh_bin: Option<PathBuf>) -> Self {
        Self { gh_bin }
    }
}

/// Detect repository language/toolchain stacks from top-level marker files in `checkout_dir`.
pub fn detect_repo_stacks(checkout_dir: &Path) -> Vec<String> {
    let mut stacks = Vec::new();
    let has_file = |name: &str| {
        let p = checkout_dir.join(name);
        fs::symlink_metadata(&p)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    };
    let has_xcode_bundle = fs::read_dir(checkout_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            s.ends_with(".xcodeproj") || s.ends_with(".xcworkspace")
        });

    if has_file("Cargo.toml") {
        stacks.push("rust".to_string());
    }
    if has_file("Package.swift") {
        stacks.push("swift".to_string());
    }
    if has_file("project.yml") || has_xcode_bundle {
        stacks.push("xcode".to_string());
    }
    if has_file("build.zig") {
        stacks.push("zig".to_string());
    }
    if has_file("package.json") {
        stacks.push("node".to_string());
    }
    if has_file("pyproject.toml") {
        stacks.push("python".to_string());
    }
    if has_file("go.mod") {
        stacks.push("go".to_string());
    }
    stacks
}

/// Synthesize a valid draft `.tsf.toml` v1 (`version = 1`, `timeout_minutes <= 40`, `[preflight]`,
/// non-empty `[[checks]]`) from detected stacks and default branch.
pub fn synthesize_draft_tsf_toml(default_branch: &str, detected_stacks: &[String]) -> String {
    let branch = if is_safe_git_branch_name(default_branch) {
        default_branch
    } else {
        "main"
    };
    let has = |name: &str| detected_stacks.iter().any(|s| s == name);

    struct DraftStackTemplate {
        pool: &'static str,
        timeout_minutes: u32,
        caches: &'static [&'static str],
        require_bins: &'static [&'static str],
        checks: &'static [(&'static str, &'static str, &'static str)],
    }

    let tpl = if has("xcode") {
        DraftStackTemplate {
            pool: "macos-xcode",
            timeout_minutes: 30,
            caches: &["swiftpm"],
            require_bins: &["xcodebuild"],
            checks: &[("xcode-build", "host", "xcodebuild -version")],
        }
    } else if has("rust") {
        DraftStackTemplate {
            pool: "linux-standard",
            timeout_minutes: 25,
            caches: &["cargo"],
            require_bins: &["cargo", "rustc"],
            checks: &[
                ("cargo-check", "hermetic", "cargo check --workspace"),
                ("cargo-test", "hermetic", "cargo test --workspace"),
            ],
        }
    } else if has("swift") {
        DraftStackTemplate {
            pool: "macos-xcode",
            timeout_minutes: 25,
            caches: &["swiftpm"],
            require_bins: &["swift"],
            checks: &[("swift-test", "host", "swift test")],
        }
    } else if has("zig") {
        DraftStackTemplate {
            pool: "linux-standard",
            timeout_minutes: 20,
            caches: &["zig"],
            require_bins: &["zig"],
            checks: &[("zig-test", "hermetic", "zig build test")],
        }
    } else if has("node") {
        DraftStackTemplate {
            pool: "linux-standard",
            timeout_minutes: 20,
            caches: &["npm"],
            require_bins: &["node", "npm"],
            checks: &[("npm-test", "hermetic", "npm test")],
        }
    } else if has("python") {
        DraftStackTemplate {
            pool: "linux-standard",
            timeout_minutes: 20,
            caches: &["uv"],
            require_bins: &["python3"],
            checks: &[("pytest", "hermetic", "pytest")],
        }
    } else if has("go") {
        DraftStackTemplate {
            pool: "linux-standard",
            timeout_minutes: 20,
            caches: &["gomod"],
            require_bins: &["go"],
            checks: &[("go-test", "hermetic", "go test ./...")],
        }
    } else {
        DraftStackTemplate {
            pool: "linux-standard",
            timeout_minutes: 20,
            caches: &[],
            require_bins: &["git"],
            checks: &[("repo-smoke", "hermetic", "git status --short")],
        }
    };

    let format_str_array = |items: &[&str]| -> String {
        let joined = items
            .iter()
            .map(|item| format!("\"{item}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("[{joined}]")
    };

    let mut out = format!(
        "version = 1\n\n\
         [runner]\n\
         pool = \"{}\"\n\
         timeout_minutes = {}\n\
         caches = {}\n\n\
         [git]\n\
         base_branch = \"{branch}\"\n\
         branch_prefix = \"tsf/\"\n\
         merge_method = \"rebase\"\n\n\
         [preflight]\n\
         require_bins = {}\n\
         commands = []\n",
        tpl.pool,
        tpl.timeout_minutes,
        format_str_array(tpl.caches),
        format_str_array(tpl.require_bins),
    );
    for (name, tier, cmd) in tpl.checks {
        out.push_str(&format!(
            "\n[[checks]]\nname = \"{name}\"\ntier = \"{tier}\"\ncmd = \"{cmd}\"\n"
        ));
    }
    out
}

/// Synthesize a safe default host `ProjectEntry` (`autonomy_mode = "human_merge"`,
/// `schedules_enabled = false`, `enabled = true`, `max_timeout_minutes <= 40`).
pub fn synthesize_draft_project_entry(
    owner: &str,
    repo: &str,
    min_timeout_minutes: u32,
) -> ProjectEntry {
    ProjectEntry {
        project_id: repo.to_string(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: min_timeout_minutes.clamp(35, MAX_DRY_RUN_TIMEOUT_MINUTES),
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: owner.to_string(),
            name: repo.to_string(),
            role: RepoRole::Primary,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
    }
}

impl OnboardingInspector for LiveOnboardingInspector {
    fn inspect_repo<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>> {
        let state_dir_owned = state_dir.map(Path::to_path_buf);
        let owner_owned = owner.to_string();
        let repo_owned = repo.to_string();
        let gh_bin = self.gh_bin.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<InspectedRepoSnapshot, String> {
                let scratch = ScratchTempDir::new("onboard-inspect")?;
                let checkout_dir = scratch.path().join("repo");
                let remote_url = format!("https://github.com/{owner_owned}/{repo_owned}.git");
                let auth_state_dir = state_dir_owned
                    .as_deref()
                    .unwrap_or_else(|| scratch.path());
                let auth = resolve_onboard_git_auth(
                    auth_state_dir,
                    &remote_url,
                    &owner_owned,
                    &repo_owned,
                    gh_bin.as_deref(),
                );

                let clone_out = build_safe_git_command(&auth)
                    .args(["clone", "--depth", "1", "--no-recurse-submodules", "--"])
                    .arg(&remote_url)
                    .arg(&checkout_dir)
                    .output()
                    .map_err(|e| format!("failed to spawn git clone for inspect: {e}"))?;
                if !clone_out.status.success() {
                    let stderr = truncate_and_scrub(
                        &String::from_utf8_lossy(&clone_out.stderr),
                        2048,
                    );
                    return Err(format!(
                        "read-only git clone failed for '{owner_owned}/{repo_owned}': {stderr}"
                    ));
                }

                let branch_out = build_safe_git_command(&GitAuth::None)
                    .arg("-C")
                    .arg(&checkout_dir)
                    .args(["symbolic-ref", "--short", "HEAD"])
                    .output()
                    .map_err(|e| format!("failed to read default branch: {e}"))?;
                let default_branch = if branch_out.status.success() {
                    let b = String::from_utf8_lossy(&branch_out.stdout)
                        .trim()
                        .to_string();
                    if is_safe_git_branch_name(&b) {
                        b
                    } else {
                        "main".to_string()
                    }
                } else {
                    "main".to_string()
                };

                let sha_out = build_safe_git_command(&GitAuth::None)
                    .arg("-C")
                    .arg(&checkout_dir)
                    .args(["rev-parse", "HEAD"])
                    .output()
                    .map_err(|e| format!("failed to resolve pinned_sha: {e}"))?;
                if !sha_out.status.success() {
                    let stderr =
                        truncate_and_scrub(&String::from_utf8_lossy(&sha_out.stderr), 1024);
                    return Err(format!("git rev-parse HEAD failed: {stderr}"));
                }
                let pinned_sha = String::from_utf8_lossy(&sha_out.stdout)
                    .trim()
                    .to_ascii_lowercase();
                if !is_valid_40_hex_sha(&pinned_sha) {
                    return Err(format!(
                        "resolved HEAD '{pinned_sha}' is not a valid 40-hex commit SHA"
                    ));
                }

                let tsf_toml_path = checkout_dir.join(".tsf.toml");
                let existing_tsf_toml = match fs::symlink_metadata(&tsf_toml_path) {
                    Ok(meta) if meta.file_type().is_file() => fs::read_to_string(&tsf_toml_path)
                        .map(Some)
                        .map_err(|e| format!("failed to read existing .tsf.toml: {e}"))?,
                    _ => None,
                };

                let detected_stacks = detect_repo_stacks(&checkout_dir);
                // `scratch` TempDir is dropped and deleted here automatically.
                Ok(InspectedRepoSnapshot {
                    owner: owner_owned,
                    repo: repo_owned,
                    default_branch,
                    pinned_sha,
                    existing_tsf_toml,
                    detected_stacks,
                })
            })
            .await
            .map_err(|e| format!("inspect task join failed: {e}"))?
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OnboardingInspectRequest {
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// `POST /local/v1/onboarding/inspect` — Step 1 (Local Mac UDS only, Spec §6.2).
/// Performs a read-only inspection at `default_branch` `HEAD` (`pinned_sha`) with zero host mutations.
pub async fn handle_onboarding_inspect(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingInspectRequest>,
) -> Response {
    if let Err(resp) = require_local_onboarding_authority(&caller) {
        return resp;
    }
    let parsed_repo = match parse_strict_repo_slug(&req.repo) {
        Ok(r) => r,
        Err(msg) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": msg, "code": "invalid_repo_slug" }),
            );
        }
    };

    let snapshot = match state
        .onboarding_inspector
        .inspect_repo(
            state.state_dir.as_deref(),
            &parsed_repo.owner,
            &parsed_repo.name,
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": truncate_and_scrub(&err, 2048),
                    "code": "onboarding_inspect_failed",
                }),
            );
        }
    };

    let pinned_sha = snapshot.pinned_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&pinned_sha) {
        return json_no_store(
            StatusCode::BAD_GATEWAY,
            &json!({
                "error": format!("inspector returned invalid 40-hex pinned_sha '{}'", snapshot.pinned_sha),
                "code": "invalid_pinned_sha",
            }),
        );
    }

    let draft_tsf_toml = match snapshot.existing_tsf_toml.as_deref() {
        Some(raw) if RepoConfig::from_toml_str(raw).is_ok() => raw.to_string(),
        _ => synthesize_draft_tsf_toml(&snapshot.default_branch, &snapshot.detected_stacks),
    };
    let min_timeout = RepoConfig::from_toml_str(&draft_tsf_toml)
        .map(|cfg| cfg.runner.timeout_minutes)
        .unwrap_or(25);
    let draft_project_entry =
        synthesize_draft_project_entry(&parsed_repo.owner, &parsed_repo.name, min_timeout);

    let full_slug = parsed_repo.full_name();
    let already_enrolled = is_repo_already_enrolled(&state, &full_slug, &parsed_repo.name);

    json_no_store(
        StatusCode::OK,
        &OnboardingInspectResponse {
            repo: full_slug,
            default_branch: snapshot.default_branch,
            pinned_sha,
            existing_tsf_toml: snapshot.existing_tsf_toml,
            draft_tsf_toml,
            draft_project_entry,
            detected_stacks: snapshot.detected_stacks,
            already_enrolled,
        },
    )
}

fn is_repo_already_enrolled(state: &UiConsoleState, full_slug: &str, repo_name: &str) -> bool {
    let check_cfg = |cfg: &ProjectsConfig| {
        cfg.projects.iter().any(|p| {
            p.project_id.eq_ignore_ascii_case(repo_name)
                || p.repos
                    .iter()
                    .any(|r| r.full_name().eq_ignore_ascii_case(full_slug))
        })
    };
    if let Some(state_dir) = state.state_dir.as_deref() {
        let projects_path = state_dir.join("projects.toml");
        if projects_path.exists()
            && let Ok(raw) = fs::read_to_string(&projects_path)
            && let Ok(cfg) = ProjectsConfig::from_toml_str(&raw)
        {
            return check_cfg(&cfg);
        }
    }
    state
        .projects
        .load_projects()
        .map(|cfg| check_cfg(&cfg))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Step 3 — Disposable Runner Dry-Run Receipt Producer (`POST /local/v1/onboarding/dry-run`)
// ---------------------------------------------------------------------------

/// Result of one `[preflight]` or `[[checks]]` command executed inside a disposable Runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingDryRunCheckResult {
    pub name: String,
    /// `"preflight"` or `"check"`.
    pub kind: String,
    pub passed: bool,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub output: String,
}

/// Inputs passed to an [`OnboardingDryRunExecutor`].
#[derive(Debug, Clone, PartialEq)]
pub struct OnboardingDryRunExecutionInput {
    pub owner: String,
    pub repo: String,
    pub base_sha: String,
    pub tsf_toml: String,
    pub repo_cfg: RepoConfig,
    pub pool: RunnerPool,
    pub timeout_minutes: u32,
    pub state_dir: PathBuf,
}

/// Output returned by an [`OnboardingDryRunExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingDryRunExecutionOutput {
    /// Must equal `"disposable_runner"` to qualify for a passing dry-run receipt.
    pub runner_isolation: String,
    pub preflight_passed: bool,
    pub checks_passed: bool,
    pub check_results: Vec<OnboardingDryRunCheckResult>,
}

/// Injectable disposable isolated Runner executor for Step 3 (`POST /local/v1/onboarding/dry-run`).
pub trait OnboardingDryRunExecutor: Send + Sync {
    fn execute_dry_run<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>>;
}

/// Build the hardened `docker run` argument vector for a disposable `linux-standard` / `linux-heavy`
/// onboarding dry-run container (Spec §6.2):
/// - `--rm --init --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`
/// - `--tmpfs /tmp:rw,noexec,nosuid,size=1g`
/// - Mounts ONLY the isolated scratch checkout at `/workspace` (NEVER executes on host shell!).
pub fn build_disposable_docker_dry_run_args(
    workspace_dir: &Path,
    image: &str,
    pool: RunnerPool,
    command_script: &str,
) -> Result<Vec<String>, String> {
    let (memory_flag, cpus_flag) = match pool {
        RunnerPool::LinuxStandard => ("4g", "4"),
        RunnerPool::LinuxHeavy => ("8g", "8"),
        RunnerPool::MacosXcode => {
            return Err(
                "macos-xcode dry-runs MUST run inside a disposable Tart VM, never Docker".into(),
            );
        }
    };
    let ws = workspace_dir
        .to_str()
        .ok_or_else(|| "non-UTF-8 scratch workspace path".to_string())?;
    Ok(vec![
        "run".to_string(),
        "--rm".to_string(),
        "--init".to_string(),
        "--network=none".to_string(),
        "--read-only".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,noexec,nosuid,size=1g".to_string(),
        format!("--memory={memory_flag}"),
        format!("--memory-swap={memory_flag}"),
        format!("--cpus={cpus_flag}"),
        "--pids-limit=512".to_string(),
        "--label".to_string(),
        "tsf.managed=true".to_string(),
        "--label".to_string(),
        "tsf.kind=onboarding_dry_run".to_string(),
        "-v".to_string(),
        format!("{ws}:/workspace"),
        "-w".to_string(),
        "/workspace".to_string(),
        image.to_string(),
        "sh".to_string(),
        "-eu".to_string(),
        "-c".to_string(),
        command_script.to_string(),
    ])
}

/// Production [`OnboardingDryRunExecutor`] running drafted `[preflight]` + `[[checks]]` strictly
/// inside an ephemeral OrbStack Docker container (`--network=none --read-only --cap-drop=ALL`)
/// for Linux pools or a cloned Tart VM over `softnet` for `macos-xcode` (NEVER on the host shell).
#[derive(Debug, Clone)]
pub struct LiveDisposableOnboardingDryRunExecutor {
    pub docker_bin: PathBuf,
    pub linux_image: String,
    pub tart_bin: PathBuf,
    pub tart_base_image: String,
    pub softnet_bin: PathBuf,
    pub gh_bin: Option<PathBuf>,
}

impl Default for LiveDisposableOnboardingDryRunExecutor {
    fn default() -> Self {
        Self {
            docker_bin: PathBuf::from("docker"),
            linux_image: DEFAULT_LINUX_RUNNER_IMAGE.to_string(),
            tart_bin: PathBuf::from("tart"),
            tart_base_image: DEFAULT_ONBOARDING_TART_BASE_IMAGE.to_string(),
            softnet_bin: PathBuf::from(DEFAULT_SOFTNET_PATH),
            gh_bin: None,
        }
    }
}

struct TartVmCleanupGuard {
    tart_bin: PathBuf,
    vm_name: String,
}

impl Drop for TartVmCleanupGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.tart_bin)
            .args(["stop", "--timeout", "5", &self.vm_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new(&self.tart_bin)
            .args(["delete", &self.vm_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn run_command_bounded(
    cmd: &mut Command,
    deadline: Instant,
) -> Result<(i32, String, u64), String> {
    let started = Instant::now();
    if Instant::now() >= deadline {
        return Err("onboarding dry-run exceeded bounded timeout ceiling".into());
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn disposable runner command: {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take((MAX_DRY_RUN_CHECK_OUTPUT_BYTES * 2) as u64).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take((MAX_DRY_RUN_CHECK_OUTPUT_BYTES * 2) as u64).read_to_end(&mut buf);
        }
        buf
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Ok((
                        124,
                        "disposable runner step timed out before completing".to_string(),
                        started.elapsed().as_millis() as u64,
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on disposable runner process: {err}"));
            }
        }
    };

    let mut combined = String::new();
    if let Ok(out) = stdout_thread.join()
        && !out.is_empty()
    {
        combined.push_str(&String::from_utf8_lossy(&out));
    }
    if let Ok(err) = stderr_thread.join()
        && !err.is_empty()
    {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&err));
    }
    let exit_code = status.code().unwrap_or(-1);
    let duration_ms = started.elapsed().as_millis() as u64;
    Ok((
        exit_code,
        truncate_and_scrub(&combined, MAX_DRY_RUN_CHECK_OUTPUT_BYTES),
        duration_ms,
    ))
}

fn prepare_pinned_scratch_checkout(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    tsf_toml: &str,
    gh_bin: Option<&Path>,
) -> Result<(ScratchTempDir, PathBuf), String> {
    let scratch = ScratchTempDir::new("onboard-dry-run")?;
    let workspace = scratch.path().join("workspace");
    fs::create_dir_all(&workspace)
        .map_err(|e| format!("failed to create dry-run scratch workspace: {e}"))?;

    let remote_url = format!("https://github.com/{owner}/{repo}.git");
    let auth = resolve_onboard_git_auth(state_dir, &remote_url, owner, repo, gh_bin);

    let init_out = build_safe_git_command(&GitAuth::None)
        .arg("-C")
        .arg(&workspace)
        .arg("init")
        .output()
        .map_err(|e| format!("failed to spawn git init: {e}"))?;
    if !init_out.status.success() {
        return Err(format!(
            "git init failed: {}",
            truncate_and_scrub(&String::from_utf8_lossy(&init_out.stderr), 1024)
        ));
    }

    let remote_out = build_safe_git_command(&GitAuth::None)
        .arg("-C")
        .arg(&workspace)
        .args(["remote", "add", "origin", &remote_url])
        .output()
        .map_err(|e| format!("failed to configure origin remote: {e}"))?;
    if !remote_out.status.success() {
        return Err(format!(
            "git remote add failed: {}",
            truncate_and_scrub(&String::from_utf8_lossy(&remote_out.stderr), 1024)
        ));
    }

    let fetch_out = build_safe_git_command(&auth)
        .arg("-C")
        .arg(&workspace)
        .args(["fetch", "--depth", "1", "origin", base_sha])
        .output()
        .map_err(|e| format!("failed to fetch pinned base_sha '{base_sha}': {e}"))?;
    if !fetch_out.status.success() {
        return Err(format!(
            "git fetch pinned base_sha '{base_sha}' failed: {}",
            truncate_and_scrub(&String::from_utf8_lossy(&fetch_out.stderr), 2048)
        ));
    }

    let checkout_out = build_safe_git_command(&GitAuth::None)
        .arg("-C")
        .arg(&workspace)
        .args(["checkout", "--detach", "FETCH_HEAD"])
        .output()
        .map_err(|e| format!("failed to checkout FETCH_HEAD: {e}"))?;
    if !checkout_out.status.success() {
        return Err(format!(
            "git checkout FETCH_HEAD failed: {}",
            truncate_and_scrub(&String::from_utf8_lossy(&checkout_out.stderr), 1024)
        ));
    }

    let head_out = build_safe_git_command(&GitAuth::None)
        .arg("-C")
        .arg(&workspace)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("failed to verify checkout HEAD: {e}"))?;
    let actual_sha = String::from_utf8_lossy(&head_out.stdout)
        .trim()
        .to_ascii_lowercase();
    if !actual_sha.eq_ignore_ascii_case(base_sha) {
        return Err(format!(
            "scratch checkout HEAD '{actual_sha}' does not match pinned base_sha '{base_sha}'"
        ));
    }

    // Overlay the candidate `.tsf.toml` into the isolated scratch checkout.
    fs::write(workspace.join(".tsf.toml"), tsf_toml)
        .map_err(|e| format!("failed to overlay candidate .tsf.toml: {e}"))?;
    Ok((scratch, workspace))
}

fn build_preflight_script(cfg: &RepoConfig) -> Option<String> {
    let preflight = cfg.preflight.as_ref()?;
    let mut lines = Vec::new();
    for bin in &preflight.require_bins {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            // Quote safely using single quotes.
            let escaped = trimmed.replace('\'', "'\\''");
            lines.push(format!("command -v '{escaped}' >/dev/null 2>&1"));
        }
    }
    for cmd in &preflight.commands {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_string());
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

impl LiveDisposableOnboardingDryRunExecutor {
    fn execute_linux_docker(
        &self,
        workspace: &Path,
        input: &OnboardingDryRunExecutionInput,
        deadline: Instant,
    ) -> Result<OnboardingDryRunExecutionOutput, String> {
        let mut results = Vec::new();
        let mut preflight_passed = true;

        if let Some(preflight_script) = build_preflight_script(&input.repo_cfg) {
            let args = build_disposable_docker_dry_run_args(
                workspace,
                &self.linux_image,
                input.pool,
                &preflight_script,
            )?;
            let mut cmd = Command::new(&self.docker_bin);
            cmd.args(&args);
            let (code, output, duration_ms) = run_command_bounded(&mut cmd, deadline)?;
            let passed = code == 0;
            preflight_passed = passed;
            results.push(OnboardingDryRunCheckResult {
                name: "preflight".to_string(),
                kind: "preflight".to_string(),
                passed,
                exit_code: code,
                duration_ms,
                output,
            });
            if !passed {
                return Ok(OnboardingDryRunExecutionOutput {
                    runner_isolation: "disposable_runner".to_string(),
                    preflight_passed: false,
                    checks_passed: false,
                    check_results: results,
                });
            }
        }

        let mut checks_passed = true;
        for check in &input.repo_cfg.checks {
            let args = build_disposable_docker_dry_run_args(
                workspace,
                &self.linux_image,
                input.pool,
                &check.cmd,
            )?;
            let mut cmd = Command::new(&self.docker_bin);
            cmd.args(&args);
            let (code, output, duration_ms) = run_command_bounded(&mut cmd, deadline)?;
            let passed = code == 0;
            if !passed {
                checks_passed = false;
            }
            results.push(OnboardingDryRunCheckResult {
                name: check.name.clone(),
                kind: "check".to_string(),
                passed,
                exit_code: code,
                duration_ms,
                output,
            });
        }

        Ok(OnboardingDryRunExecutionOutput {
            runner_isolation: "disposable_runner".to_string(),
            preflight_passed,
            checks_passed,
            check_results: results,
        })
    }

    fn execute_macos_tart(
        &self,
        workspace: &Path,
        input: &OnboardingDryRunExecutionInput,
        deadline: Instant,
    ) -> Result<OnboardingDryRunExecutionOutput, String> {
        let softnet_check = check_softnet_suid(&self.softnet_bin);
        if softnet_check.status != CheckStatus::Pass {
            return Err(format!(
                "refusing macos-xcode dry-run: softnet Gate-0 check failed ({})",
                softnet_check.detail
            ));
        }

        let suffix = random_hex(8)
            .map_err(|e| format!("failed to mint disposable Tart VM identifier: {e}"))?;
        let vm_name = format!("tsf-onboard-{}", suffix.as_str());
        let clone_out = Command::new(&self.tart_bin)
            .args(["clone", &self.tart_base_image, &vm_name])
            .output()
            .map_err(|e| format!("failed to clone disposable Tart VM: {e}"))?;
        if !clone_out.status.success() {
            return Err(format!(
                "tart clone failed: {}",
                truncate_and_scrub(&String::from_utf8_lossy(&clone_out.stderr), 1024)
            ));
        }
        let _cleanup_guard = TartVmCleanupGuard {
            tart_bin: self.tart_bin.clone(),
            vm_name: vm_name.clone(),
        };

        let ws_str = workspace
            .to_str()
            .ok_or_else(|| "non-UTF-8 workspace path for Tart mount".to_string())?;
        let mut vm_proc = Command::new(&self.tart_bin)
            .args([
                "run",
                "--no-graphics",
                "--net-softnet",
                "--root-disk-opts=caching=cached,sync=none",
                &format!("--dir=workspace:{ws_str}"),
                &vm_name,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to start disposable Tart VM over softnet: {e}"))?;

        let run_in_vm = |script: &str| -> Result<(i32, String, u64), String> {
            let mut cmd = Command::new(&self.tart_bin);
            cmd.args([
                "exec",
                &vm_name,
                "sh",
                "-eu",
                "-c",
                &format!("cd '/Volumes/My Shared Files/workspace' && {script}"),
            ]);
            run_command_bounded(&mut cmd, deadline)
        };

        // Wait briefly for Tart guest agent readiness.
        let ready_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if Instant::now() >= deadline || Instant::now() >= ready_deadline {
                let _ = vm_proc.kill();
                let _ = vm_proc.wait();
                return Err(format!(
                    "disposable Tart VM '{vm_name}' did not become exec-ready within 30s"
                ));
            }
            if let Ok((0, _, _)) = run_in_vm("true") {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }

        let mut results = Vec::new();
        let mut preflight_passed = true;
        if let Some(preflight_script) = build_preflight_script(&input.repo_cfg) {
            let (code, output, duration_ms) = run_in_vm(&preflight_script)?;
            let passed = code == 0;
            preflight_passed = passed;
            results.push(OnboardingDryRunCheckResult {
                name: "preflight".to_string(),
                kind: "preflight".to_string(),
                passed,
                exit_code: code,
                duration_ms,
                output,
            });
            if !passed {
                let _ = vm_proc.kill();
                let _ = vm_proc.wait();
                return Ok(OnboardingDryRunExecutionOutput {
                    runner_isolation: "disposable_runner".to_string(),
                    preflight_passed: false,
                    checks_passed: false,
                    check_results: results,
                });
            }
        }

        let mut checks_passed = true;
        for check in &input.repo_cfg.checks {
            let (code, output, duration_ms) = run_in_vm(&check.cmd)?;
            let passed = code == 0;
            if !passed {
                checks_passed = false;
            }
            results.push(OnboardingDryRunCheckResult {
                name: check.name.clone(),
                kind: "check".to_string(),
                passed,
                exit_code: code,
                duration_ms,
                output,
            });
        }

        let _ = vm_proc.kill();
        let _ = vm_proc.wait();
        Ok(OnboardingDryRunExecutionOutput {
            runner_isolation: "disposable_runner".to_string(),
            preflight_passed,
            checks_passed,
            check_results: results,
        })
    }
}

impl OnboardingDryRunExecutor for LiveDisposableOnboardingDryRunExecutor {
    fn execute_dry_run<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<OnboardingDryRunExecutionOutput, String> {
                let (_scratch, workspace) = prepare_pinned_scratch_checkout(
                    &input.state_dir,
                    &input.owner,
                    &input.repo,
                    &input.base_sha,
                    &input.tsf_toml,
                    executor.gh_bin.as_deref(),
                )?;
                let timeout_mins = input.timeout_minutes.clamp(1, MAX_DRY_RUN_TIMEOUT_MINUTES);
                let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_mins) * 60);
                match input.pool {
                    RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy => {
                        executor.execute_linux_docker(&workspace, &input, deadline)
                    }
                    RunnerPool::MacosXcode => {
                        executor.execute_macos_tart(&workspace, &input, deadline)
                    }
                }
            })
            .await
            .map_err(|e| format!("disposable dry-run task join failed: {e}"))?
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OnboardingDryRunRequest {
    pub repo: String,
    pub base_sha: String,
    pub tsf_toml: String,
    #[serde(default)]
    pub pool: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// `POST /local/v1/onboarding/dry-run` — Step 3 (Local Mac UDS only, Spec §6.2).
/// Executes drafted `[preflight]` and `[[checks]]` strictly inside a disposable isolated Runner
/// and atomically writes the `0600` `OnboardingDryRunCheckReceipt` ONLY when all checks pass.
pub async fn handle_onboarding_dry_run(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingDryRunRequest>,
) -> Response {
    if let Err(resp) = require_local_onboarding_authority(&caller) {
        return resp;
    }

    let parsed_repo = match parse_strict_repo_slug(&req.repo) {
        Ok(r) => r,
        Err(msg) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": msg, "code": "invalid_repo_slug" }),
            );
        }
    };
    let base_sha = req.base_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&base_sha) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!("base_sha must be a strict 40-hex commit SHA (got '{}')", req.base_sha),
                "code": "invalid_base_sha",
            }),
        );
    }

    let repo_cfg = match RepoConfig::from_toml_str(&req.tsf_toml) {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!("invalid .tsf.toml: {err}"),
                    "code": "invalid_tsf_toml",
                }),
            );
        }
    };

    let effective_pool = match req.pool.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_pool) => match raw_pool.parse::<RunnerPool>() {
            Ok(pool) if pool == repo_cfg.runner.pool => pool,
            Ok(pool) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": format!(
                            "requested pool '{}' does not match .tsf.toml runner.pool '{}'",
                            pool.as_str(),
                            repo_cfg.runner.pool.as_str()
                        ),
                        "code": "pool_mismatch",
                    }),
                );
            }
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": err, "code": "invalid_pool" }),
                );
            }
        },
        None => repo_cfg.runner.pool,
    };

    let Some(state_dir) = state.state_dir.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "host state_dir is not configured for onboarding dry-run receipts",
                "code": "state_dir_unavailable",
            }),
        );
    };

    let timeout_minutes = repo_cfg
        .runner
        .timeout_minutes
        .clamp(1, MAX_DRY_RUN_TIMEOUT_MINUTES);
    let tsf_toml_sha256 = sha256_hex(req.tsf_toml.as_bytes());
    let full_slug = parsed_repo.full_name();

    let exec_out = match state
        .onboarding_dry_run_executor
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: parsed_repo.owner.clone(),
            repo: parsed_repo.name.clone(),
            base_sha: base_sha.clone(),
            tsf_toml: req.tsf_toml.clone(),
            repo_cfg: repo_cfg.clone(),
            pool: effective_pool,
            timeout_minutes,
            state_dir: state_dir.clone(),
        })
        .await
    {
        Ok(out) => out,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": truncate_and_scrub(&err, 2048),
                    "code": "disposable_runner_failed",
                }),
            );
        }
    };

    // Defense-in-depth: scrub secrets & cap output size on every check result.
    let scrubbed_results: Vec<OnboardingDryRunCheckResult> = exec_out
        .check_results
        .into_iter()
        .map(|mut r| {
            r.output = truncate_and_scrub(&r.output, MAX_DRY_RUN_CHECK_OUTPUT_BYTES);
            r
        })
        .collect();

    let passed_check_names: Vec<String> = scrubbed_results
        .iter()
        .filter(|r| r.kind == "check" && r.passed)
        .map(|r| r.name.clone())
        .collect();
    let all_declared_checks_passed = repo_cfg
        .checks
        .iter()
        .all(|c| passed_check_names.iter().any(|n| n == &c.name));
    let isolated = exec_out.runner_isolation == "disposable_runner";
    let checks_passed = exec_out.checks_passed && all_declared_checks_passed;
    let passed = isolated && exec_out.preflight_passed && checks_passed;

    let (receipt_written, dry_run_checks_sha256) = if passed {
        let receipt = OnboardingDryRunCheckReceipt {
            repo: full_slug.clone(),
            base_sha: base_sha.clone(),
            repo_toml_sha256: tsf_toml_sha256.clone(),
            pool: effective_pool.as_str().to_string(),
            runner_isolation: "disposable_runner".to_string(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: passed_check_names,
            completed_at_ms: current_unix_ms(),
        };
        let state_dir_for_write = state_dir.clone();
        match tokio::task::spawn_blocking(move || {
            write_onboarding_dry_run_check_receipt(&state_dir_for_write, &receipt)
        })
        .await
        {
            Ok(Ok(digest)) => (true, Some(digest)),
            Ok(Err(err)) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("failed to persist disposable Runner dry-run receipt: {err}"),
                        "code": "receipt_write_failed",
                    }),
                );
            }
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("dry-run receipt write task failed: {err}"),
                        "code": "receipt_write_failed",
                    }),
                );
            }
        }
    } else {
        (false, None)
    };

    json_no_store(
        StatusCode::OK,
        &OnboardingDryRunResponse {
            passed,
            repo: full_slug,
            base_sha,
            pool: effective_pool.as_str().to_string(),
            tsf_toml_sha256,
            dry_run_checks_sha256,
            preflight_passed: exec_out.preflight_passed,
            checks_passed,
            check_results: scrubbed_results,
            receipt_written,
        },
    )
}

// ---------------------------------------------------------------------------
// Step 4 — Approval Card #1: Open `.tsf.toml` Config PR (`POST /local/v1/onboarding/open-config-pr`)
//          + Injectable `OnboardingPrOpener` for `onboarding.open_config_pr` / `config.open_pr`
// ---------------------------------------------------------------------------

/// Canonical JSON payload bound inside Approval Card #1 (`onboarding.open_config_pr`,
/// `config.open_pr`, `pipeline.open_pr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenConfigPrPayload {
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub branch_name: String,
    #[serde(default)]
    pub tsf_toml: Option<String>,
    #[serde(default)]
    pub tsf_toml_sha256: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub extra_files: BTreeMap<String, String>,
}

/// Execution request supplied to [`OnboardingPrOpener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenConfigPrExecutionRequest {
    pub operation_id: String,
    pub owner: String,
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub branch_name: String,
    pub tsf_toml: Option<String>,
    pub extra_files: BTreeMap<String, String>,
    pub title: String,
    pub body: String,
    pub state_dir: Option<PathBuf>,
}

/// Result returned by [`OnboardingPrOpener`] when the PR is created (or found idempotently).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedConfigPrResult {
    pub pr_number: u64,
    pub pr_url: String,
    pub branch_name: String,
    pub head_sha: String,
}

/// Injectable host-side PR opener for `onboarding.open_config_pr` / `config.open_pr` / `pipeline.open_pr`.
pub trait OnboardingPrOpener: Send + Sync {
    fn open_config_pr<'a>(
        &'a self,
        req: OpenConfigPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, String>> + Send + 'a>>;
}

/// Production [`OnboardingPrOpener`] creating branch `tsf/onboard-<short-sha>` off `base_sha`
/// inside an isolated `TempDir` checkout with `git -c core.hooksPath=/dev/null` (NEVER running any
/// repository hooks or scripts), pushing, and opening the PR via operator `gh`.
#[derive(Debug, Clone)]
pub struct LiveGhOnboardingPrOpener {
    gh_bin: PathBuf,
}

impl Default for LiveGhOnboardingPrOpener {
    fn default() -> Self {
        Self {
            gh_bin: default_gh_bin(),
        }
    }
}

impl LiveGhOnboardingPrOpener {
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
        }
    }
}

impl OnboardingPrOpener for LiveGhOnboardingPrOpener {
    fn open_config_pr<'a>(
        &'a self,
        req: OpenConfigPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, String>> + Send + 'a>> {
        let gh_bin = self.gh_bin.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<OpenedConfigPrResult, String> {
                if !is_valid_40_hex_sha(&req.base_sha) {
                    return Err(format!("invalid 40-hex base_sha '{}'", req.base_sha));
                }
                if !is_safe_git_branch_name(&req.default_branch)
                    || !is_safe_git_branch_name(&req.branch_name)
                {
                    return Err("unsafe git branch name in config PR request".into());
                }

                let scratch = ScratchTempDir::new("onboard-config-pr")?;
                let workdir = scratch.path().join("repo");
                fs::create_dir_all(&workdir)
                    .map_err(|e| format!("failed to create config PR workdir: {e}"))?;

                let remote_url = format!("https://github.com/{}/{}.git", req.owner, req.repo);
                let auth_dir = req.state_dir.as_deref().unwrap_or_else(|| scratch.path());
                let auth = resolve_onboard_git_auth(
                    auth_dir,
                    &remote_url,
                    &req.owner,
                    &req.repo,
                    Some(&gh_bin),
                );

                let run_git = |args: &[&str], with_auth: bool| -> Result<String, String> {
                    let mut cmd = build_safe_git_command(if with_auth {
                        &auth
                    } else {
                        &GitAuth::None
                    });
                    cmd.arg("-C").arg(&workdir).args(args);
                    let out = cmd
                        .output()
                        .map_err(|e| format!("failed to spawn git {args:?}: {e}"))?;
                    if !out.status.success() {
                        let stderr =
                            truncate_and_scrub(&String::from_utf8_lossy(&out.stderr), 2048);
                        return Err(format!("git {args:?} failed: {stderr}"));
                    }
                    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
                };

                run_git(&["init"], false)?;
                run_git(&["remote", "add", "origin", &remote_url], false)?;
                run_git(&["fetch", "--depth", "1", "origin", &req.base_sha], true)?;
                run_git(&["checkout", "-b", &req.branch_name, "FETCH_HEAD"], false)?;

                let mut files_to_stage = Vec::new();
                if let Some(ref tsf_toml) = req.tsf_toml {
                    fs::write(workdir.join(".tsf.toml"), tsf_toml)
                        .map_err(|e| format!("failed to write .tsf.toml: {e}"))?;
                    files_to_stage.push(".tsf.toml".to_string());
                }
                for (rel_path, content) in &req.extra_files {
                    let validated = validate_config_pr_rel_path(rel_path)?;
                    let dst = workdir.join(&validated);
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create parent dir for '{rel_path}': {e}"))?;
                    }
                    fs::write(&dst, content)
                        .map_err(|e| format!("failed to write '{rel_path}': {e}"))?;
                    files_to_stage.push(rel_path.clone());
                }
                if files_to_stage.is_empty() {
                    return Err("config PR request has no files to commit".into());
                }

                let mut add_args = vec!["add", "--"];
                for path in &files_to_stage {
                    add_args.push(path.as_str());
                }
                run_git(&add_args, false)?;

                let commit_msg = format!(
                    "{}\n\nOperation-Id: {}",
                    req.title.trim(),
                    req.operation_id
                );
                let commit_out = build_safe_git_command(&GitAuth::None)
                    .arg("-C")
                    .arg(&workdir)
                    .args([
                        "-c",
                        "user.name=TSF Operator",
                        "-c",
                        "user.email=tsf-operator@users.noreply.github.com",
                        "-c",
                        "commit.gpgsign=false",
                        "commit",
                        "-m",
                        &commit_msg,
                    ])
                    .output()
                    .map_err(|e| format!("failed to invoke git commit: {e}"))?;
                if !commit_out.status.success() {
                    let stderr =
                        truncate_and_scrub(&String::from_utf8_lossy(&commit_out.stderr), 2048);
                    return Err(format!("git commit failed: {stderr}"));
                }

                let head_sha = run_git(&["rev-parse", "HEAD"], false)?.to_ascii_lowercase();
                run_git(&["push", "-u", "origin", &req.branch_name], true)?;

                let full_repo = format!("{}/{}", req.owner, req.repo);
                let pr_create = Command::new(&gh_bin)
                    .args([
                        "pr",
                        "create",
                        "--repo",
                        &full_repo,
                        "--base",
                        &req.default_branch,
                        "--head",
                        &req.branch_name,
                        "--title",
                        &req.title,
                        "--body",
                        &req.body,
                    ])
                    .output()
                    .map_err(|e| format!("failed to invoke gh pr create: {e}"))?;

                let pr_url = if pr_create.status.success() {
                    String::from_utf8_lossy(&pr_create.stdout)
                        .lines()
                        .last()
                        .unwrap_or("")
                        .trim()
                        .to_string()
                } else {
                    // Idempotently check if an open PR already exists for this exact head branch.
                    let existing = Command::new(&gh_bin)
                        .args([
                            "pr",
                            "view",
                            &req.branch_name,
                            "--repo",
                            &full_repo,
                            "--json",
                            "number,url",
                        ])
                        .output()
                        .map_err(|e| format!("failed to invoke gh pr view: {e}"))?;
                    if !existing.status.success() {
                        let stderr = truncate_and_scrub(
                            &String::from_utf8_lossy(&pr_create.stderr),
                            2048,
                        );
                        return Err(format!("gh pr create failed: {stderr}"));
                    }
                    let parsed: serde_json::Value = serde_json::from_slice(&existing.stdout)
                        .map_err(|e| format!("invalid JSON from gh pr view: {e}"))?;
                    let pr_number = parsed
                        .get("number")
                        .and_then(serde_json::Value::as_u64)
                        .filter(|&n| n > 0)
                        .ok_or_else(|| "gh pr view missing positive PR number".to_string())?;
                    let pr_url = parsed
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    return Ok(OpenedConfigPrResult {
                        pr_number,
                        pr_url,
                        branch_name: req.branch_name,
                        head_sha,
                    });
                };

                let pr_number = pr_url
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("unable to parse PR number from gh output '{pr_url}'"))?;

                Ok(OpenedConfigPrResult {
                    pr_number,
                    pr_url,
                    branch_name: req.branch_name,
                    head_sha,
                })
            })
            .await
            .map_err(|e| format!("config PR opener task join failed: {e}"))?
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OnboardingOpenConfigPrRequest {
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub tsf_toml: String,
    pub project_entry: ProjectEntry,
    #[serde(default)]
    pub existing_tsf_toml: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingProposalResponse {
    pub session_id: String,
    pub proposal: SessionProposalDto,
    pub approval: ApprovalManifest,
    pub diff_sha256: String,
    pub validation_evidence_sha256: String,
    pub policy_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_revision: Option<String>,
}

/// `POST /local/v1/onboarding/open-config-pr` — Step 4 (Local Mac UDS only, Spec §6.2).
/// Verifies Step 2 config validation AND Step 3 disposable Runner dry-run receipt, then creates
/// an immutable 15-minute `ApprovalManifest` (`operation = "onboarding.open_config_pr"`) in `RunsLedger`.
pub async fn handle_onboarding_open_config_pr(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingOpenConfigPrRequest>,
) -> Response {
    if let Err(resp) = require_local_onboarding_authority(&caller) {
        return resp;
    }

    let parsed_repo = match parse_strict_repo_slug(&req.repo) {
        Ok(r) => r,
        Err(msg) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": msg, "code": "invalid_repo_slug" }),
            );
        }
    };
    if !is_safe_git_branch_name(&req.default_branch) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!("unsafe default_branch '{}'", req.default_branch),
                "code": "invalid_default_branch",
            }),
        );
    }
    let base_sha = req.base_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&base_sha) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!("base_sha must be a strict 40-hex commit SHA (got '{}')", req.base_sha),
                "code": "invalid_base_sha",
            }),
        );
    }
    if req.project_entry.autonomy_mode == AutonomyMode::AutonomousSquash {
        return forbidden_response(
            "graduation into autonomous_squash is strictly CLI-only (tsf ctl project set-autonomy)",
            ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
        );
    }
    let full_slug = parsed_repo.full_name();
    let Some(primary_repo) = req
        .project_entry
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
    else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "project_entry must include a primary repository" }),
        );
    };
    if !primary_repo.full_name().eq_ignore_ascii_case(&full_slug) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "project_entry primary repo '{}' does not match requested repo '{full_slug}'",
                    primary_repo.full_name()
                ),
            }),
        );
    }

    // Step 2 verification: `.tsf.toml` + `ProjectEntry` + cross-config validation.
    let repo_cfg = match RepoConfig::from_toml_str(&req.tsf_toml) {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!(".tsf.toml validation error: {err}") }),
            );
        }
    };
    let canonical_project_toml = match (ProjectsConfig {
        version: 1,
        projects: vec![req.project_entry.clone()],
    })
    .to_toml_string()
    {
        Ok(rendered) => rendered,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("project_entry validation error: {err}") }),
            );
        }
    };
    if let Err(err) = repo_cfg.validate_against_project(&req.project_entry) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("cross-config validation error: {err}") }),
        );
    }
    if let Err(errs) = validate_onboarding_configs(&req.tsf_toml, None, None, None) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": errs.join("; ") }),
        );
    }

    let Some(state_dir) = state.state_dir.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "host state_dir is not configured" }),
        );
    };

    // Step 3 verification: confirm passing disposable Runner dry-run receipt exists for
    // exact `(repo, base_sha, tsf_toml_sha256)`.
    let tsf_toml_sha256 = sha256_hex(req.tsf_toml.as_bytes());
    let dry_run_verifier = Arc::clone(&state.dry_run_check_verifier);
    let owner_cl = parsed_repo.owner.clone();
    let repo_cl = parsed_repo.name.clone();
    let base_sha_cl = base_sha.clone();
    let tsf_sha_cl = tsf_toml_sha256.clone();
    let state_dir_cl = state_dir.clone();
    let repo_cfg_cl = repo_cfg.clone();
    let dry_run_checks_sha256 = match tokio::task::spawn_blocking(move || {
        dry_run_verifier.verify_dry_run_checks(
            &state_dir_cl,
            &owner_cl,
            &repo_cl,
            &base_sha_cl,
            &tsf_sha_cl,
            &repo_cfg_cl,
        )
    })
    .await
    {
        Ok(Ok(digest)) => digest,
        Ok(Err(reason)) => {
            return conflict_response(reason, "dry_run_receipt_required");
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("dry-run verification task failed: {err}") }),
            );
        }
    };

    let app_ids = match resolve_live_app_ids_for_onboarding(&state) {
        Ok(ids) => ids,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err }),
            );
        }
    };
    let policy_revision = compute_enrollment_policy_revision(&req.project_entry, &app_ids);

    // If a live Rulesets reconciler is attached, also incorporate full `validate_onboarding_configs`
    // preview evidence; otherwise bind `.tsf.toml`, `ProjectEntry`, and disposable dry-run receipt.
    let validation_evidence_sha256 = if let Some(reconciler) = state.ruleset_reconciler.clone() {
        let entry_cl = req.project_entry.clone();
        let state_dir_ev = state_dir.clone();
        let tsf_raw = req.tsf_toml.clone();
        let checks_sha = dry_run_checks_sha256.clone();
        let app_ids_ev = app_ids.clone();
        match tokio::task::spawn_blocking(move || -> Result<String, String> {
            let previews =
                preview_onboarding_rulesets(&entry_cl, reconciler.as_ref(), &app_ids_ev)
                    .map_err(|e| e.join("; "))?;
            let reg_sha = dry_run_onboarding_registry_merge(&state_dir_ev, &entry_cl)
                .map_err(|e| e.join("; "))?;
            let base = validate_onboarding_configs(
                &tsf_raw,
                Some(&entry_cl),
                Some(&previews),
                Some(&reg_sha),
            )
            .map_err(|e| e.join("; "))?;
            let material = format!(
                "tsf-open-config-pr-evidence-v1\nbase_evidence={base}\ndry_run_checks_sha256={checks_sha}\n"
            );
            Ok(sha256_hex(material.as_bytes()))
        })
        .await
        {
            Ok(Ok(digest)) => digest,
            Ok(Err(err)) => return conflict_response(err, "onboarding_validation_failed"),
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("validation task failed: {err}") }),
                );
            }
        }
    } else {
        let material = format!(
            "tsf-open-config-pr-evidence-v1\nrepo_toml_sha256={tsf_toml_sha256}\nproject_entry_sha256={}\ndry_run_checks_sha256={dry_run_checks_sha256}\n",
            sha256_hex(canonical_project_toml.as_bytes()),
        );
        sha256_hex(material.as_bytes())
    };

    let canonical_diff = render_file_canonical_diff(
        ".tsf.toml",
        req.existing_tsf_toml.as_deref().unwrap_or(""),
        &req.tsf_toml,
    );
    if canonical_diff.is_empty() {
        return conflict_response(
            "candidate .tsf.toml matches existing .tsf.toml (empty diff)",
            "empty_config_diff",
        );
    }

    let now_ms = current_unix_ms();
    let session_id = match resolve_or_ensure_onboarding_session(
        &state,
        &caller,
        req.session_id.as_deref(),
        &full_slug,
        Some(&base_sha),
        now_ms,
    ) {
        Ok(sid) => sid,
        Err(resp) => return resp,
    };

    let turn_id = req
        .turn_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let origin = if turn_id.is_some() {
        ProposalOrigin::AgentTurn
    } else {
        ProposalOrigin::DeterministicWizard
    };

    let short_sha = &base_sha[..8];
    let branch_name = format!("tsf/onboard-{short_sha}");
    let payload = OpenConfigPrPayload {
        repo: full_slug.clone(),
        default_branch: req.default_branch.clone(),
        base_sha: base_sha.clone(),
        branch_name: branch_name.clone(),
        tsf_toml: Some(req.tsf_toml.clone()),
        tsf_toml_sha256: Some(tsf_toml_sha256),
        title: Some(format!("chore(tsf): add .tsf.toml for {full_slug}")),
        body: Some(format!(
            "Adds validated `.tsf.toml` v1 configuration verified via isolated disposable Runner dry-run at pinned commit `{base_sha}`.\n\nDry-run evidence digest: `{dry_run_checks_sha256}`"
        )),
        extra_files: BTreeMap::new(),
    };
    let canonical_payload = match serde_json::to_string(&payload) {
        Ok(s) => s,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed to serialize open-config-pr payload: {err}") }),
            );
        }
    };

    let target = format!("{full_slug}@{}", req.default_branch);
    let params = CreateProposalAndApprovalParams {
        session_id: session_id.clone(),
        turn_id,
        origin,
        proposal_kind: ProposalKind::ConfigChange,
        operation: "onboarding.open_config_pr".to_string(),
        target,
        base_sha: Some(base_sha.clone()),
        diff_text: Some(canonical_diff),
        canonical_payload,
        validation_evidence_sha256: Some(validation_evidence_sha256.clone()),
        registry_revision: None,
        policy_revision: Some(policy_revision.clone()),
        summary: format!(
            "Open .tsf.toml onboarding PR ({branch_name}) for '{full_slug}' off {base_sha}"
        ),
        authorized_principal: caller.principal(),
        required_authority: RequiredAuthority::LocalUds,
        now_ms,
    };

    let created = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_proposal_with_approval(&params)
    };
    match created {
        Ok((proposal, approval)) => {
            let diff_sha256 = approval.diff_sha256.clone();
            json_no_store(
                StatusCode::OK,
                &OnboardingProposalResponse {
                    session_id,
                    proposal,
                    approval,
                    diff_sha256,
                    validation_evidence_sha256,
                    policy_revision,
                    registry_revision: None,
                },
            )
        }
        Err(SessionLedgerError::LocalUdsRequired) => forbidden_response(
            "operation requires Local Mac UDS authority",
            ERROR_CODE_LOCAL_UDS_REQUIRED,
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to create onboarding.open_config_pr approval: {err}") }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Step 5 — Track PR Merge & Capture Post-Merge HEAD (`POST /local/v1/onboarding/pr-status`)
// ---------------------------------------------------------------------------

/// Live PR merge status and post-merge default-branch `HEAD` SHA returned by [`OnboardingPrStatusChecker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingPrStatusResult {
    pub repo: String,
    pub pr_number: u64,
    pub pr_url: String,
    pub state: String,
    pub merged: bool,
    pub default_branch: String,
    pub merge_commit_sha: Option<String>,
    /// Exact post-merge default-branch `HEAD` SHA (strict 40-hex) when `merged == true`.
    pub enrolled_base_sha: Option<String>,
}

/// Injectable GitHub PR merge-state & post-merge `HEAD` checker for Step 5.
pub trait OnboardingPrStatusChecker: Send + Sync {
    fn check_pr_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        default_branch: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingPrStatusResult, String>> + Send + 'a>>;
}

/// Production [`OnboardingPrStatusChecker`] querying GitHub via operator `gh api`.
#[derive(Debug, Clone)]
pub struct LiveGhOnboardingPrStatusChecker {
    gh_bin: PathBuf,
}

impl Default for LiveGhOnboardingPrStatusChecker {
    fn default() -> Self {
        Self {
            gh_bin: default_gh_bin(),
        }
    }
}

impl LiveGhOnboardingPrStatusChecker {
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
        }
    }

    fn run_gh_json(&self, endpoint: &str) -> Result<serde_json::Value, String> {
        let out = Command::new(&self.gh_bin)
            .args(["api", endpoint])
            .output()
            .map_err(|e| format!("failed to invoke '{}' api {endpoint}: {e}", self.gh_bin.display()))?;
        if !out.status.success() {
            let stderr = truncate_and_scrub(&String::from_utf8_lossy(&out.stderr), 1024);
            return Err(format!("gh api {endpoint} failed: {stderr}"));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("invalid JSON from gh api {endpoint}: {e}"))
    }
}

impl OnboardingPrStatusChecker for LiveGhOnboardingPrStatusChecker {
    fn check_pr_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        default_branch: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingPrStatusResult, String>> + Send + 'a>> {
        let checker = self.clone();
        let owner_cl = owner.to_string();
        let repo_cl = repo.to_string();
        let branch_override = default_branch.map(str::to_string);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<OnboardingPrStatusResult, String> {
                let pr_json = checker
                    .run_gh_json(&format!("repos/{owner_cl}/{repo_cl}/pulls/{pr_number}"))?;
                let pr_url = pr_json
                    .get("html_url")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let state = pr_json
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .trim()
                    .to_string();
                let merged = pr_json
                    .get("merged")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let merge_commit_sha = pr_json
                    .get("merge_commit_sha")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase);
                let base_ref = pr_json
                    .get("base")
                    .and_then(|b| b.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| is_safe_git_branch_name(s))
                    .map(str::to_string);
                let resolved_branch = branch_override
                    .or(base_ref)
                    .unwrap_or_else(|| "main".to_string());

                let enrolled_base_sha = if merged {
                    let head_json = checker.run_gh_json(&format!(
                        "repos/{owner_cl}/{repo_cl}/commits/{resolved_branch}"
                    ))?;
                    let sha = head_json
                        .get("sha")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .map(str::to_ascii_lowercase)
                        .filter(|s| is_valid_40_hex_sha(s))
                        .ok_or_else(|| {
                            format!(
                                "post-merge default branch '{resolved_branch}' HEAD missing valid 40-hex sha"
                            )
                        })?;
                    Some(sha)
                } else {
                    None
                };

                Ok(OnboardingPrStatusResult {
                    repo: format!("{owner_cl}/{repo_cl}"),
                    pr_number,
                    pr_url,
                    state,
                    merged,
                    default_branch: resolved_branch,
                    merge_commit_sha,
                    enrolled_base_sha,
                })
            })
            .await
            .map_err(|e| format!("pr-status task join failed: {e}"))?
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OnboardingPrStatusRequest {
    pub repo: String,
    pub pr_number: u64,
    #[serde(default)]
    pub default_branch: Option<String>,
}

/// `POST /local/v1/onboarding/pr-status` — Step 5 (Local Mac UDS only, Spec §6.2).
/// Checks PR merge state and captures exact post-merge default-branch `HEAD` SHA (`enrolled_base_sha`).
pub async fn handle_onboarding_pr_status(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingPrStatusRequest>,
) -> Response {
    if let Err(resp) = require_local_onboarding_authority(&caller) {
        return resp;
    }

    let parsed_repo = match parse_strict_repo_slug(&req.repo) {
        Ok(r) => r,
        Err(msg) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": msg, "code": "invalid_repo_slug" }),
            );
        }
    };
    if req.pr_number == 0 {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "pr_number must be > 0", "code": "invalid_pr_number" }),
        );
    }
    let default_branch = match req
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b) if is_safe_git_branch_name(b) => Some(b),
        Some(b) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("unsafe default_branch '{b}'"), "code": "invalid_default_branch" }),
            );
        }
        None => None,
    };

    let status = match state
        .onboarding_pr_status_checker
        .check_pr_status(
            &parsed_repo.owner,
            &parsed_repo.name,
            req.pr_number,
            default_branch,
        )
        .await
    {
        Ok(st) => st,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": truncate_and_scrub(&err, 2048),
                    "code": "pr_status_check_failed",
                }),
            );
        }
    };

    if status.merged {
        let valid_sha = status
            .enrolled_base_sha
            .as_deref()
            .is_some_and(is_valid_40_hex_sha);
        if !valid_sha {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": "merged PR status response did not return a valid 40-hex enrolled_base_sha",
                    "code": "invalid_enrolled_base_sha",
                }),
            );
        }
    }

    json_no_store(StatusCode::OK, &status)
}

// ---------------------------------------------------------------------------
// Step 6 — Approval Card #2: Pinned-HEAD + flock CAS Enrollment (`POST /local/v1/onboarding/enroll`)
//          + Deterministic Onboarding Approval Resolution (`POST /local/v1/onboarding/approvals/{id}`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct OnboardingEnrollRequest {
    pub repo: String,
    pub enrolled_base_sha: String,
    pub project_entry: ProjectEntry,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
}

/// `POST /local/v1/onboarding/enroll` — Step 6 (Local Mac UDS only, Spec §6.2).
/// Enforces `autonomy_mode == human_merge`, verifies live `HEAD == enrolled_base_sha`, pinned
/// `.tsf.toml`, disposable Runner dry-run receipt at `enrolled_base_sha`, live `dry_run: true`
/// GitHub Rulesets preview, and live `projects.toml` `registry_revision`, then creates Approval
/// Card #2 (`operation = "onboarding.enroll"`, 15m TTL, Local UDS) in `RunsLedger`.
pub async fn handle_onboarding_enroll(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingEnrollRequest>,
) -> Response {
    if let Err(resp) = require_local_onboarding_authority(&caller) {
        return resp;
    }

    let parsed_repo = match parse_strict_repo_slug(&req.repo) {
        Ok(r) => r,
        Err(msg) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": msg, "code": "invalid_repo_slug" }),
            );
        }
    };
    let enrolled_base_sha = req.enrolled_base_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&enrolled_base_sha) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "enrolled_base_sha must be a strict 40-hex commit SHA (got '{}')",
                    req.enrolled_base_sha
                ),
                "code": "invalid_enrolled_base_sha",
            }),
        );
    }

    // Spec §6.2 & §3.1: Direct enrollment into `autonomous_squash` is strictly forbidden.
    if req.project_entry.autonomy_mode != AutonomyMode::HumanMerge {
        return forbidden_response(
            "graduation into autonomous_squash is strictly CLI-only (tsf ctl project set-autonomy); onboarding must enroll in human_merge",
            ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
        );
    }

    let full_slug = parsed_repo.full_name();
    let Some(primary_repo) = req
        .project_entry
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
    else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "project_entry must include a primary repository" }),
        );
    };
    if !primary_repo.full_name().eq_ignore_ascii_case(&full_slug) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "project_entry primary repo '{}' does not match requested repo '{full_slug}'",
                    primary_repo.full_name()
                ),
            }),
        );
    }

    let now_ms = current_unix_ms();
    let session_id = match resolve_or_ensure_onboarding_session(
        &state,
        &caller,
        req.session_id.as_deref(),
        &full_slug,
        Some(&enrolled_base_sha),
        now_ms,
    ) {
        Ok(sid) => sid,
        Err(resp) => return resp,
    };

    let turn_id = req
        .turn_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let origin = if turn_id.is_some() {
        ProposalOrigin::AgentTurn
    } else {
        ProposalOrigin::DeterministicWizard
    };

    let params = match build_onboarding_enroll_approval_params(
        &state,
        OnboardingEnrollProposalRequest {
            session_id: &session_id,
            turn_id,
            origin,
            entry: &req.project_entry,
            expected_base_sha: &enrolled_base_sha,
            authorized_principal: &caller.principal(),
            now_ms,
        },
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            if err.contains("not configured") {
                return json_no_store(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({ "error": err, "code": "onboarding_prerequisite_unconfigured" }),
                );
            }
            if err.contains("autonomous_squash") {
                return forbidden_response(err, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY);
            }
            if err.contains("valid 40-hex") || err.contains("parse/validation failed") || err.contains("cross-config") {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": err, "code": "onboarding_validation_failed" }),
                );
            }
            return conflict_response(err, "onboarding_enroll_precondition_failed");
        }
    };

    let validation_evidence_sha256 = params
        .validation_evidence_sha256
        .clone()
        .unwrap_or_default();
    let policy_revision = params.policy_revision.clone().unwrap_or_default();
    let registry_revision = params.registry_revision.clone();

    let created = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_proposal_with_approval(&params)
    };
    match created {
        Ok((proposal, approval)) => {
            let diff_sha256 = approval.diff_sha256.clone();
            json_no_store(
                StatusCode::OK,
                &OnboardingProposalResponse {
                    session_id,
                    proposal,
                    approval,
                    diff_sha256,
                    validation_evidence_sha256,
                    policy_revision,
                    registry_revision,
                },
            )
        }
        Err(SessionLedgerError::LocalUdsRequired) => forbidden_response(
            "operation requires Local Mac UDS authority",
            ERROR_CODE_LOCAL_UDS_REQUIRED,
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to create onboarding.enroll approval: {err}") }),
        ),
    }
}

/// `POST /local/v1/onboarding/approvals/{approval_id}` — Local Mac UDS only (Spec §6.2).
/// Resolves Approval Card #1 (`onboarding.open_config_pr` / `config.open_pr` / `pipeline.open_pr`)
/// or Approval Card #2 (`onboarding.enroll` / `projects.enroll`) using the exact same two-phase
/// crash-safe approval consumption (`ApprovalExecutionFlockGuard` + detached execution + SQLite
/// Phase-1/2/3 ledger transitions) as `POST /local/v1/sessions/{sid}/approvals/{aid}`, allowing
/// deterministic onboarding to work identically with or without an active agent session.
pub async fn handle_resolve_onboarding_approval(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<String>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Response {
    if let Err(resp) = require_local_onboarding_authority(&caller) {
        return resp;
    }

    let lookup = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_approval(&approval_id)
    };
    let record = match lookup {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("approval '{approval_id}' not found") }),
            );
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("ledger error: {err}") }),
            );
        }
    };

    if !matches!(
        record.manifest.operation.as_str(),
        "onboarding.open_config_pr"
            | "onboarding.enroll"
            | "projects.enroll"
            | "config.open_pr"
            | "pipeline.open_pr"
    ) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "approval '{}' is for operation '{}', which is not an onboarding approval",
                    approval_id, record.manifest.operation
                ),
                "code": "non_onboarding_approval",
            }),
        );
    }

    let session_id = record.manifest.session_id;
    handle_resolve_approval(
        State(state),
        Extension(caller),
        headers,
        AxumPath((session_id, approval_id)),
        Json(req),
    )
    .await
}

/// Returns `true` if `manifest_target` binds `<owner>/<repo>` (optionally `@<branch>` or `:.tsf.toml`).
pub(crate) fn manifest_target_matches_config_pr(
    manifest_target: &str,
    repo_slug: &str,
    default_branch: &str,
) -> bool {
    let t = manifest_target.trim();
    let slug = repo_slug.trim();
    let branch = default_branch.trim();
    if t.is_empty() || slug.is_empty() {
        return false;
    }
    t.eq_ignore_ascii_case(slug)
        || t.eq_ignore_ascii_case(&format!("{slug}@{branch}"))
        || t.eq_ignore_ascii_case(&format!("{slug}:.tsf.toml"))
        || t.eq_ignore_ascii_case(&format!("repo:{slug}@{branch}"))
}
