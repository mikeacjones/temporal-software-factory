//! Safe 6-Step Repository Onboarding & Disposable Runner Dry-Run Receipt Producer
//! (`POST /local/v1/onboarding/{inspect,validate,dry-run,open-config-pr,pr-status,enroll,approvals/{id}}`,
//! Spec §6.1–§6.3, Phase 3 / P3F `#124`).
//!
//! Security invariants:
//! - ALL `/local/v1/onboarding/*` endpoints strictly require `CallerAuthority::LocalMacUds`
//!   (`403 local_uds_required` on any remote caller).
//! - Untrusted repository scripts and hooks are NEVER executed on the host shell:
//!   - All host `git` invocations pass `-c core.hooksPath=/dev/null` and `GIT_TERMINAL_PROMPT=0`.
//!   - Dry-run `[preflight]` + `[[checks]]` (v1) and `[[check_groups]]` + `prep_commands` (v2)
//!     execute strictly inside a disposable isolated Runner exclusively through
//!     `tsf_adapters::runner_backend::RunnerBackendRegistry` (`DockerRunnerBackend` /
//!     `TartMacosRunnerBackend`, ADR-0021).
//! - Passing dry-run receipts are written atomically (`0600`) via
//!   `write_onboarding_dry_run_check_receipt` for fail-closed verification by
//!   `HostOnboardingDryRunCheckVerifier` before Approval Card #1 and Approval Card #2.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use temporalio_client::{Client as TemporalClient, WorkflowQueryOptions, WorkflowSignalOptions};
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_adapters::ci_workflow_parser::{
    InspectedHostPlatformContext, MAX_CI_WORKFLOW_BYTES, MAX_ONBOARDING_CONFIG_FILE_BYTES,
    MAX_ONBOARDING_WORKFLOW_FILES, MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES,
    SharedOnboardingCiPlanOptions, dir_has_exact_case_entry,
    inspect_ci_workflows_from_dir_for_base_branch,
    inspect_ci_workflows_from_git_commit_for_base_branch, inspect_host_platforms_from_registry,
    lookup_registered_project_fail_closed,
    plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    read_committed_ci_workflow_blobs_from_git_bounded, read_committed_git_blob_bounded_at_commit,
    read_committed_git_text_bounded_at_commit, read_committed_git_tree_blobs_at_commit,
    resolve_effective_publish_base_checks,
    resolve_effective_publish_base_checks_with_registered, validate_live_pr_verification_target,
};
use tsf_adapters::onboarding_receipt::{
    compute_canonical_config_pr_validation_evidence, compute_onboarding_extra_files_sha256,
    validate_project_repos_github_only,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::gh_operator::{GhCliOperatorClient, GhOperatorError};
use tsf_adapters::git_mirror::GitAuth;
use tsf_adapters::github_inception::{
    ProjectsRegistryReadError, read_projects_registry_raw_and_revision,
};
use tsf_adapters::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use tsf_adapters::host_checks::{DEFAULT_SOFTNET_PATH, validate_project_entry_testflight};
use tsf_adapters::keychain::random_hex;
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, CreateProposalAndApprovalParams, CreateSessionParams, SessionLedgerError,
    scrub_secrets,
};
use tsf_adapters::mcp_session::{
    extract_exact_github_default_branch, github_git_ref_head_endpoint,
    parse_and_verify_github_git_ref_head,
};
use tsf_adapters::reaper::{
    ONBOARDING_WORKFLOW_ID_PREFIX, remove_onboarding_heartbeat, touch_onboarding_heartbeat,
};
use tsf_adapters::runner::{DEFAULT_LINUX_RUNNER_IMAGE, RunnerError};
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, CancellationToken, DEFAULT_MAX_ARTIFACT_BYTES, DockerRunnerBackend,
    ExecutionOutcome, OnboardingDryRunWorkload, ResourceOwnership, RunnerBackend,
    RunnerBackendRegistry, RunnerWorkload, TartLinuxRunnerBackend, TartMacosRunnerBackend,
};
use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CapacityGroupBudget, LeasePriority, LeaseRequest,
    pool_ram_gib,
};
use tsf_policy::ci_migration::{
    CiMigrationPlan, CiMigrationPlanInput, DryRunGroupExecutionEvidence,
    OnboardingDryRunCheckReceiptV2, ParsedCiWorkflow, plan_ci_migration,
};
use tsf_policy::identity::{GitHostId, RepositoryRef};
use tsf_policy::config::{
    AutonomyMode, CheckStepConfig, CheckTier, HostConfig, MAX_MACOS_SLOTS, ProjectEntry,
    ProjectRepoEntry, ProjectsConfig, RepoConfig, RepoRole, RunnerAdapterKind, RunnerArch,
    RunnerOs, RunnerPlatformConfig, RunnerPool, ScheduledTicketPolicy,
};
use tsf_policy::execution_plan::{
    PlatformId, RunnerIsolationProfile, portable_requirements_from_v1_pool,
};
use tsf_policy::id::RunId;
use tsf_policy::console_contracts::{
    ApprovalDecisionRequest, ApprovalStatus, AttachmentMode, ConflictErrorResponse,
    ConsoleOperation, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY, ERROR_CODE_LOCAL_UDS_REQUIRED,
    ForbiddenErrorResponse, ProposalKind, ProposalOrigin, RequiredAuthority,
    SessionExecutionMode, SessionProfile, SessionState, check_operation_authority,
};

use tsf_policy::macos::verify_zero_codesign_identities;
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;
use tsf_workflows::COORDINATOR_WORKFLOW_ID;
use tsf_workflows::coordinator::CapacityCoordinatorWorkflow;

use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::console_routes::{
    OnboardingDryRunCheckReceipt, OnboardingEnrollProposalRequest,
    begin_onboarding_dry_run_attempt, build_onboarding_enroll_approval_params,
    compute_enrollment_policy_revision, dry_run_onboarding_registry_merge,
    git_commit_exists_in_repo, handle_resolve_approval,
    invalidate_onboarding_dry_run_check_receipt_if_current, list_config_pr_evidences,
    onboarding_dry_run_workflows_dir, preview_onboarding_rulesets, read_config_pr_evidence,
    validate_onboarding_configs,
    verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms_and_workspace,
};

/// Maximum captured output retained per preflight/check step (16 KiB after secret scrubbing).
pub const MAX_DRY_RUN_CHECK_OUTPUT_BYTES: usize = 16 * 1024;
/// Maximum timeout allowed for onboarding dry-runs (hard host ceiling: 40 minutes).
pub const MAX_DRY_RUN_TIMEOUT_MINUTES: u32 = 40;
/// Default macOS Tart base image name used for disposable `macos-xcode` onboarding dry-runs.
pub const DEFAULT_ONBOARDING_TART_BASE_IMAGE: &str =
    tsf_adapters::tart_runner::DEFAULT_TART_BASE_IMAGE;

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
    tsf_adapters::mcp_session::is_safe_git_branch_name(branch)
}

/// Structured failure mode for fail-closed `<state_dir>/projects.toml` reads (P2 #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProjectsRegistryLoadError {
    /// `<state_dir>/projects.toml` is a symlink (valid or dangling); fail closed with `409 Conflict`
    /// (`code = "registry_conflict"`).
    SymlinkConflict(String),
    /// `<state_dir>/projects.toml` could not be stat'd, read, or parsed (`500` / unavailable).
    Unavailable(String),
}

impl ProjectsRegistryLoadError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::SymlinkConflict(msg) | Self::Unavailable(msg) => msg,
        }
    }
}

/// Structured failure mode for fail-closed repository-role verification before config PRs (P1 #3, P2 #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigPrRepoRoleError {
    /// Repository is registered with a non-`Primary` role (e.g. `public_release`, ADR-0011).
    NonPrimaryRepo(String),
    /// `<state_dir>/projects.toml` is a symlink (valid or dangling); fail closed with `registry_conflict`.
    RegistryConflict(String),
    /// `<state_dir>/projects.toml` could not be stat'd, read, or parsed (FAIL CLOSED!).
    RegistryUnavailable(String),
}

/// Fail-closed loader for `<state_dir>/projects.toml` (P1 #3, P2 #4):
/// - Routes through canonical [`read_projects_registry_raw_and_revision`] (`symlink_metadata` +
///   `O_NOFOLLOW`), failing closed with [`ProjectsRegistryLoadError::SymlinkConflict`] on ANY
///   symlink (valid or dangling).
/// - Returns `Ok(None)` ONLY when `projects.toml` truly does not exist (`ErrorKind::NotFound`).
/// - Fails closed on ANY other I/O error (`PermissionDenied`, directory instead of regular file)
///   or TOML parse error.
pub(crate) fn load_projects_toml_from_state_dir_fail_closed(
    state_dir: &Path,
) -> Result<Option<ProjectsConfig>, ProjectsRegistryLoadError> {
    let projects_path = state_dir.join("projects.toml");
    let snap = read_projects_registry_raw_and_revision(state_dir).map_err(|err| match err {
        ProjectsRegistryReadError::Symlink { path } => ProjectsRegistryLoadError::SymlinkConflict(
            format!(
                "projects.toml registry_conflict: refusing to follow or overwrite symlink at '{}'",
                path.display()
            ),
        ),
        ProjectsRegistryReadError::Io { path, source } => ProjectsRegistryLoadError::Unavailable(
            format!(
                "failed to read '{}' to verify repo role before config PR: {source}",
                path.display()
            ),
        ),
    })?;
    let Some(bytes) = snap.bytes else {
        return Ok(None);
    };
    let raw = String::from_utf8(bytes).map_err(|e| {
        ProjectsRegistryLoadError::Unavailable(format!(
            "invalid UTF-8 in '{}' to verify repo role before config PR: {e}",
            projects_path.display()
        ))
    })?;
    let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
        ProjectsRegistryLoadError::Unavailable(format!(
            "failed to parse '{}' to verify repo role before config PR: {e}",
            projects_path.display()
        ))
    })?;
    Ok(Some(cfg))
}

/// Look up the registered `ProjectEntry` for an already-enrolled `Primary` repository, failing
/// closed on any `<state_dir>/projects.toml` read/parse/access error (P1 #3, P2 #4, P2 #5).
pub(crate) fn find_registered_primary_project_fail_closed(
    state_dir: Option<&Path>,
    fallback_projects: Option<&ProjectsConfig>,
    full_slug: &str,
) -> Result<Option<ProjectEntry>, ProjectsRegistryLoadError> {
    let find_in = |cfg: &ProjectsConfig| -> Option<ProjectEntry> {
        cfg.projects
            .iter()
            .find(|p| {
                p.repos.iter().any(|r| {
                    r.effective_git_host_id() == tsf_policy::identity::GitHostId::github()
                        && r.full_name().eq_ignore_ascii_case(full_slug)
                        && r.role == RepoRole::Primary
                })
            })
            .cloned()
    };
    if let Some(sd) = state_dir
        && let Some(cfg) = load_projects_toml_from_state_dir_fail_closed(sd)?
        && let Some(found) = find_in(&cfg)
    {
        return Ok(Some(found));
    }
    if let Some(cfg) = fallback_projects
        && let Some(found) = find_in(cfg)
    {
        return Ok(Some(found));
    }
    Ok(None)
}

/// Look up the registered `ProjectEntry` for ANY enrolled working repository (`RepoRole::Primary`
/// OR `RepoRole::CompanionWorking`, i.e. any non-`PublicRelease` repo in `projects.toml`), failing
/// closed on any `<state_dir>/projects.toml` read/parse/access error (Round-7 P2 #9, P2 #4).
///
/// Used by disposable dry-runs so enrolled companion repos enforce the exact same host-owned
/// project ceilings (`max_timeout_minutes`, runner pool/caches, etc.) as primary repos.
pub(crate) fn find_registered_runnable_project_fail_closed(
    state_dir: Option<&Path>,
    fallback_projects: Option<&ProjectsConfig>,
    full_slug: &str,
) -> Result<Option<ProjectEntry>, ProjectsRegistryLoadError> {
    let find_in = |cfg: &ProjectsConfig| -> Option<ProjectEntry> {
        cfg.projects
            .iter()
            .find(|p| {
                p.repos.iter().any(|r| {
                    r.effective_git_host_id() == tsf_policy::identity::GitHostId::github()
                        && r.full_name().eq_ignore_ascii_case(full_slug)
                        && r.role != RepoRole::PublicRelease
                })
            })
            .cloned()
    };
    if let Some(sd) = state_dir
        && let Some(cfg) = load_projects_toml_from_state_dir_fail_closed(sd)?
        && let Some(found) = find_in(&cfg)
    {
        return Ok(Some(found));
    }
    if let Some(cfg) = fallback_projects
        && let Some(found) = find_in(cfg)
    {
        return Ok(Some(found));
    }
    Ok(None)
}

/// Fail-closed ADR-0011 guard: configuration PRs (`.tsf.toml`, `.tsf/watches/*`, `AGENTS.md`) MUST NEVER
/// target any repository registered in `<state_dir>/projects.toml` (or the live registry) with a
/// non-`Primary` role (especially `RepoRole::PublicRelease`), even if `project_entry` is omitted.
/// Fails closed on ANY registry read/parse/access error (P1 #3, P2 #4).
pub(crate) fn ensure_config_pr_repo_not_non_primary(
    state_dir: Option<&Path>,
    fallback_projects: Option<&ProjectsConfig>,
    full_slug: &str,
) -> Result<(), ConfigPrRepoRoleError> {
    let check_cfg = |cfg: &ProjectsConfig| -> Result<(), ConfigPrRepoRoleError> {
        for project in &cfg.projects {
            for repo in &project.repos {
                if repo.full_name().eq_ignore_ascii_case(full_slug)
                    && repo.role != RepoRole::Primary
                {
                    return Err(ConfigPrRepoRoleError::NonPrimaryRepo(format!(
                        "repository '{full_slug}' is registered with role '{:?}' in project '{}'; ADR-0011 forbids .tsf.toml / configuration PRs in non-primary or public_release repositories",
                        repo.role, project.project_id
                    )));
                }
            }
        }
        Ok(())
    };

    if let Some(sd) = state_dir
        && let Some(cfg) = load_projects_toml_from_state_dir_fail_closed(sd).map_err(|err| {
            match err {
                ProjectsRegistryLoadError::SymlinkConflict(msg) => {
                    ConfigPrRepoRoleError::RegistryConflict(msg)
                }
                ProjectsRegistryLoadError::Unavailable(msg) => {
                    ConfigPrRepoRoleError::RegistryUnavailable(msg)
                }
            }
        })?
    {
        check_cfg(&cfg)?;
    }
    if let Some(cfg) = fallback_projects {
        check_cfg(cfg)?;
    }
    Ok(())
}

/// Validate a relative `extra_files` path permitted in `onboarding.open_config_pr` /
/// `config.open_pr` / `pipeline.open_pr`.
///
/// Security invariants (P1 #1, P1 #3):
/// - Rejects ANY raw `/`-separated path segment equal to `""`, `"."`, `".."`, or `.git` (preventing
///   normalization collisions such as `.tsf/watches/a` vs `.tsf/watches/./a` or `.tsf//watches/a`
///   that `Path::components()` would otherwise silently fold away).
/// - `.tsf.toml` (including any case-insensitive variant on macOS APFS) is strictly RESERVED for the
///   validated `tsf_toml` field and is ALWAYS rejected inside `extra_files`.
/// - Only `AGENTS.md` or files strictly under `.tsf/watches/` with canonical normalized relative
///   components are permitted (Spec §6.1 / §6.3).
pub(crate) fn validate_config_pr_rel_path(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed != path || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(format!("unsafe config PR file path '{path}'"));
    }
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

/// Validate every key and payload size in `extra_files`, rejecting unsafe/non-normalized paths,
/// duplicate or case-insensitive colliding paths (macOS/APFS protection, P1 #1), AND payloads
/// exceeding [`MAX_ONBOARDING_CONFIG_FILE_BYTES`] (1 MiB, Round-16 Standards P2-2).
pub(crate) fn validate_config_pr_extra_files(
    extra_files: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut seen_folded = BTreeSet::new();
    for (rel_path, content) in extra_files {
        validate_config_pr_rel_path(rel_path)?;
        if (content.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
            return Err(format!(
                "proposed config PR extra file '{rel_path}' ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
                content.len()
            ));
        }
        let folded = rel_path.to_lowercase();
        if !seen_folded.insert(folded) {
            return Err(format!(
                "duplicate or case-colliding config PR extra_files path '{rel_path}'"
            ));
        }
    }
    Ok(())
}

/// Extract validated normal path segments for confined scratch I/O (rejecting absolute paths,
/// `.`, `..`, `.git`, `\0`, `\\`, and empty paths).
fn validate_confined_rel_segments(rel_path: &Path) -> Result<Vec<String>, String> {
    let raw = rel_path
        .to_str()
        .ok_or_else(|| "non-UTF-8 relative path for confined scratch I/O".to_string())?;
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(format!("unsafe confined path '{raw}'"));
    }
    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path component in '{raw}'"))?;
                if s.is_empty() || s == "." || s == ".." || s.eq_ignore_ascii_case(".git") {
                    return Err(format!("forbidden path component '{s}' in '{raw}'"));
                }
                segments.push(s.to_string());
            }
            _ => {
                return Err(format!(
                    "confined path '{raw}' must be relative without '..' or root components"
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err("empty confined relative path".into());
    }
    Ok(segments)
}

/// Strictly confined, symlink-rejecting file write inside `scratch_root` (P1 #1).
///
/// Security invariants:
/// - Rejects absolute paths, `..`, `.`, `.git`, `\0`, and `\\`.
/// - Walks every ancestor component inside `scratch_root` via `symlink_metadata`, refusing to
///   traverse any symlink (or non-directory) and creating missing directories one segment at a
///   time while verifying `canonicalize` stays strictly within canonicalized `scratch_root`.
/// - Rejects any symlink at the target file path via both `symlink_metadata` and kernel
///   `O_NOFOLLOW` on `open(2)`.
pub fn write_confined_file(
    scratch_root: &Path,
    rel_path: &Path,
    contents: &[u8],
) -> Result<PathBuf, String> {
    let canonical_root = fs::canonicalize(scratch_root).map_err(|e| {
        format!(
            "failed to canonicalize scratch root '{}': {e}",
            scratch_root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(format!(
            "scratch root '{}' is not a directory",
            canonical_root.display()
        ));
    }

    let segments = validate_confined_rel_segments(rel_path)?;
    let (parents, file_name) = segments.split_at(segments.len() - 1);
    let file_name = &file_name[0];

    let mut cur = canonical_root.clone();
    for dir_seg in parents {
        let parent_dir = cur.clone();
        cur.push(dir_seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|err| {
                    format!(
                        "failed to create confined directory '{}': {err}",
                        cur.display()
                    )
                })?;
            }
            Err(e) => {
                return Err(format!(
                    "failed to stat confined ancestor '{}': {e}",
                    cur.display()
                ));
            }
            Ok(meta) => {
                // Round-15 Standards P2-1: Enforce exact component casing on case-insensitive
                // APFS so writing `.tsf/foo` NEVER writes through an existing `.TSF` directory!
                if !dir_has_exact_case_entry(&parent_dir, dir_seg)? {
                    return Err(format!(
                        "refusing to write through case-mismatched directory ancestor '{dir_seg}' for '{}'",
                        rel_path.display()
                    ));
                }
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to write through repository symlink ancestor '{}'",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "confined ancestor '{}' is not a directory",
                        cur.display()
                    ));
                }
            }
        }
        let canon_dir = fs::canonicalize(&cur).map_err(|e| {
            format!(
                "failed to canonicalize confined directory '{}': {e}",
                cur.display()
            )
        })?;
        if !canon_dir.starts_with(&canonical_root) {
            return Err(format!(
                "confined directory '{}' escaped scratch root '{}'",
                canon_dir.display(),
                canonical_root.display()
            ));
        }
    }

    let target = cur.join(file_name);
    match fs::symlink_metadata(&target) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to stat confined target '{}': {e}",
                target.display()
            ));
        }
        Ok(meta) => {
            // Round-15 Standards P2-1: Enforce exact destination filename casing on
            // case-insensitive APFS so overlaying `AGENTS.md` onto a checkout containing
            // lowercase `agents.md` FAILS CLOSED instead of silently modifying `agents.md`!
            if !dir_has_exact_case_entry(&cur, file_name)? {
                return Err(format!(
                    "refusing to overwrite case-mismatched file '{}' on case-insensitive filesystem",
                    rel_path.display()
                ));
            }
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite repository symlink at '{}'",
                    rel_path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to overwrite non-regular file at '{}'",
                    rel_path.display()
                ));
            }
        }
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target)
        .map_err(|e| {
            format!(
                "confined O_NOFOLLOW open failed for '{}': {e}",
                rel_path.display()
            )
        })?;
    file.write_all(contents)
        .and_then(|()| file.flush())
        .map_err(|e| format!("failed to write confined file '{}': {e}", rel_path.display()))?;
    drop(file);

    let canon_target = fs::canonicalize(&target).map_err(|e| {
        format!(
            "failed to canonicalize confined target '{}': {e}",
            target.display()
        )
    })?;
    if !canon_target.starts_with(&canonical_root) {
        return Err(format!(
            "confined target '{}' escaped scratch root '{}'",
            canon_target.display(),
            canonical_root.display()
        ));
    }
    Ok(canon_target)
}

/// Strictly confined, symlink-rejecting UTF-8 file read inside `scratch_root` (P1 #1 / #5).
/// Returns `Ok(None)` when the target file (or an ancestor directory) does not exist, and
/// returns `Err(...)` whenever any ancestor or the target itself is a symlink or escapes root.
pub fn read_confined_file(scratch_root: &Path, rel_path: &Path) -> Result<Option<String>, String> {
    let canonical_root = fs::canonicalize(scratch_root).map_err(|e| {
        format!(
            "failed to canonicalize scratch root '{}': {e}",
            scratch_root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(format!(
            "scratch root '{}' is not a directory",
            canonical_root.display()
        ));
    }

    let segments = validate_confined_rel_segments(rel_path)?;
    let (parents, file_name) = segments.split_at(segments.len() - 1);
    let file_name = &file_name[0];

    let mut cur = canonical_root.clone();
    for dir_seg in parents {
        // Round-14 Standards P2-1: Enforce exact component casing on case-insensitive APFS so
        // e.g. `.GitHub` or `.TSF` NEVER masquerades as `.github` or `.tsf`.
        if !dir_has_exact_case_entry(&cur, dir_seg)? {
            return Ok(None);
        }
        cur.push(dir_seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "failed to stat confined ancestor '{}': {e}",
                    cur.display()
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to read through repository symlink ancestor '{}'",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "confined ancestor '{}' is not a directory",
                        cur.display()
                    ));
                }
            }
        }
        let canon_dir = fs::canonicalize(&cur).map_err(|e| {
            format!(
                "failed to canonicalize confined directory '{}': {e}",
                cur.display()
            )
        })?;
        if !canon_dir.starts_with(&canonical_root) {
            return Err(format!(
                "confined directory '{}' escaped scratch root '{}'",
                canon_dir.display(),
                canonical_root.display()
            ));
        }
    }

    if !dir_has_exact_case_entry(&cur, file_name)? {
        return Ok(None);
    }
    let target = cur.join(file_name);
    match fs::symlink_metadata(&target) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed to stat confined target '{}': {e}",
                target.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to read repository symlink at '{}'",
                    rel_path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to read non-regular file at '{}'",
                    rel_path.display()
                ));
            }
        }
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target)
        .map_err(|e| {
            format!(
                "confined O_NOFOLLOW read open failed for '{}': {e}",
                rel_path.display()
            )
        })?;
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("failed to read confined file '{}': {e}", rel_path.display()))?;
    let canon_target = fs::canonicalize(&target).map_err(|e| {
        format!(
            "failed to canonicalize confined target '{}': {e}",
            target.display()
        )
    })?;
    if !canon_target.starts_with(&canonical_root) {
        return Err(format!(
            "confined target '{}' escaped scratch root '{}'",
            canon_target.display(),
            canonical_root.display()
        ));
    }
    Ok(Some(content))
}

/// Deterministic, server-generated config PR branch name derived strictly from `(operation, operation_id)`
/// so caller-supplied arbitrary branch names (including default branch names like `main`) can NEVER
/// be pushed directly (P1 #2) and interrupted runs can be conclusively probed during startup
/// reconciliation (P1 #12).
pub fn generate_config_pr_branch_name(operation: &str, operation_id: &str) -> String {
    let prefix = if operation == "onboarding.open_config_pr" {
        "tsf/onboard-"
    } else {
        "tsf/config-"
    };
    let trimmed = operation_id.trim();
    let stripped = trimmed.strip_prefix("op_").unwrap_or(trimmed);
    let cleaned: String = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(12)
        .collect();
    let suffix = if cleaned.len() >= 8 {
        cleaned
    } else {
        sha256_hex(trimmed.as_bytes())[..12].to_string()
    };
    format!("{prefix}{suffix}")
}

/// Returns `true` iff `branch` is a valid server-generated TSF config PR branch (`tsf/onboard-*` or `tsf/config-*`).
pub(crate) fn is_server_generated_config_pr_branch(branch: &str) -> bool {
    is_safe_git_branch_name(branch)
        && (branch.starts_with("tsf/onboard-") || branch.starts_with("tsf/config-"))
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
    GhCliOperatorClient::resolve_default().gh_bin().to_path_buf()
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

fn git_http_origin_prefix(remote_url: &str) -> String {
    let trimmed = remote_url.trim();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            let host = rest.split('/').next().unwrap_or("");
            if !host.is_empty() {
                return format!("{scheme}{host}/");
            }
        }
    }
    format!("{DEFAULT_GITHUB_WEB_BASE_URL}/")
}

/// Build a safe host `git` command that NEVER runs repository hooks and injects HTTPS bearer auth
/// strictly via `GIT_CONFIG_*` environment variables (never argv or `.git/config`).
fn build_safe_git_command(auth: &GitAuth) -> Command {
    build_safe_git_command_with_bin(Path::new("git"), auth, None)
}

fn build_safe_git_command_with_bin(
    git_bin: &Path,
    auth: &GitAuth,
    remote_url: Option<&str>,
) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.args(["-c", "core.hooksPath=/dev/null"]);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let GitAuth::HttpsBearerToken(token) = auth {
        let encoded = encode_base64_standard(format!("x-access-token:{}", token.as_str()).as_bytes());
        let origin = remote_url
            .map(git_http_origin_prefix)
            .unwrap_or_else(|| format!("{DEFAULT_GITHUB_WEB_BASE_URL}/"));
        cmd.env("GIT_CONFIG_COUNT", "1");
        cmd.env("GIT_CONFIG_KEY_0", format!("http.{origin}.extraHeader"));
        cmd.env(
            "GIT_CONFIG_VALUE_0",
            format!("AUTHORIZATION: basic {encoded}"),
        );
    }
    cmd
}

/// Scrub any bearer token (raw or base64-encoded `x-access-token:<tok>`) in addition to generic
/// secret patterns before surfacing git stderr.
fn scrub_git_output_with_auth(raw: &str, auth: &GitAuth, max_bytes: usize) -> String {
    let mut cleaned = raw.to_string();
    if let GitAuth::HttpsBearerToken(token) = auth {
        let raw_tok = token.as_str();
        if !raw_tok.is_empty() {
            cleaned = cleaned.replace(raw_tok, "[REDACTED]");
            let encoded = encode_base64_standard(format!("x-access-token:{raw_tok}").as_bytes());
            cleaned = cleaned.replace(&encoded, "[REDACTED]");
        }
    }
    truncate_and_scrub(&cleaned, max_bytes)
}

/// Resolve operator git push credentials for opening configuration PRs (P1 #4).
///
/// Security invariant:
/// - NEVER uses a `contents: read` GitHub App installation token (which fails on push).
/// - For local filesystem / `file://` URLs (tests / local overrides), returns `GitAuth::None`.
/// - For HTTPS URLs, strictly obtains the operator's authenticated token via `gh auth token`
///   (`GH_PROMPT_DISABLED=1`) and fails closed if operator credentials are unavailable.
pub fn resolve_operator_push_git_auth(
    remote_url: &str,
    gh_bin: Option<&Path>,
) -> Result<GitAuth, String> {
    resolve_operator_push_git_auth_for_host(remote_url, gh_bin, None)
}

pub(crate) fn resolve_operator_push_git_auth_for_host(
    remote_url: &str,
    gh_bin: Option<&Path>,
    hostname: Option<&str>,
) -> Result<GitAuth, String> {
    let trimmed = remote_url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Ok(GitAuth::None);
    }

    let pin = |client: GhCliOperatorClient| -> GhCliOperatorClient {
        match hostname {
            Some(host) => client.with_hostname(host),
            None => client,
        }
    };

    let query_client = |client: GhCliOperatorClient| -> Result<GitAuth, (bool, String)> {
        let client = pin(client);
        let bin_display = client.gh_bin().display().to_string();
        match client.operator_auth_token() {
            Ok(Some(token)) => Ok(GitAuth::https_bearer_token(token)),
            Ok(None) => Err((
                false,
                format!("'{bin_display} auth token' returned an empty operator token"),
            )),
            Err(GhOperatorError::Spawn { source, .. }) => Err((
                true,
                format!("failed to invoke '{bin_display}': {source}"),
            )),
            Err(GhOperatorError::CommandFailed { stderr, .. }) => Err((
                false,
                format!(
                    "'{bin_display} auth token' failed: {}",
                    truncate_and_scrub(&stderr, 512)
                ),
            )),
            Err(other) => Err((
                false,
                format!("'{bin_display} auth token' failed: {other}"),
            )),
        }
    };

    let err_msg = if let Some(p) = gh_bin {
        match query_client(GhCliOperatorClient::new(p, DEFAULT_OPERATOR_LOGIN)) {
            Ok(auth) => return Ok(auth),
            Err((_, msg)) => msg,
        }
    } else {
        match query_client(GhCliOperatorClient::resolve_default()) {
            Ok(auth) => return Ok(auth),
            Err((true, _)) => {
                match query_client(GhCliOperatorClient::new(
                    "/usr/local/bin/gh",
                    DEFAULT_OPERATOR_LOGIN,
                )) {
                    Ok(auth) => return Ok(auth),
                    Err((_, msg)) => msg,
                }
            }
            Err((false, msg)) => msg,
        }
    };

    Err(format!(
        "operator git push credentials unavailable (run 'gh auth login'; refusing to push with read-only GitHub App token): {err_msg}"
    ))
}

/// Parse both `ref: refs/heads/<branch>\tHEAD` and `<40-hex>\tHEAD` from
/// `git ls-remote --symref origin HEAD` stdout using literal `\t` field splitting (NEVER
/// `split_whitespace()`, which would silently truncate branch names containing non-ASCII
/// whitespace like `main\u{00a0}other` to `main`, P2 #9).
fn parse_ls_remote_default_branch_and_head(stdout: &str) -> (Option<String>, Option<String>) {
    let mut branch: Option<String> = None;
    let mut head_sha: Option<String> = None;
    for raw_line in stdout.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some((lhs, rhs)) = line.split_once('\t') else {
            continue;
        };
        if rhs != "HEAD" {
            continue;
        }
        if let Some(b) = lhs.strip_prefix("ref: refs/heads/") {
            if is_safe_git_branch_name(b) {
                branch = Some(b.to_string());
            } else {
                branch = None;
            }
            continue;
        }
        if is_valid_40_hex_sha(lhs) {
            head_sha = Some(lhs.to_ascii_lowercase());
        }
    }
    (branch, head_sha)
}

/// Parse `<40-hex>\t<expected_ref>` from `git ls-remote origin <expected_ref>` stdout using
/// literal `\t` field splitting (P2 #9).
fn parse_ls_remote_ref_sha(stdout: &str, expected_ref: &str) -> Option<String> {
    for raw_line in stdout.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some((sha, ref_name)) = line.split_once('\t')
            && ref_name == expected_ref
            && is_valid_40_hex_sha(sha)
        {
            return Some(sha.to_ascii_lowercase());
        }
    }
    None
}

/// Resolve BOTH the live remote default branch name AND its exact current `HEAD` commit SHA
/// (P1 #1) so callers can NEVER supply a side-branch commit SHA whose PR would smuggle unrelated
/// commits absent from the approved config diff.
fn resolve_remote_default_branch_and_head<F>(
    owner: &str,
    repo: &str,
    mut run_git: F,
) -> Result<(String, String), String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    let symref_out = run_git(&["ls-remote", "--symref", "origin", "HEAD"])?;
    let (branch_opt, head_sha_opt) = parse_ls_remote_default_branch_and_head(&symref_out);
    let default_branch = branch_opt.ok_or_else(|| {
        format!("unable to verify remote default branch for '{owner}/{repo}'")
    })?;
    let default_head_sha = match head_sha_opt {
        Some(sha) => sha,
        None => {
            let full_ref = format!("refs/heads/{default_branch}");
            let ref_out = run_git(&["ls-remote", "origin", &full_ref])?;
            parse_ls_remote_ref_sha(&ref_out, &full_ref).ok_or_else(|| {
                format!(
                    "unable to verify remote default branch '{default_branch}' HEAD SHA for '{owner}/{repo}'"
                )
            })?
        }
    };
    Ok((default_branch, default_head_sha))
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

/// Render a deterministic unified diff between `before` (`None` = file did not exist at
/// `base_sha`, `Some("")` = existed as empty file) and `after` for a single file path.
pub fn render_file_canonical_diff(rel_path: &str, before: Option<&str>, after: &str) -> String {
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

/// Render a deterministic multi-file unified diff across `.tsf.toml` and `extra_files` in sorted
/// path order against actual pinned checkout contents (`existing_files`).
pub fn render_config_pr_canonical_diff(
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
        let part = render_file_canonical_diff(rel_path, before, after);
        if !part.is_empty() {
            out.push_str(&part);
        }
    }
    out
}

/// Deterministic SHA-256 commitment over sorted `extra_files` contents.
pub fn compute_extra_files_sha256(extra_files: &BTreeMap<String, String>) -> String {
    compute_onboarding_extra_files_sha256(extra_files)
}

/// Compute canonical `policy_revision` for `onboarding.open_config_pr`, `config.open_pr`, and
/// `pipeline.open_pr` bound to live host `app_ids` and (when present) `project_entry`.
pub fn compute_config_pr_policy_revision(
    repo_slug: &str,
    default_branch: &str,
    project_entry: Option<&ProjectEntry>,
    app_ids: &BTreeMap<String, u64>,
) -> String {
    if let Some(entry) = project_entry {
        compute_enrollment_policy_revision(entry, app_ids)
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
        format!("sha256:{}", sha256_hex(material.as_bytes()))
    }
}

/// Compute canonical `validation_evidence_sha256` for `onboarding.open_config_pr`,
/// `config.open_pr`, and `pipeline.open_pr` at BOTH proposal creation time and execution time
/// (P1 #5).
#[allow(clippy::too_many_arguments)]
pub fn compute_config_pr_validation_evidence(
    state_dir: &Path,
    ruleset_reconciler: Option<&dyn RulesetProtectionReconciler>,
    app_ids: &BTreeMap<String, u64>,
    repo_slug: &str,
    base_sha: &str,
    tsf_toml: Option<&str>,
    project_entry: Option<&ProjectEntry>,
    extra_files: &BTreeMap<String, String>,
    dry_run_checks_sha256: Option<&str>,
) -> Result<String, String> {
    if let Some(tsf_raw) = tsf_toml {
        let checks_sha = dry_run_checks_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "disposable Runner dry-run receipt digest is required when modifying .tsf.toml"
                    .to_string()
            })?;
        let repo_cfg = RepoConfig::from_toml_str(tsf_raw)
            .map_err(|e| format!(".tsf.toml validation error: {e}"))?;
        // Round-5 P1 #1: Whenever `<owner>/<repo>` is registered in `<state_dir>/projects.toml`,
        // ALWAYS validate `.tsf.toml` against the registered host `ProjectEntry` ceilings
        // regardless of whether a dry-run receipt exists or whether `project_entry` was supplied!
        if !repo_slug.trim().is_empty()
            && let Some(registered_entry) =
                find_registered_primary_project_fail_closed(Some(state_dir), None, repo_slug)
                    .map_err(ProjectsRegistryLoadError::into_message)?
        {
            repo_cfg
                .validate_against_project(&registered_entry)
                .map_err(|e| {
                    format!(
                        "cross-config validation against registered project '{}' failed: {e}",
                        registered_entry.project_id
                    )
                })?;
        }
        let mut rulesets_and_registry_evidence: Option<String> = None;
        if let Some(entry) = project_entry {
            repo_cfg
                .validate_against_project(entry)
                .map_err(|e| format!("cross-config validation error: {e}"))?;
            if let Some(reconciler) = ruleset_reconciler {
                let previews = preview_onboarding_rulesets(entry, reconciler, app_ids)
                    .map_err(|e| e.join("; "))?;
                let reg_sha = dry_run_onboarding_registry_merge(state_dir, entry)
                    .map_err(|e| e.join("; "))?;
                let base = validate_onboarding_configs(
                    tsf_raw,
                    Some(entry),
                    Some(&previews),
                    Some(&reg_sha),
                )
                .map_err(|e| e.join("; "))?;
                rulesets_and_registry_evidence = Some(base);
            }
        } else {
            validate_onboarding_configs(tsf_raw, None, None, None).map_err(|e| e.join("; "))?;
        }
        // P2-1 & Round-4 P2-4: Emit the EXACT SAME canonical Approval-card proposal-evidence
        // commitment (including rulesets preview + dry-run registry merge evidence when present)
        // as MCP agent turns (`mcp_session.rs`)!
        compute_canonical_config_pr_validation_evidence(
            base_sha,
            Some(tsf_raw),
            project_entry,
            extra_files,
            Some(checks_sha),
            rulesets_and_registry_evidence.as_deref(),
        )
    } else {
        compute_canonical_config_pr_validation_evidence(base_sha, None, None, extra_files, None, None)
    }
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
) -> Result<(String, i64), SessionLedgerError> {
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
    // P2 #15: Always acquire/renew the caller's writer lease on the deterministic wizard session
    // so a normal human PR review/merge delay (>60s) between Card #1 and Card #2 never leaves the
    // wizard holding an expired lease or stale `writer_revision`.
    let att = guard.attach_session(&AttachSessionParams {
        session_id: summary.session_id.clone(),
        device_id: caller.device_id.clone(),
        mode: AttachmentMode::Writer,
        takeover: true,
        expected_writer_revision: None,
        caller_authority: caller.authority,
        now_ms,
    })?;
    Ok((summary.session_id, att.writer_revision))
}

pub(crate) fn resolve_or_ensure_onboarding_session(
    state: &UiConsoleState,
    caller: &AuthenticatedCaller,
    requested_session_id: Option<&str>,
    repo_slug: &str,
    pinned_sha: Option<&str>,
    enforce_pinned_sha: bool,
    now_ms: i64,
) -> Result<(String, i64), Response> {
    if let Some(sid) = requested_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let existing = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.get_interactive_session(sid)
        };
        match existing {
            Ok(Some(sess)) => {
                // P2 #8: Onboarding proposals MUST NEVER enter closed, non-`repo_onboarding`, or
                // differently-scoped repository sessions!
                if sess.state == SessionState::Closed || sess.closed_at_ms.is_some() {
                    return Err(conflict_response(
                        format!("requested onboarding session '{sid}' is closed"),
                        "session_closed",
                    ));
                }
                if sess.profile != SessionProfile::RepoOnboarding {
                    return Err(forbidden_response(
                        format!(
                            "session '{sid}' has profile '{}' and cannot accept repo_onboarding proposals",
                            sess.profile.as_db_str()
                        ),
                        "session_profile_mismatch",
                    ));
                }
                match sess.repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(bound_repo) if bound_repo.eq_ignore_ascii_case(repo_slug.trim()) => {}
                    Some(bound_repo) => {
                        return Err(conflict_response(
                            format!(
                                "session '{sid}' is bound to repository '{bound_repo}', not '{repo_slug}'"
                            ),
                            "session_repo_mismatch",
                        ));
                    }
                    None => {
                        return Err(conflict_response(
                            format!(
                                "session '{sid}' is not bound to repository '{repo_slug}'"
                            ),
                            "session_repo_mismatch",
                        ));
                    }
                }
                // Round-6 P2 #1: Compare requested `base_sha` against the ledger session's
                // `pinned_sha` when present so config PR proposals cannot silently drift from
                // the session's pinned commit!
                if enforce_pinned_sha
                    && let Some(sess_pin) = sess
                        .pinned_sha
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    && let Some(req_pin) = pinned_sha.map(str::trim).filter(|s| !s.is_empty())
                    && !sess_pin.eq_ignore_ascii_case(req_pin)
                {
                    return Err(conflict_response(
                        format!(
                            "requested base_sha '{req_pin}' drifted from session '{sid}' pinned_sha '{sess_pin}'"
                        ),
                        "session_pinned_sha_mismatch",
                    ));
                }

                // Renew or acquire writer lease for the caller device when the session is a
                // deterministic wizard session, when the caller already holds the lease, or when
                // the previous lease expired (preserving fencing against another active writer).
                let takeover = sess.adapter_mode == "deterministic_wizard";
                let attached = {
                    let guard = state.ledger.lock().expect("runs-ledger mutex");
                    guard.attach_session(&AttachSessionParams {
                        session_id: sid.to_string(),
                        device_id: caller.device_id.clone(),
                        mode: AttachmentMode::Writer,
                        takeover,
                        expected_writer_revision: None,
                        caller_authority: caller.authority,
                        now_ms,
                    })
                };
                match attached {
                    Ok(att) => Ok((sid.to_string(), att.writer_revision)),
                    Err(SessionLedgerError::WriterConflict {
                        current_writer_device_id,
                        writer_revision,
                        lease_expires_at_ms,
                    }) => Err(json_no_store(
                        StatusCode::CONFLICT,
                        &ConflictErrorResponse {
                            error: "writer lease conflict on requested onboarding session"
                                .to_string(),
                            code: "writer_lease_conflict".to_string(),
                            current_writer_device_id,
                            current_writer_name: None,
                            writer_revision: Some(writer_revision),
                            lease_expires_at_ms,
                        },
                    )),
                    Err(SessionLedgerError::LocalUdsRequired) => Err(forbidden_response(
                        "operation requires Local Mac UDS authority",
                        ERROR_CODE_LOCAL_UDS_REQUIRED,
                    )),
                    Err(err) => Err(json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({ "error": format!("failed to renew onboarding session writer lease: {err}") }),
                    )),
                }
            }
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

/// Read-only snapshot of actual repository files at a pinned commit `base_sha` and the live
/// remote default branch (P1 #5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedRepoFilesSnapshot {
    pub default_branch: String,
    pub base_sha: String,
    pub files: BTreeMap<String, Option<String>>,
}

/// Injectable read-only repository inspector for Step 1 (`POST /local/v1/onboarding/inspect`)
/// and pinned-commit file verification (P1 #5).
pub trait OnboardingInspector: Send + Sync {
    fn inspect_repo<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>>;

    /// Read actual existing repository files at exact commit `base_sha` (and verify the remote
    /// default branch) so Approval Card #1 preview & execution NEVER trust client-supplied
    /// `existing_tsf_toml`.
    fn read_pinned_files<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
        base_sha: &'a str,
        rel_paths: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<PinnedRepoFilesSnapshot, String>> + Send + 'a>> {
        let base_sha_owned = base_sha.trim().to_ascii_lowercase();
        let rel_paths_owned = rel_paths.to_vec();
        Box::pin(async move {
            let snap = self.inspect_repo(state_dir, owner, repo).await?;
            if !snap.pinned_sha.eq_ignore_ascii_case(&base_sha_owned) {
                return Err(format!(
                    "pinned base_sha '{base_sha_owned}' does not match inspected repository commit '{}'",
                    snap.pinned_sha
                ));
            }
            let mut files = BTreeMap::new();
            for rel in rel_paths_owned {
                if rel == ".tsf.toml" {
                    files.insert(rel, snap.existing_tsf_toml.clone());
                } else {
                    files.insert(rel, None);
                }
            }
            Ok(PinnedRepoFilesSnapshot {
                default_branch: snap.default_branch,
                base_sha: base_sha_owned,
                files,
            })
        })
    }

    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when supported
    /// by the underlying inspector so ambient `GH_HOST` cannot redirect HTTPS fetch auth.
    fn pinned_to_hostname(&self, _hostname: &str) -> Option<Arc<dyn OnboardingInspector>> {
        None
    }
}

/// Production [`OnboardingInspector`] performing a read-only `git clone --depth 1` into an
/// isolated `TempDir` scratch checkout (deleted on drop) with zero host registry/mirror mutations.
#[derive(Debug, Default, Clone)]
pub struct LiveOnboardingInspector {
    gh_bin: Option<PathBuf>,
    remote_url_override: Option<String>,
    hostname: Option<String>,
}

impl LiveOnboardingInspector {
    pub fn new(gh_bin: Option<PathBuf>) -> Self {
        Self {
            gh_bin,
            remote_url_override: None,
            hostname: None,
        }
    }

    pub fn with_remote_url_override(mut self, remote_url: impl Into<String>) -> Self {
        self.remote_url_override = Some(remote_url.into());
        self
    }

    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        let trimmed = host.trim();
        self.hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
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
         branch_prefix = \"\"\n\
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
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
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
        let remote_override = self.remote_url_override.clone();
        let hostname = self.hostname.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<InspectedRepoSnapshot, String> {
                let scratch = ScratchTempDir::new("onboard-inspect")?;
                let checkout_dir = scratch.path().join("repo");
                let remote_url = remote_override
                    .or_else(|| {
                        std::env::var("TSF_ONBOARD_GIT_REMOTE_OVERRIDE")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| {
                        crate::project::github_clone_url(&owner_owned, &repo_owned)
                    });
                let auth_state_dir = state_dir_owned
                    .as_deref()
                    .unwrap_or_else(|| scratch.path());
                let auth = crate::project::resolve_onboard_git_auth_for_host(
                    auth_state_dir,
                    &remote_url,
                    &owner_owned,
                    &repo_owned,
                    gh_bin.as_deref(),
                    hostname.as_deref(),
                );

                let clone_out = build_safe_git_command_with_bin(
                    Path::new("git"),
                    &auth,
                    Some(&remote_url),
                )
                .args(["clone", "--depth", "1", "--no-recurse-submodules", "--"])
                .arg(&remote_url)
                .arg(&checkout_dir)
                .output()
                .map_err(|e| format!("failed to spawn git clone for inspect: {e}"))?;
                if !clone_out.status.success() {
                    let stderr = scrub_git_output_with_auth(
                        &String::from_utf8_lossy(&clone_out.stderr),
                        &auth,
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
                    let raw = String::from_utf8_lossy(&branch_out.stdout);
                    let b = raw.trim_end_matches(['\r', '\n']);
                    if is_safe_git_branch_name(b) {
                        b.to_string()
                    } else {
                        return Err(format!(
                            "repository '{owner_owned}/{repo_owned}' default branch '{b}' is not a valid safe Git branch name"
                        ));
                    }
                } else {
                    return Err(format!(
                        "failed to resolve default branch HEAD for '{owner_owned}/{repo_owned}'"
                    ));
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

                // Round-12 P2-1 & Round-14 Standards P2-2: Read `.tsf.toml` from the exact
                // committed Git blob at `pinned_sha` with bounded size enforcement BEFORE
                // materializing bytes so `.gitattributes` filters and oversized blobs never
                // diverge or exhaust memory!
                let existing_tsf_toml = read_committed_git_text_bounded_at_commit(
                    &checkout_dir,
                    &pinned_sha,
                    ".tsf.toml",
                    Some(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES),
                )?;

                let detected_stacks = detect_repo_stacks(&checkout_dir);
                // P2 #4: Persist a bounded read-only pinned checkout snapshot (without `.git`)
                // under `<state_dir>/onboarding-workspaces/<repo_hash>/<pinned_sha>/` so
                // pre-enrollment `repo_onboarding` MCP sessions diff accurately against real
                // existing files at `pinned_sha` before `scratch` is deleted.
                if let Some(ref sd) = state_dir_owned {
                    persist_onboarding_pinned_workspace_from_checkout(
                        sd,
                        &owner_owned,
                        &repo_owned,
                        &pinned_sha,
                        &checkout_dir,
                    )?;
                }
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

    fn read_pinned_files<'a>(
        &'a self,
        state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
        base_sha: &'a str,
        rel_paths: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<PinnedRepoFilesSnapshot, String>> + Send + 'a>> {
        let state_dir_owned = state_dir.map(Path::to_path_buf);
        let owner_owned = owner.to_string();
        let repo_owned = repo.to_string();
        let base_sha_owned = base_sha.trim().to_ascii_lowercase();
        let rel_paths_owned = rel_paths.to_vec();
        let gh_bin = self.gh_bin.clone();
        let remote_override = self.remote_url_override.clone();
        let hostname = self.hostname.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<PinnedRepoFilesSnapshot, String> {
                if !is_valid_40_hex_sha(&base_sha_owned) {
                    return Err(format!(
                        "invalid 40-hex base_sha '{base_sha_owned}' for pinned file read"
                    ));
                }
                let scratch = ScratchTempDir::new("onboard-pinned-read")?;
                let checkout_dir = scratch.path().join("repo");
                fs::create_dir_all(&checkout_dir)
                    .map_err(|e| format!("failed to create pinned-read workdir: {e}"))?;

                let remote_url = remote_override
                    .or_else(|| {
                        std::env::var("TSF_ONBOARD_GIT_REMOTE_OVERRIDE")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| {
                        crate::project::github_clone_url(&owner_owned, &repo_owned)
                    });
                let auth_state_dir = state_dir_owned
                    .as_deref()
                    .unwrap_or_else(|| scratch.path());
                let auth = crate::project::resolve_onboard_git_auth_for_host(
                    auth_state_dir,
                    &remote_url,
                    &owner_owned,
                    &repo_owned,
                    gh_bin.as_deref(),
                    hostname.as_deref(),
                );

                let run_git = |args: &[&str], with_auth: bool| -> Result<String, String> {
                    let effective_auth = if with_auth { &auth } else { &GitAuth::None };
                    let out = build_safe_git_command_with_bin(
                        Path::new("git"),
                        effective_auth,
                        Some(&remote_url),
                    )
                    .arg("-C")
                    .arg(&checkout_dir)
                    .args(args)
                    .output()
                    .map_err(|e| format!("failed to spawn git {args:?}: {e}"))?;
                    if !out.status.success() {
                        let stderr = scrub_git_output_with_auth(
                            &String::from_utf8_lossy(&out.stderr),
                            effective_auth,
                            2048,
                        );
                        return Err(format!("git {args:?} failed: {stderr}"));
                    }
                    Ok(String::from_utf8_lossy(&out.stdout).to_string())
                };

                run_git(&["init"], false)?;
                run_git(&["remote", "add", "origin", &remote_url], false)?;
                let (default_branch, default_head_sha) =
                    resolve_remote_default_branch_and_head(&owner_owned, &repo_owned, |args| {
                        run_git(args, true)
                    })?;
                if !default_head_sha.eq_ignore_ascii_case(&base_sha_owned) {
                    return Err(format!(
                        "base_sha '{base_sha_owned}' does not match live remote default branch '{default_branch}' HEAD '{default_head_sha}'"
                    ));
                }

                run_git(&["fetch", "--depth", "1", "origin", &base_sha_owned], true)?;
                run_git(&["checkout", "--detach", "FETCH_HEAD"], false)?;
                let actual_sha = run_git(&["rev-parse", "HEAD"], false)?
                    .trim()
                    .to_ascii_lowercase();
                if !actual_sha.eq_ignore_ascii_case(&base_sha_owned) {
                    return Err(format!(
                        "pinned checkout HEAD '{actual_sha}' does not match expected '{base_sha_owned}'"
                    ));
                }

                let mut files = BTreeMap::new();
                for rel in rel_paths_owned {
                    // Round-12 P2-1 & Round-14 Standards P2-2: Read exact committed Git blobs at
                    // `base_sha_owned` with bounded size enforcement so `.gitattributes` EOL/smudge
                    // filters and oversized blobs cannot alter pinned digests or exhaust memory!
                    let content = read_committed_git_text_bounded_at_commit(
                        &checkout_dir,
                        &base_sha_owned,
                        &rel,
                        Some(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES),
                    )?;
                    files.insert(rel, content);
                }
                Ok(PinnedRepoFilesSnapshot {
                    default_branch,
                    base_sha: base_sha_owned,
                    files,
                })
            })
            .await
            .map_err(|e| format!("pinned file read task join failed: {e}"))?
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingInspector>> {
        Some(Arc::new(self.clone().with_hostname(hostname)))
    }
}

pub use tsf_policy::console_contracts_v2::{
    OnboardingDryRunCheckResult, OnboardingDryRunRequest, OnboardingDryRunResponse,
    OnboardingEnrollRequest, OnboardingInspectRequest, OnboardingInspectResponse,
    OnboardingOpenConfigPrRequest, OnboardingPrStatusRequest, OnboardingPrStatusResult,
    OnboardingProposalResponse,
};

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
    // P2 #4: Ensure a bounded read-only pinned workspace snapshot exists under
    // `<state_dir>/onboarding-workspaces/<repo_hash>/<pinned_sha>/` even when an injectable
    // `OnboardingInspector` (e.g., mock inspector) did not perform a live git checkout, while
    // NEVER deleting pinned snapshots referenced by active non-closed onboarding sessions!
    if let Some(ref sd) = state.state_dir
        && let Some(pinned_ws) = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
            sd,
            &parsed_repo.owner,
            &parsed_repo.name,
            &pinned_sha,
        )
    {
        if !pinned_ws.is_dir() {
            let active_shas = state
                .ledger
                .lock()
                .ok()
                .and_then(|guard| {
                    tsf_adapters::mcp_session::active_pinned_shas_for_repo(&guard, &full_slug).ok()
                })
                .unwrap_or_default();
            let _ = persist_onboarding_pinned_workspace_minimal_with_protected(
                sd,
                &parsed_repo.owner,
                &parsed_repo.name,
                &pinned_sha,
                snapshot.existing_tsf_toml.as_deref(),
                &active_shas,
            );
        } else {
            tsf_adapters::mcp_session::touch_onboarding_snapshot_access(&pinned_ws);
        }
        // Round-7 P2 #10: Persist verified `default_branch` metadata outside the checkout dir
        // so MCP `session_propose_action` can verify `default_branch` case-sensitively at
        // proposal creation time before minting an approval card.
        if let Some(meta_path) = tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path(
            sd,
            &parsed_repo.owner,
            &parsed_repo.name,
            &pinned_sha,
        ) {
            if let Some(parent) = meta_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(
                &meta_path,
                serde_json::to_vec(&json!({
                    "git_host": "github",
                    "repo": full_slug,
                    "default_branch": snapshot.default_branch,
                    "pinned_sha": pinned_sha,
                }))
                .unwrap_or_default(),
            );
        }
    }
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

/// Bounds for persisted pre-enrollment read-only onboarding checkout snapshots (P2 #4).
const ONBOARDING_SNAPSHOT_MAX_FILES: usize = 512;
const ONBOARDING_SNAPSHOT_MAX_GENERAL_FILE_BYTES: u64 = 256 * 1024;
const ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES: u64 = MAX_ONBOARDING_CONFIG_FILE_BYTES;
const ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES: u64 = MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES;
const ONBOARDING_SNAPSHOT_MAX_DEPTH: usize = 8;

fn is_skipped_snapshot_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".build"
            | "Pods"
            | "dist"
            | "build"
            | ".venv"
            | ".cargo"
            | "DerivedData"
    )
}

fn copy_priority_snapshot_files(
    checkout_dir: &Path,
    pinned_sha: &str,
    staging_dir: &Path,
    copied_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    // Round-12 P2-1 & Round-13 Standards P2-2: When `checkout_dir` is a Git repository, read
    // `.tsf.toml`, `AGENTS.md`, and `.tsf/*` strictly from exact committed Git blobs at
    // `pinned_sha` with size and aggregate budget enforcement DURING traversal — failing closed
    // instead of silently omitting oversized or budget-exceeding configuration files!
    if checkout_dir.join(".git").exists() {
        for rel_str in [".tsf.toml", "AGENTS.md"] {
            if let Some(bytes) = read_committed_git_blob_bounded_at_commit(
                checkout_dir,
                pinned_sha,
                rel_str,
                Some(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES),
            )? {
                let len = bytes.len() as u64;
                if *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
                    || total_bytes.saturating_add(len) > ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
                {
                    return Err(format!(
                        "onboarding snapshot budget exceeded before copying '{rel_str}'; refusing incomplete snapshot"
                    ));
                }
                let rel = Path::new(rel_str);
                write_confined_file(staging_dir, rel, &bytes)?;
                let dst = staging_dir.join(rel);
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o444));
                *copied_files += 1;
                *total_bytes = total_bytes.saturating_add(len);
            }
        }
        let remaining_files = ONBOARDING_SNAPSHOT_MAX_FILES.saturating_sub(*copied_files);
        let remaining_bytes = ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES.saturating_sub(*total_bytes);
        let tsf_blobs = read_committed_git_tree_blobs_at_commit(
            checkout_dir,
            pinned_sha,
            ".tsf",
            ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES,
            remaining_files,
            remaining_bytes,
        )?;
        for (rel_path_str, bytes) in tsf_blobs {
            let len = bytes.len() as u64;
            if *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
                || total_bytes.saturating_add(len) > ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
            {
                return Err(format!(
                    "onboarding snapshot budget exceeded before copying '{rel_path_str}'; refusing incomplete snapshot"
                ));
            }
            let child_rel = Path::new(&rel_path_str);
            write_confined_file(staging_dir, child_rel, &bytes)?;
            let dst = staging_dir.join(child_rel);
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o444));
            *copied_files += 1;
            *total_bytes = total_bytes.saturating_add(len);
        }
    } else {
        for rel in [Path::new(".tsf.toml"), Path::new("AGENTS.md")] {
            if let Some(content) = read_confined_file(checkout_dir, rel)? {
                let bytes = content.as_bytes();
                let len = bytes.len() as u64;
                if len > ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES {
                    return Err(format!(
                        "configuration file '{}' ({len} bytes) exceeds maximum allowed size ({ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES} bytes); refusing incomplete onboarding snapshot",
                        rel.display()
                    ));
                }
                if *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
                    || total_bytes.saturating_add(len) > ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
                {
                    return Err(format!(
                        "onboarding snapshot budget exceeded before copying '{}'; refusing incomplete snapshot",
                        rel.display()
                    ));
                }
                write_confined_file(staging_dir, rel, bytes)?;
                let dst = staging_dir.join(rel);
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o444));
                *copied_files += 1;
                *total_bytes = total_bytes.saturating_add(len);
            }
        }
        let tsf_dir = checkout_dir.join(".tsf");
        if dir_has_exact_case_entry(checkout_dir, ".tsf")?
            && let Ok(meta) = fs::symlink_metadata(&tsf_dir)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            copy_bounded_snapshot_tree(
                checkout_dir,
                Path::new(".tsf"),
                staging_dir,
                1,
                ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES,
                copied_files,
                total_bytes,
            )?;
        }
    }

    // P2-3, Round-6 P2-2, & Round-10 P2-1: CI workflow files MUST be copied fail-closed from the
    // exact committed Git blob bytes at the full 40-hex `pinned_sha` (NEVER mutable `"HEAD"`!)
    // when `checkout_dir` is a Git repository (immune to `.gitattributes` EOL transforms like
    // `text eol=crlf`!), falling back to direct disk reads only for synthetic non-Git directories.
    if checkout_dir.join(".git").exists() {
        let max_wf_bytes =
            (MAX_CI_WORKFLOW_BYTES as u64).min(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES);
        let remaining_files = ONBOARDING_SNAPSHOT_MAX_FILES
            .saturating_sub(*copied_files)
            .min(MAX_ONBOARDING_WORKFLOW_FILES);
        let remaining_bytes = ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
            .saturating_sub(*total_bytes)
            .min(MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES);
        // Round-14 Standards P2-2 & Round-15 Standards P2-3: Enforce centralized per-file,
        // file-count, and aggregate byte budgets via `git cat-file -s` BEFORE materializing bytes!
        let blobs = read_committed_ci_workflow_blobs_from_git_bounded(
            checkout_dir,
            pinned_sha,
            max_wf_bytes as usize,
            Some(remaining_files),
            Some(remaining_bytes),
        )
        .map_err(|e| {
            format!("failed to read committed CI workflows from git commit '{pinned_sha}': {e}")
        })?;
        for (rel_path_str, bytes) in blobs {
            let len = bytes.len() as u64;
            if len > max_wf_bytes {
                return Err(format!(
                    "CI workflow file '{rel_path_str}' ({len} bytes) exceeds maximum allowed size ({max_wf_bytes} bytes); refusing incomplete onboarding snapshot"
                ));
            }
            if *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
                || *total_bytes + len > ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
            {
                return Err(format!(
                    "onboarding snapshot budget exceeded before copying CI workflow '{rel_path_str}'; refusing incomplete snapshot"
                ));
            }
            let child_rel = Path::new(&rel_path_str);
            write_confined_file(staging_dir, child_rel, &bytes)?;
            let dst = staging_dir.join(child_rel);
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o444));
            *copied_files += 1;
            *total_bytes += len;
        }
    } else {
        for (parent_dir, wf_dir) in [
            (Path::new(".github"), Path::new(".github/workflows")),
            (Path::new(".forgejo"), Path::new(".forgejo/workflows")),
        ] {
            copy_ci_workflow_dir_fail_closed(
                checkout_dir,
                parent_dir,
                wf_dir,
                staging_dir,
                copied_files,
                total_bytes,
            )?;
        }
    }
    Ok(())
}

fn is_ci_workflow_yaml_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".yml") || lower.ends_with(".yaml")
}

fn copy_ci_workflow_dir_fail_closed(
    checkout_dir: &Path,
    parent_rel: &Path,
    wf_rel: &Path,
    staging_dir: &Path,
    copied_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let parent_name = parent_rel
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !dir_has_exact_case_entry(checkout_dir, parent_name)? {
        return Ok(());
    }
    let abs_parent = checkout_dir.join(parent_rel);
    match fs::symlink_metadata(&abs_parent) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "failed to inspect CI directory '{}': {e}",
                parent_rel.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked CI parent directory '{}' in onboarding snapshot",
                    parent_rel.display()
                ));
            }
            if !meta.is_dir() {
                return Ok(());
            }
        }
    }

    let wf_name = wf_rel
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !dir_has_exact_case_entry(&abs_parent, wf_name)? {
        return Ok(());
    }
    let abs_wf = checkout_dir.join(wf_rel);
    match fs::symlink_metadata(&abs_wf) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "failed to inspect CI workflows directory '{}': {e}",
                wf_rel.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked CI workflows directory '{}' in onboarding snapshot",
                    wf_rel.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "CI workflows path '{}' is not a regular directory",
                    wf_rel.display()
                ));
            }
        }
    }

    let entries = fs::read_dir(&abs_wf).map_err(|e| {
        format!(
            "failed to read CI workflows directory '{}': {e}",
            wf_rel.display()
        )
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "failed to enumerate entry in CI workflows directory '{}': {e}",
                wf_rel.display()
            )
        })?;
        children.push(entry.path());
    }
    children.sort();

    let max_wf_bytes = (MAX_CI_WORKFLOW_BYTES as u64).min(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES);
    for child_abs in children {
        let meta = fs::symlink_metadata(&child_abs).map_err(|e| {
            format!(
                "failed to stat CI workflow entry '{}': {e}",
                child_abs.display()
            )
        })?;
        let name = child_abs
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                format!(
                    "non-UTF-8 entry in CI workflows directory '{}'",
                    wf_rel.display()
                )
            })?;
        if !is_ci_workflow_yaml_name(name) {
            continue;
        }
        let child_rel = wf_rel.join(name);
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked CI workflow file '{}' in onboarding snapshot",
                child_rel.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "CI workflow path '{}' is not a regular file",
                child_rel.display()
            ));
        }
        let len = meta.len();
        if len > max_wf_bytes {
            return Err(format!(
                "CI workflow file '{}' ({len} bytes) exceeds maximum allowed size ({max_wf_bytes} bytes); refusing incomplete onboarding snapshot",
                child_rel.display()
            ));
        }
        if *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
            || *total_bytes + len > ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
        {
            return Err(format!(
                "onboarding snapshot budget exceeded before copying CI workflow '{}'; refusing incomplete snapshot",
                child_rel.display()
            ));
        }
        let bytes = fs::read(&child_abs).map_err(|e| {
            format!(
                "failed to read CI workflow file '{}': {e}",
                child_rel.display()
            )
        })?;
        write_confined_file(staging_dir, &child_rel, &bytes)?;
        let dst = staging_dir.join(&child_rel);
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o444));
        *copied_files += 1;
        *total_bytes += bytes.len() as u64;
    }
    Ok(())
}

fn copy_bounded_snapshot_tree(
    checkout_root: &Path,
    rel_dir: &Path,
    staging_root: &Path,
    depth: usize,
    max_file_bytes: u64,
    copied_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if depth > ONBOARDING_SNAPSHOT_MAX_DEPTH
        || *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
        || *total_bytes >= ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
    {
        return Ok(());
    }
    let abs_dir = if rel_dir.as_os_str().is_empty() {
        checkout_root.to_path_buf()
    } else {
        checkout_root.join(rel_dir)
    };
    let entries = match fs::read_dir(&abs_dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    children.sort();

    for child_abs in children {
        if *copied_files >= ONBOARDING_SNAPSHOT_MAX_FILES
            || *total_bytes >= ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES
        {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&child_abs) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name_os) = child_abs.file_name() else {
            continue;
        };
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            rel_dir.join(name)
        };
        if meta.is_dir() {
            if is_skipped_snapshot_dir(name) {
                continue;
            }
            // Round-14 Standards P2-1: Exclude priority config/CI directories case-insensitively
            // on case-insensitive APFS so `.GitHub/workflows/*` or `.TSF/*` NEVER collide with or
            // masquerade as exact-case committed `.github/workflows/*` or `.tsf/*`!
            let rel_str = rel_dir.to_str().unwrap_or_default();
            if (rel_dir.as_os_str().is_empty()
                && (name.eq_ignore_ascii_case(".tsf")
                    || (name.eq_ignore_ascii_case(".github") && name != ".github")
                    || (name.eq_ignore_ascii_case(".forgejo") && name != ".forgejo")))
                || (rel_str.eq_ignore_ascii_case(".github")
                    && name.eq_ignore_ascii_case("workflows"))
                || (rel_str.eq_ignore_ascii_case(".forgejo")
                    && name.eq_ignore_ascii_case("workflows"))
            {
                // Already copied in priority pass (or wrong-case shadow of a priority CI dir).
                continue;
            }
            copy_bounded_snapshot_tree(
                checkout_root,
                &child_rel,
                staging_root,
                depth + 1,
                max_file_bytes,
                copied_files,
                total_bytes,
            )?;
        } else if meta.is_file() {
            if rel_dir.as_os_str().is_empty()
                && (name.eq_ignore_ascii_case(".tsf.toml")
                    || name.eq_ignore_ascii_case("AGENTS.md"))
            {
                continue;
            }
            let len = meta.len();
            if len > max_file_bytes || *total_bytes + len > ONBOARDING_SNAPSHOT_MAX_TOTAL_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&child_abs) else {
                continue;
            };
            write_confined_file(staging_root, &child_rel, &bytes)?;
            let dst = staging_root.join(&child_rel);
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o444));
            *copied_files += 1;
            *total_bytes += bytes.len() as u64;
        }
    }
    Ok(())
}

/// Maximum number of recent unreferenced SHA snapshots retained per repository (P2 #4).
const ONBOARDING_SNAPSHOT_MAX_RETAINED_PER_REPO: usize = 5;

fn snapshot_last_access_time(repo_dir: &Path, sha_name: &str, dir_path: &Path) -> SystemTime {
    let dir_time = fs::metadata(dir_path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let marker = repo_dir.join(format!(".accessed-{}", sha_name.to_ascii_lowercase()));
    let marker_time = fs::metadata(marker)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    dir_time.max(marker_time)
}

#[allow(clippy::too_many_arguments)]
fn finalize_onboarding_pinned_workspace_staging(
    state_dir: &Path,
    repo_slug: &str,
    repo_dir: &Path,
    staging_dir: &Path,
    target_dir: &Path,
    pinned_sha: &str,
    extra_protected_shas: &BTreeSet<String>,
) -> Result<PathBuf, String> {
    // Swap staging directory into place cleanly if `target_dir` already exists.
    let backup_dir = if target_dir.exists() {
        let rand = random_hex(8)
            .map_err(|e| format!("failed to generate backup suffix for onboarding snapshot: {e}"))?;
        let backup = repo_dir.join(format!(".old-{pinned_sha}-{}", rand.as_str()));
        fs::rename(target_dir, &backup).map_err(|e| {
            let _ = fs::remove_dir_all(staging_dir);
            format!(
                "failed to move existing onboarding snapshot '{}' out of the way: {e}",
                target_dir.display()
            )
        })?;
        Some(backup)
    } else {
        None
    };

    if let Err(e) = fs::rename(staging_dir, target_dir) {
        if let Some(ref backup) = backup_dir {
            let _ = fs::rename(backup, target_dir);
        }
        let _ = fs::remove_dir_all(staging_dir);
        return Err(format!(
            "failed to promote onboarding snapshot '{}' -> '{}': {e}",
            staging_dir.display(),
            target_dir.display()
        ));
    }
    if let Some(backup) = backup_dir {
        let _ = fs::remove_dir_all(backup);
    }

    tsf_adapters::mcp_session::touch_onboarding_snapshot_access(target_dir);

    // P2 #4: Bounded LRU pruning that NEVER deletes snapshots referenced by any non-closed
    // session in `RunsLedger`, AND retains up to `ONBOARDING_SNAPSHOT_MAX_RETAINED_PER_REPO` (5)
    // most recently accessed SHA snapshots per repository!
    let mut protected: BTreeSet<String> = extra_protected_shas
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    protected.insert(pinned_sha.trim().to_ascii_lowercase());

    match tsf_adapters::mcp_session::active_pinned_shas_in_state_dir(state_dir, repo_slug) {
        Ok(Some(db_shas)) => {
            protected.extend(db_shas);
        }
        Ok(None) => {
            // No `runs-ledger.db` yet; still retain up to 5 recent SHAs below.
        }
        Err(_) => {
            // Fail safe: if the ledger DB exists but cannot be queried, skip pruning completely
            // rather than risking deletion of an active session's pinned snapshot.
            return Ok(target_dir.to_path_buf());
        }
    }

    if let Ok(entries) = fs::read_dir(repo_dir) {
        let mut candidates: Vec<(SystemTime, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy().to_string();
            if name_str.starts_with('.') {
                continue;
            }
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let ts = snapshot_last_access_time(repo_dir, &name_str, &path);
            candidates.push((ts, name_str, path));
        }
        // Sort newest-accessed first (deterministic tie-breaker by SHA descending).
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        for (idx, (_ts, name_str, path)) in candidates.into_iter().enumerate() {
            let lower = name_str.to_ascii_lowercase();
            if idx < ONBOARDING_SNAPSHOT_MAX_RETAINED_PER_REPO || protected.contains(&lower) {
                continue;
            }
            let _ = fs::remove_dir_all(&path);
            let _ = fs::remove_file(repo_dir.join(format!(".accessed-{lower}")));
        }
    }
    Ok(target_dir.to_path_buf())
}

/// Persist a bounded read-only pinned checkout snapshot (zero `.git` metadata/hooks, zero
/// symlinks) under `<state_dir>/onboarding-workspaces/<repo_hash>/<pinned_sha>/` while preserving
/// recent snapshots (up to 5) and ALL snapshots referenced by non-closed sessions (P2 #4).
pub(crate) fn persist_onboarding_pinned_workspace_from_checkout(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
    checkout_dir: &Path,
) -> Result<PathBuf, String> {
    let target_dir = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        state_dir, owner, repo, pinned_sha,
    )
    .ok_or_else(|| format!("invalid onboarding snapshot coordinates '{owner}/{repo}@{pinned_sha}'"))?;
    let repo_dir = target_dir
        .parent()
        .ok_or_else(|| "invalid onboarding workspace parent".to_string())?;
    fs::create_dir_all(repo_dir)
        .map_err(|e| format!("failed to create onboarding snapshot root '{}': {e}", repo_dir.display()))?;
    let _ = fs::set_permissions(repo_dir, fs::Permissions::from_mode(0o700));

    let rand = random_hex(8)
        .map_err(|e| format!("failed to generate staging suffix for onboarding snapshot: {e}"))?;
    let staging_dir = repo_dir.join(format!(".staging-{pinned_sha}-{}", rand.as_str()));
    fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("failed to create onboarding snapshot staging dir: {e}"))?;
    let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));

    let mut copied_files = 0usize;
    let mut total_bytes = 0u64;
    if let Err(err) = (|| -> Result<(), String> {
        copy_priority_snapshot_files(
            checkout_dir,
            pinned_sha,
            &staging_dir,
            &mut copied_files,
            &mut total_bytes,
        )?;
        copy_bounded_snapshot_tree(
            checkout_dir,
            Path::new(""),
            &staging_dir,
            0,
            ONBOARDING_SNAPSHOT_MAX_GENERAL_FILE_BYTES,
            &mut copied_files,
            &mut total_bytes,
        )?;
        Ok(())
    })() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let full_slug = format!("{owner}/{repo}");
    finalize_onboarding_pinned_workspace_staging(
        state_dir,
        &full_slug,
        repo_dir,
        &staging_dir,
        &target_dir,
        pinned_sha,
        &BTreeSet::new(),
    )
}

/// Persist a minimal pinned read-only workspace snapshot (used when an injectable inspector
/// returned `existing_tsf_toml` without creating a live checkout directory), retaining recent
/// snapshots and every snapshot referenced by active non-closed sessions (P2 #4).
pub(crate) fn persist_onboarding_pinned_workspace_minimal_with_protected(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
    existing_tsf_toml: Option<&str>,
    protected_shas: &BTreeSet<String>,
) -> Result<PathBuf, String> {
    let target_dir = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        state_dir, owner, repo, pinned_sha,
    )
    .ok_or_else(|| format!("invalid onboarding snapshot coordinates '{owner}/{repo}@{pinned_sha}'"))?;
    let repo_dir = target_dir
        .parent()
        .ok_or_else(|| "invalid onboarding workspace parent".to_string())?;
    fs::create_dir_all(repo_dir)
        .map_err(|e| format!("failed to create onboarding snapshot root '{}': {e}", repo_dir.display()))?;
    let _ = fs::set_permissions(repo_dir, fs::Permissions::from_mode(0o700));

    let rand = random_hex(8)
        .map_err(|e| format!("failed to generate staging suffix for onboarding snapshot: {e}"))?;
    let staging_dir = repo_dir.join(format!(".staging-{pinned_sha}-{}", rand.as_str()));
    fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("failed to create onboarding snapshot staging dir: {e}"))?;
    let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));

    if let Some(raw_toml) = existing_tsf_toml {
        if let Err(err) = write_confined_file(&staging_dir, Path::new(".tsf.toml"), raw_toml.as_bytes())
        {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
        let _ = fs::set_permissions(
            staging_dir.join(".tsf.toml"),
            fs::Permissions::from_mode(0o444),
        );
    }

    let full_slug = format!("{owner}/{repo}");
    finalize_onboarding_pinned_workspace_staging(
        state_dir,
        &full_slug,
        repo_dir,
        &staging_dir,
        &target_dir,
        pinned_sha,
        protected_shas,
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

/// Phase 4 execution & inspection evidence returned alongside v1
/// [`OnboardingDryRunExecutionOutput`] from [`OnboardingDryRunExecutor`].
#[derive(Debug, Clone, Default)]
pub struct OnboardingDryRunV2Evidence {
    pub group_executions: BTreeMap<String, DryRunGroupExecutionEvidence>,
    pub host_context: Option<InspectedHostPlatformContext>,
    pub pinned_workflows: Vec<ParsedCiWorkflow>,
    /// Independently inspected repository default branch (from pinned snapshot metadata or live
    /// remote HEAD) used for default-branch release cost advisories (Round-16 Standards P2-1).
    pub repo_default_branch: Option<String>,
}

/// Output pair returned by [`OnboardingDryRunExecutor::execute_dry_run_with_admitter_and_evidence`],
/// combining the v1 [`OnboardingDryRunExecutionOutput`] with Phase 4 [`OnboardingDryRunV2Evidence`]
/// for [`OnboardingDryRunCheckReceiptV2`].
pub type OnboardingDryRunEvidenceResult = (
    OnboardingDryRunExecutionOutput,
    OnboardingDryRunV2Evidence,
);

/// Boxed `Send` future returned by [`OnboardingDryRunExecutor::execute_dry_run_with_admitter_and_evidence`].
pub type BoxOnboardingDryRunEvidenceFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OnboardingDryRunEvidenceResult, String>> + Send + 'a>>;

/// Injectable disposable isolated Runner executor for Step 3 (`POST /local/v1/onboarding/dry-run`).
pub trait OnboardingDryRunExecutor: Send + Sync {
    fn execute_dry_run<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>>;

    /// Execute a dry-run using an optional host-provided [`OnboardingCapacityAdmitter`]
    /// (defaults to delegating to [`Self::execute_dry_run`] for custom test doubles).
    fn execute_dry_run_with_admitter<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        _admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        self.execute_dry_run(input)
    }

    /// Execute a dry-run and return both the v1 [`OnboardingDryRunExecutionOutput`] and Phase 4
    /// evidence (group executions, live-inspected host platforms, pinned CI workflows) for
    /// [`OnboardingDryRunCheckReceiptV2`] (Spec §4.2, ADR-0022), overlaying any reviewed
    /// `extra_files` into the disposable scratch checkout (P1-1).
    fn execute_dry_run_with_admitter_and_evidence<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
        extra_files: BTreeMap<String, String>,
    ) -> BoxOnboardingDryRunEvidenceFuture<'a> {
        let _ = extra_files;
        Box::pin(async move {
            let out = self
                .execute_dry_run_with_admitter(input, admitter_override)
                .await?;
            Ok((out, OnboardingDryRunV2Evidence::default()))
        })
    }

    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when supported
    /// by the underlying executor so ambient `GH_HOST` cannot redirect HTTPS fetch auth.
    fn pinned_to_hostname(&self, _hostname: &str) -> Option<Arc<dyn OnboardingDryRunExecutor>> {
        None
    }
}

/// Boxed `Send` future returned by object-safe [`OnboardingCapacityAdmitter`] methods.
pub type BoxOnboardingCapacityFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured error returned when onboarding capacity admission cannot grant a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardingCapacityError {
    /// Unified 96 GiB memory ceiling, per-`capacity_group` budget, Apple 2-VM macOS guest cap,
    /// or coordinator drain prevented admission.
    CapacityUnavailable(String),
    /// Live Temporal coordinator query/signal transport failed.
    CoordinatorUnavailable(String),
}

impl std::fmt::Display for OnboardingCapacityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CapacityUnavailable(msg) => write!(f, "CapacityUnavailable: {msg}"),
            Self::CoordinatorUnavailable(msg) => {
                write!(f, "CapacityUnavailable (coordinator unavailable): {msg}")
            }
        }
    }
}

impl std::error::Error for OnboardingCapacityError {}

/// Capacity admission request for a single disposable onboarding dry-run execution unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingCapacityLeaseRequest {
    pub lease: LeaseRequest,
    pub owner_workflow_id: String,
    pub budget: CapacityBudget,
}

/// Proof of an admitted onboarding capacity lease that MUST be released via
/// [`OnboardingCapacityAdmitter::release_lease`] strictly AFTER Runner cleanup finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedOnboardingCapacityLease {
    pub run_id: RunId,
    pub capacity_group: String,
    pub memory_mib: u32,
}

/// Capacity admission authority enforced before any onboarding dry-run constructs an
/// [`AdmittedExecutionPlan`] or launches a disposable Runner (ADR-0021, Spec §3.1, §3.3).
///
/// - **Primary**: [`TemporalOnboardingCapacityAdmitter`] acquires and releases real leases on
///   the singleton `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`).
/// - **Fallback**: [`LocalCapacityAdmissionGuard`] enforces the exact same unified `96 GiB`
///   memory ceiling, per-`capacity_group` limits, and Apple 2-VM macOS guest EULA cap locally via
///   [`CapacityAdmissionState`] when Temporal is intentionally unavailable (pre-bootstrap or
///   isolated offline tests).
pub trait OnboardingCapacityAdmitter: Send + Sync {
    fn acquire_lease<'a>(
        &'a self,
        request: OnboardingCapacityLeaseRequest,
        deadline: Instant,
    ) -> BoxOnboardingCapacityFuture<
        'a,
        Result<GrantedOnboardingCapacityLease, OnboardingCapacityError>,
    >;

    fn release_lease<'a>(
        &'a self,
        lease: GrantedOnboardingCapacityLease,
    ) -> BoxOnboardingCapacityFuture<'a, ()>;
}

/// Periodic refresh interval for `<state_dir>/active-runs/<run_id>.onboarding-heartbeat`
/// while an onboarding dry-run executes (well within `OrphanReaper`'s 120s heartbeat TTL).
const ONBOARDING_HEARTBEAT_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Process-local fallback [`OnboardingCapacityAdmitter`] backed by
/// [`CapacityAdmissionState`] (`CapacityBudget::from(&host_cfg)`), enforcing the unified `96 GiB`
/// host memory ceiling, per-`capacity_group` limits, and Apple's 2-VM macOS guest EULA cap when
/// Temporal is intentionally unavailable (pre-bootstrap or isolated unit tests).
pub struct LocalCapacityAdmissionGuard {
    state: StdMutex<CapacityAdmissionState>,
    fixed_budget: bool,
}

impl std::fmt::Debug for LocalCapacityAdmissionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCapacityAdmissionGuard")
            .field("fixed_budget", &self.fixed_budget)
            .field("active_lease_count", &self.active_lease_count())
            .field("used_total_ram_mib", &self.used_total_ram_mib())
            .finish()
    }
}

impl LocalCapacityAdmissionGuard {
    /// Create a guard locked to an explicit [`CapacityBudget`] (ideal for deterministic tests
    /// or dedicated host budget wiring).
    pub fn new(budget: CapacityBudget) -> Self {
        Self {
            state: StdMutex::new(CapacityAdmissionState::new(budget)),
            fixed_budget: true,
        }
    }

    /// Create a dynamic process-wide guard that synchronizes its budget from incoming
    /// `host.toml` / executor [`CapacityBudget`] snapshots while preserving active lease
    /// accounting.
    pub fn new_dynamic() -> Self {
        Self {
            state: StdMutex::new(CapacityAdmissionState::new(CapacityBudget::default())),
            fixed_budget: false,
        }
    }

    pub fn active_lease_count(&self) -> usize {
        self.state
            .lock()
            .map(|s| s.active_leases().len())
            .unwrap_or(0)
    }

    pub fn used_total_ram_mib(&self) -> u32 {
        self.state
            .lock()
            .map(|s| s.used_total_ram_mib())
            .unwrap_or(0)
    }

    pub fn active_macos_guest_count(&self) -> u32 {
        self.state
            .lock()
            .map(|s| s.active_macos_guest_count())
            .unwrap_or(0)
    }

    pub fn has_active_lease(&self, run_id: RunId) -> bool {
        self.state
            .lock()
            .map(|s| s.active_leases().contains_key(&run_id))
            .unwrap_or(false)
    }
}

/// Shared process-wide [`LocalCapacityAdmissionGuard`] used automatically whenever no live
/// Temporal coordinator admitter is attached (pre-Temporal bootstrap or offline tests).
pub fn shared_local_capacity_admission_guard() -> Arc<LocalCapacityAdmissionGuard> {
    static GUARD: OnceLock<Arc<LocalCapacityAdmissionGuard>> = OnceLock::new();
    Arc::clone(GUARD.get_or_init(|| Arc::new(LocalCapacityAdmissionGuard::new_dynamic())))
}

impl OnboardingCapacityAdmitter for LocalCapacityAdmissionGuard {
    fn acquire_lease<'a>(
        &'a self,
        request: OnboardingCapacityLeaseRequest,
        _deadline: Instant,
    ) -> BoxOnboardingCapacityFuture<
        'a,
        Result<GrantedOnboardingCapacityLease, OnboardingCapacityError>,
    > {
        Box::pin(async move {
            let mut state = self.state.lock().map_err(|_| {
                OnboardingCapacityError::CapacityUnavailable(
                    "local onboarding capacity admission mutex poisoned".to_string(),
                )
            })?;

            if !self.fixed_budget {
                if state.active_leases().is_empty() {
                    state.update_budget(request.budget.clone());
                } else {
                    let mut merged = state.budget();
                    for (group_id, group_budget) in &request.budget.capacity_groups {
                        merged
                            .capacity_groups
                            .entry(group_id.clone())
                            .or_insert(*group_budget);
                    }
                    state.update_budget(merged);
                }
            }

            let run_id = request.lease.run_id;
            let group_id = request
                .lease
                .capacity_group
                .clone()
                .unwrap_or_else(|| "studio-linux".to_string());
            let requested_mib = request
                .lease
                .memory_mib
                .unwrap_or_else(|| pool_ram_gib(request.lease.pool).saturating_mul(1024));

            state.enqueue(request.lease);
            let granted = state.admit_ready(false);
            if let Some(lease) = granted.into_iter().find(|g| g.run_id == run_id) {
                return Ok(GrantedOnboardingCapacityLease {
                    run_id,
                    capacity_group: lease.capacity_group.unwrap_or(group_id),
                    memory_mib: lease.memory_mib.unwrap_or(requested_mib),
                });
            }

            // Fail closed without leaving an orphaned waiter in the local queue.
            state.cancel_waiter(run_id);
            Err(OnboardingCapacityError::CapacityUnavailable(format!(
                "local capacity budget saturated for group '{group_id}' requesting {requested_mib} MiB \
                 (active_total={} / {} MiB, group_active={}, macos_guests={} / {})",
                state.used_total_ram_mib(),
                state.usable_ram_mib(),
                state.active_group_count(&group_id),
                state.active_macos_guest_count(),
                MAX_MACOS_SLOTS,
            )))
        })
    }

    fn release_lease<'a>(
        &'a self,
        lease: GrantedOnboardingCapacityLease,
    ) -> BoxOnboardingCapacityFuture<'a, ()> {
        Box::pin(async move {
            if let Ok(mut state) = self.state.lock() {
                state.release(lease.run_id);
            }
        })
    }
}

/// Live Temporal [`OnboardingCapacityAdmitter`] coordinating onboarding dry-run capacity leases
/// with the singleton `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`) strictly through
/// its `P1–P4` priority queue (`enqueue_lease` + `status` poll + `release_lease`).
#[derive(Clone)]
pub struct TemporalOnboardingCapacityAdmitter {
    client: TemporalClient,
    coordinator_workflow_id: String,
    admission_wait_timeout: Duration,
    poll_interval: Duration,
}

impl std::fmt::Debug for TemporalOnboardingCapacityAdmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemporalOnboardingCapacityAdmitter")
            .field("coordinator_workflow_id", &self.coordinator_workflow_id)
            .field("admission_wait_timeout", &self.admission_wait_timeout)
            .field("poll_interval", &self.poll_interval)
            .finish()
    }
}

impl TemporalOnboardingCapacityAdmitter {
    pub fn new(client: TemporalClient) -> Self {
        Self {
            client,
            coordinator_workflow_id: COORDINATOR_WORKFLOW_ID.to_string(),
            admission_wait_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(50),
        }
    }

    pub fn with_coordinator_workflow_id(mut self, workflow_id: impl Into<String>) -> Self {
        self.coordinator_workflow_id = workflow_id.into();
        self
    }

    pub fn with_admission_wait_timeout(mut self, timeout: Duration) -> Self {
        self.admission_wait_timeout = timeout;
        self
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(5));
        self
    }
}

/// Drop guard cancelling a pending `enqueue_lease` reservation via `release_lease(run_id)` if
/// the `acquire_lease` poll future is dropped/aborted mid-flight.
struct PendingEnqueueCancelGuard {
    client: TemporalClient,
    coordinator_workflow_id: String,
    run_id: RunId,
    armed: bool,
}

impl PendingEnqueueCancelGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingEnqueueCancelGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let client = self.client.clone();
        let coordinator_workflow_id = self.coordinator_workflow_id.clone();
        let run_id = self.run_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let coord = client
                    .get_workflow_handle::<CapacityCoordinatorWorkflow>(&coordinator_workflow_id);
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    coord.signal(
                        CapacityCoordinatorWorkflow::release_lease,
                        run_id,
                        WorkflowSignalOptions::default(),
                    ),
                )
                .await;
            });
        }
    }
}

impl OnboardingCapacityAdmitter for TemporalOnboardingCapacityAdmitter {
    fn acquire_lease<'a>(
        &'a self,
        request: OnboardingCapacityLeaseRequest,
        deadline: Instant,
    ) -> BoxOnboardingCapacityFuture<
        'a,
        Result<GrantedOnboardingCapacityLease, OnboardingCapacityError>,
    > {
        Box::pin(async move {
            let wait_deadline = deadline.min(Instant::now() + self.admission_wait_timeout);
            let run_id = request.lease.run_id;
            let group_id = request
                .lease
                .capacity_group
                .clone()
                .unwrap_or_else(|| "studio-linux".to_string());
            let requested_mib = request
                .lease
                .memory_mib
                .unwrap_or_else(|| pool_ram_gib(request.lease.pool).saturating_mul(1024));
            let coord = self
                .client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(&self.coordinator_workflow_id);

            let mut enqueue_req = request.lease.clone();
            if !request.owner_workflow_id.trim().is_empty() {
                enqueue_req.workitem_id = Some(request.owner_workflow_id.clone());
            }

            // Arm cancel guard BEFORE signaling `enqueue_lease` so even an abort/cancellation
            // before server acknowledgement sends `release_lease(run_id)` to clear any queued
            // reservation cleanly.
            let mut cancel_guard = PendingEnqueueCancelGuard {
                client: self.client.clone(),
                coordinator_workflow_id: self.coordinator_workflow_id.clone(),
                run_id,
                armed: true,
            };

            // Route strictly through `CapacityCoordinatorWorkflow::enqueue_lease` so onboarding
            // dry-runs (`LeasePriority::P2`) enter the coordinator's real P1–P4 priority queue
            // and NEVER jump ahead of queued higher-priority P1 requests.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    enqueue_req,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|err| {
                    OnboardingCapacityError::CoordinatorUnavailable(format!(
                        "failed to signal enqueue_lease on '{}': {err}",
                        self.coordinator_workflow_id
                    ))
                })?;

            loop {
                let status = match coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                {
                    Ok(status) => status,
                    Err(err) => {
                        // ALWAYS release/cancel the queued or granted reservation on ANY
                        // confirmation query RPC error so no coordinator slot leaks.
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            coord.signal(
                                CapacityCoordinatorWorkflow::release_lease,
                                run_id,
                                WorkflowSignalOptions::default(),
                            ),
                        )
                        .await;
                        cancel_guard.disarm();
                        return Err(OnboardingCapacityError::CoordinatorUnavailable(format!(
                            "failed to query CapacityCoordinatorWorkflow '{}' while confirming onboarding lease {run_id}: {err}",
                            self.coordinator_workflow_id
                        )));
                    }
                };

                if let Some(active) = status.active_leases.get(&run_id) {
                    cancel_guard.disarm();
                    return Ok(GrantedOnboardingCapacityLease {
                        run_id,
                        capacity_group: active.capacity_group.clone().unwrap_or(group_id),
                        memory_mib: active.memory_mib.unwrap_or(requested_mib),
                    });
                }

                let block_reason = if status.draining {
                    format!(
                        "coordinator '{}' is draining (drain_generation={})",
                        self.coordinator_workflow_id, status.drain_generation
                    )
                } else {
                    format!(
                        "coordinator '{}' capacity saturated for group '{group_id}' requesting {requested_mib} MiB (active_leases={}, queued={})",
                        self.coordinator_workflow_id,
                        status.active_leases.len(),
                        status.queued_run_ids.len(),
                    )
                };

                let now = Instant::now();
                if now >= wait_deadline {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        coord.signal(
                            CapacityCoordinatorWorkflow::release_lease,
                            run_id,
                            WorkflowSignalOptions::default(),
                        ),
                    )
                    .await;
                    cancel_guard.disarm();
                    return Err(OnboardingCapacityError::CapacityUnavailable(block_reason));
                }

                let sleep_for = self
                    .poll_interval
                    .min(wait_deadline.saturating_duration_since(now));
                tokio::time::sleep(sleep_for).await;
            }
        })
    }

    fn release_lease<'a>(
        &'a self,
        lease: GrantedOnboardingCapacityLease,
    ) -> BoxOnboardingCapacityFuture<'a, ()> {
        Box::pin(async move {
            let coord = self
                .client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(&self.coordinator_workflow_id);
            if let Err(err) = coord
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    lease.run_id,
                    WorkflowSignalOptions::default(),
                )
                .await
            {
                tracing::warn!(
                    run_id = %lease.run_id,
                    coordinator = %self.coordinator_workflow_id,
                    error = %err,
                    "failed to release onboarding dry-run capacity lease on CapacityCoordinatorWorkflow"
                );
            }
        })
    }
}

/// Production [`OnboardingDryRunExecutor`] running drafted `.tsf.toml` v1 (`[preflight]` +
/// `[[checks]]`) and v2 (`[[check_groups]]` + optional credential-free `prep_commands`)
/// EXCLUSIVELY through [`RunnerBackendRegistry`] (`DockerRunnerBackend` /
/// `TartMacosRunnerBackend`, Spec §3.3, ADR-0021) under strict capacity admission.
///
/// NEVER executes untrusted repository commands on the host shell.
#[derive(Clone)]
pub struct LiveDisposableOnboardingDryRunExecutor {
    pub docker_bin: PathBuf,
    pub linux_image: String,
    pub tart_bin: PathBuf,
    pub tart_base_image: String,
    pub softnet_bin: PathBuf,
    pub gh_bin: Option<PathBuf>,
    pub remote_url_override: Option<String>,
    /// Optional pre-constructed [`RunnerBackendRegistry`] override (for host wiring or tests).
    pub registry_override: Option<Arc<RunnerBackendRegistry>>,
    /// Optional capacity group budgets paired with `registry_override`.
    pub capacity_groups_override: Option<BTreeMap<String, CapacityGroupBudget>>,
    /// Optional explicit [`OnboardingCapacityAdmitter`] override (e.g., live Temporal
    /// [`TemporalOnboardingCapacityAdmitter`] or a dedicated [`LocalCapacityAdmissionGuard`]).
    /// When `None`, inherits `UiConsoleState.onboarding_capacity_admitter` or falls back to
    /// [`shared_local_capacity_admission_guard`].
    pub capacity_admitter: Option<Arc<dyn OnboardingCapacityAdmitter>>,
    /// Optional periodic heartbeat refresh interval override (defaults to
    /// [`ONBOARDING_HEARTBEAT_REFRESH_INTERVAL`] = `30s`).
    pub heartbeat_refresh_interval: Option<Duration>,
}

impl std::fmt::Debug for LiveDisposableOnboardingDryRunExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveDisposableOnboardingDryRunExecutor")
            .field("docker_bin", &self.docker_bin)
            .field("linux_image", &self.linux_image)
            .field("tart_bin", &self.tart_bin)
            .field("tart_base_image", &self.tart_base_image)
            .field("softnet_bin", &self.softnet_bin)
            .field("gh_bin", &self.gh_bin)
            .field("remote_url_override", &self.remote_url_override)
            .field(
                "registry_override_platforms",
                &self
                    .registry_override
                    .as_ref()
                    .map(|reg| reg.platform_ids()),
            )
            .field("capacity_groups_override", &self.capacity_groups_override)
            .field("has_capacity_admitter", &self.capacity_admitter.is_some())
            .field("heartbeat_refresh_interval", &self.heartbeat_refresh_interval)
            .finish()
    }
}

impl Default for LiveDisposableOnboardingDryRunExecutor {
    fn default() -> Self {
        Self {
            docker_bin: tsf_adapters::host_checks::resolve_docker_bin(),
            linux_image: DEFAULT_LINUX_RUNNER_IMAGE.to_string(),
            tart_bin: PathBuf::from("tart"),
            tart_base_image: DEFAULT_ONBOARDING_TART_BASE_IMAGE.to_string(),
            softnet_bin: PathBuf::from(DEFAULT_SOFTNET_PATH),
            gh_bin: None,
            remote_url_override: None,
            registry_override: None,
            capacity_groups_override: None,
            capacity_admitter: None,
            heartbeat_refresh_interval: None,
        }
    }
}

/// Gate-0 zero-Apple-Developer-certificate verification command executed inside a macOS Tart VM
/// BEFORE any untrusted repository `[preflight]`, `prep_commands`, or `[[checks]]` command runs.
const MACOS_GATE0_ZERO_CERTS_CMD: &str = r#"_tsf_ids=$(security find-identity -v -p codesigning 2>&1) || { printf '%s\n' "$_tsf_ids"; exit 1; }
printf '%s\n' "$_tsf_ids"
printf '%s\n' "$_tsf_ids" | grep -q '0 valid identities found' || exit 1"#;

fn mint_onboarding_run_id() -> Result<RunId, String> {
    let now_ms = current_unix_ms().max(0) as u64;
    let entropy_hex = random_hex(10)
        .map_err(|e| format!("failed to mint onboarding dry-run RunId entropy: {e}"))?;
    let random_80 = u128::from_str_radix(entropy_hex.as_str(), 16)
        .map_err(|e| format!("failed to parse onboarding dry-run RunId entropy: {e}"))?;
    Ok(RunId::from_parts(now_ms, random_80))
}

fn create_workspace_tar_bytes(workspace: &Path) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("tar");
    cmd.env("COPYFILE_DISABLE", "1");
    if cfg!(target_os = "macos") {
        cmd.args(["--no-xattrs", "--no-mac-metadata"]);
    }
    cmd.args(["-cf", "-", "-C"])
        .arg(workspace)
        .arg(".")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| format!("failed to spawn tar for dry-run workspace: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed to archive dry-run workspace: {}",
            truncate_and_scrub(&String::from_utf8_lossy(&output.stderr), 1024)
        ));
    }
    Ok(output.stdout)
}

/// Async drop guard ensuring cancellation, [`RunnerBackend::reconcile`] cleanup, heartbeat
/// removal, and [`OnboardingCapacityAdmitter::release_lease`] (strictly AFTER `reconcile`
/// SUCCEEDS!) run even if the onboarding dry-run future is dropped mid-flight (e.g., client
/// disconnect or task abort).
struct RunnerBackendReconcileDropGuard {
    backend: Arc<dyn RunnerBackend>,
    ownership: ResourceOwnership,
    cancel: CancellationToken,
    admitter: Arc<dyn OnboardingCapacityAdmitter>,
    lease: Option<GrantedOnboardingCapacityLease>,
    heartbeat_state_dir: Option<PathBuf>,
    run_id: RunId,
    heartbeat_abort: Option<tokio::task::AbortHandle>,
    armed: bool,
}

impl RunnerBackendReconcileDropGuard {
    #[allow(clippy::too_many_arguments)]
    fn new(
        backend: Arc<dyn RunnerBackend>,
        ownership: ResourceOwnership,
        cancel: CancellationToken,
        admitter: Arc<dyn OnboardingCapacityAdmitter>,
        lease: GrantedOnboardingCapacityLease,
        heartbeat_state_dir: Option<PathBuf>,
        run_id: RunId,
        heartbeat_abort: Option<tokio::task::AbortHandle>,
    ) -> Self {
        Self {
            backend,
            ownership,
            cancel,
            admitter,
            lease: Some(lease),
            heartbeat_state_dir,
            run_id,
            heartbeat_abort,
            armed: true,
        }
    }

    fn disarm_and_take_lease(&mut self) -> Option<GrantedOnboardingCapacityLease> {
        self.armed = false;
        if let Some(abort) = self.heartbeat_abort.take() {
            abort.abort();
        }
        self.lease.take()
    }

    fn disarm_without_release(&mut self) {
        self.armed = false;
        if let Some(abort) = self.heartbeat_abort.take() {
            abort.abort();
        }
        let _ = self.lease.take();
    }
}

impl Drop for RunnerBackendReconcileDropGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        self.cancel.cancel();
        if let Some(abort) = self.heartbeat_abort.take() {
            abort.abort();
        }
        let backend = Arc::clone(&self.backend);
        let ownership = self.ownership.clone();
        let admitter = Arc::clone(&self.admitter);
        let lease = self.lease.take();
        let heartbeat_state_dir = self.heartbeat_state_dir.take();
        let run_id = self.run_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let reconcile_outcome = tokio::time::timeout(
                    Duration::from_secs(10),
                    backend.reconcile(&ownership),
                )
                .await;
                let reconcile_ok = matches!(
                    &reconcile_outcome,
                    Ok(Ok(outcome)) if outcome.errors.is_empty()
                );
                if reconcile_ok {
                    if let Some(state_dir) = heartbeat_state_dir {
                        let _ = tokio::task::spawn_blocking(move || {
                            remove_onboarding_heartbeat(&state_dir, run_id)
                        })
                        .await;
                    }
                    if let Some(lease) = lease {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(10),
                            admitter.release_lease(lease),
                        )
                        .await;
                    }
                } else {
                    let detail = match reconcile_outcome {
                        Ok(Ok(outcome)) => format!(
                            "cleanup reported errors: {}",
                            outcome.errors.join("; ")
                        ),
                        Ok(Err(err)) => format!("reconcile returned error: {err}"),
                        Err(_) => "reconcile timed out after 10s".to_string(),
                    };
                    tracing::error!(
                        run_id = %run_id,
                        detail = %detail,
                        "onboarding dry-run drop guard reconcile failed or reported cleanup errors; retaining capacity lease for OrphanReaper"
                    );
                }
            });
        }
    }
}

/// RAII drop guard owning an admitted [`GrantedOnboardingCapacityLease`] across EVERY `.await`
/// point between grant and handoff into [`RunnerBackendReconcileDropGuard`] (eliminating any
/// window where aborting/dropping the future during initial heartbeat creation could strand a
/// granted coordinator lease).
struct GrantedLeaseGuard {
    admitter: Arc<dyn OnboardingCapacityAdmitter>,
    lease: Option<GrantedOnboardingCapacityLease>,
}

impl GrantedLeaseGuard {
    fn new(
        admitter: Arc<dyn OnboardingCapacityAdmitter>,
        lease: GrantedOnboardingCapacityLease,
    ) -> Self {
        Self {
            admitter,
            lease: Some(lease),
        }
    }

    fn run_id(&self) -> RunId {
        self.lease
            .as_ref()
            .expect("GrantedLeaseGuard lease already transferred")
            .run_id
    }

    fn transfer_lease(&mut self) -> GrantedOnboardingCapacityLease {
        self.lease
            .take()
            .expect("GrantedLeaseGuard lease already transferred")
    }

    async fn release_now(mut self) {
        if let Some(lease) = self.lease.clone()
            && tokio::time::timeout(
                Duration::from_secs(10),
                self.admitter.release_lease(lease),
            )
            .await
            .is_ok()
        {
            // Disarm ONLY AFTER the awaited release finishes without timing out so both
            // external cancellation AND 10s timeouts trigger `Drop`'s detached release!
            self.lease = None;
        }
    }
}

impl Drop for GrantedLeaseGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            let admitter = Arc::clone(&self.admitter);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        admitter.release_lease(lease),
                    )
                    .await;
                });
            }
        }
    }
}

/// Acquire a capacity lease and IMMEDIATELY wrap it in an armed [`GrantedLeaseGuard`] on the same
/// poll without any intermediate `.await`, closing the handoff gap between `acquire_lease` grant
/// and [`RunnerBackendReconcileDropGuard`] arming.
async fn acquire_guarded_lease(
    admitter: Arc<dyn OnboardingCapacityAdmitter>,
    request: OnboardingCapacityLeaseRequest,
    deadline: Instant,
) -> Result<GrantedLeaseGuard, OnboardingCapacityError> {
    let granted = admitter.acquire_lease(request, deadline).await?;
    Ok(GrantedLeaseGuard::new(admitter, granted))
}

#[allow(clippy::too_many_arguments)]
async fn execute_admitted_with_deadline_and_reconcile(
    backend: Arc<dyn RunnerBackend>,
    admitted: &AdmittedExecutionPlan,
    workload: RunnerWorkload,
    ownership: ResourceOwnership,
    admitter: Arc<dyn OnboardingCapacityAdmitter>,
    mut lease_guard: GrantedLeaseGuard,
    heartbeat_state_dir: Option<PathBuf>,
    heartbeat_refresh_interval: Duration,
    deadline: Instant,
) -> (Result<ExecutionOutcome, RunnerError>, bool) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        lease_guard.release_now().await;
        return (
            Err(RunnerError::Cancelled {
                reason: "disposable runner step exceeded bounded timeout ceiling".into(),
            }),
            true,
        );
    }

    let run_id = admitted.run_id;
    let cancel = CancellationToken::new();

    // Create/refresh `<state_dir>/active-runs/<run_id>.onboarding-heartbeat` immediately BEFORE
    // launching `RunnerBackend::execute` and refresh periodically so `OrphanReaper` preserves
    // live long-running onboarding dry-runs beyond the 2m grace window.
    // `lease_guard` remains armed across this `.await` so any abort releases the granted lease!
    // Fail closed BEFORE launching any Runner if initial heartbeat creation fails.
    if let Some(ref state_dir) = heartbeat_state_dir {
        let init_dir = state_dir.clone();
        let touch_res = tokio::task::spawn_blocking(move || {
            touch_onboarding_heartbeat(&init_dir, run_id)
        })
        .await;
        match touch_res {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                lease_guard.release_now().await;
                return (
                    Err(RunnerError::VerificationFailed {
                        reason: format!(
                            "failed to create initial onboarding dry-run heartbeat marker in '{}': {err}",
                            state_dir.display()
                        ),
                    }),
                    false,
                );
            }
            Err(join_err) => {
                lease_guard.release_now().await;
                return (
                    Err(RunnerError::VerificationFailed {
                        reason: format!(
                            "initial onboarding dry-run heartbeat task panicked: {join_err}"
                        ),
                    }),
                    false,
                );
            }
        }
    }

    let heartbeat_failed_flag = Arc::new(AtomicBool::new(false));
    let heartbeat_failure_reason: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
    let heartbeat_task = heartbeat_state_dir.as_ref().map(|state_dir| {
        let dir = state_dir.clone();
        let cancel_for_hb = cancel.clone();
        let hb_failed_for_task = Arc::clone(&heartbeat_failed_flag);
        let hb_reason_for_task = Arc::clone(&heartbeat_failure_reason);
        let refresh_every = heartbeat_refresh_interval.max(Duration::from_millis(5));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(refresh_every);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                let touch_dir = dir.clone();
                let touch_res = tokio::task::spawn_blocking(move || {
                    touch_onboarding_heartbeat(&touch_dir, run_id)
                })
                .await;
                let err_reason = match touch_res {
                    Ok(Ok(_)) => None,
                    Ok(Err(err)) => Some(format!(
                        "failed to refresh onboarding dry-run heartbeat marker in '{}': {err}",
                        dir.display()
                    )),
                    Err(join_err) => Some(format!(
                        "onboarding dry-run heartbeat refresh task panicked: {join_err}"
                    )),
                };
                if let Some(reason) = err_reason {
                    tracing::error!(
                        run_id = %run_id,
                        state_dir = %dir.display(),
                        reason = %reason,
                        "onboarding dry-run heartbeat renewal failed; cancelling Runner immediately before 120s TTL expiry"
                    );
                    if let Ok(mut slot) = hb_reason_for_task.lock() {
                        *slot = Some(reason);
                    }
                    hb_failed_for_task.store(true, Ordering::SeqCst);
                    cancel_for_hb.cancel();
                    break;
                }
            }
        })
    });

    // Synchronous zero-gap handoff from `GrantedLeaseGuard` into `RunnerBackendReconcileDropGuard`.
    let granted_lease = lease_guard.transfer_lease();
    let mut guard = RunnerBackendReconcileDropGuard::new(
        Arc::clone(&backend),
        ownership.clone(),
        cancel.clone(),
        Arc::clone(&admitter),
        granted_lease,
        heartbeat_state_dir.clone(),
        run_id,
        heartbeat_task.as_ref().map(|h| h.abort_handle()),
    );

    let timed_out_flag = Arc::new(AtomicBool::new(false));
    let timed_out_for_timer = Arc::clone(&timed_out_flag);
    let cancel_for_timer = cancel.clone();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(remaining).await;
        timed_out_for_timer.store(true, Ordering::SeqCst);
        cancel_for_timer.cancel();
    });

    let outer_limit = remaining.saturating_add(Duration::from_millis(250));
    let exec_res = match tokio::time::timeout(
        outer_limit,
        backend.execute(admitted, workload, cancel.clone()),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => {
            timed_out_flag.store(true, Ordering::SeqCst);
            cancel.cancel();
            Err(RunnerError::Cancelled {
                reason: "disposable runner execution timed out".into(),
            })
        }
    };
    timer.abort();
    if let Some(hb) = heartbeat_task {
        hb.abort();
    }

    let timed_out = timed_out_flag.load(Ordering::SeqCst);
    let heartbeat_renewal_failed = heartbeat_failed_flag.load(Ordering::SeqCst);

    // Spec #3 (Strict Cleanup-Before-Release):
    // - `Ok(_)` (not timed out & heartbeat healthy): `RunnerBackend::execute` guarantees
    //   container/VM removal already succeeded (otherwise it returns `Err(RunnerError::CleanupFailed)`).
    // - `Err(RunnerError::StaleExecutionPlan { .. })` (not timed out & heartbeat healthy): aborted before launch.
    // - ANY other `Err(_)` (including `CleanupFailed`, timeout, cancel, or execution error),
    //   `timed_out`, OR `heartbeat_renewal_failed`: MUST invoke `backend.reconcile(&ownership)` and
    //   CHECK its `Result`!
    let needs_reconcile = match &exec_res {
        Ok(_) => timed_out || heartbeat_renewal_failed,
        Err(RunnerError::StaleExecutionPlan { .. }) => timed_out || heartbeat_renewal_failed,
        Err(_) => true,
    };

    let cleanup_result: Result<(), RunnerError> = if needs_reconcile {
        match tokio::time::timeout(Duration::from_secs(10), backend.reconcile(&ownership)).await {
            Ok(Ok(outcome)) if outcome.errors.is_empty() => Ok(()),
            Ok(Ok(outcome)) => Err(RunnerError::CleanupFailed {
                runner_name: run_id.runner_name(),
                reason: format!(
                    "reconcile reported cleanup errors (retaining capacity lease for OrphanReaper): {}",
                    outcome.errors.join("; ")
                ),
            }),
            Ok(Err(reconcile_err)) => Err(RunnerError::CleanupFailed {
                runner_name: run_id.runner_name(),
                reason: format!(
                    "reconcile failed after runner error (retaining capacity lease for OrphanReaper): {reconcile_err}"
                ),
            }),
            Err(_) => Err(RunnerError::CleanupFailed {
                runner_name: run_id.runner_name(),
                reason: "reconcile timed out after 10s (retaining capacity lease for OrphanReaper)"
                    .to_string(),
            }),
        }
    } else {
        Ok(())
    };

    match cleanup_result {
        Ok(()) => {
            // Strictly AFTER confirmed cleanup: remove heartbeat marker and release capacity lease.
            if let Some(state_dir) = heartbeat_state_dir {
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = remove_onboarding_heartbeat(&state_dir, run_id) {
                        tracing::warn!(
                            run_id = %run_id,
                            state_dir = %state_dir.display(),
                            error = %err,
                            "failed to remove onboarding dry-run heartbeat marker after cleanup"
                        );
                    }
                })
                .await;
            }
            if let Some(lease) = guard.disarm_and_take_lease() {
                GrantedLeaseGuard::new(Arc::clone(&admitter), lease)
                    .release_now()
                    .await;
            }
            if heartbeat_renewal_failed {
                let reason = heartbeat_failure_reason
                    .lock()
                    .ok()
                    .and_then(|mut slot| slot.take())
                    .unwrap_or_else(|| {
                        "onboarding dry-run heartbeat renewal failed; Runner cancelled and reconciled"
                            .to_string()
                    });
                return (Err(RunnerError::VerificationFailed { reason }), false);
            }
            (exec_res, timed_out)
        }
        Err(cleanup_err) => {
            // CRITICAL: Cleanup/reconciliation failed or timed out — DO NOT release the capacity
            // lease while the container/VM may still hold host RAM/slots! Leave the lease held for
            // `OrphanReaper` to reap the live Runner and then release the lease safely.
            guard.disarm_without_release();
            tracing::error!(
                run_id = %run_id,
                error = %cleanup_err,
                "disposable onboarding Runner cleanup failed; retaining capacity lease for OrphanReaper"
            );
            (Err(cleanup_err), false)
        }
    }
}

/// Persist ONLY the immutable committed CI workflow blobs (`.github/workflows/*`,
/// `.forgejo/workflows/*`) at the exact verified `base_sha` into
/// `<state_dir>/onboarding-dry-run-workflows/...` atomically (Round-32 Standards P2-2). Never
/// writes `.tsf.toml`, overlays, or mutable `<sha>.meta.json` (which is promoted strictly under
/// the generation-fenced receipt lock in `publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch`,
/// Round-40 Standards P2-1), and never populates `onboarding-workspaces/` (which belongs exclusively
/// to `/inspect`).
fn persist_dry_run_pinned_workflows_from_git_checkout(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    checkout_dir: &Path,
) -> Result<(), String> {
    let Some(target_dir) = onboarding_dry_run_workflows_dir(state_dir, owner, repo, base_sha)
    else {
        return Err(format!(
            "invalid dry-run workflow cache coordinates '{owner}/{repo}@{base_sha}'"
        ));
    };
    if target_dir.is_dir() {
        return Ok(());
    }
    let repo_dir = target_dir
        .parent()
        .ok_or_else(|| "invalid dry-run workflow cache parent".to_string())?;
    let blobs = tsf_adapters::ci_workflow_parser::read_committed_ci_workflow_blobs_from_git(
        checkout_dir,
        base_sha,
    )
    .map_err(|e| {
        format!(
            "failed to read committed CI workflow blobs at '{owner}/{repo}@{base_sha}' for dry-run cache: {e}"
        )
    })?;
    fs::create_dir_all(repo_dir).map_err(|e| {
        format!(
            "failed to create dry-run workflow cache root '{}': {e}",
            repo_dir.display()
        )
    })?;
    let _ = fs::set_permissions(repo_dir, fs::Permissions::from_mode(0o700));

    let rand = random_hex(8).map_err(|e| {
        format!("failed to generate staging suffix for dry-run workflow cache: {e}")
    })?;
    let staging_dir = repo_dir.join(format!(".staging-{base_sha}-{}", rand.as_str()));
    fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("failed to create dry-run workflow cache staging dir: {e}"))?;
    let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));

    for (rel_path, bytes) in &blobs {
        if let Err(err) = write_confined_file(&staging_dir, Path::new(rel_path), bytes) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(format!(
                "failed to persist committed CI workflow '{rel_path}' into dry-run cache: {err}"
            ));
        }
        let _ = fs::set_permissions(staging_dir.join(rel_path), fs::Permissions::from_mode(0o444));
    }

    if let Err(err) = fs::rename(&staging_dir, &target_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        if !target_dir.is_dir() {
            return Err(format!(
                "failed to promote dry-run workflow cache '{}': {err}",
                target_dir.display()
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn prepare_pinned_scratch_checkout(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    tsf_toml: &str,
    extra_files: &BTreeMap<String, String>,
    gh_bin: Option<&Path>,
    remote_url_override: Option<&str>,
    hostname: Option<&str>,
) -> Result<(ScratchTempDir, PathBuf, Result<String, String>), String> {
    let scratch = ScratchTempDir::new("onboard-dry-run")?;
    let workspace = scratch.path().join("workspace");
    fs::create_dir_all(&workspace)
        .map_err(|e| format!("failed to create dry-run scratch workspace: {e}"))?;

    let remote_url = remote_url_override
        .map(str::to_string)
        .or_else(|| {
            std::env::var("TSF_ONBOARD_GIT_REMOTE_OVERRIDE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| crate::project::github_clone_url(owner, repo));
    let auth = crate::project::resolve_onboard_git_auth_for_host(
        state_dir,
        &remote_url,
        owner,
        repo,
        gh_bin,
        hostname,
    );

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

    let fetch_out = build_safe_git_command_with_bin(Path::new("git"), &auth, Some(&remote_url))
        .arg("-C")
        .arg(&workspace)
        .args(["fetch", "--depth", "1", "origin", base_sha])
        .output()
        .map_err(|e| format!("failed to fetch pinned base_sha '{base_sha}': {e}"))?;
    if !fetch_out.status.success() {
        return Err(format!(
            "git fetch pinned base_sha '{base_sha}' failed: {}",
            scrub_git_output_with_auth(&String::from_utf8_lossy(&fetch_out.stderr), &auth, 2048)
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

    // Round-18 Standards P2-1 & Round-20 Standards P2-1: Resolve the remote repository's
    // authoritative default branch via `git ls-remote --symref <remote_url> HEAD` during direct
    // wizard dry-runs, propagating spawn/exit/parse errors fail-closed (NEVER swallowing them
    // via `.ok()` or silently falling back to candidate `base_branch`!).
    let remote_default_branch_res: Result<String, String> = (|| {
        let out = build_safe_git_command_with_bin(Path::new("git"), &auth, Some(&remote_url))
            .args(["ls-remote", "--symref", &remote_url, "HEAD"])
            .output()
            .map_err(|e| format!("failed to spawn git ls-remote --symref for default branch: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git ls-remote --symref failed with status {}: {}",
                out.status,
                scrub_git_output_with_auth(&String::from_utf8_lossy(&out.stderr), &auth, 1024)
            ));
        }
        let stdout = String::from_utf8(out.stdout).map_err(|e| {
            format!("git ls-remote --symref returned non-UTF-8 output: {e}")
        })?;
        parse_ls_remote_default_branch_and_head(&stdout)
            .0
            .ok_or_else(|| {
                "git ls-remote --symref output did not include a valid HEAD symref default branch"
                    .to_string()
            })
    })();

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

    // Round-32 Standards P2-2: Persist the exact committed CI workflow blobs at `base_sha`
    // (BEFORE overlaying candidate `.tsf.toml` / `extra_files`) into the dedicated dry-run
    // workflow cache so first-time onboarding dry-run -> enrollment / config-PR approval
    // verification ALWAYS has an authoritative committed workflow source even without a prior
    // `/inspect` call or host bare mirror (without masquerading as a full `/inspect` snapshot!).
    persist_dry_run_pinned_workflows_from_git_checkout(
        state_dir, owner, repo, base_sha, &workspace,
    )?;

    if (tsf_toml.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
        return Err(format!(
            "proposed .tsf.toml ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
            tsf_toml.len()
        ));
    }
    // P1 #1: Overlay the candidate `.tsf.toml` AND any reviewed `extra_files` (`AGENTS.md`,
    // `.tsf/watches/*`) strictly via symlink-rejecting confined writes so dry-run checks execute
    // against the EXACT proposed tree (P1-1)!
    write_confined_file(&workspace, Path::new(".tsf.toml"), tsf_toml.as_bytes())
        .map_err(|e| format!("failed to overlay candidate .tsf.toml safely: {e}"))?;
    if !extra_files.is_empty() {
        validate_config_pr_extra_files(extra_files)
            .map_err(|e| format!("invalid extra_files for dry-run scratch checkout: {e}"))?;
        for (rel_path, content) in extra_files {
            write_confined_file(&workspace, Path::new(rel_path), content.as_bytes()).map_err(
                |e| format!("failed to overlay candidate extra file '{rel_path}' safely: {e}"),
            )?;
        }
    }
    // Defense-in-depth: strip any `.git/hooks` directory before archiving into a Runner tar stream.
    let _ = fs::remove_dir_all(workspace.join(".git").join("hooks"));
    Ok((scratch, workspace, remote_default_branch_res))
}

/// Build independent `[preflight]` step invocations (`(step_name, shell_command)`).
///
/// P1 #7: Each `[preflight].require_bins` probe and each `[preflight].commands` entry MUST
/// execute in its own dedicated shell invocation (`sh -eu -c <cmd>`) — NEVER concatenated into
/// a single shell where an early `exit 0` could skip subsequent commands!
fn build_preflight_steps(cfg: &RepoConfig) -> Vec<(String, String)> {
    let Some(preflight) = cfg.preflight.as_ref() else {
        return Vec::new();
    };
    let mut steps = Vec::new();
    for bin in &preflight.require_bins {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            // Quote safely using single quotes.
            let escaped = trimmed.replace('\'', "'\\''");
            steps.push((
                format!("preflight:bin:{trimmed}"),
                format!("command -v '{escaped}' >/dev/null 2>&1"),
            ));
        }
    }
    for (idx, cmd) in preflight.commands.iter().enumerate() {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            steps.push((format!("preflight:cmd:{}", idx + 1), trimmed.to_string()));
        }
    }
    steps
}

/// Execute the disposable `macos-xcode` Tart dry-run sequence inside a booted VM via `run_in_vm`:
/// 1. **Gate-0 (P1 #6)**: Execute `security find-identity -v -p codesigning` and verify ZERO Apple
///    Developer / Distribution signing certificates exist BEFORE running ANY untrusted repository
///    `[preflight]` or `[[checks]]` command (failing closed immediately if any identity is found!).
/// 2. **Independent `[preflight]` steps (P1 #7)**: Execute each `[preflight].require_bins` and
///    `[preflight].commands` entry in its own dedicated shell invocation.
/// 3. **`[[checks]]` steps**: Execute each declared check independently.
pub fn run_macos_tart_dry_run_steps<F>(
    repo_cfg: &RepoConfig,
    mut run_in_vm: F,
) -> Result<OnboardingDryRunExecutionOutput, String>
where
    F: FnMut(&str) -> Result<(i32, String, u64), String>,
{
    // Gate-0 (P1 #6): Verify zero Apple signing identities BEFORE any untrusted repo command!
    let (cert_code, cert_out, _cert_duration_ms) =
        run_in_vm("security find-identity -v -p codesigning")?;
    if cert_code != 0 {
        return Err(format!(
            "refusing macos-xcode dry-run: Gate-0 `security find-identity -v -p codesigning` exited {cert_code}: {}",
            truncate_and_scrub(&cert_out, 512)
        ));
    }
    if let Err(detail) = verify_zero_codesign_identities(&cert_out) {
        return Err(format!(
            "refusing macos-xcode dry-run: Gate-0 zero-Apple-certs check failed ({detail})"
        ));
    }

    let mut results = Vec::new();
    for (step_name, step_script) in build_preflight_steps(repo_cfg) {
        let (code, output, duration_ms) = run_in_vm(&step_script)?;
        let passed = code == 0;
        results.push(OnboardingDryRunCheckResult {
            name: step_name,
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
    for check in &repo_cfg.checks {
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

    Ok(OnboardingDryRunExecutionOutput {
        runner_isolation: "disposable_runner".to_string(),
        preflight_passed: true,
        checks_passed,
        check_results: results,
    })
}

type OnboardingRegistryContext = (
    Arc<RunnerBackendRegistry>,
    BTreeMap<String, CapacityGroupBudget>,
    CapacityBudget,
);

impl LiveDisposableOnboardingDryRunExecutor {
    fn resolve_admitter(
        &self,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
    ) -> Arc<dyn OnboardingCapacityAdmitter> {
        if let Some(admitter) = &self.capacity_admitter {
            Arc::clone(admitter)
        } else if let Some(admitter) = admitter_override {
            admitter
        } else {
            shared_local_capacity_admission_guard()
        }
    }

    /// Construct a default [`RunnerBackendRegistry`], [`CapacityGroupBudget`] map, and unified
    /// [`CapacityBudget`] from the executor's configured binaries/images (used when
    /// `<state_dir>/host.toml` is absent).
    fn build_default_registry_and_groups(&self, include_macos: bool) -> OnboardingRegistryContext {
        let mut reg = RunnerBackendRegistry::new();
        let linux_platform = RunnerPlatformConfig {
            id: PlatformId("studio-linux-base".to_string()),
            adapter: RunnerAdapterKind::Docker,
            runtime: Some("orbstack".to_string()),
            image: Some(self.linux_image.clone()),
            allow_mutable_tag: true,
            base_image: None,
            capacity_group: "studio-linux".to_string(),
            os: RunnerOs::Linux,
            arch: RunnerArch::Arm64,
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: BTreeSet::from([
                "arm64".to_string(),
                "linux".to_string(),
                "python3".to_string(),
                "rust".to_string(),
                "zig".to_string(),
            ]),
        };
        reg.register(Arc::new(DockerRunnerBackend::new(
            linux_platform,
            Some(self.docker_bin.clone()),
        )));

        let mut groups = BTreeMap::from([(
            "studio-linux".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 6,
                is_macos_guest: false,
            },
        )]);

        if include_macos {
            let macos_platform = RunnerPlatformConfig {
                id: PlatformId("studio-macos-xcode".to_string()),
                adapter: RunnerAdapterKind::TartMacos,
                runtime: None,
                image: None,
                allow_mutable_tag: false,
                base_image: Some(self.tart_base_image.clone()),
                capacity_group: "studio-macos".to_string(),
                os: RunnerOs::Macos,
                arch: RunnerArch::Arm64,
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                capabilities: BTreeSet::from([
                    "arm64".to_string(),
                    "ios-simulator".to_string(),
                    "macos".to_string(),
                    "xcode".to_string(),
                ]),
            };
            reg.register(Arc::new(TartMacosRunnerBackend::new(
                macos_platform,
                Some(self.tart_bin.clone()),
                Some(self.softnet_bin.clone()),
            )));
            groups.insert(
                "studio-macos".to_string(),
                CapacityGroupBudget {
                    memory_mib: 48 * 1024,
                    max_concurrent_runs: MAX_MACOS_SLOTS,
                    is_macos_guest: true,
                },
            );
        }

        let budget = CapacityBudget {
            macos_slots: MAX_MACOS_SLOTS,
            capacity_groups: groups.clone(),
            ..CapacityBudget::default()
        };
        (Arc::new(reg), groups, budget)
    }

    /// Resolve the active [`RunnerBackendRegistry`], capacity group budgets, and unified
    /// [`CapacityBudget`] from `registry_override`, `<state_dir>/host.toml` (fail-closed on
    /// symlink or parse errors), or the synthesized host defaults.
    fn build_registry_and_groups(&self, state_dir: &Path) -> Result<OnboardingRegistryContext, String> {
        if let Some(reg) = &self.registry_override {
            let mut groups = match &self.capacity_groups_override {
                Some(g) => g.clone(),
                None => {
                    let mut g = BTreeMap::from([
                        (
                            "studio-linux".to_string(),
                            CapacityGroupBudget {
                                memory_mib: 48 * 1024,
                                max_concurrent_runs: 6,
                                is_macos_guest: false,
                            },
                        ),
                        (
                            "studio-linux-vm".to_string(),
                            CapacityGroupBudget {
                                memory_mib: 12 * 1024,
                                max_concurrent_runs: 1,
                                is_macos_guest: false,
                            },
                        ),
                        (
                            "studio-macos".to_string(),
                            CapacityGroupBudget {
                                memory_mib: 48 * 1024,
                                max_concurrent_runs: MAX_MACOS_SLOTS,
                                is_macos_guest: true,
                            },
                        ),
                    ]);
                    for id in reg.platform_ids() {
                        if let Some(backend) = reg.get(&id) {
                            let cfg = backend.platform_config();
                            let is_macos = cfg.adapter == RunnerAdapterKind::TartMacos;
                            g.entry(cfg.capacity_group.clone()).or_insert(CapacityGroupBudget {
                                memory_mib: 48 * 1024,
                                max_concurrent_runs: if is_macos { MAX_MACOS_SLOTS } else { 6 },
                                is_macos_guest: is_macos,
                            });
                        }
                    }
                    g
                }
            };
            for group in groups.values_mut() {
                if group.is_macos_guest {
                    group.max_concurrent_runs = group.max_concurrent_runs.min(MAX_MACOS_SLOTS);
                }
            }
            let host_path = state_dir.join("host.toml");
            let mut budget = match fs::symlink_metadata(&host_path) {
                Ok(meta) if !meta.file_type().is_symlink() => fs::read_to_string(&host_path)
                    .ok()
                    .and_then(|raw| HostConfig::from_toml_str(&raw).ok())
                    .map(|cfg| CapacityBudget::from(&cfg))
                    .unwrap_or_default(),
                _ => CapacityBudget::default(),
            };
            budget.capacity_groups = groups.clone();
            return Ok((Arc::clone(reg), groups, budget));
        }

        let host_path = state_dir.join("host.toml");
        match fs::symlink_metadata(&host_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                Ok(self.build_default_registry_and_groups(true))
            }
            Err(e) => Err(format!("failed to stat {}: {e}", host_path.display())),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked host.toml at {}",
                        host_path.display()
                    ));
                }
                let raw = fs::read_to_string(&host_path)
                    .map_err(|e| format!("failed to read {}: {e}", host_path.display()))?;
                let host_cfg = HostConfig::from_toml_str(&raw)
                    .map_err(|e| format!("failed to parse {}: {e}", host_path.display()))?;
                let platforms = host_cfg.effective_runner_platforms();
                let budget = CapacityBudget::from(&host_cfg);
                let groups = budget.capacity_groups.clone();

                let onboarding_ledger = tsf_adapters::ledger::RunsLedger::open(
                    state_dir.join("runs-ledger.db"),
                )
                .ok()
                .map(|l| Arc::new(std::sync::Mutex::new(l)));

                let registry = if host_cfg.runner_platforms.is_empty()
                    && (self.linux_image != DEFAULT_LINUX_RUNNER_IMAGE
                        || self.tart_base_image != DEFAULT_ONBOARDING_TART_BASE_IMAGE)
                {
                    let mut reg = RunnerBackendRegistry::new();
                    for mut platform in platforms {
                        match platform.adapter {
                            RunnerAdapterKind::Docker => {
                                platform.image = Some(self.linux_image.clone());
                                reg.register(Arc::new(DockerRunnerBackend::new(
                                    platform,
                                    Some(self.docker_bin.clone()),
                                )));
                            }
                            RunnerAdapterKind::TartMacos => {
                                platform.base_image = Some(self.tart_base_image.clone());
                                reg.register(Arc::new(TartMacosRunnerBackend::new(
                                    platform,
                                    Some(self.tart_bin.clone()),
                                    Some(self.softnet_bin.clone()),
                                )));
                            }
                            RunnerAdapterKind::TartLinux => {
                                let mut backend = TartLinuxRunnerBackend::new(
                                    platform,
                                    Some(self.tart_bin.clone()),
                                    Some(self.softnet_bin.clone()),
                                );
                                if let Some(ref ledger) = onboarding_ledger {
                                    backend = backend.with_ledger(Arc::clone(ledger));
                                }
                                reg.register(Arc::new(backend));
                            }
                        }
                    }
                    reg
                } else {
                    RunnerBackendRegistry::from_host_config_with_ledger(
                        &host_cfg,
                        Some(self.docker_bin.clone()),
                        Some(self.tart_bin.clone()),
                        Some(self.softnet_bin.clone()),
                        onboarding_ledger,
                    )
                };
                Ok((Arc::new(registry), groups, budget))
            }
        }
    }

    /// Execute one isolated Linux Docker dry-run step exclusively through [`RunnerBackendRegistry`]
    /// -> [`DockerRunnerBackend`] under capacity admission with deadline-driven cancellation and
    /// guaranteed [`RunnerBackend::reconcile`] + capacity lease release on exit, error, or drop.
    ///
    /// Returns `(exit_code, output, duration_ms, timed_out, container_name)`.
    pub async fn run_disposable_docker_step(
        &self,
        workspace: &Path,
        pool: RunnerPool,
        script: &str,
        deadline: Instant,
    ) -> Result<(i32, String, u64, bool, String), String> {
        if pool == RunnerPool::MacosXcode {
            return Err(
                "macos-xcode dry-runs MUST run inside a disposable Tart VM, never Docker".into(),
            );
        }
        let started = Instant::now();
        let workspace_buf = workspace.to_path_buf();
        let workspace_tar =
            tokio::task::spawn_blocking(move || create_workspace_tar_bytes(&workspace_buf))
                .await
                .map_err(|e| format!("workspace archive task failed: {e}"))??;

        let (registry, groups, budget) = self.build_default_registry_and_groups(false);
        let req = portable_requirements_from_v1_pool(pool);
        let resolved = registry
            .resolve_plan(
                &req,
                &groups,
                MAX_DRY_RUN_TIMEOUT_MINUTES,
                Some(req.timeout_minutes),
            )
            .await
            .map_err(|e| format!("failed to resolve Docker RunnerBackend execution plan: {e}"))?;
        let backend = Arc::clone(
            registry
                .get(&resolved.platform_id)
                .ok_or_else(|| format!("missing platform '{}'", resolved.platform_id))?,
        );
        let run_id = mint_onboarding_run_id()?;
        let container_name = run_id.runner_name();
        let workitem_id = format!("onboarding/dry-run/step/{run_id}");
        let owner_workflow_id = format!("{ONBOARDING_WORKFLOW_ID_PREFIX}{run_id}");
        let admitter = self.resolve_admitter(None);
        let lease_guard = acquire_guarded_lease(
            Arc::clone(&admitter),
            OnboardingCapacityLeaseRequest {
                lease: LeaseRequest {
                    run_id,
                    pool,
                    cli_slot: None,
                    fallback_cli_slot: None,
                    workitem_id: Some(workitem_id.clone()),
                    project_id: "onboarding/dry-run-step".to_string(),
                    max_project_workitems: u32::MAX,
                    priority: LeasePriority::P2,
                    maintenance_barrier: false,
                    trusted_macos_release: false,
                    capacity_group: Some(resolved.capacity_group.0.clone()),
                    memory_mib: Some(
                        u32::try_from(resolved.allocation.memory_mib).unwrap_or(u32::MAX),
                    ),
                },
                owner_workflow_id: owner_workflow_id.clone(),
                budget,
            },
            deadline,
        )
        .await
        .map_err(|e| e.to_string())?;
        let admitted = AdmittedExecutionPlan {
            run_id: lease_guard.run_id(),
            workitem_id: Some(workitem_id.clone()),
            owner_workflow_id: Some(owner_workflow_id.clone()),
            plan: resolved,
        };
        let ownership = ResourceOwnership {
            run_id: Some(run_id),
            workitem_id: Some(workitem_id),
            owner_workflow_id: Some(owner_workflow_id),
            active_run_ids: BTreeSet::new(),
        };
        let workload = RunnerWorkload::OnboardingDryRun(OnboardingDryRunWorkload {
            group_name: "step".to_string(),
            workspace_tar: Some(workspace_tar),
            caches: Vec::new(),
            env: Vec::new(),
            prep_commands: Vec::new(),
            checks: vec![CheckStepConfig {
                name: "step".to_string(),
                tier: CheckTier::Hermetic,
                cmd: script.to_string(),
            }],
            artifacts_on_failure: Vec::new(),
            max_output_bytes: MAX_DRY_RUN_CHECK_OUTPUT_BYTES * 2,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            options: Default::default(),
        });

        let (exec_res, timed_out) = execute_admitted_with_deadline_and_reconcile(
            backend,
            &admitted,
            workload,
            ownership,
            admitter,
            lease_guard,
            None,
            self.heartbeat_refresh_interval
                .unwrap_or(ONBOARDING_HEARTBEAT_REFRESH_INTERVAL),
            deadline,
        )
        .await;

        if timed_out {
            return Ok((
                124,
                "disposable runner step timed out before completing".to_string(),
                started.elapsed().as_millis() as u64,
                true,
                container_name,
            ));
        }
        let outcome =
            exec_res.map_err(|e| format!("disposable Docker RunnerBackend failed: {e}"))?;
        let (exit_code, raw_output) = outcome
            .steps
            .last()
            .map(|s| (s.exit_code.unwrap_or(-1), s.output.as_str()))
            .unwrap_or((outcome.exit_code.unwrap_or(-1), outcome.combined_output.as_str()));
        Ok((
            exit_code,
            truncate_and_scrub(raw_output, MAX_DRY_RUN_CHECK_OUTPUT_BYTES),
            outcome.duration_ms.max(started.elapsed().as_millis() as u64),
            false,
            container_name,
        ))
    }

    async fn execute_dry_run_via_runner_backend(
        &self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
        extra_files: BTreeMap<String, String>,
        hostname: Option<String>,
    ) -> Result<OnboardingDryRunEvidenceResult, String> {
        let gh_bin = self.gh_bin.clone();
        let remote_url_override = self.remote_url_override.clone();
        let state_dir_for_git = input.state_dir.clone();
        let owner_for_git = input.owner.clone();
        let repo_for_git = input.repo.clone();
        let base_sha_for_git = input.base_sha.clone();
        let tsf_toml_for_git = input.tsf_toml.clone();
        let base_branch_for_git = input.repo_cfg.git.base_branch.clone();

        struct PreparedDryRunWorkspace {
            tar: Vec<u8>,
            pinned_workflows: Vec<ParsedCiWorkflow>,
            default_branch: Option<String>,
        }
        let PreparedDryRunWorkspace {
            tar: workspace_tar,
            pinned_workflows,
            default_branch: scratch_default_branch,
        } = tokio::task::spawn_blocking(move || -> Result<PreparedDryRunWorkspace, String> {
            let (_scratch, workspace, remote_default_branch_res) = prepare_pinned_scratch_checkout(
                &state_dir_for_git,
                &owner_for_git,
                &repo_for_git,
                &base_sha_for_git,
                &tsf_toml_for_git,
                &extra_files,
                gh_bin.as_deref(),
                remote_url_override.as_deref(),
                hostname.as_deref(),
            )?;
            // Round-6 P2-2: Inspect CI workflows directly from committed Git blob bytes at
            // `base_sha_for_git` (bypassing `.gitattributes` EOL transforms) so `blob_sha256`
            // ALWAYS matches the exact committed Git blob hash!
            let pinned_workflows =
                if tsf_adapters::ci_workflow_parser::is_git_repo_or_bare_mirror(&workspace) {
                inspect_ci_workflows_from_git_commit_for_base_branch(
                    &workspace,
                    &base_sha_for_git,
                    Some(&base_branch_for_git),
                )
            } else {
                inspect_ci_workflows_from_dir_for_base_branch(
                    &workspace,
                    Some(&base_branch_for_git),
                )
            }
            .map_err(|e| {
                format!(
                    "fail-closed CI workflow inspection on pinned commit '{base_sha_for_git}' failed: {e}"
                )
            })?;
            // Round-19 Standards P1-1 & Round-20 Standards P2-1: Freshly queried
            // `remote_default_branch` MUST win over (and reject disagreement with) stale cached
            // inspection metadata or bare mirror `HEAD`, AND probe failures fail closed whenever
            // no verified authoritative default branch is available!
            let cached_default_branch =
                tsf_adapters::mcp_session::resolve_authoritative_default_branch(
                    Some(&state_dir_for_git),
                    Some(&workspace),
                    &owner_for_git,
                    &repo_for_git,
                    &base_sha_for_git,
                );
            let default_branch = match (remote_default_branch_res, cached_default_branch) {
                (Ok(remote), Some(cached)) if remote != cached => {
                    return Err(format!(
                        "stale cached repository default branch '{cached}' disagrees with freshly queried remote default branch '{remote}' — re-inspect repository before dry-run"
                    ));
                }
                (Ok(remote), _) => Some(remote),
                (Err(remote_err), _) => {
                    return Err(format!(
                        "failed to resolve authoritative remote repository default branch: {remote_err}"
                    ));
                }
            };
            let tar = create_workspace_tar_bytes(&workspace)?;
            Ok(PreparedDryRunWorkspace {
                tar,
                pinned_workflows,
                default_branch,
            })
        })
        .await
        .map_err(|e| format!("disposable dry-run checkout task join failed: {e}"))??;

        let (registry, capacity_groups, capacity_budget) =
            self.build_registry_and_groups(&input.state_dir)?;
        let admitter = self.resolve_admitter(admitter_override);
        let timeout_mins = input.timeout_minutes.clamp(1, MAX_DRY_RUN_TIMEOUT_MINUTES);
        let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_mins) * 60);
        let check_groups = input.repo_cfg.effective_check_groups();
        if check_groups.is_empty() {
            return Err("candidate .tsf.toml defines zero check groups to execute".to_string());
        }
        let is_multi_group = !input.repo_cfg.check_groups.is_empty();
        let preflight_steps = build_preflight_steps(&input.repo_cfg);

        let mut all_results: Vec<OnboardingDryRunCheckResult> = Vec::new();
        let mut group_executions: BTreeMap<String, DryRunGroupExecutionEvidence> = BTreeMap::new();
        let mut preflight_passed = true;
        let mut checks_passed = true;

        for group in &check_groups {
            let group_req = group.effective_requirements(&input.repo_cfg.runner);
            let resolved = registry
                .resolve_plan(
                    &group_req,
                    &capacity_groups,
                    timeout_mins,
                    Some(timeout_mins),
                )
                .await
                .map_err(|err| {
                    format!(
                        "failed to resolve execution plan for check group '{}': {err}",
                        group.name
                    )
                })?;

            let backend = Arc::clone(
                registry
                    .get(&resolved.platform_id)
                    .ok_or_else(|| {
                        format!(
                            "resolved platform '{}' missing from RunnerBackendRegistry",
                            resolved.platform_id
                        )
                    })?,
            );

            // Build independent prep commands:
            // 1. Gate-0 zero-Apple-certs check for macOS Tart VMs BEFORE any untrusted repo command.
            // 2. Repository `[preflight]` steps executed independently inside EVERY Check group's
            //    disposable container/VM (matching live `check.rs`, Round-7 P2-6!).
            // 3. `.tsf.toml` v2 group `prep_commands` (credential-free under verified egress blocking).
            let needs_macos_gate0 =
                backend.platform_config().adapter == RunnerAdapterKind::TartMacos
                    || (resolved.isolation == RunnerIsolationProfile::DisposableVmSoftnet
                        && group_req.os == "macos");
            let mut prep_commands: Vec<String> = Vec::new();
            let mut prep_meta: Vec<(String, String, bool)> = Vec::new();

            if needs_macos_gate0 {
                prep_commands.push(MACOS_GATE0_ZERO_CERTS_CMD.to_string());
                prep_meta.push((
                    "gate0:zero-apple-certs".to_string(),
                    "gate0".to_string(),
                    true,
                ));
            }
            for (step_name, step_cmd) in &preflight_steps {
                prep_commands.push(step_cmd.clone());
                let display_name = if is_multi_group {
                    format!("{}/{step_name}", group.name)
                } else {
                    step_name.clone()
                };
                prep_meta.push((display_name, "preflight".to_string(), false));
            }
            for (prep_idx, prep_cmd) in group.prep_commands.iter().enumerate() {
                prep_commands.push(prep_cmd.clone());
                prep_meta.push((
                    format!("prep:{}:{}", group.name, prep_idx + 1),
                    "prep".to_string(),
                    false,
                ));
            }

            let run_id = mint_onboarding_run_id()?;
            let lease_pool = if needs_macos_gate0 {
                RunnerPool::MacosXcode
            } else if resolved.allocation.memory_mib > 8 * 1024 {
                RunnerPool::LinuxHeavy
            } else {
                RunnerPool::LinuxStandard
            };
            let project_id = format!("onboarding/{}/{}", input.owner, input.repo);
            let workitem_id = format!(
                "onboarding/dry-run/{}/{}/{}",
                input.owner, input.repo, group.name
            );
            let owner_workflow_id = format!("{ONBOARDING_WORKFLOW_ID_PREFIX}{run_id}");

            // Acquire strict capacity admission BEFORE constructing `AdmittedExecutionPlan`
            // or launching any Runner (ADR-0021, unified 96 GiB budget + per-group + 2-macOS-VM cap).
            let lease_guard = acquire_guarded_lease(
                Arc::clone(&admitter),
                OnboardingCapacityLeaseRequest {
                    lease: LeaseRequest {
                        run_id,
                        pool: lease_pool,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(workitem_id.clone()),
                        project_id,
                        max_project_workitems: u32::MAX,
                        priority: LeasePriority::P2,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some(resolved.capacity_group.0.clone()),
                        memory_mib: Some(
                            u32::try_from(resolved.allocation.memory_mib).unwrap_or(u32::MAX),
                        ),
                    },
                    owner_workflow_id: owner_workflow_id.clone(),
                    budget: capacity_budget.clone(),
                },
                deadline,
            )
            .await
            .map_err(|err| {
                format!(
                    "{err} (check group '{}', capacity_group '{}')",
                    group.name, resolved.capacity_group.0
                )
            })?;

            let group_evidence = DryRunGroupExecutionEvidence {
                group_name: group.name.clone(),
                platform_id: resolved.platform_id.clone(),
                platform_revision: resolved.platform_revision.clone(),
                image_revision: resolved.image_revision.clone(),
                runner_isolation: resolved.isolation,
                legacy_pool: Some(lease_pool),
            };
            let admitted = AdmittedExecutionPlan {
                run_id: lease_guard.run_id(),
                workitem_id: Some(workitem_id.clone()),
                owner_workflow_id: Some(owner_workflow_id.clone()),
                plan: resolved,
            };
            let ownership = ResourceOwnership {
                run_id: Some(run_id),
                workitem_id: Some(workitem_id),
                owner_workflow_id: Some(owner_workflow_id),
                active_run_ids: BTreeSet::new(),
            };
            let workload = RunnerWorkload::OnboardingDryRun(OnboardingDryRunWorkload {
                group_name: group.name.clone(),
                workspace_tar: Some(workspace_tar.clone()),
                caches: input.repo_cfg.runner.caches.clone(),
                env: vec![("CI".to_string(), "true".to_string())],
                prep_commands,
                checks: group.checks.clone(),
                artifacts_on_failure: group.artifacts_on_failure.clone(),
                max_output_bytes: MAX_DRY_RUN_CHECK_OUTPUT_BYTES * 2,
                max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
                options: Default::default(),
            });

            let (exec_res, timed_out) = execute_admitted_with_deadline_and_reconcile(
                backend,
                &admitted,
                workload,
                ownership,
                Arc::clone(&admitter),
                lease_guard,
                Some(input.state_dir.clone()),
                self.heartbeat_refresh_interval
                    .unwrap_or(ONBOARDING_HEARTBEAT_REFRESH_INTERVAL),
                deadline,
            )
            .await;

            if timed_out {
                checks_passed = false;
                all_results.push(OnboardingDryRunCheckResult {
                    name: if is_multi_group {
                        format!("{}/timeout", group.name)
                    } else {
                        "timeout".to_string()
                    },
                    kind: "check".to_string(),
                    passed: false,
                    exit_code: 124,
                    duration_ms: 0,
                    output: "disposable runner step timed out before completing".to_string(),
                });
                break;
            }

            let outcome = match exec_res {
                Ok(out) => out,
                Err(err @ RunnerError::StaleExecutionPlan { .. }) => {
                    return Err(format!(
                        "StaleExecutionPlan for check group '{}': {err}",
                        group.name
                    ));
                }
                Err(err) => {
                    return Err(format!(
                        "disposable Runner backend failed for check group '{}': {err}",
                        group.name
                    ));
                }
            };

            let mut prep_cursor = 0usize;
            let mut check_cursor = 0usize;
            for step in &outcome.steps {
                if step.phase == "prep" {
                    let (display_name, kind, is_gate0) = prep_meta
                        .get(prep_cursor)
                        .cloned()
                        .unwrap_or_else(|| {
                            (
                                format!("prep:{}:{}", group.name, prep_cursor + 1),
                                "prep".to_string(),
                                false,
                            )
                        });
                    prep_cursor += 1;

                    if is_gate0 {
                        if !step.passed {
                            return Err(format!(
                                "refusing macos-xcode dry-run: Gate-0 zero-Apple-certs check failed: {}",
                                truncate_and_scrub(&step.output, 512)
                            ));
                        }
                        if let Err(detail) = verify_zero_codesign_identities(&step.output) {
                            return Err(format!(
                                "refusing macos-xcode dry-run: Gate-0 zero-Apple-certs check failed ({detail})"
                            ));
                        }
                        continue;
                    }

                    if !step.passed {
                        preflight_passed = false;
                        checks_passed = false;
                    }
                    all_results.push(OnboardingDryRunCheckResult {
                        name: display_name,
                        kind,
                        passed: step.passed,
                        exit_code: step.exit_code.unwrap_or(-1),
                        duration_ms: outcome.duration_ms,
                        output: truncate_and_scrub(&step.output, MAX_DRY_RUN_CHECK_OUTPUT_BYTES),
                    });
                } else {
                    let display_name = if is_multi_group {
                        format!("{}/{}", group.name, step.name)
                    } else {
                        step.name.clone()
                    };
                    if !step.passed {
                        checks_passed = false;
                    }
                    all_results.push(OnboardingDryRunCheckResult {
                        name: display_name,
                        kind: "check".to_string(),
                        passed: step.passed,
                        exit_code: step.exit_code.unwrap_or(-1),
                        duration_ms: outcome.duration_ms,
                        output: truncate_and_scrub(&step.output, MAX_DRY_RUN_CHECK_OUTPUT_BYTES),
                    });
                    check_cursor += 1;
                }
            }

            if !outcome.passed {
                if prep_cursor < prep_meta.len() || !preflight_passed {
                    preflight_passed = false;
                    checks_passed = false;
                } else {
                    checks_passed = false;
                }
                break;
            }
            if check_cursor != group.checks.len() {
                checks_passed = false;
                break;
            }
            group_executions.insert(group.name.clone(), group_evidence);
        }

        let all_checks_passed = preflight_passed && checks_passed;
        // Inspect live platforms through `RunnerBackendRegistry` AFTER group execution succeeds so
        // pre-execution `resolve_plan` -> `execute` image-drift checks are never perturbed (P1-1).
        // P1-8: Verify that EVERY executed group's platform_id, platform_revision, and
        // image_revision STILL match the post-run inspected descriptor (fail closed on drift!).
        let host_context = if all_checks_passed && !group_executions.is_empty() {
            let ctx = inspect_host_platforms_from_registry(&registry, capacity_groups).await;
            for (gname, ev) in &group_executions {
                let Some(desc) = ctx.platforms.iter().find(|p| p.id == ev.platform_id) else {
                    return Err(format!(
                        "StaleExecutionPlan: executed platform '{}' for check group '{gname}' disappeared before receipt publication",
                        ev.platform_id.as_str()
                    ));
                };
                if !desc.verified
                    || desc.platform_revision != ev.platform_revision
                    || desc.image_revision != ev.image_revision
                {
                    return Err(format!(
                        "StaleExecutionPlan: executed platform '{}' for check group '{gname}' drifted before receipt publication (executed platform_rev='{}' image_rev='{}', live verified={} platform_rev='{}' image_rev='{}')",
                        ev.platform_id.as_str(),
                        ev.platform_revision,
                        ev.image_revision,
                        desc.verified,
                        desc.platform_revision,
                        desc.image_revision,
                    ));
                }
            }
            Some(ctx)
        } else {
            None
        };

        let inspected_default_branch = scratch_default_branch.or_else(|| {
            tsf_adapters::mcp_session::resolve_authoritative_default_branch(
                Some(&input.state_dir),
                None,
                &input.owner,
                &input.repo,
                &input.base_sha,
            )
        });

        Ok((
            OnboardingDryRunExecutionOutput {
                runner_isolation: "disposable_runner".to_string(),
                preflight_passed,
                checks_passed: all_checks_passed,
                check_results: all_results,
            },
            OnboardingDryRunV2Evidence {
                group_executions,
                host_context,
                pinned_workflows,
                repo_default_branch: inspected_default_branch,
            },
        ))
    }
}

struct HostnamePinnedDryRunExecutor {
    inner: LiveDisposableOnboardingDryRunExecutor,
    hostname: String,
}

impl OnboardingDryRunExecutor for HostnamePinnedDryRunExecutor {
    fn execute_dry_run<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        let executor = self.inner.clone();
        let hostname = Some(self.hostname.clone());
        Box::pin(async move {
            let (out, _) = executor
                .execute_dry_run_via_runner_backend(input, None, BTreeMap::new(), hostname)
                .await?;
            Ok(out)
        })
    }

    fn execute_dry_run_with_admitter<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        let executor = self.inner.clone();
        let hostname = Some(self.hostname.clone());
        Box::pin(async move {
            let (out, _) = executor
                .execute_dry_run_via_runner_backend(
                    input,
                    admitter_override,
                    BTreeMap::new(),
                    hostname,
                )
                .await?;
            Ok(out)
        })
    }

    fn execute_dry_run_with_admitter_and_evidence<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
        extra_files: BTreeMap<String, String>,
    ) -> BoxOnboardingDryRunEvidenceFuture<'a> {
        let executor = self.inner.clone();
        let hostname = Some(self.hostname.clone());
        Box::pin(async move {
            executor
                .execute_dry_run_via_runner_backend(input, admitter_override, extra_files, hostname)
                .await
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingDryRunExecutor>> {
        Some(Arc::new(HostnamePinnedDryRunExecutor {
            inner: self.inner.clone(),
            hostname: hostname.to_string(),
        }))
    }
}

impl OnboardingDryRunExecutor for LiveDisposableOnboardingDryRunExecutor {
    fn execute_dry_run<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        let executor = self.clone();
        Box::pin(async move {
            let (out, _) = executor
                .execute_dry_run_via_runner_backend(input, None, BTreeMap::new(), None)
                .await?;
            Ok(out)
        })
    }

    fn execute_dry_run_with_admitter<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        let executor = self.clone();
        Box::pin(async move {
            let (out, _) = executor
                .execute_dry_run_via_runner_backend(
                    input,
                    admitter_override,
                    BTreeMap::new(),
                    None,
                )
                .await?;
            Ok(out)
        })
    }

    fn execute_dry_run_with_admitter_and_evidence<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn OnboardingCapacityAdmitter>>,
        extra_files: BTreeMap<String, String>,
    ) -> BoxOnboardingDryRunEvidenceFuture<'a> {
        let executor = self.clone();
        Box::pin(async move {
            executor
                .execute_dry_run_via_runner_backend(input, admitter_override, extra_files, None)
                .await
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingDryRunExecutor>> {
        Some(Arc::new(HostnamePinnedDryRunExecutor {
            inner: self.clone(),
            hostname: hostname.to_string(),
        }))
    }
}

fn all_declared_dry_run_checks_passed(
    repo_cfg: &RepoConfig,
    passed_check_names: &[String],
) -> bool {
    tsf_adapters::onboarding_receipt::verify_all_declared_checks_in_receipt(
        repo_cfg,
        passed_check_names,
    )
    .is_ok()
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

    if (req.tsf_toml.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "proposed .tsf.toml ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
                    req.tsf_toml.len()
                ),
                "code": "config_file_too_large",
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

    if !req.extra_files.is_empty()
        && let Err(err) = validate_config_pr_extra_files(&req.extra_files)
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!("invalid extra_files for onboarding dry-run: {err}"),
                "code": "invalid_extra_files",
            }),
        );
    }
    let extra_files_sha256 = compute_extra_files_sha256(&req.extra_files);
    let ci_plan_options = req.ci_plan_options.clone().unwrap_or_default();

    let tsf_toml_sha256 = sha256_hex(req.tsf_toml.as_bytes());
    let full_slug = parsed_repo.full_name();

    // Round-6 P2 #3, Round-7 P2 #9 & P2 #4: Check live `<state_dir>/projects.toml` via
    // `symlink_metadata` + `O_NOFOLLOW` FIRST (so any symlink fails closed with `409
    // registry_conflict` before `state.projects.load_projects()` can follow it!), then fall back
    // to `state.projects.load_projects()`.
    let registered_from_state_dir = match find_registered_runnable_project_fail_closed(
        Some(&state_dir),
        None,
        &full_slug,
    ) {
        Ok(proj) => proj,
        Err(ProjectsRegistryLoadError::SymlinkConflict(err)) => {
            return conflict_response(err, "registry_conflict");
        }
        Err(ProjectsRegistryLoadError::Unavailable(err)) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err, "code": "projects_registry_unavailable" }),
            );
        }
    };
    let fallback_projects = match state.projects.load_projects() {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({
                    "error": format!("failed to load projects registry before dry-run: {err}"),
                    "code": "projects_registry_unavailable",
                }),
            );
        }
    };
    let registered_project = match registered_from_state_dir {
        Some(proj) => Some(proj),
        None => match find_registered_runnable_project_fail_closed(
            None,
            Some(&fallback_projects),
            &full_slug,
        ) {
            Ok(proj) => proj,
            Err(ProjectsRegistryLoadError::SymlinkConflict(err)) => {
                return conflict_response(err, "registry_conflict");
            }
            Err(ProjectsRegistryLoadError::Unavailable(err)) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err, "code": "projects_registry_unavailable" }),
                );
            }
        },
    };
    if let Some(ref registered_entry) = registered_project
        && let Err(err) = repo_cfg.validate_against_project(registered_entry)
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "dry-run candidate .tsf.toml exceeds registered project '{}' ceiling: {err}",
                    registered_entry.project_id
                ),
                "code": "project_ceiling_exceeded",
            }),
        );
    }
    // Round-4 P1-1: Live TSF PR Brakes always verify `PullRequestHead` — reject caller attempts
    // to override `pr_verification_target` to `ProposedMerge` or `BaseBranch` fail-closed!
    let live_pr_target =
        match validate_live_pr_verification_target(ci_plan_options.pr_verification_target) {
            Ok(val) => val,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": err,
                        "code": "unsupported_pr_verification_target",
                    }),
                );
            }
        };
    // Round-17 Standards P2-1: Resolve the host-owned authoritative repository default branch and
    // reject any caller-supplied `ci_plan_options.repo_default_branch` override fail-closed!
    let preflight_inspected_default_branch =
        tsf_adapters::mcp_session::resolve_authoritative_default_branch(
            Some(&state_dir),
            None,
            &parsed_repo.owner,
            &parsed_repo.name,
            &base_sha,
        );
    let reconciled_preflight_default_branch =
        match tsf_adapters::ci_workflow_parser::reconcile_authoritative_repo_default_branch(
            preflight_inspected_default_branch.as_deref(),
            ci_plan_options.repo_default_branch.as_deref(),
        ) {
            Ok(val) => val,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": err,
                        "code": "default_branch_mismatch",
                    }),
                );
            }
        };
    // Round-12 P2-2: Validate any supplied draft `req.project_entry` fail-closed before executing
    // a dry-run — enforce GitHub-only providers on primary + companions AND verify primary repo
    // identity matches the requested `(owner, repo)`!
    if let Some(ref draft_entry) = req.project_entry {
        if let Err(err) = validate_project_repos_github_only(draft_entry) {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": err,
                    "code": "unsupported_git_host",
                }),
            );
        }
        let primary_matches = draft_entry
            .repos
            .iter()
            .find(|r| r.role == RepoRole::Primary)
            .and_then(|r| r.effective_owner_and_name())
            .is_some_and(|(po, pn)| {
                po.eq_ignore_ascii_case(&parsed_repo.owner)
                    && pn.eq_ignore_ascii_case(&parsed_repo.name)
            });
        if !primary_matches {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "draft project_entry primary repository does not match dry-run target '{full_slug}'"
                    ),
                    "code": "project_entry_repo_mismatch",
                }),
            );
        }
        // Round-18 Standards P2-3: Enforce draft `ProjectEntry` ceiling validation identically to
        // registered projects before executing the dry-run!
        if let Err(err) = repo_cfg.validate_against_project(draft_entry) {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "dry-run candidate .tsf.toml exceeds draft project '{}' ceiling: {err}",
                        draft_entry.project_id
                    ),
                    "code": "project_ceiling_exceeded",
                }),
            );
        }
    }
    // Round-5 P2-1: Reconcile `publish_base_checks` across requested options, draft `project_entry`,
    // AND any registered `ProjectEntry` fail-closed so draft policy can NEVER override registered policy!
    let effective_publish_base_checks = match resolve_effective_publish_base_checks_with_registered(
        ci_plan_options.publish_base_checks,
        req.project_entry.as_ref(),
        registered_project.as_ref(),
    ) {
        Ok(val) => val,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": err,
                    "code": "publish_base_checks_mismatch",
                }),
            );
        }
    };

    // Round-18 Standards P2-3: Cap `effective_max_timeout` with the strictest ceiling across
    // host dry-run cap, any registered `ProjectEntry`, and any supplied draft `req.project_entry`!
    let mut effective_max_timeout = MAX_DRY_RUN_TIMEOUT_MINUTES;
    if let Some(ref p) = registered_project {
        effective_max_timeout = effective_max_timeout.min(p.max_timeout_minutes);
    }
    if let Some(ref p) = req.project_entry {
        effective_max_timeout = effective_max_timeout.min(p.max_timeout_minutes);
    }
    let effective_max_timeout = effective_max_timeout.max(1);
    let timeout_minutes = repo_cfg
        .runner
        .timeout_minutes
        .clamp(1, effective_max_timeout);

    // P2 #7: Atomically mint a monotonic `attempt_id` generation token AND invalidate any prior
    // passing receipt for `(repo, base_sha, tsf_toml_sha256)` under `flock` BEFORE executing the
    // dry-run so neither a crash nor an older concurrent dry-run can ever leave or resurrect a
    // stale receipt! Propagate any non-NotFound I/O or task failure fail-closed (`500`).
    let dry_run_attempt_id = {
        let state_dir_for_inv = state_dir.clone();
        let owner_inv = parsed_repo.owner.clone();
        let repo_inv = parsed_repo.name.clone();
        let sha_inv = base_sha.clone();
        let toml_sha_inv = tsf_toml_sha256.clone();
        match tokio::task::spawn_blocking(move || {
            begin_onboarding_dry_run_attempt(
                &state_dir_for_inv,
                &owner_inv,
                &repo_inv,
                &sha_inv,
                &toml_sha_inv,
            )
        })
        .await
        {
            Ok(Ok(attempt_id)) => attempt_id,
            Ok(Err(inv_err)) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("failed to invalidate prior dry-run receipt before rerun: {inv_err}"),
                        "code": "receipt_invalidation_failed",
                    }),
                );
            }
            Err(join_err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("dry-run pre-rerun receipt invalidation task failed: {join_err}"),
                        "code": "receipt_invalidation_failed",
                    }),
                );
            }
        }
    };

    let (exec_out, v2_evidence) = match state
        .onboarding_dry_run_executor
        .execute_dry_run_with_admitter_and_evidence(
            OnboardingDryRunExecutionInput {
                owner: parsed_repo.owner.clone(),
                repo: parsed_repo.name.clone(),
                base_sha: base_sha.clone(),
                tsf_toml: req.tsf_toml.clone(),
                repo_cfg: repo_cfg.clone(),
                pool: effective_pool,
                timeout_minutes,
                state_dir: state_dir.clone(),
            },
            state.onboarding_capacity_admitter.clone(),
            req.extra_files.clone(),
        )
        .await
    {
        Ok(out) => out,
        Err(err) => {
            // P2 #7: Also invalidate any receipt on runner failure ONLY if this attempt is still
            // current (so a stale failing run never clobbers a newer passing run's receipt), and
            // fail closed (`500`) if invalidation fails.
            let state_dir_for_inv = state_dir.clone();
            let owner_inv = parsed_repo.owner.clone();
            let repo_inv = parsed_repo.name.clone();
            let sha_inv = base_sha.clone();
            let toml_sha_inv = tsf_toml_sha256.clone();
            match tokio::task::spawn_blocking(move || {
                invalidate_onboarding_dry_run_check_receipt_if_current(
                    &state_dir_for_inv,
                    &owner_inv,
                    &repo_inv,
                    &sha_inv,
                    &toml_sha_inv,
                    dry_run_attempt_id,
                )
            })
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(inv_err)) => {
                    return json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({
                            "error": format!("disposable runner failed and failed to invalidate dry-run receipt: {inv_err}"),
                            "code": "receipt_invalidation_failed",
                        }),
                    );
                }
                Err(join_err) => {
                    return json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({
                            "error": format!("disposable runner failed and receipt invalidation task failed: {join_err}"),
                            "code": "receipt_invalidation_failed",
                        }),
                    );
                }
            }
            let (status, code) = if err.contains("StaleExecutionPlan")
                || err.contains("stale execution plan")
            {
                (StatusCode::CONFLICT, "stale_execution_plan")
            } else if err.contains("CapacityUnavailable") || err.contains("capacity unavailable") {
                (StatusCode::SERVICE_UNAVAILABLE, "capacity_unavailable")
            } else {
                (StatusCode::BAD_GATEWAY, "disposable_runner_failed")
            };
            return json_no_store(
                status,
                &json!({
                    "error": truncate_and_scrub(&err, 2048),
                    "code": code,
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
    let all_declared_checks_passed =
        all_declared_dry_run_checks_passed(&repo_cfg, &passed_check_names);
    let all_preflight_results_passed = scrubbed_results
        .iter()
        .filter(|r| r.kind == "preflight" || r.kind == "prep")
        .all(|r| r.passed);
    let isolated = exec_out.runner_isolation == "disposable_runner";
    let preflight_passed = exec_out.preflight_passed && all_preflight_results_passed;
    let checks_passed = exec_out.checks_passed && all_declared_checks_passed;
    let passed = isolated && preflight_passed && checks_passed;

    let (receipt_written, dry_run_checks_sha256) = if passed {
        let verified_at_ms = current_unix_ms();
        let receipt = OnboardingDryRunCheckReceipt {
            repo: full_slug.clone(),
            base_sha: base_sha.clone(),
            repo_toml_sha256: tsf_toml_sha256.clone(),
            pool: effective_pool.as_str().to_string(),
            runner_isolation: "disposable_runner".to_string(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: passed_check_names.clone(),
            completed_at_ms: verified_at_ms,
            attempt_generation: dry_run_attempt_id,
            requires_v2_receipt: !v2_evidence.group_executions.is_empty(),
        };
        let state_dir_for_write = state_dir.clone();
        let full_slug_for_v2 = full_slug.clone();
        let base_sha_for_v2 = base_sha.clone();
        let tsf_toml_sha_for_v2 = tsf_toml_sha256.clone();
        let extra_files_sha_for_v2 = extra_files_sha256.clone();
        let repo_cfg_for_v2 = repo_cfg.clone();
        let passed_checks_for_v2 = passed_check_names;
        match tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
            // P1-8 & P2-3 & P2-4: Pre-compute the CI migration plan and v2 receipt BEFORE
            // acquiring `DryRunReceiptFlockGuard`, then publish v1 + v2 + plan artifact ATOMICALLY
            // under ONE lock and ONE generation check (propagating `Ok(None)` cleanly if superseded).
            let v2_bundle = if !v2_evidence.group_executions.is_empty() {
                let mut host_context = v2_evidence.host_context.ok_or_else(|| {
                    "missing live-inspected host Execution platform context for v2 dry-run receipt"
                        .to_string()
                })?;
                host_context.project_max_timeout_minutes = effective_max_timeout;
                let effective_repo_default_branch =
                    tsf_adapters::ci_workflow_parser::reconcile_authoritative_repo_default_branch(
                        v2_evidence
                            .repo_default_branch
                            .as_deref()
                            .or(reconciled_preflight_default_branch.as_deref()),
                        ci_plan_options.repo_default_branch.as_deref(),
                    )?;
                let plan = plan_ci_migration(&CiMigrationPlanInput {
                    workflows: v2_evidence.pinned_workflows,
                    repo_config: repo_cfg_for_v2,
                    host_platforms: host_context.platforms,
                    capacity_groups: host_context.capacity_groups,
                    project_max_timeout_minutes: host_context.project_max_timeout_minutes,
                    pr_verification_target: live_pr_target,
                    publish_base_checks: effective_publish_base_checks,
                    acknowledgments: ci_plan_options.acknowledgments,
                    include_proposed_edits: ci_plan_options.include_proposed_edits,
                    observed_release_minutes: ci_plan_options.observed_release_minutes,
                    repo_default_branch: effective_repo_default_branch.clone(),
                })
                .map_err(|e| {
                    format!("shared CI migration planner failed during dry-run receipt v2: {e}")
                })?;
                let mut platform_revisions: BTreeMap<PlatformId, String> = BTreeMap::new();
                let mut image_revisions: BTreeMap<PlatformId, String> = BTreeMap::new();
                for ev in v2_evidence.group_executions.values() {
                    platform_revisions
                        .insert(ev.platform_id.clone(), ev.platform_revision.clone());
                    image_revisions.insert(ev.platform_id.clone(), ev.image_revision.clone());
                }
                let repository = RepositoryRef::new(
                    GitHostId::github(),
                    full_slug_for_v2.clone(),
                    Some(format!("{DEFAULT_GITHUB_WEB_BASE_URL}/{full_slug_for_v2}")),
                )
                .map_err(|e| format!("invalid repository ref for v2 receipt: {e}"))?;
                let v1_digest = receipt.canonical_sha256()?;
                let receipt_v2 = OnboardingDryRunCheckReceiptV2 {
                    repository,
                    attempt_generation: dry_run_attempt_id,
                    base_sha: base_sha_for_v2,
                    tsf_toml_sha256: tsf_toml_sha_for_v2,
                    extra_files_sha256: extra_files_sha_for_v2,
                    dry_run_checks_sha256: v1_digest,
                    verified_at_ms,
                    preflight_passed: true,
                    checks_passed: true,
                    passed_checks: passed_checks_for_v2,
                    platform_revisions,
                    image_revisions,
                    group_executions: v2_evidence.group_executions,
                    coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
                };
                Some((receipt_v2, plan, effective_repo_default_branch))
            } else {
                None
            };

            let v2_ref = v2_bundle
                .as_ref()
                .map(|(r, p, _)| (r, p, effective_publish_base_checks));
            let v2_default_branch = v2_bundle
                .as_ref()
                .and_then(|(_, _, b)| b.as_deref());
            tsf_adapters::onboarding_receipt::publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
                &state_dir_for_write,
                &receipt,
                v2_ref,
                v2_default_branch,
                dry_run_attempt_id,
            )
        })
        .await
        {
            Ok(Ok(Some(digest))) => (true, Some(digest)),
            Ok(Ok(None)) => (false, None),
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
        // P2 #7 + P2 #8: When a dry-run rerun FAILS, delete any matching receipt ONLY if this
        // attempt is still current so stale passing evidence cannot survive while a newer passing
        // rerun is never clobbered by an older failing run!
        let state_dir_for_inv = state_dir.clone();
        let owner_inv = parsed_repo.owner.clone();
        let repo_inv = parsed_repo.name.clone();
        let sha_inv = base_sha.clone();
        let toml_sha_inv = tsf_toml_sha256.clone();
        match tokio::task::spawn_blocking(move || {
            invalidate_onboarding_dry_run_check_receipt_if_current(
                &state_dir_for_inv,
                &owner_inv,
                &repo_inv,
                &sha_inv,
                &toml_sha_inv,
                dry_run_attempt_id,
            )
        })
        .await
        {
            Ok(Ok(_)) => (false, None),
            Ok(Err(err)) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("dry-run failed and failed to invalidate stale passing receipt: {err}"),
                        "code": "receipt_invalidation_failed",
                    }),
                );
            }
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("dry-run receipt invalidation task failed: {err}"),
                        "code": "receipt_invalidation_failed",
                    }),
                );
            }
        }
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
            preflight_passed,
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

/// Structured PR metadata persisted inside durable `ApprovalExecutionEvidence` and returned in
/// Approval Card #1 execution responses so Step 5 (`/local/v1/onboarding/pr-status`) can strictly
/// bind merge verification to the approved configuration PR (P1 #12, P2 #16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedConfigPrEvidence {
    pub repo: String,
    pub pr_number: u64,
    pub pr_url: String,
    pub branch_name: String,
    pub head_sha: String,
    pub default_branch: String,
}

/// Canonical JSON payload bound inside Approval Card #1 (`onboarding.open_config_pr`,
/// `config.open_pr`, `pipeline.open_pr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenConfigPrPayload {
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    /// Optional client/preview hint — IGNORED at execution time in favor of a fresh deterministic
    /// server-generated branch (`tsf/onboard-<op>` / `tsf/config-<op>`) strictly distinct from the
    /// verified remote default branch (P1 #2).
    #[serde(default)]
    pub branch_name: String,
    #[serde(default)]
    pub tsf_toml: Option<String>,
    #[serde(default)]
    pub tsf_toml_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_entry: Option<ProjectEntry>,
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
    pub expected_diff_sha256: Option<String>,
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
    pub default_branch: String,
}

/// Structured error returned by [`OnboardingPrOpener::open_config_pr`] distinguishing clean
/// pre-mutation failures (safe for terminal `Failed`) from post-mutation / ambiguous failures once
/// `git push` or `gh pr create` has started (MUST transition to `uncertain_reconciling`, P1 #12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenConfigPrError {
    PreMutation(String),
    PostMutationUncertain(String),
}

impl std::fmt::Display for OpenConfigPrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreMutation(msg) | Self::PostMutationUncertain(msg) => f.write_str(msg),
        }
    }
}

/// Injectable host-side PR opener for `onboarding.open_config_pr` / `config.open_pr` / `pipeline.open_pr`.
pub trait OnboardingPrOpener: Send + Sync {
    fn open_config_pr<'a>(
        &'a self,
        req: OpenConfigPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>> + Send + 'a>>;

    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when supported
    /// by the underlying CLI implementation so ambient `GH_HOST` cannot redirect PR creation.
    fn pinned_to_hostname(&self, _hostname: &str) -> Option<Arc<dyn OnboardingPrOpener>> {
        None
    }
}

/// Production [`OnboardingPrOpener`] creating a server-generated branch
/// (`tsf/onboard-<short-op>` / `tsf/config-<short-op>`) off `base_sha` inside an isolated
/// `TempDir` checkout with `git -c core.hooksPath=/dev/null` (NEVER running any repository hooks
/// or following symlinks), pushing strictly with operator credentials (NEVER a read-only App
/// token), and opening the PR via operator `gh`.
#[derive(Debug, Clone)]
pub struct LiveGhOnboardingPrOpener {
    gh_bin: PathBuf,
    git_bin: PathBuf,
    remote_url_override: Option<String>,
    hostname: Option<String>,
}

impl Default for LiveGhOnboardingPrOpener {
    fn default() -> Self {
        Self {
            gh_bin: default_gh_bin(),
            git_bin: PathBuf::from("git"),
            remote_url_override: None,
            hostname: None,
        }
    }
}

impl LiveGhOnboardingPrOpener {
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            git_bin: PathBuf::from("git"),
            remote_url_override: None,
            hostname: None,
        }
    }

    pub fn with_git_bin(mut self, git_bin: impl Into<PathBuf>) -> Self {
        self.git_bin = git_bin.into();
        self
    }

    pub fn with_remote_url_override(mut self, remote_url: impl Into<String>) -> Self {
        self.remote_url_override = Some(remote_url.into());
        self
    }

    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        let trimmed = host.trim();
        self.hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    pub fn for_github_com(gh_bin: impl Into<PathBuf>) -> Self {
        Self::new(gh_bin).with_hostname("github.com")
    }
}

/// Return `true` iff `body` contains an exact standalone line (after trimming surrounding
/// whitespace) equal to `expected_marker` (e.g. `Operation-Id: <op_id>`), never matching longer
/// operation IDs (`<op_id>_extra`) or inline prose mentions (P2 #9).
fn pr_body_has_exact_operation_id_line(body: &str, expected_marker: &str) -> bool {
    body.replace("\r\n", "\n")
        .lines()
        .any(|line| line.trim() == expected_marker)
}

/// Ensure PR body always contains an explicit `Operation-Id: <operation_id>` marker so startup
/// reconciliation can conclusively verify PR ownership (P1 #12).
fn ensure_operation_id_in_pr_body(body: &str, operation_id: &str) -> String {
    let marker = format!("Operation-Id: {operation_id}");
    if pr_body_has_exact_operation_id_line(body, &marker) {
        body.to_string()
    } else if body.trim().is_empty() {
        marker
    } else {
        format!("{}\n\n{marker}", body.trim_end())
    }
}

/// Parameters for strict cryptographic/structural PR reconciliation probing (P1 #3).
#[derive(Debug, Clone)]
pub struct ConfigPrReconciliationProbe<'a> {
    pub owner: &'a str,
    pub repo: &'a str,
    pub expected_branch: &'a str,
    pub expected_default_branch: &'a str,
    pub expected_base_sha: &'a str,
    pub expected_head_sha: Option<&'a str>,
    pub expected_diff_sha256: Option<&'a str>,
    pub expected_tsf_toml: Option<&'a str>,
    pub expected_extra_files: &'a BTreeMap<String, String>,
    pub operation_id: &'a str,
    pub gh_bin: Option<&'a Path>,
}

fn percent_encode_github_path(rel_path: &str) -> String {
    let mut encoded = String::with_capacity(rel_path.len());
    for byte in rel_path.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~');
        if keep {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn verify_pr_head_repository(item: &serde_json::Value, owner: &str, repo: &str) -> Result<(), String> {
    let is_cross_repo = item
        .get("isCrossRepository")
        .and_then(serde_json::Value::as_bool);
    match is_cross_repo {
        Some(false) => {}
        Some(true) => {
            return Err(format!(
                "refusing cross-repository (fork) PR for '{owner}/{repo}'"
            ));
        }
        None => {
            return Err(format!(
                "PR metadata missing 'isCrossRepository' flag; refusing unverified source repository for '{owner}/{repo}'"
            ));
        }
    }

    let expected_full = format!("{owner}/{repo}");
    if let Some(nwo) = item
        .get("headRepository")
        .and_then(|hr| hr.get("nameWithOwner"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if nwo.eq_ignore_ascii_case(&expected_full) {
            return Ok(());
        }
        return Err(format!(
            "PR headRepository.nameWithOwner '{nwo}' does not match target '{expected_full}'"
        ));
    }

    let head_owner = item
        .get("headRepositoryOwner")
        .and_then(|o| o.get("login"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let head_repo_name = item
        .get("headRepository")
        .and_then(|hr| hr.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (head_owner, head_repo_name) {
        (Some(ho), Some(hr))
            if ho.eq_ignore_ascii_case(owner) && hr.eq_ignore_ascii_case(repo) =>
        {
            Ok(())
        }
        (ho, hr) => Err(format!(
            "PR head repository ({:?}/{:?}) does not match target '{expected_full}'",
            ho, hr
        )),
    }
}

fn run_gh_api_json(
    operator: &GhCliOperatorClient,
    endpoint: &str,
) -> Result<serde_json::Value, String> {
    operator
        .api_get_json(endpoint)
        .map_err(|e| truncate_and_scrub(&e.to_string(), 512))
}

fn run_gh_api_raw_at_ref(
    operator: &GhCliOperatorClient,
    owner: &str,
    repo: &str,
    encoded_path: &str,
    git_ref: &str,
) -> Result<String, String> {
    operator
        .fetch_file_raw_at_ref(owner, repo, encoded_path, git_ref)
        .map_err(|e| truncate_and_scrub(&e.to_string(), 512))
}

fn run_gh_api_paginated_json_array(
    operator: &GhCliOperatorClient,
    endpoint: &str,
    context: &str,
) -> Result<Vec<serde_json::Value>, String> {
    operator
        .api_get_paginated_json_array(endpoint)
        .map_err(|e| format!("{context}: {}", truncate_and_scrub(&e.to_string(), 512)))
}

fn verify_candidate_pr_commit_and_diff(
    operator: &GhCliOperatorClient,
    probe: &ConfigPrReconciliationProbe<'_>,
    pr_number: u64,
    head_sha: &str,
    expected_changed_files: u64,
) -> Result<(), String> {
    if let Some(exp_head) = probe.expected_head_sha
        && !head_sha.eq_ignore_ascii_case(exp_head)
    {
        return Err(format!(
            "PR #{pr_number} head SHA '{head_sha}' does not match expected commit '{exp_head}'"
        ));
    }

    let marker = format!("Operation-Id: {}", probe.operation_id);
    let commits_endpoint = format!(
        "repos/{}/{}/pulls/{pr_number}/commits?per_page=100",
        probe.owner, probe.repo
    );
    let commits = run_gh_api_paginated_json_array(
        operator,
        &commits_endpoint,
        &format!("PR #{pr_number} commits"),
    )?;
    if commits.len() != 1 {
        return Err(format!(
            "PR #{pr_number} contains {} commits (expected exactly 1 approved commit off '{}')",
            commits.len(),
            probe.expected_base_sha
        ));
    }
    let commit = &commits[0];
    let commit_sha = commit
        .get("sha")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !commit_sha.eq_ignore_ascii_case(head_sha) {
        return Err(format!(
            "PR #{pr_number} commit SHA '{commit_sha}' does not match headRefOid '{head_sha}'"
        ));
    }
    let parents = commit
        .get("parents")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("PR #{pr_number} commit missing parents list"))?;
    if parents.len() != 1 {
        return Err(format!(
            "PR #{pr_number} commit has {} parents (expected single parent '{}')",
            parents.len(),
            probe.expected_base_sha
        ));
    }
    let parent_sha = parents[0]
        .get("sha")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !parent_sha.eq_ignore_ascii_case(probe.expected_base_sha) {
        return Err(format!(
            "PR #{pr_number} commit parent '{parent_sha}' does not match approved base_sha '{}'",
            probe.expected_base_sha
        ));
    }
    let commit_msg = commit
        .get("commit")
        .and_then(|c| c.get("message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !commit_message_has_exact_trailing_trailer(commit_msg, &marker) {
        return Err(format!(
            "PR #{pr_number} commit message does not contain exact trailing Git trailer '{marker}'"
        ));
    }

    // Inspect ALL paginated PR changed files: verify count matches PR metadata `changedFiles`
    // and reject any unapproved path outside `[.tsf.toml] ∪ extra_files.keys()` or unexpected
    // file status (P1 #1).
    validate_config_pr_extra_files(probe.expected_extra_files)?;
    let mut expected_targets: BTreeMap<String, &str> = BTreeMap::new();
    if let Some(tsf) = probe.expected_tsf_toml {
        expected_targets.insert(".tsf.toml".to_string(), tsf);
    }
    for (rel_path, content) in probe.expected_extra_files {
        expected_targets.insert(rel_path.clone(), content.as_str());
    }
    if expected_targets.is_empty() {
        return Err(format!(
            "PR #{pr_number} reconciliation has no approved target files to verify"
        ));
    }

    let files_endpoint = format!(
        "repos/{}/{}/pulls/{pr_number}/files?per_page=100",
        probe.owner, probe.repo
    );
    let all_files = run_gh_api_paginated_json_array(
        operator,
        &files_endpoint,
        &format!("PR #{pr_number} files"),
    )?;
    if all_files.is_empty() {
        return Err(format!("PR #{pr_number} has zero changed files"));
    }
    if all_files.len() as u64 != expected_changed_files {
        return Err(format!(
            "PR #{pr_number} paginated files count ({}) does not match PR metadata changedFiles ({expected_changed_files})",
            all_files.len()
        ));
    }

    let mut pr_file_statuses: BTreeMap<String, String> = BTreeMap::new();
    for entry in &all_files {
        // Round-5 P2 #3: NEVER trim or normalize Git filenames returned by GitHub's PR files API;
        // compare exact raw paths so `"AGENTS.md "` is NEVER aliased to `"AGENTS.md"`.
        let filename = entry
            .get("filename")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let status = entry
            .get("status")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if filename.is_empty() || !expected_targets.contains_key(filename) {
            return Err(format!(
                "PR #{pr_number} modifies unapproved file '{filename}' outside approved manifest files"
            ));
        }
        if !matches!(status.as_str(), "added" | "modified") {
            return Err(format!(
                "PR #{pr_number} has disallowed file status '{status}' for '{filename}'"
            ));
        }
        if pr_file_statuses
            .insert(filename.to_string(), status)
            .is_some()
        {
            return Err(format!(
                "PR #{pr_number} reported duplicate file entry '{filename}'"
            ));
        }
    }

    // P1 #2: Verify Git tree entry types and modes at `head_sha` BEFORE reading Contents API
    // (because GitHub's Contents API can dereference symlinks, hiding a `120000` symlink or
    // `160000` submodule behind matching content!). Fail closed if `truncated == true` or if ANY
    // approved path is missing or does not have `type == "blob"` AND `mode == "100644"`.
    let tree_endpoint = format!(
        "repos/{}/{}/git/trees/{head_sha}?recursive=1",
        probe.owner, probe.repo
    );
    let tree_val = run_gh_api_json(operator, &tree_endpoint)?;
    match tree_val.get("truncated").and_then(serde_json::Value::as_bool) {
        Some(false) => {}
        Some(true) => {
            return Err(format!(
                "PR #{pr_number} git tree for '{head_sha}' is truncated; refusing reconciliation without complete tree-mode verification"
            ));
        }
        None => {
            return Err(format!(
                "PR #{pr_number} git tree response for '{head_sha}' is missing boolean 'truncated' field"
            ));
        }
    }
    let tree_items = tree_val
        .get("tree")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            format!("PR #{pr_number} git tree response for '{head_sha}' missing 'tree' array")
        })?;
    let mut tree_entries: BTreeMap<String, (String, String)> = BTreeMap::new();
    for item in tree_items {
        let path = item
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let entry_type = item
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let mode = item
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if path.is_empty() {
            continue;
        }
        if tree_entries
            .insert(
                path.to_string(),
                (entry_type.to_string(), mode.to_string()),
            )
            .is_some()
        {
            return Err(format!(
                "PR #{pr_number} git tree at '{head_sha}' contains duplicate path '{path}'"
            ));
        }
    }
    for rel_path in expected_targets.keys() {
        let Some((entry_type, mode)) = tree_entries.get(rel_path) else {
            return Err(format!(
                "PR #{pr_number} git tree at '{head_sha}' is missing approved path '{rel_path}'"
            ));
        };
        if entry_type != "blob" || mode != "100644" {
            return Err(format!(
                "PR #{pr_number} git tree entry '{rel_path}' at '{head_sha}' has disallowed type='{entry_type}' mode='{mode}' (expected regular blob mode '100644')"
            ));
        }
    }

    // Fetch exact file contents at `head_sha` and `expected_base_sha` and verify byte-for-byte
    // match against approved contents PLUS exact canonical `diff_sha256` match!
    let mut existing_files: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (rel_path, approved_content) in &expected_targets {
        let encoded_path = percent_encode_github_path(rel_path);
        let actual_head_content =
            run_gh_api_raw_at_ref(operator, probe.owner, probe.repo, &encoded_path, head_sha)?;
        if actual_head_content != *approved_content {
            return Err(format!(
                "PR #{pr_number} head content for '{rel_path}' at '{head_sha}' does not match approved manifest content"
            ));
        }
        let status = pr_file_statuses.get(rel_path).map(String::as_str);
        if status == Some("added") {
            existing_files.insert(rel_path.clone(), None);
        } else {
            let actual_base_content = run_gh_api_raw_at_ref(
                operator,
                probe.owner,
                probe.repo,
                &encoded_path,
                probe.expected_base_sha,
            )?;
            existing_files.insert(rel_path.clone(), Some(actual_base_content));
        }
    }

    let recomputed_diff = render_config_pr_canonical_diff(
        &existing_files,
        probe.expected_tsf_toml,
        probe.expected_extra_files,
    );
    if recomputed_diff.is_empty() {
        return Err(format!(
            "PR #{pr_number} recomputed canonical diff against '{}' is empty",
            probe.expected_base_sha
        ));
    }
    if let Some(exp_diff_sha) = probe
        .expected_diff_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let actual_diff_sha = sha256_hex(recomputed_diff.as_bytes());
        if !actual_diff_sha.eq_ignore_ascii_case(exp_diff_sha) {
            return Err(format!(
                "PR #{pr_number} recomputed diff_sha256 '{actual_diff_sha}' does not match approved manifest diff_sha256 '{exp_diff_sha}'"
            ));
        }
    }
    Ok(())
}

/// Probe GitHub via `gh pr list` + `gh api` for an open or merged same-repo PR on the exact
/// deterministic server-generated branch `expected_branch` targeting `expected_default_branch`
/// whose body, single commit parent (`expected_base_sha`), changed file set, raw head file
/// contents, and canonical `diff_sha256` ALL match the approved manifest (P1 #12 + P1 #3).
///
/// Returns:
/// - `Ok(Some(evidence))` ONLY on a cryptographically verified match;
/// - `Ok(None)` when no PR exists on `expected_branch`;
/// - `Err(diagnostic)` when a matching-branch PR exists but fails fork, commit, file, or diff
///   integrity verification (MUST stay `StillUncertain`, NEVER `Executed`!).
pub fn probe_config_pr_for_reconciliation(
    probe: &ConfigPrReconciliationProbe<'_>,
) -> Result<Option<ApprovedConfigPrEvidence>, String> {
    probe_config_pr_for_reconciliation_for_host(probe, None)
}

pub(crate) fn probe_config_pr_for_reconciliation_for_host(
    probe: &ConfigPrReconciliationProbe<'_>,
    hostname: Option<&str>,
) -> Result<Option<ApprovedConfigPrEvidence>, String> {
    if !is_server_generated_config_pr_branch(probe.expected_branch)
        || !is_safe_git_branch_name(probe.expected_default_branch)
        || !is_valid_40_hex_sha(probe.expected_base_sha)
        || probe.operation_id.trim().is_empty()
    {
        return Ok(None);
    }
    let bin = probe
        .gh_bin
        .map(Path::to_path_buf)
        .unwrap_or_else(default_gh_bin);
    let mut operator = GhCliOperatorClient::new(&bin, DEFAULT_OPERATOR_LOGIN);
    if let Some(host) = hostname {
        operator = operator.with_hostname(host);
    }
    let full_repo = format!("{}/{}", probe.owner, probe.repo);
    let items = operator
        .list_pull_requests_json(
            probe.owner,
            probe.repo,
            probe.expected_branch,
            "all",
            "number,url,state,body,headRefName,baseRefName,headRefOid,isCrossRepository,headRepository,headRepositoryOwner,changedFiles",
        )
        .map_err(|err| {
            format!(
                "gh pr list failed while reconciling op={}: {}",
                probe.operation_id,
                truncate_and_scrub(&err.to_string(), 512)
            )
        })?;
    let marker = format!("Operation-Id: {}", probe.operation_id);
    let mut rejection_reasons: Vec<String> = Vec::new();
    let mut closed_prs: Vec<String> = Vec::new();
    for item in items {
        let state = item
            .get("state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let head_ref = item
            .get("headRefName")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let base_ref = item
            .get("baseRefName")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let body = item
            .get("body")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let Some(pr_number) = item
            .get("number")
            .and_then(serde_json::Value::as_u64)
            .filter(|&n| n > 0)
        else {
            continue;
        };
        let pr_url = item
            .get("url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if head_ref != probe.expected_branch {
            continue;
        }
        // P2 #11: Surface closed PRs explicitly instead of silently skipping them!
        if state == "CLOSED" {
            let url_part = if pr_url.is_empty() {
                String::new()
            } else {
                format!(" ({pr_url})")
            };
            closed_prs.push(format!("PR #{pr_number}{url_part} [state=CLOSED]"));
            continue;
        }
        if !matches!(state.as_str(), "OPEN" | "MERGED") {
            continue;
        }
        let head_sha = item
            .get("headRefOid")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .filter(|s| is_valid_40_hex_sha(s))
            .unwrap_or_default();
        if base_ref != probe.expected_default_branch {
            rejection_reasons.push(format!(
                "PR #{pr_number} targets baseRefName '{base_ref}' instead of expected default branch '{}'",
                probe.expected_default_branch
            ));
            continue;
        }
        if !pr_body_has_exact_operation_id_line(body, &marker)
            || pr_url.is_empty()
            || head_sha.is_empty()
        {
            rejection_reasons.push(format!(
                "PR #{pr_number} on branch '{}' failed exact Operation-Id/URL/headRefOid check",
                probe.expected_branch
            ));
            continue;
        }
        if let Err(err) = verify_pr_head_repository(&item, probe.owner, probe.repo) {
            rejection_reasons.push(format!("PR #{pr_number} rejected: {err}"));
            continue;
        }
        let Some(pr_changed_files) = item
            .get("changedFiles")
            .and_then(serde_json::Value::as_u64)
            .filter(|&n| n > 0)
        else {
            rejection_reasons.push(format!(
                "PR #{pr_number} metadata missing positive 'changedFiles' count; refusing unverified file list"
            ));
            continue;
        };
        if let Err(err) = verify_candidate_pr_commit_and_diff(
            &operator,
            probe,
            pr_number,
            &head_sha,
            pr_changed_files,
        ) {
            rejection_reasons.push(format!("PR #{pr_number} integrity check failed: {err}"));
            continue;
        }

        return Ok(Some(ApprovedConfigPrEvidence {
            repo: full_repo,
            pr_number,
            pr_url,
            branch_name: probe.expected_branch.to_string(),
            head_sha,
            default_branch: probe.expected_default_branch.to_string(),
        }));
    }
    if !rejection_reasons.is_empty() {
        return Err(format!(
            "refusing to reconcile op={} against unverified/tampered PR on branch '{}': {}",
            probe.operation_id,
            probe.expected_branch,
            rejection_reasons.join("; ")
        ));
    }
    if !closed_prs.is_empty() {
        return Err(format!(
            "closed PR found on branch '{}' for op={} ({}) — inspect closed PR before opening a new PR or deleting branch",
            probe.expected_branch,
            probe.operation_id,
            closed_prs.join(", ")
        ));
    }
    // P2 #11: Crash between `git push` and `gh pr create` leaves `refs/heads/<expected_branch>`
    // on the remote without any PR. Probe GitHub's git ref API and surface an explicit actionable
    // diagnostic instead of silently returning `Ok(None)`!
    let ref_endpoint = github_git_ref_head_endpoint(probe.owner, probe.repo, probe.expected_branch);
    if let Ok(ref_val) = operator.fetch_git_ref_head_json(probe.owner, probe.repo, &ref_endpoint)
    {
        let expected_full_ref = format!("refs/heads/{}", probe.expected_branch);
        // P2 #7: Require strict exact `ref == refs/heads/<expected_branch>` equality (NEVER accept
        // prefix-matching ref responses or mismatched ref names just because `object.sha` exists).
        let ref_matches = ref_val
            .get("ref")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|r| r == expected_full_ref);
        if ref_matches {
            let head_sha = ref_val
                .get("object")
                .and_then(|o| o.get("sha"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            // P2 #7 / #8: NEVER describe a branch-only remote commit as matching the approved
            // operation or safe to delete without verifying:
            //   1. Exact `Operation-Id: <op_id>` trailer line in trailing Git trailer block
            //   2. Single parent matching `probe.expected_base_sha`
            //   3. Exact changed file set verified against complete non-truncated head & base trees
            //   4. Non-truncated Git tree where every approved target is a `100644` blob
            //   5. Exact file contents & recomputed canonical diff matching `manifest.diff_sha256`
            let verified_diff_sha = head_sha.and_then(|sha| {
                verify_branch_only_remote_commit_and_diff(&operator, probe, sha, &marker).ok()
            });
            let sha_note = head_sha
                .map(|s| format!(" (head {s})"))
                .unwrap_or_default();
            if let Some(verified_diff) = verified_diff_sha {
                return Err(format!(
                    "branch '{}' exists on remote without an open PR{sha_note} (verified Operation-Id={}, parent={}, diff_sha256={verified_diff}) — matches approved operation; safe to open PR or delete branch",
                    probe.expected_branch, probe.operation_id, probe.expected_base_sha
                ));
            }
            return Err(format!(
                "unverified remote commit on branch '{}' — inspect manually before opening PR or deleting{sha_note}",
                probe.expected_branch
            ));
        }
    }
    Ok(None)
}

/// Return `true` iff `commit_msg` ends with a well-formed Git trailer block (preceded by a blank
/// line after at least one subject/body line, where every line in the trailing block is a
/// `Token: value` trailer) containing an exact line equal to `expected_trailer` (P2 #7).
fn commit_message_has_exact_trailing_trailer(commit_msg: &str, expected_trailer: &str) -> bool {
    let normalized = commit_msg.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.lines().collect();
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    let Some(last_blank_idx) = lines.iter().rposition(|l| l.trim().is_empty()) else {
        return false;
    };
    if last_blank_idx == 0 || !lines[..last_blank_idx].iter().any(|l| !l.trim().is_empty()) {
        return false;
    }
    let trailer_block = &lines[last_blank_idx + 1..];
    if trailer_block.is_empty() {
        return false;
    }
    let all_valid_trailers = trailer_block.iter().all(|line| {
        let Some((key, val)) = line.split_once(": ") else {
            return false;
        };
        !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !val.trim().is_empty()
    });
    if !all_valid_trailers {
        return false;
    }
    trailer_block.contains(&expected_trailer)
}

/// Fetch a complete (`truncated == false`) recursive Git tree for `commit_sha` and return all
/// non-directory entries (`path -> (type, mode, sha)`). Fails closed on truncation, duplicates,
/// or missing blob/object SHAs (P2 #7).
fn fetch_complete_git_tree_entries(
    operator: &GhCliOperatorClient,
    owner: &str,
    repo: &str,
    commit_sha: &str,
) -> Result<BTreeMap<String, (String, String, String)>, String> {
    let tree_endpoint = format!("repos/{owner}/{repo}/git/trees/{commit_sha}?recursive=1");
    let tree_val = run_gh_api_json(operator, &tree_endpoint)?;
    if tree_val.get("truncated").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(format!(
            "git tree for '{commit_sha}' truncated or missing truncated=false"
        ));
    }
    let tree_items = tree_val
        .get("tree")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("git tree for '{commit_sha}' missing tree array"))?;
    let mut entries: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for item in tree_items {
        let path = item
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let entry_type = item
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let mode = item
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let sha = item
            .get("sha")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if path.is_empty() || entry_type == "tree" {
            continue;
        }
        if sha.is_empty() {
            return Err(format!(
                "git tree for '{commit_sha}' path '{path}' missing object sha"
            ));
        }
        if entries
            .insert(
                path.to_string(),
                (
                    entry_type.to_string(),
                    mode.to_string(),
                    sha.to_ascii_lowercase(),
                ),
            )
            .is_some()
        {
            return Err(format!(
                "duplicate git tree path '{path}' in commit '{commit_sha}'"
            ));
        }
    }
    Ok(entries)
}

/// Cryptographically verify a branch-only remote commit (no open PR yet) against the approved
/// manifest's `Operation-Id` trailing Git trailer, single parent `expected_base_sha`, complete
/// changed-file tree diff (`base_sha` vs `head_sha`), Git tree regular blob modes (`100644`),
/// exact file contents, and `manifest.diff_sha256` (P2 #7 & P2 #8).
fn verify_branch_only_remote_commit_and_diff(
    operator: &GhCliOperatorClient,
    probe: &ConfigPrReconciliationProbe<'_>,
    head_sha: &str,
    marker: &str,
) -> Result<String, String> {
    if !is_valid_40_hex_sha(head_sha) {
        return Err("invalid head commit SHA".into());
    }
    if let Some(exp_head) = probe.expected_head_sha
        && !head_sha.eq_ignore_ascii_case(exp_head)
    {
        return Err("head commit SHA mismatch".into());
    }
    let Some(exp_diff_sha) = probe
        .expected_diff_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("manifest diff_sha256 is required to verify branch-only commit".into());
    };
    validate_config_pr_extra_files(probe.expected_extra_files)?;
    let mut expected_targets: BTreeMap<String, &str> = BTreeMap::new();
    if let Some(tsf) = probe.expected_tsf_toml {
        expected_targets.insert(".tsf.toml".to_string(), tsf);
    }
    for (rel_path, content) in probe.expected_extra_files {
        expected_targets.insert(rel_path.clone(), content.as_str());
    }
    if expected_targets.is_empty() {
        return Err("no approved target files to verify".into());
    }

    let commit_endpoint = format!("repos/{}/{}/commits/{head_sha}", probe.owner, probe.repo);
    let commit_val = run_gh_api_json(operator, &commit_endpoint)?;
    let commit_sha = commit_val
        .get("sha")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !commit_sha.eq_ignore_ascii_case(head_sha) {
        return Err("commit API sha mismatch".into());
    }
    let commit_msg = commit_val
        .get("commit")
        .and_then(|c| c.get("message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !commit_message_has_exact_trailing_trailer(commit_msg, marker) {
        return Err("missing exact Operation-Id trailing commit trailer".into());
    }
    let parents = commit_val
        .get("parents")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "commit missing parents array".to_string())?;
    if parents.len() != 1 {
        return Err("commit does not have a single parent".into());
    }
    let parent_sha = parents[0]
        .get("sha")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !parent_sha.eq_ignore_ascii_case(probe.expected_base_sha) {
        return Err("commit parent does not match approved base_sha".into());
    }

    let files = commit_val
        .get("files")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "commit missing files list".to_string())?;
    if files.is_empty() {
        return Err("commit has zero changed files".into());
    }
    // P2 #7: GitHub's single-commit API paginates/truncates `files` at 300 entries per page.
    if files.len() >= 300 {
        return Err("commit files list reached 300-file truncation ceiling".into());
    }
    let mut file_statuses: BTreeMap<String, String> = BTreeMap::new();
    for entry in files {
        let filename = entry
            .get("filename")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let status = entry
            .get("status")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if filename.is_empty() || !expected_targets.contains_key(filename) {
            return Err(format!("unapproved changed file '{filename}'"));
        }
        if !matches!(status.as_str(), "added" | "modified") {
            return Err(format!("disallowed file status '{status}' for '{filename}'"));
        }
        if file_statuses.insert(filename.to_string(), status).is_some() {
            return Err(format!("duplicate changed file '{filename}'"));
        }
    }

    // P2 #7: Verify complete changed-file coverage against BOTH full non-truncated Git trees
    // (`base_sha` and `head_sha`) so no file hidden by commit-API pagination or truncation can
    // escape approval verification, and every approved target path is a regular `100644` blob.
    let head_tree_entries =
        fetch_complete_git_tree_entries(operator, probe.owner, probe.repo, head_sha)?;
    let base_tree_entries =
        fetch_complete_git_tree_entries(operator, probe.owner, probe.repo, probe.expected_base_sha)?;

    let mut tree_changed_statuses: BTreeMap<String, &'static str> = BTreeMap::new();
    for (path, head_meta) in &head_tree_entries {
        match base_tree_entries.get(path) {
            None => {
                if !expected_targets.contains_key(path) {
                    return Err(format!("unapproved added file '{path}' in full git tree diff"));
                }
                tree_changed_statuses.insert(path.clone(), "added");
            }
            Some(base_meta) if base_meta != head_meta => {
                if !expected_targets.contains_key(path) {
                    return Err(format!(
                        "unapproved modified file '{path}' in full git tree diff"
                    ));
                }
                tree_changed_statuses.insert(path.clone(), "modified");
            }
            Some(_) => {}
        }
    }
    for path in base_tree_entries.keys() {
        if !head_tree_entries.contains_key(path) {
            return Err(format!(
                "unapproved deleted file '{path}' in full git tree diff"
            ));
        }
    }
    if tree_changed_statuses.len() != file_statuses.len()
        || tree_changed_statuses
            .iter()
            .any(|(path, status)| file_statuses.get(path).map(String::as_str) != Some(*status))
    {
        return Err("commit files list does not match complete git tree diff".into());
    }

    for rel_path in expected_targets.keys() {
        let Some((entry_type, mode, _)) = head_tree_entries.get(rel_path) else {
            return Err(format!("git tree missing approved path '{rel_path}'"));
        };
        if entry_type != "blob" || mode != "100644" {
            return Err(format!(
                "git tree path '{rel_path}' has disallowed type='{entry_type}' mode='{mode}'"
            ));
        }
    }

    // Verify exact file contents at `head_sha` and recompute canonical diff against `base_sha`.
    let mut existing_files: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (rel_path, approved_content) in &expected_targets {
        let encoded_path = percent_encode_github_path(rel_path);
        let actual_head_content =
            run_gh_api_raw_at_ref(operator, probe.owner, probe.repo, &encoded_path, head_sha)?;
        if actual_head_content != *approved_content {
            return Err(format!("head content mismatch for '{rel_path}'"));
        }
        let status = file_statuses.get(rel_path).map(String::as_str);
        if status == Some("added") {
            existing_files.insert(rel_path.clone(), None);
        } else {
            let actual_base_content = run_gh_api_raw_at_ref(
                operator,
                probe.owner,
                probe.repo,
                &encoded_path,
                probe.expected_base_sha,
            )?;
            existing_files.insert(rel_path.clone(), Some(actual_base_content));
        }
    }

    let recomputed_diff = render_config_pr_canonical_diff(
        &existing_files,
        probe.expected_tsf_toml,
        probe.expected_extra_files,
    );
    if recomputed_diff.is_empty() {
        return Err("recomputed canonical diff is empty".into());
    }
    let actual_diff_sha = sha256_hex(recomputed_diff.as_bytes());
    if !actual_diff_sha.eq_ignore_ascii_case(exp_diff_sha) {
        return Err("recomputed diff_sha256 does not match manifest.diff_sha256".into());
    }
    Ok(actual_diff_sha)
}

impl OnboardingPrOpener for LiveGhOnboardingPrOpener {
    fn open_config_pr<'a>(
        &'a self,
        req: OpenConfigPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>> + Send + 'a>> {
        let gh_bin = self.gh_bin.clone();
        let git_bin = self.git_bin.clone();
        let remote_override = self.remote_url_override.clone();
        let hostname = self.hostname.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<OpenedConfigPrResult, OpenConfigPrError> {
                if !is_valid_40_hex_sha(&req.base_sha) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "invalid 40-hex base_sha '{}'",
                        req.base_sha
                    )));
                }
                if !is_safe_git_branch_name(&req.default_branch) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "unsafe default_branch '{}' in config PR request",
                        req.default_branch
                    )));
                }
                // P1 #2: Require server-generated branch prefix and NEVER allow pushing to default_branch.
                if !is_server_generated_config_pr_branch(&req.branch_name) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "refusing non-server-generated config PR branch '{}' (must start with 'tsf/onboard-' or 'tsf/config-')",
                        req.branch_name
                    )));
                }
                if req.branch_name.eq_ignore_ascii_case(&req.default_branch) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "refusing to push config PR directly to default branch '{}'",
                        req.default_branch
                    )));
                }
                // P1 #1 & #3: Reject `.tsf.toml`, non-normalized paths (`.`, `..`, `//`), unsafe
                // paths, and duplicate/case-colliding keys inside `extra_files` before touching git.
                validate_config_pr_extra_files(&req.extra_files)
                    .map_err(OpenConfigPrError::PreMutation)?;

                let scratch = ScratchTempDir::new("onboard-config-pr")
                    .map_err(OpenConfigPrError::PreMutation)?;
                let workdir = scratch.path().join("repo");
                fs::create_dir_all(&workdir).map_err(|e| {
                    OpenConfigPrError::PreMutation(format!(
                        "failed to create config PR workdir: {e}"
                    ))
                })?;

                let remote_url = remote_override
                    .or_else(|| {
                        std::env::var("TSF_ONBOARD_GIT_REMOTE_OVERRIDE")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| {
                        crate::project::github_clone_url(&req.owner, &req.repo)
                    });
                let auth_dir = req.state_dir.as_deref().unwrap_or_else(|| scratch.path());
                let fetch_auth = crate::project::resolve_onboard_git_auth_for_host(
                    auth_dir,
                    &remote_url,
                    &req.owner,
                    &req.repo,
                    Some(&gh_bin),
                    hostname.as_deref(),
                );
                // P1 #4: Resolve operator push credentials strictly from `gh auth token` (or local
                // file remote override) — NEVER from a `contents: read` GitHub App installation token.
                let push_auth = resolve_operator_push_git_auth_for_host(
                    &remote_url,
                    Some(&gh_bin),
                    hostname.as_deref(),
                )
                .map_err(OpenConfigPrError::PreMutation)?;

                let run_git_raw_bytes = |args: &[&str], auth: &GitAuth| -> Result<Vec<u8>, String> {
                    let mut cmd =
                        build_safe_git_command_with_bin(&git_bin, auth, Some(&remote_url));
                    cmd.arg("-C").arg(&workdir).args(args);
                    let out = cmd
                        .output()
                        .map_err(|e| format!("failed to spawn git {args:?}: {e}"))?;
                    if !out.status.success() {
                        let stderr = scrub_git_output_with_auth(
                            &String::from_utf8_lossy(&out.stderr),
                            auth,
                            2048,
                        );
                        return Err(format!("git {args:?} failed: {stderr}"));
                    }
                    Ok(out.stdout)
                };
                let run_git = |args: &[&str], auth: &GitAuth| -> Result<String, String> {
                    let stdout = run_git_raw_bytes(args, auth)?;
                    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
                };

                run_git(&["init"], &GitAuth::None).map_err(OpenConfigPrError::PreMutation)?;
                run_git(&["remote", "add", "origin", &remote_url], &GitAuth::None)
                    .map_err(OpenConfigPrError::PreMutation)?;

                // P1 #1, #2 & P2 #9: Verify actual live remote default branch AND its live HEAD SHA
                // using raw untrimmed `git ls-remote --symref` stdout before checkout or push so
                // zero unrelated/side-branch commits can be smuggled and whitespace in branch names
                // is never truncated!
                let (verified_default_branch, verified_default_head_sha) =
                    resolve_remote_default_branch_and_head(&req.owner, &req.repo, |args| {
                        run_git_raw_bytes(args, &fetch_auth)
                            .or_else(|_| run_git_raw_bytes(args, &push_auth))
                            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    })
                    .map_err(OpenConfigPrError::PreMutation)?;
                if verified_default_branch != req.default_branch {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "default_branch '{}' does not match verified remote default branch '{verified_default_branch}'",
                        req.default_branch
                    )));
                }
                if !verified_default_head_sha.eq_ignore_ascii_case(&req.base_sha) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "base_sha '{}' does not match live remote default branch '{verified_default_branch}' HEAD '{verified_default_head_sha}'",
                        req.base_sha
                    )));
                }
                if req.branch_name.eq_ignore_ascii_case(&verified_default_branch) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "refusing to push config PR to live remote default branch '{verified_default_branch}'"
                    )));
                }

                // Fetch pinned commit using read-only auth (falling back to operator auth if app
                // is not yet installed on a private repo).
                run_git(&["fetch", "--depth", "1", "origin", &req.base_sha], &fetch_auth)
                    .or_else(|_| {
                        run_git(&["fetch", "--depth", "1", "origin", &req.base_sha], &push_auth)
                    })
                    .map_err(OpenConfigPrError::PreMutation)?;
                run_git(
                    &["checkout", "-b", &req.branch_name, "FETCH_HEAD"],
                    &GitAuth::None,
                )
                .map_err(OpenConfigPrError::PreMutation)?;

                let checked_out_sha = run_git(&["rev-parse", "HEAD"], &GitAuth::None)
                    .map_err(OpenConfigPrError::PreMutation)?
                    .to_ascii_lowercase();
                if !checked_out_sha.eq_ignore_ascii_case(&req.base_sha) {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "checked out HEAD '{checked_out_sha}' does not match pinned base_sha '{}'",
                        req.base_sha
                    )));
                }

                // P1 #1 & #5: Read actual checked-out pinned files (via confined symlink-rejecting
                // reads) BEFORE writing so we can verify both pre-write diff AND final staged Git
                // index blobs/paths against the approved manifest BEFORE `git commit` / `git push`!
                let mut existing_files = BTreeMap::new();
                let mut expected_files: BTreeMap<String, &str> = BTreeMap::new();
                if let Some(ref tsf_toml) = req.tsf_toml {
                    if (tsf_toml.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "proposed .tsf.toml ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
                            tsf_toml.len()
                        )));
                    }
                    // Round-12 P2-1 & Round-14 Standards P2-2: Read bounded committed Git blobs at
                    // `req.base_sha` so `.gitattributes` working-tree filters (`eol=crlf`) cannot
                    // diverge the pre-write diff from the reviewed committed-blob diff!
                    let existing = read_committed_git_text_bounded_at_commit(
                        &workdir,
                        &req.base_sha,
                        ".tsf.toml",
                        Some(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES),
                    )
                    .map_err(OpenConfigPrError::PreMutation)?;
                    existing_files.insert(".tsf.toml".to_string(), existing);
                    expected_files.insert(".tsf.toml".to_string(), tsf_toml.as_str());
                }
                for (rel_path, content) in &req.extra_files {
                    let _validated = validate_config_pr_rel_path(rel_path)
                        .map_err(OpenConfigPrError::PreMutation)?;
                    if (content.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "proposed config PR extra file '{rel_path}' ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
                            content.len()
                        )));
                    }
                    let existing = read_committed_git_text_bounded_at_commit(
                        &workdir,
                        &req.base_sha,
                        rel_path,
                        Some(ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES),
                    )
                    .map_err(OpenConfigPrError::PreMutation)?;
                    existing_files.insert(rel_path.clone(), existing);
                    expected_files.insert(rel_path.clone(), content.as_str());
                }
                if let Some(ref expected_diff) = req.expected_diff_sha256 {
                    let recomputed = render_config_pr_canonical_diff(
                        &existing_files,
                        req.tsf_toml.as_deref(),
                        &req.extra_files,
                    );
                    if recomputed.is_empty() {
                        return Err(OpenConfigPrError::PreMutation(
                            "recomputed config PR diff against pinned checkout is empty".into(),
                        ));
                    }
                    let actual_diff_sha = sha256_hex(recomputed.as_bytes());
                    if actual_diff_sha != *expected_diff {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "reviewed diff_sha256 mismatch against pinned checkout: expected '{expected_diff}', computed '{actual_diff_sha}'"
                        )));
                    }
                }

                // P1 #1: Write `.tsf.toml` and `extra_files` strictly via symlink-rejecting
                // confined writes (`O_NOFOLLOW` + per-component `symlink_metadata` + `canonicalize`).
                let mut files_to_stage = Vec::new();
                if let Some(ref tsf_toml) = req.tsf_toml {
                    write_confined_file(&workdir, Path::new(".tsf.toml"), tsf_toml.as_bytes())
                        .map_err(|e| {
                            OpenConfigPrError::PreMutation(format!(
                                "failed to write .tsf.toml safely: {e}"
                            ))
                        })?;
                    files_to_stage.push(".tsf.toml".to_string());
                }
                for (rel_path, content) in &req.extra_files {
                    let validated = validate_config_pr_rel_path(rel_path)
                        .map_err(OpenConfigPrError::PreMutation)?;
                    write_confined_file(&workdir, &validated, content.as_bytes()).map_err(|e| {
                        OpenConfigPrError::PreMutation(format!(
                            "failed to write '{rel_path}' safely: {e}"
                        ))
                    })?;
                    files_to_stage.push(rel_path.clone());
                }
                if files_to_stage.is_empty() {
                    return Err(OpenConfigPrError::PreMutation(
                        "config PR request has no files to commit".into(),
                    ));
                }

                let mut add_args = vec!["add", "--"];
                for path in &files_to_stage {
                    add_args.push(path.as_str());
                }
                run_git(&add_args, &GitAuth::None).map_err(OpenConfigPrError::PreMutation)?;

                // P1 #1: Verify the final staged Git index tree BEFORE `git commit` / `git push`:
                // 1) Exact staged path set (`git diff --cached --name-only -z`) matches expected
                //    changed approved files (no extraneous/missing/collided paths).
                // 2) Every approved path in the Git index is a regular `100644` blob whose staged
                //    content (`git show :<path>`) matches the approved content byte-for-byte.
                // 3) Recomputed unified diff from staged Git blobs matches `expected_diff_sha256`.
                let expected_changed_paths: BTreeSet<String> = expected_files
                    .iter()
                    .filter(|(rel_path, approved_content)| {
                        existing_files
                            .get(*rel_path)
                            .and_then(|o| o.as_deref())
                            != Some(**approved_content)
                    })
                    .map(|(rel_path, _)| rel_path.clone())
                    .collect();
                let staged_raw =
                    run_git_raw_bytes(&["diff", "--cached", "--name-only", "-z"], &GitAuth::None)
                        .map_err(OpenConfigPrError::PreMutation)?;
                let mut staged_paths = BTreeSet::new();
                for entry in staged_raw.split(|&b| b == 0) {
                    if entry.is_empty() {
                        continue;
                    }
                    let path_str = std::str::from_utf8(entry).map_err(|e| {
                        OpenConfigPrError::PreMutation(format!(
                            "staged git index contains non-UTF-8 path: {e}"
                        ))
                    })?;
                    if !staged_paths.insert(path_str.to_string()) {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "staged git index reported duplicate path '{path_str}'"
                        )));
                    }
                }
                if staged_paths.is_empty() {
                    return Err(OpenConfigPrError::PreMutation(
                        "staged git index has zero changed files after git add".into(),
                    ));
                }
                if staged_paths != expected_changed_paths {
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "staged git path set {:?} does not match expected approved path set {:?}",
                        staged_paths, expected_changed_paths
                    )));
                }
                let mut staged_tsf_toml: Option<String> = None;
                let mut staged_extra_files: BTreeMap<String, String> = BTreeMap::new();
                for (rel_path, approved_content) in &expected_files {
                    let stage_raw =
                        run_git_raw_bytes(&["ls-files", "--stage", "-z", "--", rel_path], &GitAuth::None)
                            .map_err(OpenConfigPrError::PreMutation)?;
                    let stage_entries: Vec<&[u8]> = stage_raw
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if stage_entries.len() != 1 {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "expected exactly 1 staged git index entry for '{rel_path}', found {}",
                            stage_entries.len()
                        )));
                    }
                    let stage_line = std::str::from_utf8(stage_entries[0]).map_err(|e| {
                        OpenConfigPrError::PreMutation(format!(
                            "non-UTF-8 git ls-files output for '{rel_path}': {e}"
                        ))
                    })?;
                    let (meta_part, indexed_path) = stage_line.split_once('\t').ok_or_else(|| {
                        OpenConfigPrError::PreMutation(format!(
                            "malformed git ls-files --stage entry for '{rel_path}': '{stage_line}'"
                        ))
                    })?;
                    let meta_fields: Vec<&str> = meta_part.split_whitespace().collect();
                    if meta_fields.len() != 3 || meta_fields[0] != "100644" || meta_fields[2] != "0" {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "staged git index entry for '{rel_path}' has disallowed mode/stage '{meta_part}' (expected '100644 <oid> 0')"
                        )));
                    }
                    if indexed_path != rel_path {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "staged git index path '{indexed_path}' does not match approved path '{rel_path}'"
                        )));
                    }

                    let show_spec = format!(":{rel_path}");
                    let staged_bytes =
                        run_git_raw_bytes(&["show", &show_spec], &GitAuth::None)
                            .map_err(OpenConfigPrError::PreMutation)?;
                    if staged_bytes != approved_content.as_bytes() {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "staged git blob content for '{rel_path}' does not match approved manifest content"
                        )));
                    }
                    let staged_text = String::from_utf8(staged_bytes).map_err(|e| {
                        OpenConfigPrError::PreMutation(format!(
                            "staged git blob for '{rel_path}' is not valid UTF-8: {e}"
                        ))
                    })?;
                    if rel_path == ".tsf.toml" {
                        staged_tsf_toml = Some(staged_text);
                    } else {
                        staged_extra_files.insert(rel_path.clone(), staged_text);
                    }
                }
                let staged_diff = render_config_pr_canonical_diff(
                    &existing_files,
                    staged_tsf_toml.as_deref(),
                    &staged_extra_files,
                );
                if staged_diff.is_empty() {
                    return Err(OpenConfigPrError::PreMutation(
                        "staged git tree canonical diff is empty before commit".into(),
                    ));
                }
                if let Some(ref expected_diff) = req.expected_diff_sha256 {
                    let staged_diff_sha = sha256_hex(staged_diff.as_bytes());
                    if staged_diff_sha != *expected_diff {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "staged git tree diff_sha256 '{staged_diff_sha}' does not match approved manifest diff_sha256 '{expected_diff}'"
                        )));
                    }
                }

                let commit_msg = format!(
                    "{}\n\nOperation-Id: {}",
                    req.title.trim(),
                    req.operation_id
                );
                let commit_out =
                    build_safe_git_command_with_bin(&git_bin, &GitAuth::None, None)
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
                        .map_err(|e| {
                            OpenConfigPrError::PreMutation(format!(
                                "failed to invoke git commit: {e}"
                            ))
                        })?;
                if !commit_out.status.success() {
                    let stderr =
                        truncate_and_scrub(&String::from_utf8_lossy(&commit_out.stderr), 2048);
                    return Err(OpenConfigPrError::PreMutation(format!(
                        "git commit failed: {stderr}"
                    )));
                }

                let head_sha = run_git(&["rev-parse", "HEAD"], &GitAuth::None)
                    .map_err(OpenConfigPrError::PreMutation)?
                    .to_ascii_lowercase();

                // ------------------------------------------------------------------
                // EXTERNAL MUTATION BOUNDARY (P1 #12):
                // Once `git push` begins, ANY failure here or in `gh pr create` /
                // output parsing MUST return `PostMutationUncertain` (NEVER terminal
                // `Failed`) so startup/operator reconciliation can safely probe!
                // ------------------------------------------------------------------
                // P1 #2 & #4: Explicit non-force refspec + operator push credentials ONLY.
                let refspec = format!("refs/heads/{}:refs/heads/{}", req.branch_name, req.branch_name);
                run_git(&["push", "-u", "origin", &refspec], &push_auth)
                    .map_err(OpenConfigPrError::PostMutationUncertain)?;

                let pr_body = ensure_operation_id_in_pr_body(&req.body, &req.operation_id);
                let mut pr_operator = GhCliOperatorClient::new(&gh_bin, DEFAULT_OPERATOR_LOGIN);
                if let Some(host) = hostname.as_deref() {
                    pr_operator = pr_operator.with_hostname(host);
                }
                let pr_create_res = pr_operator.create_pull_request_url(
                    &req.owner,
                    &req.repo,
                    &verified_default_branch,
                    &req.branch_name,
                    &req.title,
                    &pr_body,
                );

                let pr_url = match pr_create_res {
                    Ok(url) => url,
                    Err(tsf_adapters::gh_operator::GhOperatorError::Spawn { source, .. }) => {
                        return Err(OpenConfigPrError::PostMutationUncertain(format!(
                            "pushed branch '{}' ({head_sha}) but failed to invoke gh pr create: {source}",
                            req.branch_name
                        )));
                    }
                    Err(create_err) => {
                    // Idempotently check if an open same-repo PR already exists for this exact
                    // branch, operation_id, commit SHA, parent base_sha, and approved diff (P1 #3).
                    let probe = ConfigPrReconciliationProbe {
                        owner: &req.owner,
                        repo: &req.repo,
                        expected_branch: &req.branch_name,
                        expected_default_branch: &verified_default_branch,
                        expected_base_sha: &req.base_sha,
                        expected_head_sha: Some(&head_sha),
                        expected_diff_sha256: req.expected_diff_sha256.as_deref(),
                        expected_tsf_toml: req.tsf_toml.as_deref(),
                        expected_extra_files: &req.extra_files,
                        operation_id: &req.operation_id,
                        gh_bin: Some(&gh_bin),
                    };
                    match probe_config_pr_for_reconciliation_for_host(&probe, hostname.as_deref()) {
                        Ok(Some(found)) => {
                            let _ = &create_err;
                            return Ok(OpenedConfigPrResult {
                                pr_number: found.pr_number,
                                pr_url: found.pr_url,
                                branch_name: found.branch_name,
                                head_sha: found.head_sha,
                                default_branch: verified_default_branch,
                            });
                        }
                        Err(probe_err) => {
                            let raw_err = match &create_err {
                                tsf_adapters::gh_operator::GhOperatorError::CommandFailed {
                                    stderr,
                                    ..
                                } => stderr.as_str(),
                                other => &other.to_string(),
                            };
                            let stderr = truncate_and_scrub(raw_err, 2048);
                            return Err(OpenConfigPrError::PostMutationUncertain(format!(
                                "pushed branch '{}' ({head_sha}) but gh pr create failed ({stderr}) and PR verification rejected existing PR: {probe_err}",
                                req.branch_name
                            )));
                        }
                        Ok(None) => {}
                    }
                    let raw_err = match &create_err {
                        tsf_adapters::gh_operator::GhOperatorError::CommandFailed {
                            stderr,
                            ..
                        } => stderr.as_str(),
                        other => &other.to_string(),
                    };
                    let stderr = truncate_and_scrub(raw_err, 2048);
                    return Err(OpenConfigPrError::PostMutationUncertain(format!(
                        "pushed branch '{}' ({head_sha}) but gh pr create failed: {stderr}",
                        req.branch_name
                    )));
                    }
                };

                let pr_number = pr_url
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&n| n > 0)
                    .ok_or_else(|| {
                        OpenConfigPrError::PostMutationUncertain(format!(
                            "pushed branch '{}' and gh pr create exited 0 but unable to parse PR number from '{pr_url}'",
                            req.branch_name
                        ))
                    })?;

                Ok(OpenedConfigPrResult {
                    pr_number,
                    pr_url,
                    branch_name: req.branch_name,
                    head_sha,
                    default_branch: verified_default_branch,
                })
            })
            .await
            .map_err(|e| {
                OpenConfigPrError::PostMutationUncertain(format!(
                    "config PR opener task join failed (remote push/PR state uncertain): {e}"
                ))
            })?
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingPrOpener>> {
        Some(Arc::new(self.clone().with_hostname(hostname)))
    }
}

/// `POST /local/v1/onboarding/open-config-pr` — Step 4 (Local Mac UDS only, Spec §6.2).
/// Verifies Step 2 config validation, Step 3 disposable Runner dry-run receipt, and real pinned
/// repository contents at `base_sha`, then creates an immutable 15-minute `ApprovalManifest`
/// (`operation = "onboarding.open_config_pr"`) in `RunsLedger`.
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
    if (req.tsf_toml.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "proposed .tsf.toml ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
                    req.tsf_toml.len()
                ),
                "code": "config_file_too_large",
            }),
        );
    }
    // P1 #1 & #3 & Round-16 Standards P2-2: Reject `.tsf.toml`, non-normalized paths (`.`, `..`,
    // `//`), unsafe paths, duplicate/case-colliding keys, AND > 1 MiB payloads inside `extra_files`
    // at proposal time.
    if let Err(err) = validate_config_pr_extra_files(&req.extra_files) {
        let code = if err.contains("exceeds maximum allowed size") {
            "config_file_too_large"
        } else {
            "forbidden_extra_file_path"
        };
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err, "code": code }),
        );
    }
    let full_slug = parsed_repo.full_name();
    // P1 #2 & #3: Check live `<state_dir>/projects.toml` AND in-memory registry across ALL
    // projects, failing closed on ANY registry read/parse/access error!
    // P2 #4: Check live `<state_dir>/projects.toml` via canonical `symlink_metadata` + `O_NOFOLLOW`
    // BEFORE `state.projects.load_projects()` so a symlink at `projects.toml` fails closed with
    // `409 registry_conflict` instead of being followed by `FileProjectsProvider`!
    if let Err(err) =
        ensure_config_pr_repo_not_non_primary(state.state_dir.as_deref(), None, &full_slug)
    {
        return match err {
            ConfigPrRepoRoleError::NonPrimaryRepo(msg) => {
                forbidden_response(msg, "public_release_repo_forbidden")
            }
            ConfigPrRepoRoleError::RegistryConflict(msg) => {
                conflict_response(msg, "registry_conflict")
            }
            ConfigPrRepoRoleError::RegistryUnavailable(msg) => json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": msg, "code": "projects_registry_unavailable" }),
            ),
        };
    }
    let fallback_projects = match state.projects.load_projects() {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({
                    "error": format!("failed to load projects registry to verify repo role before config PR: {err}"),
                    "code": "projects_registry_unavailable",
                }),
            );
        }
    };
    if let Err(err) =
        ensure_config_pr_repo_not_non_primary(None, Some(&fallback_projects), &full_slug)
    {
        return match err {
            ConfigPrRepoRoleError::NonPrimaryRepo(msg) => {
                forbidden_response(msg, "public_release_repo_forbidden")
            }
            ConfigPrRepoRoleError::RegistryConflict(msg) => {
                conflict_response(msg, "registry_conflict")
            }
            ConfigPrRepoRoleError::RegistryUnavailable(msg) => json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": msg, "code": "projects_registry_unavailable" }),
            ),
        };
    }
    if req.project_entry.repos.iter().any(|r| {
        r.full_name().eq_ignore_ascii_case(&full_slug) && r.role != RepoRole::Primary
    }) {
        return forbidden_response(
            format!(
                "project_entry registers '{full_slug}' with a non-primary/public_release role; ADR-0011 forbids configuration PRs there"
            ),
            "public_release_repo_forbidden",
        );
    }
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
    // Round-23 Standards P2-1: Validate ALL repository providers (`git_host`) BEFORE touching
    // `onboarding_inspector.read_pinned_files` or any GitHub-specific endpoints!
    if let Err(err) = validate_project_repos_github_only(&req.project_entry) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err, "code": "invalid_project_entry" }),
        );
    }

    // Step 2 verification: `.tsf.toml` + `ProjectEntry` + cross-config validation.
    if (req.tsf_toml.len() as u64) > MAX_ONBOARDING_CONFIG_FILE_BYTES {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "proposed .tsf.toml ({} bytes) exceeds maximum allowed size ({MAX_ONBOARDING_CONFIG_FILE_BYTES} bytes)",
                    req.tsf_toml.len()
                ),
                "code": "config_file_too_large",
            }),
        );
    }

    let repo_cfg = match RepoConfig::from_toml_str(&req.tsf_toml) {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!(".tsf.toml validation error: {err}") }),
            );
        }
    };
    if let Err(err) = (ProjectsConfig {
        version: 1,
        projects: vec![req.project_entry.clone()],
    })
    .to_toml_string()
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("project_entry validation error: {err}") }),
        );
    }
    if let Err(err) = repo_cfg.validate_against_project(&req.project_entry) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("cross-config validation error: {err}") }),
        );
    }
    // Round-5 P1 #1 & P2-1: Whenever `<owner>/<repo>` is already registered in `<state_dir>/projects.toml`
    // (or live registry), ALWAYS enforce the registered host `ProjectEntry` ceilings AND reconcile
    // `[projects.ci] publish_base_checks` fail-closed against the draft `req.project_entry`!
    let registered_project = match find_registered_primary_project_fail_closed(
        state.state_dir.as_deref(),
        Some(&fallback_projects),
        &full_slug,
    ) {
        Ok(Some(registered_entry)) => {
            if let Err(err) = repo_cfg.validate_against_project(&registered_entry) {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": format!(
                            "cross-config validation against registered project '{}' failed: {err}",
                            registered_entry.project_id
                        ),
                    }),
                );
            }
            Some(registered_entry)
        }
        Ok(None) => None,
        Err(ProjectsRegistryLoadError::SymlinkConflict(err)) => {
            return conflict_response(err, "registry_conflict");
        }
        Err(ProjectsRegistryLoadError::Unavailable(err)) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err, "code": "projects_registry_unavailable" }),
            );
        }
    };
    let publish_base_checks_v = match resolve_effective_publish_base_checks_with_registered(
        None,
        Some(&req.project_entry),
        registered_project.as_ref(),
    ) {
        Ok(val) => val,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": err,
                    "code": "publish_base_checks_mismatch",
                }),
            );
        }
    };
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

    // P1 #5: Read actual existing `.tsf.toml` (and any existing `extra_files`) from the pinned
    // repository checkout at `base_sha`. NEVER trust client-supplied `existing_tsf_toml` to spoof
    // the preview diff!
    let mut paths_to_read = vec![".tsf.toml".to_string()];
    for rel in req.extra_files.keys() {
        paths_to_read.push(rel.clone());
    }
    let pinned_snapshot = match state
        .onboarding_inspector
        .read_pinned_files(
            Some(&state_dir),
            &parsed_repo.owner,
            &parsed_repo.name,
            &base_sha,
            &paths_to_read,
        )
        .await
    {
        Ok(snap) => snap,
        Err(err) => {
            return conflict_response(
                format!("failed to read pinned repository files at '{base_sha}': {err}"),
                "pinned_checkout_read_failed",
            );
        }
    };
    if pinned_snapshot.default_branch != req.default_branch {
        return conflict_response(
            format!(
                "requested default_branch '{}' does not match verified repository default branch '{}'",
                req.default_branch, pinned_snapshot.default_branch
            ),
            "default_branch_mismatch",
        );
    }
    if let Some(ref supplied_existing) = req.existing_tsf_toml {
        let actual_existing = pinned_snapshot
            .files
            .get(".tsf.toml")
            .and_then(|o| o.as_deref())
            .unwrap_or("");
        if supplied_existing != actual_existing {
            return conflict_response(
                "client-supplied existing_tsf_toml does not match actual pinned repository .tsf.toml at base_sha",
                "existing_tsf_toml_mismatch",
            );
        }
    }

    // Step 3 verification: confirm passing disposable Runner dry-run receipt exists for
    // exact `(repo, base_sha, tsf_toml_sha256, extra_files_sha256, publish_base_checks)` (P1-1, P1-3).
    let tsf_toml_sha256 = sha256_hex(req.tsf_toml.as_bytes());
    let extra_files_sha256_v = compute_extra_files_sha256(&req.extra_files);
    let dry_run_verifier = Arc::clone(&state.dry_run_check_verifier);
    let owner_cl = parsed_repo.owner.clone();
    let repo_cl = parsed_repo.name.clone();
    let base_sha_cl = base_sha.clone();
    let tsf_sha_cl = tsf_toml_sha256.clone();
    let state_dir_cl = state_dir.clone();
    let repo_cfg_cl = repo_cfg.clone();
    let expected_git_host_cl =
        match tsf_adapters::onboarding_receipt::resolve_project_primary_git_host(&req.project_entry) {
            Ok(h) => h,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": err, "code": "invalid_project_entry" }),
                );
            }
        };
    let default_branch_cl = req.default_branch.clone();
    let dry_run_checks_sha256 = match tokio::task::spawn_blocking(move || {
        dry_run_verifier.verify_dry_run_checks_with_repo_context(
            &state_dir_cl,
            &owner_cl,
            &repo_cl,
            &base_sha_cl,
            &tsf_sha_cl,
            &repo_cfg_cl,
            Some(&extra_files_sha256_v),
            Some(publish_base_checks_v),
            Some(&expected_git_host_cl),
            Some(&default_branch_cl),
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
    let policy_revision = compute_config_pr_policy_revision(
        &full_slug,
        &pinned_snapshot.default_branch,
        Some(&req.project_entry),
        &app_ids,
    );

    let state_dir_ev = state_dir.clone();
    let reconciler_ev = state.ruleset_reconciler.clone();
    let app_ids_ev = app_ids.clone();
    let repo_slug_ev = full_slug.clone();
    let base_sha_ev = base_sha.clone();
    let tsf_raw_ev = req.tsf_toml.clone();
    let entry_ev = req.project_entry.clone();
    let extra_ev = req.extra_files.clone();
    let checks_sha_ev = dry_run_checks_sha256.clone();
    let validation_evidence_sha256 = match tokio::task::spawn_blocking(move || {
        compute_config_pr_validation_evidence(
            &state_dir_ev,
            reconciler_ev.as_deref(),
            &app_ids_ev,
            &repo_slug_ev,
            &base_sha_ev,
            Some(&tsf_raw_ev),
            Some(&entry_ev),
            &extra_ev,
            Some(&checks_sha_ev),
        )
    })
    .await
    {
        Ok(Ok(digest)) => digest,
        Ok(Err(err)) => {
            if err.contains("registry_conflict")
                || err.contains("refusing to follow or overwrite symlink")
                || err.contains("already enrolled in projects.toml")
            {
                return conflict_response(err, "registry_conflict");
            }
            return conflict_response(err, "onboarding_validation_failed");
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("validation task failed: {err}") }),
            );
        }
    };

    let canonical_diff = render_config_pr_canonical_diff(
        &pinned_snapshot.files,
        Some(&req.tsf_toml),
        &req.extra_files,
    );
    if canonical_diff.is_empty() {
        return conflict_response(
            "candidate config matches pinned repository files (empty diff)",
            "empty_config_diff",
        );
    }

    let now_ms = current_unix_ms();
    let (session_id, writer_revision) = match resolve_or_ensure_onboarding_session(
        &state,
        &caller,
        req.session_id.as_deref(),
        &full_slug,
        Some(&base_sha),
        true,
        now_ms,
    ) {
        Ok(res) => res,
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
    let preview_branch_hint = format!("tsf/onboard-{short_sha}");
    let payload = OpenConfigPrPayload {
        repo: full_slug.clone(),
        default_branch: pinned_snapshot.default_branch.clone(),
        base_sha: base_sha.clone(),
        branch_name: preview_branch_hint,
        tsf_toml: Some(req.tsf_toml.clone()),
        tsf_toml_sha256: Some(tsf_toml_sha256),
        project_entry: Some(req.project_entry.clone()),
        title: Some(format!("chore(tsf): add .tsf.toml for {full_slug}")),
        body: Some(format!(
            "Adds validated `.tsf.toml` v1 configuration verified via isolated disposable Runner dry-run at pinned commit `{base_sha}`.\n\nDry-run evidence digest: `{dry_run_checks_sha256}`"
        )),
        extra_files: req.extra_files,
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

    let target = format!("{full_slug}@{}", pinned_snapshot.default_branch);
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
            "Open .tsf.toml onboarding PR for '{full_slug}' off {base_sha} (fresh server-generated tsf/onboard-* branch)"
        ),
        authorized_principal: caller.principal(),
        required_authority: RequiredAuthority::LocalUds,
        now_ms,
    };

    let created = {
        let exec_host = state.enforce_github_com_binding.then_some("github.com");
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_proposal_with_approval_and_hostname(&params, exec_host)
    };
    match created {
        Ok((proposal, approval)) => {
            let diff_sha256 = approval.diff_sha256.clone();
            json_no_store(
                StatusCode::OK,
                &OnboardingProposalResponse {
                    session_id,
                    writer_revision,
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
        Err(SessionLedgerError::Conflict(msg)) | Err(SessionLedgerError::NotFound(msg)) => {
            conflict_response(msg, "turn_not_active")
        }
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to create onboarding.open_config_pr approval: {err}") }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Step 5 — Track PR Merge & Capture Post-Merge HEAD (`POST /local/v1/onboarding/pr-status`)
// ---------------------------------------------------------------------------

/// Injectable GitHub PR merge-state & post-merge `HEAD` checker for Step 5.
pub trait OnboardingPrStatusChecker: Send + Sync {
    fn check_pr_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        default_branch: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingPrStatusResult, String>> + Send + 'a>>;

    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when supported
    /// by the underlying CLI implementation so ambient `GH_HOST` cannot redirect PR status checks.
    fn pinned_to_hostname(&self, _hostname: &str) -> Option<Arc<dyn OnboardingPrStatusChecker>> {
        None
    }
}

/// Production [`OnboardingPrStatusChecker`] querying GitHub via operator `gh api`.
#[derive(Debug, Clone)]
pub struct LiveGhOnboardingPrStatusChecker {
    gh_bin: PathBuf,
    hostname: Option<String>,
}

impl Default for LiveGhOnboardingPrStatusChecker {
    fn default() -> Self {
        Self {
            gh_bin: default_gh_bin(),
            hostname: None,
        }
    }
}

impl LiveGhOnboardingPrStatusChecker {
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            hostname: None,
        }
    }

    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        let trimmed = host.trim();
        self.hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    pub fn for_github_com(gh_bin: impl Into<PathBuf>) -> Self {
        Self::new(gh_bin).with_hostname("github.com")
    }

    fn operator_client(&self) -> GhCliOperatorClient {
        let client = GhCliOperatorClient::new(&self.gh_bin, DEFAULT_OPERATOR_LOGIN);
        match self.hostname.as_deref() {
            Some(host) => client.with_hostname(host),
            None => client,
        }
    }

    fn run_gh_json(&self, endpoint: &str) -> Result<serde_json::Value, String> {
        self.operator_client()
            .api_get_json(endpoint)
            .map_err(|e| truncate_and_scrub(&e.to_string(), 1024))
    }
}

impl OnboardingPrStatusChecker for LiveGhOnboardingPrStatusChecker {
    fn check_pr_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        _default_branch: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingPrStatusResult, String>> + Send + 'a>> {
        let checker = self.clone();
        let owner_cl = owner.to_string();
        let repo_cl = repo.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<OnboardingPrStatusResult, String> {
                // P2 #16 & P2 #7/#8: ALWAYS query the actual live remote default branch from GitHub
                // without calling `.trim()` and verify exact `git/ref/heads/<encoded>`!
                let operator = checker.operator_client();
                let repo_json = operator
                    .fetch_repo_metadata_json(&owner_cl, &repo_cl)
                    .map_err(|e| truncate_and_scrub(&e.to_string(), 1024))?;
                let actual_default_branch =
                    extract_exact_github_default_branch(&owner_cl, &repo_cl, &repo_json)?;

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
                let base_branch = pr_json
                    .get("base")
                    .and_then(|b| b.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| is_safe_git_branch_name(s))
                    .map(str::to_string);
                let head_branch = pr_json
                    .get("head")
                    .and_then(|h| h.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| is_safe_git_branch_name(s))
                    .map(str::to_string);
                let head_sha = pr_json
                    .get("head")
                    .and_then(|h| h.get("sha"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .map(str::to_ascii_lowercase)
                    .filter(|s| is_valid_40_hex_sha(s));

                let enrolled_base_sha = if merged {
                    if base_branch.as_deref() != Some(actual_default_branch.as_str()) {
                        return Err(format!(
                            "PR #{pr_number} targeted base branch {:?}, not actual remote default branch '{actual_default_branch}'",
                            base_branch
                        ));
                    }
                    let ref_endpoint = github_git_ref_head_endpoint(
                        &owner_cl,
                        &repo_cl,
                        &actual_default_branch,
                    );
                    let ref_json = operator
                        .fetch_git_ref_head_json(&owner_cl, &repo_cl, &ref_endpoint)
                        .map_err(|e| truncate_and_scrub(&e.to_string(), 1024))?;
                    let sha = parse_and_verify_github_git_ref_head(
                        &owner_cl,
                        &repo_cl,
                        &actual_default_branch,
                        &ref_json,
                    )?;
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
                    default_branch: actual_default_branch,
                    base_branch,
                    head_branch,
                    head_sha,
                    merge_commit_sha,
                    enrolled_base_sha,
                })
            })
            .await
            .map_err(|e| format!("pr-status task join failed: {e}"))?
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingPrStatusChecker>> {
        Some(Arc::new(self.clone().with_hostname(hostname)))
    }
}

fn is_config_pr_operation(operation: &str) -> bool {
    matches!(
        operation,
        "onboarding.open_config_pr" | "config.open_pr" | "pipeline.open_pr"
    )
}

/// Resolve and strictly verify the approved configuration PR record bound to `approval_id`,
/// `operation_id`, or `pr_number` (P2 #16). Rejects unapproved/arbitrary PR numbers or repos!
fn resolve_bound_approved_config_pr(
    state: &UiConsoleState,
    full_slug: &str,
    req: &OnboardingPrStatusRequest,
) -> Result<ApprovedConfigPrEvidence, Response> {
    let Some(state_dir) = state.state_dir.as_deref() else {
        return Err(json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "host state_dir is not configured to verify approved config PR evidence",
                "code": "state_dir_unavailable",
            }),
        ));
    };

    let approval_id = req
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let operation_id = req
        .operation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if approval_id.is_none() && operation_id.is_none() && req.pr_number.is_none() {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "pr-status requires approval_id, operation_id, or approved pr_number",
                "code": "missing_pr_binding",
            }),
        ));
    }
    if let Some(0) = req.pr_number {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "pr_number must be > 0", "code": "invalid_pr_number" }),
        ));
    }

    let bound_evidence = if let Some(aid) = approval_id {
        let rec = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.get_approval(aid)
        };
        let record = match rec {
            Ok(Some(r)) => r,
            Ok(None) => {
                return Err(conflict_response(
                    format!("approved config PR approval '{aid}' not found"),
                    "unapproved_config_pr",
                ));
            }
            Err(err) => {
                return Err(json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("ledger error: {err}") }),
                ));
            }
        };
        if !is_config_pr_operation(&record.manifest.operation) {
            return Err(conflict_response(
                format!(
                    "approval '{aid}' is for operation '{}', not a config PR approval",
                    record.manifest.operation
                ),
                "unapproved_config_pr",
            ));
        }
        if record.manifest.status != ApprovalStatus::Executed {
            return Err(conflict_response(
                format!(
                    "config PR approval '{aid}' is not executed (status: {:?})",
                    record.manifest.status
                ),
                "config_pr_not_executed",
            ));
        }
        let Some(rec_op_id) = record.operation_id.as_deref() else {
            return Err(conflict_response(
                format!("config PR approval '{aid}' is missing operation_id"),
                "unapproved_config_pr",
            ));
        };
        if let Some(req_op_id) = operation_id
            && req_op_id != rec_op_id
        {
            return Err(conflict_response(
                format!(
                    "operation_id '{req_op_id}' does not match approval '{aid}' operation_id '{rec_op_id}'"
                ),
                "config_pr_operation_mismatch",
            ));
        }
        let Some(ev) = read_config_pr_evidence(state_dir, rec_op_id) else {
            return Err(conflict_response(
                format!("durable evidence for config PR operation '{rec_op_id}' not found"),
                "unapproved_config_pr",
            ));
        };
        if ev.approval_id != aid || !is_config_pr_operation(&ev.operation) {
            return Err(conflict_response(
                format!("durable evidence for '{rec_op_id}' failed approval binding check"),
                "unapproved_config_pr",
            ));
        }
        ev.config_pr
    } else if let Some(op_id) = operation_id {
        let Some(ev) = read_config_pr_evidence(state_dir, op_id) else {
            return Err(conflict_response(
                format!("durable evidence for config PR operation '{op_id}' not found"),
                "unapproved_config_pr",
            ));
        };
        if !is_config_pr_operation(&ev.operation) {
            return Err(conflict_response(
                format!("operation '{op_id}' is not a config PR operation"),
                "unapproved_config_pr",
            ));
        }
        let ledger_ok = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            matches!(
                guard.get_approval(&ev.approval_id),
                Ok(Some(rec))
                    if rec.manifest.status == ApprovalStatus::Executed
                        && rec.operation_id.as_deref() == Some(op_id)
            )
        };
        if !ledger_ok {
            return Err(conflict_response(
                format!(
                    "config PR operation '{op_id}' is not backed by an executed approval in ledger"
                ),
                "unapproved_config_pr",
            ));
        }
        ev.config_pr
    } else {
        let requested_pr = req.pr_number.expect("checked above");
        let evidences = list_config_pr_evidences(state_dir);
        let mut matched: Option<ApprovedConfigPrEvidence> = None;
        for ev in evidences {
            if !is_config_pr_operation(&ev.operation) {
                continue;
            }
            let pr = &ev.config_pr;
            if pr.pr_number == requested_pr && pr.repo.eq_ignore_ascii_case(full_slug) {
                let ledger_ok = {
                    let guard = state.ledger.lock().expect("runs-ledger mutex");
                    matches!(
                        guard.get_approval(&ev.approval_id),
                        Ok(Some(rec))
                            if rec.manifest.status == ApprovalStatus::Executed
                                && rec.operation_id.as_deref() == Some(ev.operation_id.as_str())
                    )
                };
                if ledger_ok {
                    matched = Some(pr.clone());
                    break;
                }
            }
        }
        match matched {
            Some(pr) => pr,
            None => {
                return Err(conflict_response(
                    format!(
                        "PR #{requested_pr} for '{full_slug}' does not match any approved config PR execution"
                    ),
                    "unapproved_config_pr",
                ));
            }
        }
    };

    if !bound_evidence.repo.eq_ignore_ascii_case(full_slug) {
        return Err(conflict_response(
            format!(
                "requested repo '{full_slug}' does not match approved config PR repo '{}'",
                bound_evidence.repo
            ),
            "config_pr_repo_mismatch",
        ));
    }
    if let Some(requested_pr) = req.pr_number
        && requested_pr != bound_evidence.pr_number
    {
        return Err(conflict_response(
            format!(
                "requested pr_number #{requested_pr} does not match approved config PR #{}",
                bound_evidence.pr_number
            ),
            "config_pr_number_mismatch",
        ));
    }
    if let Some(requested_branch) = req
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_safe_git_branch_name(requested_branch) {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!("unsafe default_branch '{requested_branch}'"),
                    "code": "invalid_default_branch",
                }),
            ));
        }
        if requested_branch != bound_evidence.default_branch {
            return Err(conflict_response(
                format!(
                    "requested default_branch '{requested_branch}' does not match approved config PR default branch '{}'",
                    bound_evidence.default_branch
                ),
                "default_branch_mismatch",
            ));
        }
    }

    Ok(bound_evidence)
}

/// `POST /local/v1/onboarding/pr-status` — Step 5 (Local Mac UDS only, Spec §6.2, P2 #16).
/// Strictly binds PR merge tracking to an approved configuration PR (`approval_id` /
/// `operation_id` / verified `pr_number`), verifies head branch, head SHA, and actual remote
/// default branch (never trusting client branch overrides), and captures exact post-merge
/// default-branch `HEAD` SHA (`enrolled_base_sha`).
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
    let full_slug = parsed_repo.full_name();
    let bound_pr = match resolve_bound_approved_config_pr(&state, &full_slug, &req) {
        Ok(pr) => pr,
        Err(resp) => return resp,
    };

    let status = match state
        .onboarding_pr_status_checker
        .check_pr_status(
            &parsed_repo.owner,
            &parsed_repo.name,
            bound_pr.pr_number,
            None,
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

    if !status.repo.eq_ignore_ascii_case(&bound_pr.repo)
        || status.pr_number != bound_pr.pr_number
    {
        return conflict_response(
            format!(
                "PR status checker returned '{}#{}' which does not match approved '{}#{}'",
                status.repo, status.pr_number, bound_pr.repo, bound_pr.pr_number
            ),
            "config_pr_number_mismatch",
        );
    }
    if status.default_branch != bound_pr.default_branch {
        return conflict_response(
            format!(
                "actual remote default branch '{}' does not match approved config PR default branch '{}'",
                status.default_branch, bound_pr.default_branch
            ),
            "default_branch_mismatch",
        );
    }
    if status.base_branch.as_deref() != Some(status.default_branch.as_str()) {
        return conflict_response(
            format!(
                "PR #{} base branch {:?} does not match actual default branch '{}'",
                bound_pr.pr_number, status.base_branch, status.default_branch
            ),
            "pr_base_branch_mismatch",
        );
    }
    if status.head_branch.as_deref() != Some(bound_pr.branch_name.as_str()) {
        return conflict_response(
            format!(
                "PR #{} head branch {:?} does not match approved config PR branch '{}'",
                bound_pr.pr_number, status.head_branch, bound_pr.branch_name
            ),
            "pr_head_branch_mismatch",
        );
    }
    if !status
        .head_sha
        .as_deref()
        .is_some_and(|sha| sha.eq_ignore_ascii_case(&bound_pr.head_sha))
    {
        return conflict_response(
            format!(
                "PR #{} head SHA {:?} does not match approved config PR head SHA '{}'",
                bound_pr.pr_number, status.head_sha, bound_pr.head_sha
            ),
            "pr_head_sha_mismatch",
        );
    }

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
    // P1 #2, #3 & P2 #4: Check live `<state_dir>/projects.toml` via canonical `symlink_metadata` +
    // `O_NOFOLLOW` BEFORE `state.projects.load_projects()` so any symlink (valid or dangling)
    // fails closed with `409 Conflict` (`code = "registry_conflict"`) instead of being followed!
    if let Err(err) =
        ensure_config_pr_repo_not_non_primary(state.state_dir.as_deref(), None, &full_slug)
    {
        return match err {
            ConfigPrRepoRoleError::NonPrimaryRepo(msg) => {
                forbidden_response(msg, "public_release_repo_forbidden")
            }
            ConfigPrRepoRoleError::RegistryConflict(msg) => {
                conflict_response(msg, "registry_conflict")
            }
            ConfigPrRepoRoleError::RegistryUnavailable(msg) => json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": msg, "code": "projects_registry_unavailable" }),
            ),
        };
    }
    let fallback_projects = match state.projects.load_projects() {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({
                    "error": format!("failed to load projects registry to verify repo role before enrollment: {err}"),
                    "code": "projects_registry_unavailable",
                }),
            );
        }
    };
    if let Err(err) =
        ensure_config_pr_repo_not_non_primary(None, Some(&fallback_projects), &full_slug)
    {
        return match err {
            ConfigPrRepoRoleError::NonPrimaryRepo(msg) => {
                forbidden_response(msg, "public_release_repo_forbidden")
            }
            ConfigPrRepoRoleError::RegistryConflict(msg) => {
                conflict_response(msg, "registry_conflict")
            }
            ConfigPrRepoRoleError::RegistryUnavailable(msg) => json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": msg, "code": "projects_registry_unavailable" }),
            ),
        };
    }
    if req.project_entry.repos.iter().any(|r| {
        r.full_name().eq_ignore_ascii_case(&full_slug) && r.role != RepoRole::Primary
    }) {
        return forbidden_response(
            format!(
                "project_entry registers '{full_slug}' with a non-primary/public_release role; ADR-0011 forbids configuration PRs there"
            ),
            "public_release_repo_forbidden",
        );
    }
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
    // Round-23 Standards P2-1: Validate ALL repository providers (`git_host`) BEFORE touching
    // `onboarding_inspector.read_pinned_files` or any GitHub-specific endpoints!
    if let Err(err) = validate_project_repos_github_only(&req.project_entry) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err, "code": "invalid_project_entry" }),
        );
    }

    // P1 #5: Enforce ADR-0015 signing-account/Keychain & reverse-DNS TestFlight validation
    // at proposal creation time whenever `project_entry.testflight` is present!
    if let Err(err) = validate_project_entry_testflight(&req.project_entry) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err, "code": "onboarding_validation_failed" }),
        );
    }

    let now_ms = current_unix_ms();
    let (session_id, writer_revision) = match resolve_or_ensure_onboarding_session(
        &state,
        &caller,
        req.session_id.as_deref(),
        &full_slug,
        Some(&enrolled_base_sha),
        false,
        now_ms,
    ) {
        Ok(res) => res,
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
            if err.contains("valid 40-hex")
                || err.contains("parse/validation failed")
                || err.contains("cross-config")
                || err.contains("testflight")
                || err.contains("signing_user")
                || err.contains("signing_keychain_path")
                || err.contains("CFBundleIdentifier")
                || err.contains("ADR-0015")
            {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": err, "code": "onboarding_validation_failed" }),
                );
            }
            if err.contains("registry_conflict")
                || err.contains("refusing to follow or overwrite symlink")
                || err.contains("already enrolled in projects.toml")
            {
                return conflict_response(err, "registry_conflict");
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
        let exec_host = state.enforce_github_com_binding.then_some("github.com");
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_proposal_with_approval_and_hostname(&params, exec_host)
    };
    match created {
        Ok((proposal, approval)) => {
            let diff_sha256 = approval.diff_sha256.clone();
            json_no_store(
                StatusCode::OK,
                &OnboardingProposalResponse {
                    session_id,
                    writer_revision,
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
        Err(SessionLedgerError::Conflict(msg)) | Err(SessionLedgerError::NotFound(msg)) => {
            conflict_response(msg, "turn_not_active")
        }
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
    Json(mut req): Json<ApprovalDecisionRequest>,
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
            | "onboarding.open_ci_migration_pr"
            | "onboarding.reconcile_required_checks"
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
    // P2 #15: For a deterministic onboarding wizard session, renew the same-device writer lease
    // if it expired during human review/merge within the 15-minute manifest TTL, ONLY when the
    // caller matches `writer_device_id` and echoes the exact current `writer_revision` (preserving
    // stale `writer_revision` fencing!).
    let maybe_session = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_interactive_session(&session_id).ok().flatten()
    };
    let now_ms = current_unix_ms();
    if let Some(sess) = maybe_session
        && sess.adapter_mode == "deterministic_wizard"
        && sess.writer_device_id.as_deref() == Some(caller.device_id.as_str())
        && sess.writer_revision == req.writer_revision
        && sess.writer_lease_exp_ms.unwrap_or(0) <= now_ms
    {
        let renewed = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.attach_session(&AttachSessionParams {
                session_id: sess.session_id.clone(),
                device_id: caller.device_id.clone(),
                mode: AttachmentMode::Writer,
                takeover: true,
                expected_writer_revision: Some(req.writer_revision),
                caller_authority: caller.authority,
                now_ms,
            })
        };
        if let Ok(att) = renewed {
            req.writer_revision = att.writer_revision;
        }
    }

    handle_resolve_approval(
        State(state),
        Extension(caller),
        headers,
        AxumPath((session_id, approval_id)),
        Json(req),
    )
    .await
}

/// Returns `true` if `manifest_target` binds `<owner>/<repo>` (case-insensitive) and, when
/// `@<branch>` is present, matches `<default_branch>` strictly CASE-SENSITIVELY (Round-6 P2 #2).
pub(crate) fn manifest_target_matches_config_pr(
    manifest_target: &str,
    repo_slug: &str,
    default_branch: &str,
) -> bool {
    let t = manifest_target.trim();
    let slug = repo_slug.trim();
    let branch = default_branch.trim();
    if t.is_empty() || slug.is_empty() || branch.is_empty() {
        return false;
    }
    if t.eq_ignore_ascii_case(slug) || t.eq_ignore_ascii_case(&format!("{slug}:.tsf.toml")) {
        return true;
    }
    if let Some((lhs, rhs)) = t.split_once('@') {
        let repo_part = lhs.strip_prefix("repo:").unwrap_or(lhs);
        return repo_part.eq_ignore_ascii_case(slug) && rhs == branch;
    }
    false
}

/// Deterministic Operator console onboarding wizard entry point invoking the EXACT SAME shared
/// CI workflow inspector + pure CI migration planner (`plan_onboarding_ci_migration_for_workspace_with_project`)
/// used by `repo_onboarding` Interactive Agent Session turns, consuming live-probed
/// [`InspectedHostPlatformContext`] from `RunnerBackendRegistry` (P1-1, P1-2, Round-4 P2-1).
pub fn compute_wizard_onboarding_ci_migration_plan(
    workspace_root: &Path,
    repo_toml: &str,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<CiMigrationPlan, String> {
    compute_wizard_onboarding_ci_migration_plan_with_state(
        None,
        None,
        workspace_root,
        repo_toml,
        host_context,
        options,
    )
}

/// State-aware wizard onboarding CI migration planner resolving any registered `ProjectEntry`
/// from `<state_dir>/projects.toml` via provider-qualified fail-closed lookup identically to
/// `mcp_session.rs` (Round-4 P2-1, Round-5 P2-2). For Git-backed workspaces, prefer
/// [`compute_wizard_onboarding_ci_migration_plan_with_commit`] with the explicit pinned commit SHA.
pub fn compute_wizard_onboarding_ci_migration_plan_with_state(
    state_dir: Option<&Path>,
    repo_slug: Option<&str>,
    workspace_root: &Path,
    repo_toml: &str,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<CiMigrationPlan, String> {
    compute_wizard_onboarding_ci_migration_plan_with_commit(
        state_dir,
        repo_slug,
        workspace_root,
        None,
        repo_toml,
        host_context,
        options,
    )
}

/// Resolve the authoritative pinned workspace for commit-aware wizard planning (Round-35 Standards
/// P2-2):
/// - When `workspace_root` is a real Git checkout or bare Git mirror (`is_git_repo_or_bare_mirror`),
///   use it directly (the shared planner validates `pinned_commit` as a 40-hex SHA and reads
///   committed Git blobs at that commit).
/// - When `pinned_commit` is `Some(sha)` and `workspace_root` is NOT a Git repo / bare mirror,
///   NEVER fall through to inspecting an arbitrary unpinned directory — resolve the SHA-specific
///   pinned workspace from `(state_dir, repo_slug, sha)` via `resolve_console_pinned_workspace`
///   and fail closed if absent!
fn resolve_wizard_pinned_workspace_for_commit_with_host(
    state_dir: Option<&Path>,
    git_host: &GitHostId,
    repo_slug: Option<&str>,
    workspace_root: &Path,
    pinned_commit: Option<&str>,
) -> Result<PathBuf, String> {
    let Some(raw_sha) = pinned_commit else {
        return Ok(workspace_root.to_path_buf());
    };
    let sha = raw_sha.trim();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "pinned_commit must be a full 40-hex Git commit SHA (refusing mutable/ambiguous ref '{raw_sha}')"
        ));
    }
    if let Some((sd, slug)) = state_dir.zip(repo_slug) {
        let Some((owner, name)) = slug.split_once('/') else {
            return Err(format!("invalid repo_slug '{slug}' for commit-pinned wizard planning"));
        };
        return tsf_adapters::mcp_session::resolve_shared_pinned_onboarding_workspace_for_host(
            Some(workspace_root),
            Some(sd),
            git_host,
            owner,
            name,
            sha,
            true,
        )
        .ok_or_else(|| {
            format!(
                "no authoritative pinned workspace snapshot or bare mirror found for '{}:{owner}/{name}@{sha}' (refusing unpinned or missing-commit workspace '{}')",
                git_host.as_str(),
                workspace_root.display()
            )
        });
    }
    if tsf_adapters::ci_workflow_parser::is_git_repo_or_bare_mirror(workspace_root)
        && git_commit_exists_in_repo(workspace_root, sha)
    {
        return Ok(workspace_root.to_path_buf());
    }
    Err(format!(
        "commit-pinned wizard planning for workspace '{}' at '{sha}' requires state_dir and repo_slug to resolve an authoritative pinned snapshot",
        workspace_root.display()
    ))
}

fn resolve_wizard_pinned_workspace_for_commit(
    state_dir: Option<&Path>,
    repo_slug: Option<&str>,
    workspace_root: &Path,
    pinned_commit: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_wizard_pinned_workspace_for_commit_with_host(
        state_dir,
        &tsf_policy::identity::GitHostId::github(),
        repo_slug,
        workspace_root,
        pinned_commit,
    )
}

/// Commit-pinned, state-aware wizard onboarding CI migration planner (Round-9 P2-1, Round-35
/// Standards P2-2). Threads an explicit `pinned_commit` SHA into the shared planner so Git-backed
/// workspaces read committed Git workflow blobs identically to MCP and non-Git callers never fall
/// through to an arbitrary unpinned directory when `pinned_commit` is specified.
pub fn compute_wizard_onboarding_ci_migration_plan_with_commit(
    state_dir: Option<&Path>,
    repo_slug: Option<&str>,
    workspace_root: &Path,
    pinned_commit: Option<&str>,
    repo_toml: &str,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<CiMigrationPlan, String> {
    compute_wizard_onboarding_ci_migration_plan_with_host_and_commit(
        state_dir,
        &tsf_policy::identity::GitHostId::github(),
        repo_slug,
        workspace_root,
        pinned_commit,
        repo_toml,
        host_context,
        options,
    )
}

/// Provider-qualified variant of [`compute_wizard_onboarding_ci_migration_plan_with_commit`]
/// that threads the selected `git_host` into fail-closed registered-project lookup, pinned
/// workspace resolution, and default-branch resolution, returning the exact reconciled
/// `(plan, effective_publish_base_checks, effective_default_branch)` tuple so preview callers
/// can enforce enrollment-equivalent receipt validation (Standards P1-3, Spec P1-1, Spec P1-2).
#[allow(clippy::too_many_arguments)]
pub fn compute_wizard_onboarding_ci_migration_plan_with_context(
    state_dir: Option<&Path>,
    git_host: &GitHostId,
    repo_slug: Option<&str>,
    workspace_root: &Path,
    pinned_commit: Option<&str>,
    repo_toml: &str,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<(CiMigrationPlan, bool, Option<String>), String> {
    let repo_cfg = RepoConfig::from_toml_str(repo_toml)
        .map_err(|e| format!("invalid candidate .tsf.toml: {e}"))?;
    let registered_project = match state_dir.zip(repo_slug) {
        Some((sd, slug)) => lookup_registered_project_fail_closed(sd, git_host, slug)?,
        None => None,
    };
    let effective_workspace = resolve_wizard_pinned_workspace_for_commit_with_host(
        state_dir,
        git_host,
        repo_slug,
        workspace_root,
        pinned_commit,
    )?;
    let mut effective_options = options.clone();
    let inspected_default_branch = repo_slug.zip(pinned_commit).and_then(|(slug, sha)| {
        let (owner, name) = slug.split_once('/')?;
        tsf_adapters::mcp_session::resolve_authoritative_default_branch_for_host(
            state_dir,
            Some(&effective_workspace),
            git_host,
            owner,
            name,
            sha,
        )
    });
    effective_options.repo_default_branch =
        tsf_adapters::ci_workflow_parser::reconcile_authoritative_repo_default_branch(
            inspected_default_branch.as_deref(),
            effective_options.repo_default_branch.as_deref(),
        )?;
    let effective_publish_base_checks = resolve_effective_publish_base_checks(
        effective_options.publish_base_checks,
        registered_project.as_ref(),
    )?;
    let effective_default_branch = effective_options.repo_default_branch.clone();
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &effective_workspace,
        pinned_commit,
        &repo_cfg,
        host_context,
        &effective_options,
        registered_project.as_ref(),
    )
    .map_err(|e| e.to_string())?;
    Ok((plan, effective_publish_base_checks, effective_default_branch))
}

#[allow(clippy::too_many_arguments)]
pub fn compute_wizard_onboarding_ci_migration_plan_with_host_and_commit(
    state_dir: Option<&Path>,
    git_host: &GitHostId,
    repo_slug: Option<&str>,
    workspace_root: &Path,
    pinned_commit: Option<&str>,
    repo_toml: &str,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<CiMigrationPlan, String> {
    compute_wizard_onboarding_ci_migration_plan_with_context(
        state_dir,
        git_host,
        repo_slug,
        workspace_root,
        pinned_commit,
        repo_toml,
        host_context,
        options,
    )
    .map(|(plan, _, _)| plan)
}

/// Fail-closed v2 onboarding enrollment verification combining the shared CI migration planner
/// with the single shared verifier via [`verify_onboarding_dry_run_check_receipt_v2_for_enrollment`],
/// reconciling reviewed `[projects.ci] publish_base_checks` from `<state_dir>/projects.toml`
/// via provider-qualified fail-closed lookup identically to `mcp_session.rs` (P1-7, Round-4 P2-1,
/// Round-5 P2-2, Round-9 P2-1, Spec §4.2, ADR-0022).
#[allow(clippy::too_many_arguments)]
pub fn verify_wizard_onboarding_enrollment_v2(
    state_dir: &Path,
    workspace_root: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    repo_toml: &str,
    expected_extra_files_sha256: Option<&str>,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<(CiMigrationPlan, OnboardingDryRunCheckReceiptV2), String> {
    let repo_cfg = RepoConfig::from_toml_str(repo_toml)
        .map_err(|e| format!("invalid candidate .tsf.toml: {e}"))?;
    let full_slug = format!("{owner}/{repo}");
    let registered_project = lookup_registered_project_fail_closed(
        state_dir,
        &tsf_policy::identity::GitHostId::github(),
        &full_slug,
    )?;
    let effective_workspace = resolve_wizard_pinned_workspace_for_commit(
        Some(state_dir),
        Some(&full_slug),
        workspace_root,
        Some(expected_base_sha),
    )?;
    let mut effective_options = options.clone();
    let inspected_default_branch =
        tsf_adapters::mcp_session::resolve_authoritative_default_branch(
            Some(state_dir),
            Some(&effective_workspace),
            owner,
            repo,
            expected_base_sha,
        );
    effective_options.repo_default_branch =
        tsf_adapters::ci_workflow_parser::reconcile_authoritative_repo_default_branch(
            inspected_default_branch.as_deref(),
            effective_options.repo_default_branch.as_deref(),
        )?;
    // Round-9 P2-1 & Round-35 Standards P2-2: Use the resolved pinned workspace so Git-backed
    // wizard workspaces inspect committed Git workflow blobs at `expected_base_sha` and non-Git
    // callers never fall through to an arbitrary unpinned directory!
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &effective_workspace,
        Some(expected_base_sha),
        &repo_cfg,
        host_context,
        &effective_options,
        registered_project.as_ref(),
    )
    .map_err(|e| e.to_string())?;
    let tsf_toml_sha256 = sha256_hex(repo_toml.as_bytes());
    let effective_pbc =
        resolve_effective_publish_base_checks(options.publish_base_checks, registered_project.as_ref())?;
    let expected_git_host = match registered_project.as_ref() {
        Some(entry) => {
            tsf_adapters::onboarding_receipt::resolve_project_primary_git_host(entry)?
        }
        None => tsf_policy::identity::GitHostId::github(),
    };
    // Round-22 Standards P2-3: Pass ONLY caller-supplied verified live `options.repo_default_branch`
    // into V2 receipt verification — NEVER promote local snapshot/mirror `inspected_default_branch`
    // into live default-branch verification evidence!
    let verified_live_default_branch = options
        .repo_default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let receipt = verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms_and_workspace(
        state_dir,
        owner,
        repo,
        expected_base_sha,
        &tsf_toml_sha256,
        &repo_cfg,
        expected_extra_files_sha256,
        Some(effective_pbc),
        &plan,
        &host_context.platforms,
        Some(&host_context.capacity_groups),
        Some(&expected_git_host),
        verified_live_default_branch,
        Some(&effective_workspace),
    )?;
    Ok((plan, receipt))
}

#[cfg(test)]
mod symref_parsing_tests {
    use super::*;

    #[test]
    fn codex_r3_p2_9_ls_remote_symref_uses_tab_delimiter_and_never_truncates_nbsp_branch() {
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let nbsp_stdout = format!("ref: refs/heads/main\u{00a0}other\tHEAD\n{sha}\tHEAD\n");
        let (branch, head_sha) = parse_ls_remote_default_branch_and_head(&nbsp_stdout);
        assert_eq!(
            branch, None,
            "P2 #9: symref branch containing NBSP ('main\\u{{00a0}}other') MUST NOT be truncated to 'main'!"
        );
        assert_eq!(head_sha.as_deref(), Some(sha));

        let err = resolve_remote_default_branch_and_head("mikeacjones", "demo", |_args| {
            Ok(nbsp_stdout.clone())
        })
        .unwrap_err();
        assert!(
            err.contains("unable to verify remote default branch"),
            "expected fail-closed default branch rejection, got: {err}"
        );

        let ascii_space_stdout = format!("ref: refs/heads/main other\tHEAD\n{sha}\tHEAD\n");
        assert_eq!(
            parse_ls_remote_default_branch_and_head(&ascii_space_stdout).0,
            None,
            "P2 #9: symref branch containing ASCII space MUST NOT be truncated to 'main'!"
        );

        // Valid tab-delimited symref lines (including CRLF and nested branch names) parse cleanly.
        let ok_stdout = format!("ref: refs/heads/release/v1.0\tHEAD\r\n{sha}\tHEAD\r\n");
        let (ok_branch, ok_sha) = parse_ls_remote_default_branch_and_head(&ok_stdout);
        assert_eq!(ok_branch.as_deref(), Some("release/v1.0"));
        assert_eq!(ok_sha.as_deref(), Some(sha));

        // `parse_ls_remote_ref_sha` must also split on literal `\t` and never match truncated refs.
        let nbsp_ref_out = format!("{sha}\trefs/heads/main\u{00a0}other\n");
        assert_eq!(parse_ls_remote_ref_sha(&nbsp_ref_out, "refs/heads/main"), None);
        assert_eq!(
            parse_ls_remote_ref_sha(&format!("{sha}\trefs/heads/main\n"), "refs/heads/main")
                .as_deref(),
            Some(sha)
        );
    }
}
