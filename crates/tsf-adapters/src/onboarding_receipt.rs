//! Single canonical onboarding dry-run receipt persistence, atomic v1+v2 publication,
//! and fail-closed enrollment verification (Phase 3 P3F + Phase 4 P4E, Spec §4.2, ADR-0022).
//!
//! Consolidates ALL receipt lock/generation/read/write/verify logic in one module used
//! identically by:
//! - `tsf-adapters::mcp_session` (`repo_onboarding` Interactive Agent Session proposals)
//! - `tsf-bin::ui::console_routes` (`HostOnboardingDryRunCheckVerifier` & live `onboarding.enroll`)
//! - `tsf-bin::ui::onboarding_routes` (deterministic Operator console onboarding wizard & dry-run)

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::ci_migration::{
    CiDisposition, CiMigrationPlan, OnboardingDryRunCheckReceiptV2, TriggerSelector,
    compute_plan_coverage_matrix_sha256, validate_ci_migration_plan,
};
use tsf_policy::config::{
    GitHostAdapterKind, HostConfig, ProjectEntry, ProjectsConfig, RepoConfig, RepoRole,
};
use tsf_policy::execution_plan::{RunnerPlatformDescriptor, resolve_execution_plan};
use tsf_policy::identity::GitHostId;

use crate::crypto::sha256_hex;

fn is_false(v: &bool) -> bool {
    !*v
}

/// Durable v1 receipt written by an isolated disposable Runner dry-run of `[preflight]` +
/// `[[checks]]` against a pinned candidate commit before `onboarding.enroll` authorizes GitHub
/// Rulesets mutation and `projects.toml` enrollment (Spec §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingDryRunCheckReceipt {
    pub repo: String,
    pub base_sha: String,
    pub repo_toml_sha256: String,
    pub pool: String,
    /// Must equal `"disposable_runner"` to prove checks ran in an isolated disposable Runner.
    pub runner_isolation: String,
    pub preflight_passed: bool,
    pub checks_passed: bool,
    pub passed_checks: Vec<String>,
    pub completed_at_ms: i64,
    /// Monotonic generation token minted by [`begin_onboarding_dry_run_attempt`] and verified
    /// under [`DryRunReceiptFlockGuard`] against the `.gen` sidecar so a crash between bumping
    /// `.gen` and unlinking a prior receipt can never leave a stale receipt accepted (P1 #6).
    #[serde(default)]
    pub attempt_generation: u64,
    /// Set to `true` whenever this dry-run published Phase 4 v2 sidecars (`.v2.json` +
    /// `.v2.plan.json`) or overlaid extra files (Round-12 P1-1). Prevents silent downgrade to
    /// legacy v1 verification if v2 sidecars are later missing or deleted!
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_v2_receipt: bool,
}

impl OnboardingDryRunCheckReceipt {
    /// Deterministic canonical SHA-256 digest of this disposable Runner check receipt.
    pub fn canonical_sha256(&self) -> Result<String, String> {
        let mut normalized = self.clone();
        normalized.repo = normalized.repo.trim().to_ascii_lowercase();
        normalized.base_sha = normalized.base_sha.trim().to_ascii_lowercase();
        normalized.repo_toml_sha256 = normalized.repo_toml_sha256.trim().to_ascii_lowercase();
        normalized.passed_checks.sort();
        normalized.passed_checks.dedup();
        let bytes = serde_json::to_vec(&normalized)
            .map_err(|e| format!("failed to serialize dry-run check receipt: {e}"))?;
        Ok(sha256_hex(&bytes))
    }
}

/// Companion plan artifact persisted atomically alongside [`OnboardingDryRunCheckReceiptV2`]
/// under the exact same `attempt_generation` and `DryRunReceiptFlockGuard` so live enrollment
/// verification can always enforce [`OnboardingDryRunCheckReceiptV2::validate_for_enrollment`]
/// against the reviewed, pinned [`CiMigrationPlan`] (P1-7, P1-8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedOnboardingCiPlanArtifact {
    pub attempt_generation: u64,
    pub base_sha: String,
    pub tsf_toml_sha256: String,
    /// Effective `publish_base_checks` policy used to produce `plan` (P1-3).
    #[serde(default)]
    pub publish_base_checks: bool,
    /// Authoritative inspected repository default branch bound to `plan` at dry-run time
    /// (Round-19 Standards P1-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_default_branch: Option<String>,
    pub plan: CiMigrationPlan,
}

/// Inspected live host Execution platform descriptors paired with optional capacity group budgets
/// returned by a deferred live-host prober during v2 receipt verification (Round-9 P2-3).
pub type LiveHostPlatformsAndBudgets = (
    Vec<RunnerPlatformDescriptor>,
    Option<BTreeMap<String, CapacityGroupBudget>>,
);

/// Parameters for unified fail-closed dry-run receipt verification (P1-7, P2-1).
pub struct VerifyOnboardingDryRunReceiptParams<'a> {
    pub state_dir: &'a Path,
    pub owner: &'a str,
    pub repo: &'a str,
    pub expected_base_sha: &'a str,
    pub expected_tsf_toml_sha256: &'a str,
    pub repo_cfg: &'a RepoConfig,
    /// Optional expected `extra_files_sha256` to verify against `receipt_v2.extra_files_sha256`.
    pub expected_extra_files_sha256: Option<&'a str>,
    /// Optional reviewed Project `[projects.ci] publish_base_checks` policy to enforce against
    /// persisted plan coverage (P1-3).
    pub expected_publish_base_checks: Option<bool>,
    /// Optional explicit [`CiMigrationPlan`] to verify via `validate_for_enrollment`. When `None`
    /// and a v2 receipt is required/present, the verifier loads & validates the atomically
    /// persisted `.v2.plan.json` bound to the same `attempt_generation`!
    pub expected_plan: Option<&'a CiMigrationPlan>,
    /// Optional pinned workspace root used to cross-verify that every workflow blob hash in the
    /// persisted `CiMigrationPlan::inventory` matches the pinned workspace on disk.
    pub pinned_workspace_root: Option<&'a Path>,
    /// Optional pre-inspected live host [`RunnerPlatformDescriptor`]s from `RunnerBackendRegistry`
    /// at authorization/enrollment time (Round-7 P2-2). When `Some`, every recorded group execution
    /// AND every `Migrated` coverage row in a v2 receipt MUST still match a verified live host
    /// platform with identical `platform_id`, `platform_revision`, and `image_revision`!
    pub live_host_platforms: Option<&'a [RunnerPlatformDescriptor]>,
    /// Optional live host capacity group budgets paired with `live_host_platforms` (Round-8 P2-4).
    /// When `Some` alongside `live_host_platforms`, the verifier re-runs `resolve_execution_plan`
    /// for every migrated/executed Check group so dropped capacity budgets or changed platform
    /// selection fail closed!
    pub live_capacity_groups: Option<&'a BTreeMap<String, CapacityGroupBudget>>,
    /// Deferred live host Execution platform prober invoked ONLY AFTER the receipt lock is held
    /// and `require_v2` is decided atomically (Round-9 P2-3). Eliminates TOCTOU races between
    /// concurrent v2 bundle publication and live platform inspection; v2 verification fails closed
    /// when neither `live_host_platforms` nor `live_host_probe` is provided.
    pub live_host_probe: Option<&'a dyn Fn() -> Result<LiveHostPlatformsAndBudgets, String>>,
    /// Optional reviewed primary [`GitHostId`] enforced against `receipt_v2.repository.git_host`
    /// AND legacy v1 fallback (Round-8 P2-5, Round-9 P1-1) so receipts cannot cross Git host
    /// boundaries for same-slug repositories.
    pub expected_git_host: Option<&'a GitHostId>,
    /// Optional freshly verified live remote repository default branch (e.g. from GitHub API
    /// `repos/{owner}/{repo}` `default_branch` during enrollment / config-PR authorization)
    /// (Round-20 Standards P1-1). Takes precedence over local snapshot/mirror metadata and fails
    /// closed whenever the persisted V2 plan's bound `repo_default_branch` disagrees or cannot be
    /// verified against an authoritative live default branch!
    pub expected_repo_default_branch: Option<&'a str>,
    /// Optional deferred live remote default-branch prober invoked ONLY during V2 receipt
    /// verification when `expected_repo_default_branch` is `None` (Round-20 Standards P1-1).
    /// Avoids unnecessary live API calls on missing/legacy-v1 receipts while guaranteeing every
    /// V2 MCP enrollment verifies against the live remote default branch fail-closed!
    pub live_default_branch_probe: Option<&'a dyn Fn() -> Result<Option<String>, String>>,
}

/// Resolve the provider-qualified [`GitHostId`] from a reviewed [`ProjectEntry`]'s primary
/// repository (defaulting to `github` when unset and failing closed on invalid IDs) (Round-8 P2-5).
pub fn resolve_project_primary_git_host(entry: &ProjectEntry) -> Result<GitHostId, String> {
    let primary = entry
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
        .ok_or_else(|| {
            format!(
                "project '{}' is missing a primary repository entry",
                entry.project_id
            )
        })?;
    // Round-25 Standards P2-1: Pass EVERY explicit `Some(raw)` verbatim to `GitHostId::new(raw)`
    // (defaulting to GitHub ONLY when `None`) so blank/padded values like `" "` or `" github "`
    // fail closed identically to `ProjectsConfig::validate()`!
    match primary.git_host.as_deref() {
        Some(raw) => GitHostId::new(raw)
            .map_err(|e| format!("invalid git_host '{raw}' on primary repository: {e}")),
        None => Ok(GitHostId::github()),
    }
}

/// Validate that EVERY repository in `entry.repos` (primary AND all companions) has a valid
/// [`GitHostId`] targeting GitHub before invoking GitHub-specific HEAD verification, companion
/// verification, or Rulesets preview/reconciliation (Round-11 P1-1).
///
/// Fails closed on invalid `git_host` IDs or any non-GitHub provider so a companion repository
/// targeting another Git host (e.g. `forgejo-local`) can NEVER be routed silently to GitHub APIs.
pub fn validate_project_repos_github_only(entry: &ProjectEntry) -> Result<(), String> {
    for repo in &entry.repos {
        // Round-25 Standards P2-1: Pass EVERY explicit `Some(raw)` verbatim to `GitHostId::new(raw)`
        // so blank/padded values like `" "` or `" github "` fail closed!
        let host = match repo.git_host.as_deref() {
            Some(raw) => GitHostId::new(raw).map_err(|e| {
                format!(
                    "invalid git_host '{raw}' on {:?} repository '{}': {e}",
                    repo.role,
                    repo.full_name()
                )
            })?,
            None => GitHostId::github(),
        };
        if host != GitHostId::github() {
            return Err(format!(
                "{:?} repository '{}' targets unsupported non-GitHub git_host '{}' (cannot route through GitHub verification/rulesets APIs)",
                repo.role,
                repo.full_name(),
                host.0
            ));
        }
    }
    Ok(())
}

/// Validate both that every repository in `entry.repos` targets [`GitHostId::github()`] AND,
/// when `host_cfg` is provided, that the host actually has an effective `github` binding resolving
/// strictly to standard `https://github.com` (rejecting Forgejo-only hosts and custom GitHub
/// Enterprise endpoints under `[git_hosts.github]`).
pub fn validate_project_repos_github_com_configured(
    entry: &ProjectEntry,
    host_cfg: Option<&HostConfig>,
) -> Result<(), String> {
    validate_project_repos_github_only(entry)?;
    let Some(cfg) = host_cfg else {
        return Ok(());
    };
    let effective = cfg.effective_git_hosts();
    let Some(gh_cfg) = effective.get(&GitHostId::github()) else {
        return Err(
            "git_host 'github' is not configured in host.toml (refusing legacy github.com onboarding verification)"
                .to_string(),
        );
    };
    if gh_cfg.adapter != GitHostAdapterKind::Github {
        return Err(format!(
            "git_host 'github' uses non-GitHub adapter {:?} (cannot route through legacy github.com verification)",
            gh_cfg.adapter
        ));
    }
    if let Some(raw) = gh_cfg.base_url.as_deref() {
        let parsed = reqwest::Url::parse(raw.trim()).map_err(|e| {
            format!("git_host 'github' has invalid base_url '{raw}': {e}")
        })?;
        let is_standard = parsed.scheme() == "https"
            && parsed
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
            && parsed.port().is_none()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && (parsed.path().is_empty() || parsed.path() == "/")
            && parsed.query().is_none()
            && parsed.fragment().is_none();
        if !is_standard {
            return Err(format!(
                "git_host 'github' has custom non-github.com base_url '{raw}' (cannot route through legacy github.com verification)"
            ));
        }
    }
    Ok(())
}

/// Returns `true` when verifying `(owner/repo@expected_base_sha, repo_cfg)` requires Phase 4 v2
/// receipt evidence (`.tsf.toml version >= 2`, existing `.v2.json` / `.v2.plan.json` sidecar,
/// explicit `expected_plan`, non-empty `expected_extra_files_sha256` overlay, or
/// `expected_publish_base_checks == Some(true)`). Callers use this to lazily probe live host
/// platforms ONLY when v2 verification is required (Round-7 P2-2).
#[allow(clippy::too_many_arguments)]
pub fn onboarding_v2_receipt_required(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    repo_cfg: &RepoConfig,
    expected_extra_files_sha256: Option<&str>,
    expected_publish_base_checks: Option<bool>,
    expected_plan_present: bool,
) -> Result<bool, String> {
    let v2_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, expected_base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, expected_base_sha)?;
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let has_non_empty_overlay = expected_extra_files_sha256.is_some_and(|exp| {
        let trimmed = exp.trim();
        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&empty_overlay)
    });
    let claims_base_checks = expected_publish_base_checks == Some(true);
    Ok(repo_cfg.version >= 2
        || v2_path.exists()
        || plan_path.exists()
        || expected_plan_present
        || has_non_empty_overlay
        || claims_base_checks)
}

/// Verified outcome returned by [`verify_onboarding_dry_run_receipt_shared`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOnboardingDryRunReceipt {
    pub v1_digest: String,
    /// Canonical versioned evidence commitment (P1-2):
    /// - Equals `v1_digest` for legacy v1 receipts (`v2_receipt.is_none()`).
    /// - Commits `(v1_digest, v2_digest, coverage_matrix_sha256, plan_sha256)` under versioned
    ///   tag `tsf-dry-run-evidence-v2` whenever v2 evidence is present!
    pub evidence_commitment_sha256: String,
    pub v2_receipt: Option<OnboardingDryRunCheckReceiptV2>,
    pub plan: Option<CiMigrationPlan>,
}

fn is_valid_40_hex_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn onboarding_dry_run_receipt_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<PathBuf, String> {
    // Round-13 Standards P2-1: Canonicalize `owner` and `repo` to lowercase across ALL receipt,
    // lock, slot-generation, and per-config generation paths so `Acme/Repo` and `acme/repo` share
    // one generation fence even on case-sensitive filesystems!
    let o = owner.trim().to_ascii_lowercase();
    let r = repo.trim().to_ascii_lowercase();
    let sha = base_sha.trim().to_ascii_lowercase();
    if o.is_empty()
        || r.is_empty()
        || !is_valid_40_hex_sha(&sha)
        || o.contains('/')
        || o.contains('\\')
        || o.contains("..")
        || r.contains('/')
        || r.contains('\\')
        || r.contains("..")
    {
        return Err(format!(
            "unsafe onboarding dry-run receipt key '{owner}/{repo}@{base_sha}'"
        ));
    }
    Ok(state_dir
        .join("onboarding-dry-run")
        .join(format!("{o}__{r}__{sha}.json")))
}

pub fn onboarding_dry_run_receipt_v2_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<PathBuf, String> {
    let v1 = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let dir = v1
        .parent()
        .ok_or_else(|| "invalid onboarding dry-run receipt path".to_string())?;
    let stem = v1
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid onboarding dry-run receipt stem".to_string())?;
    Ok(dir.join(format!("{stem}.v2.json")))
}

pub fn onboarding_dry_run_plan_v2_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<PathBuf, String> {
    let v1 = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let dir = v1
        .parent()
        .ok_or_else(|| "invalid onboarding dry-run receipt path".to_string())?;
    let stem = v1
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid onboarding dry-run receipt stem".to_string())?;
    Ok(dir.join(format!("{stem}.v2.plan.json")))
}

fn onboarding_dry_run_lock_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<PathBuf, String> {
    let receipt_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let dir = receipt_path
        .parent()
        .ok_or_else(|| "invalid onboarding dry-run receipt path".to_string())?;
    let stem = receipt_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid onboarding dry-run receipt stem".to_string())?;
    Ok(dir.join(format!(".{stem}.lock")))
}

fn onboarding_dry_run_slot_generation_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<PathBuf, String> {
    let receipt_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let dir = receipt_path
        .parent()
        .ok_or_else(|| "invalid onboarding dry-run receipt path".to_string())?;
    let stem = receipt_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid onboarding dry-run receipt stem".to_string())?;
    Ok(dir.join(format!(".{stem}.slot.gen")))
}

pub fn onboarding_dry_run_generation_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    tsf_toml_sha256: &str,
) -> Result<PathBuf, String> {
    let receipt_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let dir = receipt_path
        .parent()
        .ok_or_else(|| "invalid onboarding dry-run receipt path".to_string())?;
    let stem = receipt_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid onboarding dry-run receipt stem".to_string())?;
    let toml_sha = tsf_toml_sha256.trim().to_ascii_lowercase();
    if toml_sha.len() != 64 || !toml_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "unsafe onboarding dry-run tsf_toml_sha256 '{tsf_toml_sha256}'"
        ));
    }
    Ok(dir.join(format!(".{stem}__{toml_sha}.gen")))
}

/// Exclusive / shared OS `flock` guard serializing dry-run attempt generation, invalidation,
/// atomic v1+v2 publication, and verification for a `(owner/repo, base_sha)` tuple.
pub struct DryRunReceiptFlockGuard {
    file: fs::File,
}

impl DryRunReceiptFlockGuard {
    fn acquire_mode(
        state_dir: &Path,
        owner: &str,
        repo: &str,
        base_sha: &str,
        flock_op: libc::c_int,
    ) -> Result<Self, String> {
        let lock_path = onboarding_dry_run_lock_path(state_dir, owner, repo, base_sha)?;
        let dir = lock_path
            .parent()
            .ok_or_else(|| "invalid onboarding dry-run lock path".to_string())?;
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("failed to open {}: {e}", lock_path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), flock_op) };
        if rc != 0 {
            return Err(format!(
                "failed to acquire dry-run receipt flock '{}': {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { file })
    }

    pub fn acquire(state_dir: &Path, owner: &str, repo: &str, base_sha: &str) -> Result<Self, String> {
        Self::acquire_mode(state_dir, owner, repo, base_sha, libc::LOCK_EX)
    }

    pub fn acquire_shared(
        state_dir: &Path,
        owner: &str,
        repo: &str,
        base_sha: &str,
    ) -> Result<Self, String> {
        Self::acquire_mode(state_dir, owner, repo, base_sha, libc::LOCK_SH)
    }
}

impl Drop for DryRunReceiptFlockGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

static DRY_RUN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn read_dry_run_generation_if_exists_locked(gen_path: &Path) -> Result<Option<u64>, String> {
    match fs::read_to_string(gen_path) {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| {
                format!(
                    "corrupt dry-run generation token '{}': {e}",
                    gen_path.display()
                )
            }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to read dry-run generation token '{}': {err}",
            gen_path.display()
        )),
    }
}

fn read_dry_run_generation_locked(gen_path: &Path) -> Result<u64, String> {
    Ok(read_dry_run_generation_if_exists_locked(gen_path)?.unwrap_or(0))
}

fn write_dry_run_generation_locked(gen_path: &Path, attempt_id: u64) -> Result<(), String> {
    let seq = DRY_RUN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = gen_path.with_extension(format!("gen.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        f.write_all(format!("{attempt_id}\n").as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, gen_path)
        .map_err(|e| format!("failed to rename {} -> {}: {e}", tmp.display(), gen_path.display()))
}

fn write_temp_0600(target: &Path, suffix: &str, body: &[u8]) -> Result<PathBuf, String> {
    let dir = target
        .parent()
        .ok_or_else(|| "invalid onboarding dry-run receipt path".to_string())?;
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let seq = DRY_RUN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = target.with_extension(format!("{suffix}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        f.write_all(body)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    }
    Ok(tmp)
}

fn invalidate_receipt_v1_unlocked(
    path: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    expected_tsf_toml_sha256: &str,
) -> Result<bool, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "failed to inspect existing dry-run receipt '{}': {err}",
                path.display()
            ));
        }
    };
    let expected_repo = format!("{owner}/{repo}");
    let should_remove = match serde_json::from_str::<OnboardingDryRunCheckReceipt>(&raw) {
        Ok(receipt) => {
            receipt.repo.eq_ignore_ascii_case(&expected_repo)
                && receipt.base_sha.eq_ignore_ascii_case(base_sha)
                && receipt
                    .repo_toml_sha256
                    .eq_ignore_ascii_case(expected_tsf_toml_sha256)
        }
        Err(_) => true,
    };
    if !should_remove {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to remove stale dry-run receipt '{}': {err}",
            path.display()
        )),
    }
}

fn invalidate_receipt_v2_unlocked(
    v2_path: &Path,
    plan_path: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    expected_tsf_toml_sha256: &str,
) -> Result<bool, String> {
    let mut removed = false;
    let should_remove_v2 = match fs::read_to_string(v2_path) {
        Ok(raw) => match serde_json::from_str::<OnboardingDryRunCheckReceiptV2>(&raw) {
            Ok(receipt) => {
                let expected_repo = format!("{owner}/{repo}");
                receipt
                    .repository
                    .repository
                    .eq_ignore_ascii_case(&expected_repo)
                    && receipt.base_sha.eq_ignore_ascii_case(base_sha)
                    && receipt
                        .tsf_toml_sha256
                        .eq_ignore_ascii_case(expected_tsf_toml_sha256)
            }
            Err(_) => true,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "failed to inspect existing dry-run v2 receipt '{}': {err}",
                v2_path.display()
            ));
        }
    };
    if should_remove_v2 {
        match fs::remove_file(v2_path) {
            Ok(()) => removed = true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to remove stale dry-run v2 receipt '{}': {err}",
                    v2_path.display()
                ));
            }
        }
    }
    let should_remove_plan = match fs::read_to_string(plan_path) {
        Ok(raw) => match serde_json::from_str::<PersistedOnboardingCiPlanArtifact>(&raw) {
            Ok(art) => {
                art.base_sha.eq_ignore_ascii_case(base_sha)
                    && art
                        .tsf_toml_sha256
                        .eq_ignore_ascii_case(expected_tsf_toml_sha256)
            }
            Err(_) => true,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "failed to inspect existing dry-run plan artifact '{}': {err}",
                plan_path.display()
            ));
        }
    };
    if should_remove_plan {
        match fs::remove_file(plan_path) {
            Ok(()) => removed = true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to remove stale dry-run plan artifact '{}': {err}",
                    plan_path.display()
                ));
            }
        }
    }
    Ok(removed)
}

fn read_existing_slot_receipt_max_generation_unlocked(
    v1_path: &Path,
    v2_path: &Path,
    plan_path: &Path,
) -> u64 {
    let mut max_gen = 0u64;
    if let Ok(raw) = fs::read_to_string(v1_path)
        && let Ok(r) = serde_json::from_str::<OnboardingDryRunCheckReceipt>(&raw)
    {
        max_gen = max_gen.max(r.attempt_generation);
    }
    if let Ok(raw) = fs::read_to_string(v2_path)
        && let Ok(r) = serde_json::from_str::<OnboardingDryRunCheckReceiptV2>(&raw)
    {
        max_gen = max_gen.max(r.attempt_generation);
    }
    if let Ok(raw) = fs::read_to_string(plan_path)
        && let Ok(art) = serde_json::from_str::<PersistedOnboardingCiPlanArtifact>(&raw)
    {
        max_gen = max_gen.max(art.attempt_generation);
    }
    max_gen
}

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to remove legacy receipt artifact '{}': {err}",
            path.display()
        )),
    }
}

/// Scan ALL sibling per-config `.gen` files in the same `(owner, repo, base_sha)` slot directory
/// under `DryRunReceiptFlockGuard` so recovering from a missing/lost `.slot.gen` ALWAYS mints a
/// generation strictly greater than every previously issued generation for that slot (Round-14 P1-1).
fn read_max_sibling_slot_generation_locked(
    v1_path: &Path,
) -> Result<u64, String> {
    let Some(dir) = v1_path.parent() else {
        return Ok(0);
    };
    let Some(stem) = v1_path.file_stem().and_then(|s| s.to_str()) else {
        return Ok(0);
    };
    let prefix = format!(".{stem}__");
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(format!(
                "failed to scan onboarding receipt slot directory '{}': {err}",
                dir.display()
            ));
        }
    };
    let mut max_gen = 0u64;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "failed to read onboarding receipt slot directory entry in '{}': {e}",
                dir.display()
            )
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(&prefix)
            && name_str.ends_with(".gen")
            && let Some(g) = read_dry_run_generation_if_exists_locked(&entry.path())?
        {
            max_gen = max_gen.max(g);
        }
    }
    Ok(max_gen)
}

/// Atomically mint a new monotonic `attempt_id` generation token for `(owner/repo, base_sha,
/// tsf_toml_sha256)` AND invalidate any prior v1/v2 receipts & plan artifacts under ONE
/// exclusive `DryRunReceiptFlockGuard`.
pub fn begin_onboarding_dry_run_attempt(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    tsf_toml_sha256: &str,
) -> Result<u64, String> {
    let _lock = DryRunReceiptFlockGuard::acquire(state_dir, owner, repo, base_sha)?;
    let slot_gen_path = onboarding_dry_run_slot_generation_path(state_dir, owner, repo, base_sha)?;
    let gen_path =
        onboarding_dry_run_generation_path(state_dir, owner, repo, base_sha, tsf_toml_sha256)?;
    let v1_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let v2_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, base_sha)?;
    // P2-1, Round-4 P2-2, & Round-14 Standards P1-1: Align generation monotonicity with the
    // `(owner/repo, base_sha)` publication slot across ALL sibling per-config `.gen` files and
    // existing receipt files! Even if `.slot.gen` is missing or deleted while Config A (gen 1) is
    // in flight, Config B scans sibling `.gen` files and receives gen 2 (> 1) so Config A's delayed
    // completion can NEVER match `.slot.gen` or overwrite Config B!
    let existing_slot = read_dry_run_generation_if_exists_locked(&slot_gen_path)?;
    let current_toml = read_dry_run_generation_locked(&gen_path)?;
    let max_sibling_gen = read_max_sibling_slot_generation_locked(&v1_path)?;
    let existing_receipt_gen =
        read_existing_slot_receipt_max_generation_unlocked(&v1_path, &v2_path, &plan_path);
    if existing_slot.is_none() {
        remove_file_if_exists(&v1_path)?;
        remove_file_if_exists(&v2_path)?;
        remove_file_if_exists(&plan_path)?;
    }
    let next = existing_slot
        .unwrap_or(0)
        .max(current_toml)
        .max(max_sibling_gen)
        .max(existing_receipt_gen)
        .saturating_add(1);
    write_dry_run_generation_locked(&slot_gen_path, next)?;
    write_dry_run_generation_locked(&gen_path, next)?;
    invalidate_receipt_v1_unlocked(&v1_path, owner, repo, base_sha, tsf_toml_sha256)?;
    invalidate_receipt_v2_unlocked(&v2_path, &plan_path, owner, repo, base_sha, tsf_toml_sha256)?;
    Ok(next)
}

/// Atomically publish v1 receipt AND optional `(v2_receipt, ci_plan, publish_base_checks)` under
/// ONE single `DryRunReceiptFlockGuard` and ONE single slot + config generation check (P1-8, P2-1,
/// Round-19 Standards P1-2).
///
/// Pre-validates and pre-serializes ALL payloads before touching disk, writes all `0600` temp
/// files before renaming, and rolls back if any rename fails so v1 and v2 receipts can NEVER
/// diverge or observe mixed generations!
///
/// Returns `Ok(Some(v1_digest))` if published, or `Ok(None)` if superseded by a newer attempt.
pub fn publish_onboarding_dry_run_receipts_atomic_if_current(
    state_dir: &Path,
    v1_receipt: &OnboardingDryRunCheckReceipt,
    v2_bundle: Option<(&OnboardingDryRunCheckReceiptV2, &CiMigrationPlan, bool)>,
    attempt_id: u64,
) -> Result<Option<String>, String> {
    let resolved_default_branch = v1_receipt
        .repo
        .split_once('/')
        .and_then(|(owner, repo)| {
            crate::mcp_session::resolve_authoritative_default_branch(
                Some(state_dir),
                None,
                owner,
                repo,
                &v1_receipt.base_sha,
            )
        });
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        state_dir,
        v1_receipt,
        v2_bundle,
        resolved_default_branch.as_deref(),
        attempt_id,
    )
}

/// Atomically publish v1 + optional v2 dry-run receipt + pinned CI migration plan artifact with an
/// explicit host-inspected `repo_default_branch` binding (Round-19 Standards P1-2).
pub fn publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
    state_dir: &Path,
    v1_receipt: &OnboardingDryRunCheckReceipt,
    v2_bundle: Option<(&OnboardingDryRunCheckReceiptV2, &CiMigrationPlan, bool)>,
    repo_default_branch: Option<&str>,
    attempt_id: u64,
) -> Result<Option<String>, String> {
    let (owner, repo) = v1_receipt
        .repo
        .split_once('/')
        .ok_or_else(|| format!("invalid repo '{}' in dry-run check receipt", v1_receipt.repo))?;
    let mut stamped_v1 = v1_receipt.clone();
    stamped_v1.attempt_generation = attempt_id;
    // Round-12 P1-1: Whenever a dry-run writes v2 sidecars, persist the authoritative marker
    // `requires_v2_receipt = true` directly inside the v1 receipt BEFORE computing `v1_digest`
    // so deleting `.v2.json` / `.v2.plan.json` can NEVER downgrade verification to legacy v1!
    if v2_bundle.is_some() {
        stamped_v1.requires_v2_receipt = true;
    }
    let v1_digest = stamped_v1.canonical_sha256()?;
    let v1_body = serde_json::to_vec_pretty(&stamped_v1)
        .map_err(|e| format!("failed to serialize onboarding dry-run receipt: {e}"))?;

    let bound_default_branch = repo_default_branch
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Pre-validate & pre-serialize v2 receipt + plan artifact BEFORE acquiring flock.
    let v2_serialized = if let Some((v2_receipt, plan, publish_base_checks)) = v2_bundle {
        validate_ci_migration_plan(plan)
            .map_err(|e| format!("refusing to persist invalid CI migration plan: {e}"))?;
        let mut stamped_v2 = v2_receipt.clone();
        stamped_v2.attempt_generation = attempt_id;
        stamped_v2.dry_run_checks_sha256 = v1_digest.clone();
        stamped_v2
            .validate_for_enrollment(plan)
            .map_err(|e| format!("refusing to persist incomplete v2 dry-run receipt: {e}"))?;
        let v2_body = serde_json::to_vec_pretty(&stamped_v2)
            .map_err(|e| format!("failed to serialize onboarding dry-run v2 receipt: {e}"))?;
        let plan_artifact = PersistedOnboardingCiPlanArtifact {
            attempt_generation: attempt_id,
            base_sha: stamped_v2.base_sha.clone(),
            tsf_toml_sha256: stamped_v2.tsf_toml_sha256.clone(),
            publish_base_checks,
            repo_default_branch: bound_default_branch.clone(),
            plan: plan.clone(),
        };
        let plan_body = serde_json::to_vec_pretty(&plan_artifact)
            .map_err(|e| format!("failed to serialize onboarding CI plan artifact: {e}"))?;
        Some((v2_body, plan_body))
    } else {
        None
    };

    let _lock = DryRunReceiptFlockGuard::acquire(state_dir, owner, repo, &stamped_v1.base_sha)?;
    let slot_gen_path =
        onboarding_dry_run_slot_generation_path(state_dir, owner, repo, &stamped_v1.base_sha)?;
    let gen_path = onboarding_dry_run_generation_path(
        state_dir,
        owner,
        repo,
        &stamped_v1.base_sha,
        &stamped_v1.repo_toml_sha256,
    )?;
    let current_toml = read_dry_run_generation_locked(&gen_path)?;
    if current_toml != attempt_id {
        return Ok(None);
    }
    // Round-13 Standards P1-1: Require `.slot.gen` whenever publishing a v2 receipt bundle or any
    // generation-fenced (`attempt_id > 0`) receipt — NEVER silently skip slot validation when
    // `.slot.gen` is missing!
    match read_dry_run_generation_if_exists_locked(&slot_gen_path)? {
        Some(current_slot) if current_slot != attempt_id => return Ok(None),
        Some(_) => {}
        None if v2_serialized.is_some() || stamped_v1.requires_v2_receipt || attempt_id > 0 => {
            return Err(format!(
                "missing slot generation token '{}' while publishing dry-run receipt (attempt_generation {attempt_id})",
                slot_gen_path.display()
            ));
        }
        None => {}
    }

    let v1_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, &stamped_v1.base_sha)?;
    let v2_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, &stamped_v1.base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, &stamped_v1.base_sha)?;

    // Round-40 Standards P2-1 & Round-41 Standards P2-1: Stage and promote `<sha>.meta.json`
    // default-branch metadata inside the generation-fenced receipt publication lock **BEFORE**
    // committing any of the 3 verifiable receipt files! If metadata promotion fails (e.g. a
    // directory sits at `<sha>.meta.json`), ZERO verifiable receipt files are written on disk; if
    // a subsequent receipt rename fails, we roll back `<sha>.meta.json` best-effort.
    let mut promoted_meta: Option<(PathBuf, Option<Vec<u8>>)> = None;
    if let Some(ref branch) = bound_default_branch
        && let Some(meta_path) = crate::mcp_session::onboarding_dry_run_workflows_meta_path(
            state_dir,
            owner,
            repo,
            &stamped_v1.base_sha,
        )
    {
        let previous_meta = fs::read(&meta_path).ok();
        let existing_gen = previous_meta
            .as_deref()
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
            .and_then(|v| v.get("attempt_generation").and_then(serde_json::Value::as_u64))
            .unwrap_or(0);
        if attempt_id >= existing_gen {
            if let Some(parent) = meta_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create dry-run workflow cache metadata dir '{}': {e}",
                        parent.display()
                    )
                })?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            let meta_bytes = serde_json::to_vec(&serde_json::json!({
                "default_branch": branch,
                "base_sha": stamped_v1.base_sha,
                "attempt_generation": attempt_id,
            }))
            .map_err(|e| format!("failed to serialize dry-run workflow cache metadata: {e}"))?;
            let meta_tmp = write_temp_0600(&meta_path, "meta.json", &meta_bytes)?;
            if let Err(e) = fs::rename(&meta_tmp, &meta_path) {
                let _ = fs::remove_file(&meta_tmp);
                return Err(format!(
                    "failed to promote dry-run workflow cache metadata '{}': {e}",
                    meta_path.display()
                ));
            }
            promoted_meta = Some((meta_path, previous_meta));
        }
    }

    let rollback_meta = |promoted: &Option<(PathBuf, Option<Vec<u8>>)>| {
        if let Some((meta_path, previous)) = promoted {
            match previous {
                Some(prev_bytes) => {
                    if let Ok(restore_tmp) = write_temp_0600(meta_path, "meta.restore", prev_bytes)
                        && fs::rename(&restore_tmp, meta_path).is_err()
                    {
                        let _ = fs::remove_file(&restore_tmp);
                    }
                }
                None => {
                    let _ = fs::remove_file(meta_path);
                }
            }
        }
    };

    let v1_tmp = match write_temp_0600(&v1_path, "json", &v1_body) {
        Ok(p) => p,
        Err(e) => {
            rollback_meta(&promoted_meta);
            return Err(e);
        }
    };
    if let Some((v2_body, plan_body)) = v2_serialized {
        let v2_tmp = match write_temp_0600(&v2_path, "v2.json", &v2_body) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_file(&v1_tmp);
                rollback_meta(&promoted_meta);
                return Err(e);
            }
        };
        let plan_tmp = match write_temp_0600(&plan_path, "v2.plan.json", &plan_body) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_file(&v1_tmp);
                let _ = fs::remove_file(&v2_tmp);
                rollback_meta(&promoted_meta);
                return Err(e);
            }
        };

        if let Err(e) = fs::rename(&plan_tmp, &plan_path) {
            let _ = fs::remove_file(&v1_tmp);
            let _ = fs::remove_file(&v2_tmp);
            let _ = fs::remove_file(&plan_tmp);
            rollback_meta(&promoted_meta);
            return Err(format!(
                "failed to rename {} -> {}: {e}",
                plan_tmp.display(),
                plan_path.display()
            ));
        }
        if let Err(e) = fs::rename(&v2_tmp, &v2_path) {
            let _ = fs::remove_file(&v1_tmp);
            let _ = fs::remove_file(&v2_tmp);
            let _ = fs::remove_file(&plan_path);
            rollback_meta(&promoted_meta);
            return Err(format!(
                "failed to rename {} -> {}: {e}",
                v2_tmp.display(),
                v2_path.display()
            ));
        }
        if let Err(e) = fs::rename(&v1_tmp, &v1_path) {
            let _ = fs::remove_file(&v1_tmp);
            let _ = fs::remove_file(&v2_path);
            let _ = fs::remove_file(&plan_path);
            rollback_meta(&promoted_meta);
            return Err(format!(
                "failed to rename {} -> {}: {e}",
                v1_tmp.display(),
                v1_path.display()
            ));
        }
    } else {
        // Legacy v1-only publication (e.g. P3F v1 test double): clear any stale v2 sidecars
        // from an older tuple so v1 and v2 never disagree.
        let _ = fs::remove_file(&v2_path);
        let _ = fs::remove_file(&plan_path);
        if let Err(e) = fs::rename(&v1_tmp, &v1_path) {
            let _ = fs::remove_file(&v1_tmp);
            rollback_meta(&promoted_meta);
            return Err(format!(
                "failed to rename {} -> {}: {e}",
                v1_tmp.display(),
                v1_path.display()
            ));
        }
    }

    Ok(Some(v1_digest))
}

/// Publish a passing v1 disposable Runner dry-run receipt ONLY if `attempt_id` is still current.
pub fn publish_onboarding_dry_run_check_receipt_if_current(
    state_dir: &Path,
    receipt: &OnboardingDryRunCheckReceipt,
    attempt_id: u64,
) -> Result<Option<String>, String> {
    publish_onboarding_dry_run_receipts_atomic_if_current(state_dir, receipt, None, attempt_id)
}

/// Atomically persist a v1 disposable Runner dry-run receipt (`0600`).
pub fn write_onboarding_dry_run_check_receipt(
    state_dir: &Path,
    receipt: &OnboardingDryRunCheckReceipt,
) -> Result<String, String> {
    let (owner, repo) = receipt
        .repo
        .split_once('/')
        .ok_or_else(|| format!("invalid repo '{}' in dry-run check receipt", receipt.repo))?;
    let digest = receipt.canonical_sha256()?;
    let body = serde_json::to_vec_pretty(receipt)
        .map_err(|e| format!("failed to serialize onboarding dry-run receipt: {e}"))?;
    let _lock = DryRunReceiptFlockGuard::acquire(state_dir, owner, repo, &receipt.base_sha)?;
    let path = onboarding_dry_run_receipt_path(state_dir, owner, repo, &receipt.base_sha)?;
    let tmp = write_temp_0600(&path, "json", &body)?;
    fs::rename(&tmp, &path)
        .map_err(|e| format!("failed to rename {} -> {}: {e}", tmp.display(), path.display()))?;
    Ok(digest)
}

/// Invalidate v1 + v2 receipts & plan artifact on failure ONLY if `attempt_id` is still current.
pub fn invalidate_onboarding_dry_run_check_receipt_if_current(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    expected_tsf_toml_sha256: &str,
    attempt_id: u64,
) -> Result<bool, String> {
    let _lock = DryRunReceiptFlockGuard::acquire(state_dir, owner, repo, base_sha)?;
    let slot_gen_path = onboarding_dry_run_slot_generation_path(state_dir, owner, repo, base_sha)?;
    let gen_path = onboarding_dry_run_generation_path(
        state_dir,
        owner,
        repo,
        base_sha,
        expected_tsf_toml_sha256,
    )?;
    let current = read_dry_run_generation_locked(&gen_path)?;
    if current != attempt_id {
        return Ok(false);
    }
    // Round-13 Standards P1-1: Require `.slot.gen` for generation-fenced invalidation too!
    match read_dry_run_generation_if_exists_locked(&slot_gen_path)? {
        Some(current_slot) if current_slot != attempt_id => return Ok(false),
        Some(_) => {}
        None if attempt_id > 0 => {
            return Err(format!(
                "missing slot generation token '{}' while invalidating dry-run receipt (attempt_generation {attempt_id})",
                slot_gen_path.display()
            ));
        }
        None => {}
    }
    let v1_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let v2_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, base_sha)?;
    let r1 = invalidate_receipt_v1_unlocked(&v1_path, owner, repo, base_sha, expected_tsf_toml_sha256)?;
    let r2 = invalidate_receipt_v2_unlocked(
        &v2_path,
        &plan_path,
        owner,
        repo,
        base_sha,
        expected_tsf_toml_sha256,
    )?;
    Ok(r1 || r2)
}

/// Remove matching v1 + v2 receipts & plan artifact unconditionally under `DryRunReceiptFlockGuard`.
pub fn invalidate_onboarding_dry_run_check_receipt(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    expected_tsf_toml_sha256: &str,
) -> Result<bool, String> {
    let _lock = DryRunReceiptFlockGuard::acquire(state_dir, owner, repo, base_sha)?;
    let v1_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let v2_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, base_sha)?;
    let r1 = invalidate_receipt_v1_unlocked(&v1_path, owner, repo, base_sha, expected_tsf_toml_sha256)?;
    let r2 = invalidate_receipt_v2_unlocked(
        &v2_path,
        &plan_path,
        owner,
        repo,
        base_sha,
        expected_tsf_toml_sha256,
    )?;
    Ok(r1 || r2)
}

/// Read an [`OnboardingDryRunCheckReceiptV2`] under shared `DryRunReceiptFlockGuard` if present.
pub fn read_onboarding_dry_run_check_receipt_v2(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<Option<OnboardingDryRunCheckReceiptV2>, String> {
    let path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, base_sha)?;
    if !state_dir.join("onboarding-dry-run").exists() {
        return Ok(None);
    }
    let _lock = DryRunReceiptFlockGuard::acquire_shared(state_dir, owner, repo, base_sha)?;
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let receipt: OnboardingDryRunCheckReceiptV2 =
                serde_json::from_str(&raw).map_err(|e| {
                    format!(
                        "corrupt disposable Runner dry-run v2 receipt at {}: {e}",
                        path.display()
                    )
                })?;
            Ok(Some(receipt))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to read disposable Runner dry-run v2 receipt at {}: {err}",
            path.display()
        )),
    }
}

/// Read the persisted [`PersistedOnboardingCiPlanArtifact`] under shared `DryRunReceiptFlockGuard`.
pub fn read_onboarding_dry_run_plan_v2(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<Option<PersistedOnboardingCiPlanArtifact>, String> {
    let path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, base_sha)?;
    if !state_dir.join("onboarding-dry-run").exists() {
        return Ok(None);
    }
    let _lock = DryRunReceiptFlockGuard::acquire_shared(state_dir, owner, repo, base_sha)?;
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let art: PersistedOnboardingCiPlanArtifact =
                serde_json::from_str(&raw).map_err(|e| {
                    format!(
                        "corrupt disposable Runner dry-run CI plan artifact at {}: {e}",
                        path.display()
                    )
                })?;
            Ok(Some(art))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to read disposable Runner dry-run CI plan artifact at {}: {err}",
            path.display()
        )),
    }
}

fn read_regular_file_no_follow(path: &Path) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!("failed to stat {}: {err}", path.display()));
        }
    };
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular or symlink file at {}",
            path.display()
        ));
    }
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!("failed to open {}: {err}", path.display()));
        }
    };
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(Some(raw))
}

/// Read and validate the complete atomic onboarding dry-run publication bundle under ONE shared
/// [`DryRunReceiptFlockGuard`]:
/// - `<sha>.json` ([`OnboardingDryRunCheckReceipt`], v1 receipt),
/// - `<sha>.slot.gen` (current per-SHA slot generation),
/// - `<sha>.<toml>.gen` (current per-config generation),
/// - `<sha>.v2.json` ([`OnboardingDryRunCheckReceiptV2`]), and
/// - `<sha>.v2.plan.json` ([`PersistedOnboardingCiPlanArtifact`]).
///
/// Enforces the exact same v1/v2 consistency, generation, provider binding, `validate_for_enrollment`,
/// and `coverage_matrix_sha256` gates as [`verify_onboarding_dry_run_receipt_shared`], rejecting any
/// interrupted, unverified, superseded, or provider-mismatched bundle (Standards P1-2, Spec P1-2).
pub fn read_verified_onboarding_receipt_and_plan_v2(
    state_dir: &Path,
    expected_git_host: &GitHostId,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Result<Option<(PersistedOnboardingCiPlanArtifact, OnboardingDryRunCheckReceiptV2)>, String> {
    if !state_dir.join("onboarding-dry-run").exists() {
        return Ok(None);
    }
    let lock = DryRunReceiptFlockGuard::acquire_shared(state_dir, owner, repo, base_sha)?;
    read_verified_onboarding_receipt_and_plan_v2_locked(
        state_dir,
        expected_git_host,
        owner,
        repo,
        base_sha,
        &lock,
    )
}

/// Read and validate the atomic onboarding dry-run v2 receipt + CI migration plan bundle using
/// an ALREADY-HELD shared [`DryRunReceiptFlockGuard`] so callers can retain the lock across
/// runner inspection and external mutation without concurrent dry-run invalidation (Round 11 P1-2).
pub fn read_verified_onboarding_receipt_and_plan_v2_locked(
    state_dir: &Path,
    expected_git_host: &GitHostId,
    owner: &str,
    repo: &str,
    base_sha: &str,
    _lock: &DryRunReceiptFlockGuard,
) -> Result<Option<(PersistedOnboardingCiPlanArtifact, OnboardingDryRunCheckReceiptV2)>, String> {
    let v1_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, base_sha)?;
    let receipt_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, base_sha)?;
    let slot_gen_path = onboarding_dry_run_slot_generation_path(state_dir, owner, repo, base_sha)?;
    if !state_dir.join("onboarding-dry-run").exists() {
        return Ok(None);
    }

    let (Some(v1_raw), Some(slot_gen_raw), Some(receipt_raw), Some(plan_raw)) = (
        read_regular_file_no_follow(&v1_path)?,
        read_regular_file_no_follow(&slot_gen_path)?,
        read_regular_file_no_follow(&receipt_path)?,
        read_regular_file_no_follow(&plan_path)?,
    ) else {
        return Ok(None);
    };
    let Ok(current_slot_gen) = slot_gen_raw.trim().parse::<u64>() else {
        return Ok(None);
    };
    if current_slot_gen == 0 {
        return Ok(None);
    }

    let receipt_v1: OnboardingDryRunCheckReceipt = serde_json::from_str(&v1_raw)
        .map_err(|e| format!("corrupt v1 receipt at {}: {e}", v1_path.display()))?;
    let receipt: OnboardingDryRunCheckReceiptV2 = serde_json::from_str(&receipt_raw)
        .map_err(|e| format!("corrupt v2 receipt at {}: {e}", receipt_path.display()))?;
    let plan_artifact: PersistedOnboardingCiPlanArtifact = serde_json::from_str(&plan_raw)
        .map_err(|e| format!("corrupt v2 CI plan at {}: {e}", plan_path.display()))?;

    let toml_gen_path = onboarding_dry_run_generation_path(
        state_dir,
        owner,
        repo,
        base_sha,
        &receipt.tsf_toml_sha256,
    )?;
    let Some(toml_gen_raw) = read_regular_file_no_follow(&toml_gen_path)? else {
        return Ok(None);
    };
    let Ok(current_toml_gen) = toml_gen_raw.trim().parse::<u64>() else {
        return Ok(None);
    };
    if current_toml_gen == 0 {
        return Ok(None);
    }

    let expected_repo_slug = format!(
        "{}/{}",
        owner.trim().to_ascii_lowercase(),
        repo.trim().to_ascii_lowercase()
    );
    let normalized_sha = base_sha.trim().to_ascii_lowercase();

    if receipt.attempt_generation == 0
        || receipt_v1.attempt_generation != current_slot_gen
        || receipt_v1.attempt_generation != current_toml_gen
        || receipt.attempt_generation != receipt_v1.attempt_generation
        || plan_artifact.attempt_generation != receipt_v1.attempt_generation
        || !receipt_v1.preflight_passed
        || !receipt_v1.checks_passed
        || receipt_v1.runner_isolation != "disposable_runner"
        || !receipt_v1.repo.eq_ignore_ascii_case(&expected_repo_slug)
        || !receipt_v1.base_sha.eq_ignore_ascii_case(&normalized_sha)
        || !receipt_v1
            .repo_toml_sha256
            .eq_ignore_ascii_case(&receipt.tsf_toml_sha256)
        || !receipt.preflight_passed
        || !receipt.checks_passed
        || !receipt.base_sha.eq_ignore_ascii_case(&normalized_sha)
        || !plan_artifact.base_sha.eq_ignore_ascii_case(&normalized_sha)
        || !receipt
            .tsf_toml_sha256
            .eq_ignore_ascii_case(&plan_artifact.tsf_toml_sha256)
        || receipt.repository.git_host != *expected_git_host
        || !receipt
            .repository
            .repository
            .eq_ignore_ascii_case(&expected_repo_slug)
    {
        return Ok(None);
    }

    let Ok(v1_digest) = receipt_v1.canonical_sha256() else {
        return Ok(None);
    };
    if !receipt.dry_run_checks_sha256.eq_ignore_ascii_case(&v1_digest) {
        return Ok(None);
    }

    let v1_check_set: std::collections::BTreeSet<String> = receipt_v1
        .passed_checks
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let v2_check_set: std::collections::BTreeSet<String> = receipt
        .passed_checks
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if v1_check_set != v2_check_set {
        return Ok(None);
    }

    if validate_ci_migration_plan(&plan_artifact.plan).is_err() {
        return Ok(None);
    }
    if receipt.validate_for_enrollment(&plan_artifact.plan).is_err() {
        return Ok(None);
    }
    let recomputed_digest = compute_plan_coverage_matrix_sha256(
        &plan_artifact.plan.inventory,
        &plan_artifact.plan.coverage_entries,
    )
    .map_err(|e| format!("failed to compute plan coverage digest: {e}"))?;
    if !recomputed_digest.eq_ignore_ascii_case(&receipt.coverage_matrix_sha256)
        || !recomputed_digest.eq_ignore_ascii_case(&plan_artifact.plan.coverage_matrix_sha256)
    {
        return Ok(None);
    }

    Ok(Some((plan_artifact, receipt)))
}

/// Verified `(plan_artifact, receipt)` pair loaded atomically under one shared lock.
pub type VerifiedOnboardingPlanAndReceiptV2 =
    (PersistedOnboardingCiPlanArtifact, OnboardingDryRunCheckReceiptV2);

/// Scan `<state_dir>/onboarding-dry-run/` for the most recent **verified**
/// `(PersistedOnboardingCiPlanArtifact, OnboardingDryRunCheckReceiptV2)` pair matching
/// `(expected_git_host, owner, repo)`.
///
/// Reads both plan and receipt under ONE shared [`DryRunReceiptFlockGuard`] per candidate SHA,
/// rejects any unverified or provider-mismatched artifact, and ranks verified candidates
/// deterministically by `(receipt.attempt_generation, receipt.verified_at_ms, sha)` with ZERO
/// filesystem mtime fallback (Standards P1-3, Spec P1-5).
pub fn read_latest_verified_onboarding_ci_plan_v2(
    state_dir: &Path,
    expected_git_host: &GitHostId,
    owner: &str,
    repo: &str,
) -> Result<Option<VerifiedOnboardingPlanAndReceiptV2>, String> {
    let o = owner.trim().to_ascii_lowercase();
    let r = repo.trim().to_ascii_lowercase();
    if o.is_empty()
        || r.is_empty()
        || o.contains('/')
        || o.contains('\\')
        || o.contains("..")
        || r.contains('/')
        || r.contains('\\')
        || r.contains("..")
    {
        return Err(format!("unsafe repository key '{owner}/{repo}'"));
    }
    let dir = state_dir.join("onboarding-dry-run");
    let entries = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to scan onboarding-dry-run directory {}: {err}",
                dir.display()
            ));
        }
    };

    let prefix = format!("{o}__{r}__");
    let suffix = ".v2.plan.json";
    let mut best: Option<((i64, u64, String), VerifiedOnboardingPlanAndReceiptV2)> = None;

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(rest) = fname.strip_prefix(&prefix) else {
            continue;
        };
        let Some(sha) = rest.strip_suffix(suffix) else {
            continue;
        };
        if !is_valid_40_hex_sha(sha) {
            continue;
        }
        let Ok(Some((plan_artifact, receipt))) =
            read_verified_onboarding_receipt_and_plan_v2(state_dir, expected_git_host, &o, &r, sha)
        else {
            continue;
        };
        // Rank across SHAs by verification timestamp FIRST so a newer commit with attempt 1
        // always outranks an older commit with attempt 2 (Spec P1-2).
        let rank = (
            receipt.verified_at_ms,
            receipt.attempt_generation,
            sha.to_string(),
        );
        if best
            .as_ref()
            .is_none_or(|(best_rank, _)| rank > *best_rank)
        {
            best = Some((rank, (plan_artifact, receipt)));
        }
    }

    Ok(best.map(|(_, pair)| pair))
}

/// SINGLE SHARED FAIL-CLOSED DRY-RUN RECEIPT VERIFIER (P1-7 & P2-1).
///
/// Used identically by:
/// - `HostOnboardingDryRunCheckVerifier::verify_dry_run_checks` (`console_routes.rs`: validate,
///   Approval Card #2 build, AND live `onboarding.enroll` pre-commit + post-reconciliation recheck),
/// - `verify_mcp_dry_run_receipt` (`mcp_session.rs`: `repo_onboarding` agent proposals), AND
/// - `verify_onboarding_dry_run_check_receipt_v2_for_enrollment` (explicit v2 enrollment gate).
///
/// Guarantees:
/// - Acquires shared `DryRunReceiptFlockGuard` and enforces `.gen` sidecar `attempt_generation`
///   matching across v1, v2, and plan artifacts.
/// - Verifies all v1 P3F invariants (`repo`, `base_sha`, `tsf_toml_sha256`, `disposable_runner`,
///   `pool`, `preflight_passed`, `checks_passed`, all declared checks).
/// - Whenever `repo_cfg.version >= 2` OR `.v2.json` is present OR `expected_plan.is_some()`:
///   - Requires a valid [`OnboardingDryRunCheckReceiptV2`] matching `attempt_generation`,
///     `repository`, `base_sha`, `tsf_toml_sha256`, optional `extra_files_sha256`, and `v1_digest`.
///   - Enforces [`OnboardingDryRunCheckReceiptV2::validate_for_enrollment`] against the supplied
///     `expected_plan` (or the atomically persisted `.v2.plan.json` bound to the same
///     `attempt_generation`, validated via `validate_ci_migration_plan`).
///   - If `pinned_workspace_root` is provided, verifies every workflow blob hash in `plan.inventory`
///     matches the live pinned workspace at `base_sha`!
pub fn verify_onboarding_dry_run_receipt_shared(
    params: &VerifyOnboardingDryRunReceiptParams<'_>,
) -> Result<VerifiedOnboardingDryRunReceipt, String> {
    let VerifyOnboardingDryRunReceiptParams {
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256,
        repo_cfg,
        expected_extra_files_sha256,
        expected_publish_base_checks,
        expected_plan,
        pinned_workspace_root,
        live_host_platforms,
        live_capacity_groups,
        live_host_probe,
        expected_git_host,
        expected_repo_default_branch,
        live_default_branch_probe,
    } = *params;

    let v1_path = onboarding_dry_run_receipt_path(state_dir, owner, repo, expected_base_sha)?;
    let v2_path = onboarding_dry_run_receipt_v2_path(state_dir, owner, repo, expected_base_sha)?;
    let plan_path = onboarding_dry_run_plan_v2_path(state_dir, owner, repo, expected_base_sha)?;
    let slot_gen_path =
        onboarding_dry_run_slot_generation_path(state_dir, owner, repo, expected_base_sha)?;
    let gen_path = onboarding_dry_run_generation_path(
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256,
    )?;

    if !state_dir.join("onboarding-dry-run").exists() {
        return Err(format!(
            "missing disposable Runner dry-run [preflight]+[[checks]] receipt at {} for '{owner}/{repo}@{expected_base_sha}'",
            v1_path.display()
        ));
    }

    let _lock = DryRunReceiptFlockGuard::acquire_shared(state_dir, owner, repo, expected_base_sha)?;

    let raw_v1 = fs::read_to_string(&v1_path).map_err(|e| {
        format!(
            "missing disposable Runner dry-run [preflight]+[[checks]] receipt at {} for '{owner}/{repo}@{expected_base_sha}': {e}",
            v1_path.display()
        )
    })?;
    let receipt_v1: OnboardingDryRunCheckReceipt = serde_json::from_str(&raw_v1).map_err(|e| {
        format!(
            "corrupt disposable Runner dry-run receipt at {}: {e}",
            v1_path.display()
        )
    })?;

    match read_dry_run_generation_if_exists_locked(&gen_path)? {
        Some(current_generation) => {
            if receipt_v1.attempt_generation != current_generation {
                return Err(format!(
                    "stale or invalidated disposable Runner dry-run receipt at {}: attempt_generation {} does not match current generation {current_generation}",
                    v1_path.display(),
                    receipt_v1.attempt_generation
                ));
            }
        }
        None => {
            if receipt_v1.attempt_generation > 0 {
                return Err(format!(
                    "disposable Runner dry-run receipt at {} has attempt_generation {} but generation token '{}' is missing",
                    v1_path.display(),
                    receipt_v1.attempt_generation,
                    gen_path.display()
                ));
            }
        }
    }
    let v2_present = v2_path.exists();
    let plan_present = plan_path.exists();
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let has_non_empty_overlay = expected_extra_files_sha256.is_some_and(|exp| {
        let trimmed = exp.trim();
        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&empty_overlay)
    });
    let claims_base_checks = expected_publish_base_checks == Some(true);
    let require_v2 = repo_cfg.version >= 2
        || receipt_v1.requires_v2_receipt
        || v2_present
        || plan_present
        || expected_plan.is_some()
        || has_non_empty_overlay
        || claims_base_checks;

    // Round-13 Standards P1-1: NEVER skip `.slot.gen` validation when `require_v2` is true,
    // `receipt_v1.requires_v2_receipt` is true, OR `receipt_v1.attempt_generation > 0`! Missing
    // `.slot.gen` tolerance is strictly limited to genuinely legacy v1 generation-0 receipts.
    match read_dry_run_generation_if_exists_locked(&slot_gen_path)? {
        Some(current_slot) => {
            if receipt_v1.attempt_generation != current_slot {
                return Err(format!(
                    "stale or superseded disposable Runner dry-run receipt at {}: attempt_generation {} does not match current slot generation {current_slot}",
                    v1_path.display(),
                    receipt_v1.attempt_generation
                ));
            }
        }
        None => {
            if receipt_v1.attempt_generation > 0 || (require_v2 && v2_present) {
                return Err(format!(
                    "disposable Runner dry-run receipt at {} is missing required slot generation token '{}'",
                    v1_path.display(),
                    slot_gen_path.display()
                ));
            }
        }
    }

    let expected_repo = format!("{owner}/{repo}");
    if !receipt_v1.repo.eq_ignore_ascii_case(&expected_repo) {
        return Err(format!(
            "disposable Runner receipt repo '{}' does not match '{expected_repo}'",
            receipt_v1.repo
        ));
    }
    if !receipt_v1.base_sha.eq_ignore_ascii_case(expected_base_sha) {
        return Err(format!(
            "disposable Runner receipt base_sha '{}' does not match '{expected_base_sha}'",
            receipt_v1.base_sha
        ));
    }
    if !receipt_v1
        .repo_toml_sha256
        .eq_ignore_ascii_case(expected_tsf_toml_sha256)
    {
        return Err(format!(
            "disposable Runner receipt .tsf.toml sha256 '{}' does not match pinned '{expected_tsf_toml_sha256}'",
            receipt_v1.repo_toml_sha256
        ));
    }
    if receipt_v1.runner_isolation != "disposable_runner" {
        return Err(format!(
            "disposable Runner receipt isolation '{}' must be 'disposable_runner'",
            receipt_v1.runner_isolation
        ));
    }
    if receipt_v1.pool != repo_cfg.runner.pool.as_str() {
        return Err(format!(
            "disposable Runner receipt pool '{}' does not match .tsf.toml runner.pool '{}'",
            receipt_v1.pool,
            repo_cfg.runner.pool.as_str()
        ));
    }
    if !receipt_v1.preflight_passed {
        return Err(format!(
            "disposable Runner dry-run [preflight] did not pass for '{expected_repo}@{expected_base_sha}'"
        ));
    }
    if !receipt_v1.checks_passed {
        return Err(format!(
            "disposable Runner dry-run [[checks]] did not pass for '{expected_repo}@{expected_base_sha}'"
        ));
    }
    // Check declared v1 `[[checks]]` and v2 `[[check_groups]]` names.
    verify_all_declared_checks_in_receipt(repo_cfg, &receipt_v1.passed_checks)?;

    let v1_digest = receipt_v1.canonical_sha256()?;

    if !require_v2 {
        // Round-9 P1-1: Legacy v1 receipts predate multi-Git-host binding and are exclusively
        // GitHub-scoped (ADR-0020). NEVER permit a legacy v1 receipt to satisfy a non-GitHub
        // expected_git_host for a same-slug, same-SHA repository!
        if let Some(expected_host) = expected_git_host
            && expected_host != &GitHostId::github()
        {
            return Err(format!(
                "legacy v1 disposable Runner dry-run receipt is GitHub-only and cannot satisfy expected git_host '{}'",
                expected_host.0
            ));
        }
        return Ok(VerifiedOnboardingDryRunReceipt {
            evidence_commitment_sha256: v1_digest.clone(),
            v1_digest,
            v2_receipt: None,
            plan: None,
        });
    }

    let raw_v2 = fs::read_to_string(&v2_path).map_err(|e| {
        format!(
            "missing disposable Runner dry-run v2 receipt at {} required for Phase 4 enrollment ('{owner}/{repo}@{expected_base_sha}'): {e}",
            v2_path.display()
        )
    })?;
    let receipt_v2: OnboardingDryRunCheckReceiptV2 =
        serde_json::from_str(&raw_v2).map_err(|e| {
            format!(
                "corrupt disposable Runner dry-run v2 receipt at {}: {e}",
                v2_path.display()
            )
        })?;
    receipt_v2.validate().map_err(|e| {
        format!(
            "invalid disposable Runner dry-run v2 receipt at {}: {e}",
            v2_path.display()
        )
    })?;
    if receipt_v2.attempt_generation != receipt_v1.attempt_generation {
        return Err(format!(
            "disposable Runner dry-run v2 receipt attempt_generation {} does not match v1 receipt generation {}",
            receipt_v2.attempt_generation, receipt_v1.attempt_generation
        ));
    }
    if !receipt_v2
        .repository
        .repository
        .eq_ignore_ascii_case(&expected_repo)
    {
        return Err(format!(
            "disposable Runner v2 receipt repository '{}' does not match '{expected_repo}'",
            receipt_v2.repository.repository
        ));
    }
    // Round-8 P2-5: Bind provider-qualified Git host identity so a receipt from one Git host
    // can never authorize enrollment or config PRs for a same-slug repository on another Git host!
    if let Some(expected_host) = expected_git_host
        && &receipt_v2.repository.git_host != expected_host
    {
        return Err(format!(
            "disposable Runner v2 receipt git_host '{}' does not match expected git_host '{}'",
            receipt_v2.repository.git_host.0, expected_host.0
        ));
    }
    if !receipt_v2.base_sha.eq_ignore_ascii_case(expected_base_sha) {
        return Err(format!(
            "disposable Runner v2 receipt base_sha '{}' does not match '{expected_base_sha}'",
            receipt_v2.base_sha
        ));
    }
    if !receipt_v2
        .tsf_toml_sha256
        .eq_ignore_ascii_case(expected_tsf_toml_sha256)
    {
        return Err(format!(
            "disposable Runner v2 receipt tsf_toml_sha256 '{}' does not match pinned '{expected_tsf_toml_sha256}'",
            receipt_v2.tsf_toml_sha256
        ));
    }
    if let Some(expected_extra) = expected_extra_files_sha256
        && !receipt_v2
            .extra_files_sha256
            .eq_ignore_ascii_case(expected_extra)
    {
        return Err(format!(
            "disposable Runner v2 receipt extra_files_sha256 '{}' does not match expected '{expected_extra}'",
            receipt_v2.extra_files_sha256
        ));
    }
    if !receipt_v2
        .dry_run_checks_sha256
        .eq_ignore_ascii_case(&v1_digest)
    {
        return Err(format!(
            "disposable Runner v2 receipt dry_run_checks_sha256 '{}' does not match v1 receipt digest '{v1_digest}'",
            receipt_v2.dry_run_checks_sha256
        ));
    }
    // Round-16 Standards P2-3: Reconcile normalized V1 & V2 `passed_checks` sets identically so a
    // v2 receipt with a mismatched subset (e.g. V1 ["lint","test"] vs V2 ["lint"]) fails closed!
    let v1_check_set: std::collections::BTreeSet<String> = receipt_v1
        .passed_checks
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let v2_check_set: std::collections::BTreeSet<String> = receipt_v2
        .passed_checks
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if v1_check_set != v2_check_set {
        return Err(format!(
            "disposable Runner v2 receipt passed_checks {:?} does not match v1 receipt passed_checks {:?}",
            v2_check_set, v1_check_set
        ));
    }
    verify_all_declared_checks_in_receipt(repo_cfg, &receipt_v2.passed_checks)?;

    // P2-4: ALWAYS load, generation-check, and validate the atomically persisted `.v2.plan.json`
    // artifact alongside the v2 receipt — EVEN when `expected_plan` is supplied by the caller!
    // If `expected_plan` is supplied, verify its full canonical SHA-256 digest matches the
    // generation-bound persisted plan so callers cannot substitute an altered plan (e.g. toggling
    // `include_proposed_edits` or modifying advisories/edits).
    let plan_raw = fs::read_to_string(&plan_path).map_err(|e| {
        format!(
            "missing persisted CI migration plan artifact at {} required to enforce v2 enrollment gate: {e}",
            plan_path.display()
        )
    })?;
    let art: PersistedOnboardingCiPlanArtifact = serde_json::from_str(&plan_raw).map_err(|e| {
        format!(
            "corrupt persisted CI migration plan artifact at {}: {e}",
            plan_path.display()
        )
    })?;
    if art.attempt_generation != receipt_v2.attempt_generation
        || !art.base_sha.eq_ignore_ascii_case(expected_base_sha)
        || !art
            .tsf_toml_sha256
            .eq_ignore_ascii_case(expected_tsf_toml_sha256)
    {
        return Err(format!(
            "persisted CI migration plan artifact at {} drifted from v2 receipt generation/base_sha/tsf_toml_sha256",
            plan_path.display()
        ));
    }
    validate_ci_migration_plan(&art.plan)
        .map_err(|e| format!("persisted CI migration plan failed validation: {e}"))?;
    let persisted_plan_sha = canonical_ci_migration_plan_sha256(&art.plan)?;
    if let Some(caller_plan) = expected_plan {
        validate_ci_migration_plan(caller_plan)
            .map_err(|e| format!("expected CI migration plan failed validation: {e}"))?;
        let caller_plan_sha = canonical_ci_migration_plan_sha256(caller_plan)?;
        if caller_plan_sha != persisted_plan_sha {
            return Err(format!(
                "expected CI migration plan digest '{caller_plan_sha}' does not match generation-bound persisted plan '{persisted_plan_sha}'"
            ));
        }
    }
    let resolved_plan = art.plan;
    let persisted_publish_base_checks = art.publish_base_checks;
    let persisted_repo_default_branch = art
        .repo_default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Round-19 Standards P1-2, Round-20 Standards P1-1, Round-21 Standards P2-3, & Round-22
    // Standards P2-4: Verify that the persisted V2 plan's bound `repo_default_branch` still
    // matches the authoritative LIVE repository default branch!
    // - NEVER fall back to local `.meta.json` / bare-mirror metadata when live branch context is absent.
    // - Whenever `live_default_branch_probe` is provided, REQUIRE it to return a concrete non-empty
    //   branch (NEVER falling back to `caller_default_branch` when the live probe returns `None`!),
    //   and cross-check `caller_default_branch == probed_default_branch` when both are present!
    let caller_default_branch = expected_repo_default_branch
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let effective_live_default_branch = match live_default_branch_probe {
        Some(probe) => {
            let probed = probe()
                .map_err(|err| {
                    format!(
                        "failed to verify live remote default branch for '{owner}/{repo}': {err}"
                    )
                })?
                .map(|b| b.trim().to_string())
                .filter(|b| !b.is_empty())
                .ok_or_else(|| {
                    format!(
                        "live remote default branch & HEAD verification returned unavailable for '{owner}/{repo}'"
                    )
                })?;
            if let Some(ref caller) = caller_default_branch
                && caller != &probed
            {
                return Err(format!(
                    "caller default_branch '{caller}' disagrees with freshly verified live remote default_branch '{probed}'"
                ));
            }
            Some(probed)
        }
        None => caller_default_branch,
    };
    match (
        persisted_repo_default_branch.as_deref(),
        effective_live_default_branch.as_deref(),
    ) {
        (Some(persisted), Some(live)) if persisted == live => {}
        (Some(persisted), Some(live)) => {
            return Err(format!(
                "persisted CI migration plan was bound to repo_default_branch '{persisted}', which drifted from authoritative repo_default_branch '{live}'"
            ));
        }
        (Some(persisted), None) => {
            return Err(format!(
                "cannot verify persisted CI migration plan repo_default_branch '{persisted}': authoritative live repository default branch is unavailable"
            ));
        }
        (None, Some(live)) => {
            return Err(format!(
                "persisted CI migration plan is missing repo_default_branch binding (authoritative repo_default_branch is '{live}')"
            ));
        }
        (None, None) => {
            if !resolved_plan.inventory.is_empty() || !resolved_plan.coverage_entries.is_empty() {
                return Err(
                    "persisted V2 CI migration plan is missing repo_default_branch binding and no authoritative live repository default branch is available"
                        .to_string(),
                );
            }
        }
    }

    // P1-3 & P2-5: Bidirectionally reconcile reviewed Project `[projects.ci] publish_base_checks`
    // policy against the persisted CI migration plan (failing closed in BOTH directions:
    // persisted=true vs project=false AND persisted=false vs project=true!).
    if let Some(expected_pbc) = expected_publish_base_checks {
        if persisted_publish_base_checks != expected_pbc {
            return Err(format!(
                "persisted CI migration plan used publish_base_checks={persisted_publish_base_checks}, but reviewed ProjectEntry has [projects.ci] publish_base_checks={expected_pbc}"
            ));
        }
        if !expected_pbc {
            let credits_push = resolved_plan.coverage_entries.iter().any(|cov| {
                cov.disposition == CiDisposition::Migrated
                    && cov
                        .covered_triggers
                        .iter()
                        .any(|t| matches!(t, TriggerSelector::Push { .. }))
            });
            if credits_push {
                return Err(
                    "CI migration plan marks a push trigger as covered, but reviewed ProjectEntry has [projects.ci] publish_base_checks=false"
                        .to_string(),
                );
            }
        }
    }

    // Enforce the canonical v2 enrollment gate!
    receipt_v2
        .validate_for_enrollment(&resolved_plan)
        .map_err(|e| format!("onboarding dry-run v2 receipt enrollment validation failed: {e}"))?;

    // Round-7 P2-2 & Round-9 P2-3: ALWAYS revalidate every recorded group execution AND every
    // `Migrated` coverage row against live host `RunnerPlatformDescriptor`s (and capacity budgets)
    // AFTER acquiring the receipt lock so concurrent v2 bundle publication cannot race past live
    // revalidation! Fail closed if neither pre-inspected platforms nor a deferred live probe was
    // supplied for a v2 receipt.
    let probed_live: Option<LiveHostPlatformsAndBudgets> = if live_host_platforms.is_some() {
        None
    } else if let Some(probe) = live_host_probe {
        Some(probe()?)
    } else {
        return Err(format!(
            "v2 dry-run receipt verification for '{owner}/{repo}@{expected_base_sha}' requires live host Execution platform revalidation"
        ));
    };
    let live_platforms: &[RunnerPlatformDescriptor] = match (live_host_platforms, probed_live.as_ref()) {
        (Some(p), _) => p,
        (None, Some((p, _))) => p.as_slice(),
        (None, None) => unreachable!("checked above"),
    };
    let resolved_live_caps: Option<&BTreeMap<String, CapacityGroupBudget>> =
        live_capacity_groups.or_else(|| probed_live.as_ref().and_then(|(_, c)| c.as_ref()));
    {
        // Round-17 Standards P2-4: Require EXACT set equality between the V2 receipt's
        // execution-record Check group keys and the candidate `.tsf.toml`'s effective Check group
        // names so a tampered/incomplete V2 receipt omitting a group execution record can NEVER
        // bypass live platform/revision/isolation/capacity revalidation!
        let effective_groups = repo_cfg.effective_check_groups();
        let expected_group_names: std::collections::BTreeSet<String> =
            effective_groups.iter().map(|g| g.name.clone()).collect();
        let receipt_group_names: std::collections::BTreeSet<String> =
            receipt_v2.group_executions.keys().cloned().collect();
        if receipt_group_names != expected_group_names {
            return Err(format!(
                "v2 dry-run receipt group_executions keys {:?} do not match configured Check groups {:?}",
                receipt_group_names, expected_group_names
            ));
        }

        let live_by_id: BTreeMap<&str, &RunnerPlatformDescriptor> = live_platforms
            .iter()
            .map(|p| (p.id.0.as_str(), p))
            .collect();
        for (group_name, exec) in &receipt_v2.group_executions {
            let Some(live) = live_by_id.get(exec.platform_id.0.as_str()).copied() else {
                return Err(format!(
                    "v2 dry-run receipt group '{group_name}' references platform '{}' which is no longer present on the live host",
                    exec.platform_id.0
                ));
            };
            if !live.verified {
                return Err(format!(
                    "v2 dry-run receipt group '{group_name}' references platform '{}' which is no longer verified on the live host",
                    exec.platform_id.0
                ));
            }
            if live.image_revision != exec.image_revision {
                return Err(format!(
                    "v2 dry-run receipt group '{group_name}' image_revision '{}' drifted from live host platform '{}' image_revision '{}'",
                    exec.image_revision, exec.platform_id.0, live.image_revision
                ));
            }
            if live.platform_revision != exec.platform_revision {
                return Err(format!(
                    "v2 dry-run receipt group '{group_name}' platform_revision '{}' drifted from live host platform '{}' revision '{}'",
                    exec.platform_revision, exec.platform_id.0, live.platform_revision
                ));
            }
            // Round-17 Standards P2-3: Require exact equality between the executed group's recorded
            // `runner_isolation` and the live verified platform's `isolation` boundary!
            if live.isolation != exec.runner_isolation {
                return Err(format!(
                    "v2 dry-run receipt group '{group_name}' runner_isolation '{:?}' drifted from live host platform '{}' isolation '{:?}'",
                    exec.runner_isolation, exec.platform_id.0, live.isolation
                ));
            }
        }
        // Round-8 P2-4 & Round-17 Standards P2-4: When live host capacity budgets are available,
        // re-run canonical `resolve_execution_plan` for EVERY effective Check group so dropped
        // capacity budgets (memory/concurrency) or drifted platform/isolation selection fail closed!
        if let Some(live_caps) = resolved_live_caps {
            for group in &effective_groups {
                let exec = receipt_v2.group_executions.get(&group.name).ok_or_else(|| {
                    format!(
                        "v2 dry-run receipt is missing execution record for check group '{}'",
                        group.name
                    )
                })?;
                let group_req = group.effective_requirements(&repo_cfg.runner);
                let resolved = resolve_execution_plan(
                    &group_req,
                    live_platforms,
                    live_caps,
                    group_req.timeout_minutes,
                    Some(group_req.timeout_minutes),
                )
                .map_err(|err| {
                    format!(
                        "live host execution plan resolution failed for check group '{}': {err}",
                        group.name
                    )
                })?;
                if resolved.platform_id != exec.platform_id {
                    return Err(format!(
                        "v2 dry-run receipt group '{}' platform '{}' drifted from live resolved platform '{}'",
                        group.name, exec.platform_id.0, resolved.platform_id.0
                    ));
                }
                if resolved.image_revision != exec.image_revision {
                    return Err(format!(
                        "v2 dry-run receipt group '{}' image_revision '{}' drifted from live resolved image_revision '{}'",
                        group.name, exec.image_revision, resolved.image_revision
                    ));
                }
                if resolved.platform_revision != exec.platform_revision {
                    return Err(format!(
                        "v2 dry-run receipt group '{}' platform_revision '{}' drifted from live resolved platform_revision '{}'",
                        group.name, exec.platform_revision, resolved.platform_revision
                    ));
                }
                if resolved.isolation != exec.runner_isolation {
                    return Err(format!(
                        "v2 dry-run receipt group '{}' runner_isolation '{:?}' drifted from live resolved isolation '{:?}'",
                        group.name, exec.runner_isolation, resolved.isolation
                    ));
                }
            }
        }
        for cov in resolved_plan
            .coverage_entries
            .iter()
            .filter(|c| c.disposition == CiDisposition::Migrated)
        {
            if let Some(ref pid) = cov.target_platform_id {
                let Some(live) = live_by_id.get(pid.0.as_str()).copied() else {
                    return Err(format!(
                        "migrated coverage entry '{}:{}' references platform '{}' which is no longer present on the live host",
                        cov.workflow_path, cov.job_id, pid.0
                    ));
                };
                if !live.verified {
                    return Err(format!(
                        "migrated coverage entry '{}:{}' references platform '{}' which is no longer verified on the live host",
                        cov.workflow_path, cov.job_id, pid.0
                    ));
                }
                if let Some(ref rev) = cov.target_image_revision
                    && rev != &live.image_revision
                {
                    return Err(format!(
                        "migrated coverage entry '{}:{}' image_revision '{rev}' drifted from live host platform '{}' image_revision '{}'",
                        cov.workflow_path, cov.job_id, pid.0, live.image_revision
                    ));
                }
            }
        }
    }

    // Round-30 Standards P1-2: V2 receipt verification REQUIRES a pinned workspace or snapshot so
    // the persisted workflow inventory can ALWAYS be re-inspected against the pinned commit!
    let Some(ws_root) = pinned_workspace_root else {
        return Err(format!(
            "v2 dry-run receipt verification for '{owner}/{repo}@{expected_base_sha}' requires a pinned workspace or snapshot to re-inspect CI workflow inventory"
        ));
    };
    {
        // Round-31 Standards P2-1 & Round-32 Standards P2-1: Share Git checkout / bare-mirror
        // detection between planner and verifier!
        let live_workflows = if crate::ci_workflow_parser::is_git_repo_or_bare_mirror(ws_root) {
            crate::ci_workflow_parser::inspect_ci_workflows_from_git_commit_for_base_branch(
                ws_root,
                expected_base_sha,
                Some(&repo_cfg.git.base_branch),
            )
            .map_err(|e| {
                format!(
                    "failed to re-inspect committed CI workflows at {}@{expected_base_sha}: {e}",
                    ws_root.display()
                )
            })?
        } else {
            crate::ci_workflow_parser::inspect_ci_workflows_from_dir_for_base_branch(
                ws_root,
                Some(&repo_cfg.git.base_branch),
            )
            .map_err(|e| {
                format!(
                    "failed to re-inspect pinned CI workflows at {}: {e}",
                    ws_root.display()
                )
            })?
        };
        // Round-29 Standards P1-4 & Round-30 Standards P1-1: Compare the COMPLETE freshly
        // inspected workflow inventory — INCLUDING branch-resolved `checkout_target` via shared
        // `resolve_workflow_inventory_for_branches` — against `resolved_plan.inventory`!
        let resolved_live_inventories: Vec<tsf_policy::ci_migration::WorkflowInventoryEntry> =
            live_workflows
                .iter()
                .map(|w| {
                    tsf_policy::ci_migration::resolve_workflow_inventory_for_branches(
                        w,
                        &repo_cfg.git.base_branch,
                        effective_live_default_branch.as_deref(),
                    )
                })
                .collect();
        #[derive(PartialEq, Eq)]
        struct CanonicalWorkflowInventory<'a> {
            path: &'a str,
            blob_sha256: String,
            workflow_name: Option<&'a str>,
            triggers: &'a [TriggerSelector],
            jobs: &'a [String],
            needs_edges: &'a BTreeMap<String, std::collections::BTreeSet<String>>,
            runs_on_arch: &'a BTreeMap<String, String>,
            checkout_target: &'a BTreeMap<String, tsf_policy::identity::VerificationTarget>,
            artifact_steps: &'a BTreeMap<String, Vec<String>>,
            permissions: &'a std::collections::BTreeSet<String>,
            secrets_referenced: &'a std::collections::BTreeSet<String>,
            upstream_workflow_dependencies: Vec<&'a str>,
            is_release_workflow: bool,
            opaque_jobs: &'a std::collections::BTreeSet<String>,
        }
        fn canonicalize<'a>(
            inv: &'a tsf_policy::ci_migration::WorkflowInventoryEntry,
        ) -> CanonicalWorkflowInventory<'a> {
            let mut deps: Vec<&'a str> = inv
                .upstream_workflow_dependencies
                .iter()
                .map(String::as_str)
                .collect();
            deps.sort_unstable();
            deps.dedup();
            CanonicalWorkflowInventory {
                path: inv.path.as_str(),
                blob_sha256: inv.blob_sha256.to_ascii_lowercase(),
                workflow_name: inv.workflow_name.as_deref(),
                triggers: inv.triggers.as_slice(),
                jobs: inv.jobs.as_slice(),
                needs_edges: &inv.needs_edges,
                runs_on_arch: &inv.runs_on_arch,
                checkout_target: &inv.checkout_target,
                artifact_steps: &inv.artifact_steps,
                permissions: &inv.permissions,
                secrets_referenced: &inv.secrets_referenced,
                upstream_workflow_dependencies: deps,
                is_release_workflow: inv.is_release_workflow,
                opaque_jobs: &inv.opaque_jobs,
            }
        }
        let live_by_path: BTreeMap<&str, CanonicalWorkflowInventory<'_>> = resolved_live_inventories
            .iter()
            .map(|inv| (inv.path.as_str(), canonicalize(inv)))
            .collect();
        let plan_by_path: BTreeMap<&str, CanonicalWorkflowInventory<'_>> = resolved_plan
            .inventory
            .iter()
            .map(|i| (i.path.as_str(), canonicalize(i)))
            .collect();
        if live_by_path != plan_by_path {
            return Err(format!(
                "CI migration plan workflow inventory drifted from freshly inspected pinned workspace at '{}'",
                ws_root.display()
            ));
        }
    }

    // P1-2: Compute canonical versioned v2 evidence commitment incorporating v1 digest, v2 receipt
    // digest (platform/image revisions, group executions, extra_files_sha256), coverage matrix
    // digest, AND the full reviewed CI migration plan!
    let evidence_commitment_sha256 =
        compute_v2_dry_run_evidence_commitment(&v1_digest, &receipt_v2, &resolved_plan)?;

    Ok(VerifiedOnboardingDryRunReceipt {
        v1_digest,
        evidence_commitment_sha256,
        v2_receipt: Some(receipt_v2),
        plan: Some(resolved_plan),
    })
}

/// Canonical SHA-256 digest of optional candidate `extra_files` overlaid during onboarding
/// dry-runs and config PRs (`tsf-extra-files-v1`) (P1-1).
pub fn compute_onboarding_extra_files_sha256(extra_files: &BTreeMap<String, String>) -> String {
    let mut material = String::from("tsf-extra-files-v1\n");
    for (path, content) in extra_files {
        material.push_str(&format!("{path}={}\n", sha256_hex(content.as_bytes())));
    }
    sha256_hex(material.as_bytes())
}

/// Canonical empty-overlay `extra_files_sha256` enforced during post-merge enrollment so an
/// unmerged draft overlay (e.g. draft `AGENTS.md`) can NEVER authorize enrollment of a HEAD
/// missing that file (P1-1).
pub fn empty_onboarding_extra_files_sha256() -> String {
    compute_onboarding_extra_files_sha256(&BTreeMap::new())
}

/// Canonical SHA-256 digest of a full [`CiMigrationPlan`] (inventory, coverage entries, proposed
/// edits, advisories, and `coverage_matrix_sha256`) (P2-4).
pub fn canonical_ci_migration_plan_sha256(plan: &CiMigrationPlan) -> Result<String, String> {
    let plan_bytes = serde_json::to_vec(plan)
        .map_err(|e| format!("failed to serialize CI migration plan for digest: {e}"))?;
    Ok(sha256_hex(&plan_bytes))
}

/// Single canonical Approval-card proposal-evidence commitment used IDENTICALLY by BOTH the
/// deterministic Operator console wizard (`onboarding_routes.rs`), MCP `repo_onboarding` agent
/// turns (`mcp_session.rs`), and approval execution verification (`console_routes.rs`) (P2-1, P2-4).
///
/// Commits:
/// - `base_evidence` (binding `.tsf.toml`, validated `ProjectEntry`, live `dry_run: true` GitHub
///   Rulesets preview, AND dry-run `projects.toml` registry merge) when ruleset preview + registry
///   merge evidence is supplied (`rulesets_and_registry_evidence: Some(...)`), OR canonical
///   `repo_toml_sha256` + `project_entry_sha256` deterministically when no reconciler is configured
/// - `dry_run_checks_sha256` (canonical v2 evidence commitment binding v1, v2, coverage matrix,
///   and full reviewed `CiMigrationPlan`, or v1 digest for legacy v1 receipts)
/// - `extra_files_sha256`
pub fn compute_canonical_config_pr_validation_evidence(
    base_sha: &str,
    tsf_toml_raw: Option<&str>,
    project_entry: Option<&ProjectEntry>,
    extra_files: &BTreeMap<String, String>,
    dry_run_checks_sha256: Option<&str>,
    rulesets_and_registry_evidence: Option<&str>,
) -> Result<String, String> {
    let extra_sha = compute_onboarding_extra_files_sha256(extra_files);
    if let Some(tsf_raw) = tsf_toml_raw {
        let repo_cfg = RepoConfig::from_toml_str(tsf_raw)
            .map_err(|e| format!("invalid .tsf.toml: {e}"))?;
        let tsf_toml_sha256 = sha256_hex(tsf_raw.as_bytes());
        let checks_sha = dry_run_checks_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "missing disposable Runner dry-run evidence digest for config PR".to_string()
            })?;
        if let Some(entry) = project_entry {
            repo_cfg
                .validate_against_project(entry)
                .map_err(|e| format!("cross-config validation error: {e}"))?;
            if let Some(base_ev) = rulesets_and_registry_evidence
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let material = format!(
                    "tsf-open-config-pr-evidence-v2\nbase_evidence={base_ev}\ndry_run_checks_sha256={checks_sha}\nextra_files_sha256={extra_sha}\n"
                );
                Ok(sha256_hex(material.as_bytes()))
            } else {
                let canonical_project_toml = (ProjectsConfig {
                    version: 1,
                    projects: vec![entry.clone()],
                })
                .to_toml_string()
                .map_err(|e| format!("project_entry validation error: {e}"))?;
                let material = format!(
                    "tsf-open-config-pr-evidence-v2\nrepo_toml_sha256={tsf_toml_sha256}\nproject_entry_sha256={}\ndry_run_checks_sha256={checks_sha}\nextra_files_sha256={extra_sha}\n",
                    sha256_hex(canonical_project_toml.as_bytes()),
                );
                Ok(sha256_hex(material.as_bytes()))
            }
        } else {
            let material = format!(
                "tsf-config-pr-evidence-v2\nbase_sha={}\nrepo_toml_sha256={tsf_toml_sha256}\ndry_run_checks_sha256={checks_sha}\nextra_files_sha256={extra_sha}\n",
                base_sha.trim().to_ascii_lowercase(),
            );
            Ok(sha256_hex(material.as_bytes()))
        }
    } else {
        if extra_files.is_empty() {
            return Err("config PR has neither .tsf.toml nor extra_files".into());
        }
        let material = format!(
            "tsf-config-pr-extra-only-v2\nbase_sha={}\nextra_files_sha256={extra_sha}\n",
            base_sha.trim().to_ascii_lowercase(),
        );
        Ok(sha256_hex(material.as_bytes()))
    }
}

/// Canonical versioned v2 evidence commitment binding v1 digest, v2 receipt digest (including
/// `platform_revisions`, `image_revisions`, `group_executions`, `extra_files_sha256`),
/// `coverage_matrix_sha256`, and the reviewed [`CiMigrationPlan`] (P1-2).
pub fn compute_v2_dry_run_evidence_commitment(
    v1_digest: &str,
    receipt_v2: &OnboardingDryRunCheckReceiptV2,
    plan: &CiMigrationPlan,
) -> Result<String, String> {
    let v2_digest = receipt_v2
        .canonical_sha256()
        .map_err(|e| format!("failed to digest v2 dry-run receipt for evidence commitment: {e}"))?;
    let plan_digest = canonical_ci_migration_plan_sha256(plan)?;
    let material = format!(
        "tsf-dry-run-evidence-v2\nv1_digest={}\nv2_digest={v2_digest}\ncoverage_matrix_sha256={}\nplan_sha256={plan_digest}\n",
        v1_digest.trim().to_ascii_lowercase(),
        plan.coverage_matrix_sha256.trim().to_ascii_lowercase(),
    );
    Ok(sha256_hex(material.as_bytes()))
}

/// Verify that EVERY declared Check in `repo_cfg` is unambiguously satisfied 1-to-1 by
/// `passed_checks` (Round-18 Standards P2-2).
///
/// - For grouped configs (`!repo_cfg.check_groups.is_empty()` / `version = 2`), every Check MUST
///   be matched by its exact qualified `<group>/<check>` entry with 1-to-1 consumption so a single
///   `"a/b"` entry can NEVER simultaneously satisfy `(group="a", check="b")` and
///   `(group="c", check="a/b")`.
/// - For legacy v1 configs (`repo_cfg.check_groups.is_empty()`), every Check MUST be matched by
///   its exact `<check>` entry with 1-to-1 consumption.
pub fn verify_all_declared_checks_in_receipt(
    repo_cfg: &RepoConfig,
    passed_checks: &[String],
) -> Result<(), String> {
    let groups = repo_cfg.effective_check_groups();
    if groups.is_empty() {
        return Err("candidate .tsf.toml defines zero check groups".to_string());
    }
    let grouped = !repo_cfg.check_groups.is_empty();
    let mut remaining_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in passed_checks {
        *remaining_counts.entry(entry.as_str()).or_insert(0) += 1;
    }
    for group in &groups {
        for check in &group.checks {
            let expected = if grouped {
                format!("{}/{}", group.name, check.name)
            } else {
                check.name.clone()
            };
            let Some(count) = remaining_counts.get_mut(expected.as_str()) else {
                return Err(format!(
                    "disposable Runner dry-run receipt is missing passing check '{}' required by .tsf.toml",
                    expected
                ));
            };
            if *count == 0 {
                return Err(format!(
                    "disposable Runner dry-run receipt does not have a distinct passing entry for check '{}' required by .tsf.toml",
                    expected
                ));
            }
            *count -= 1;
        }
    }
    Ok(())
}
