//! Host-side bundle unbundling, defense-in-depth `ForbiddenPath` & `.tsf.toml` validation,
//! in-memory Ed25519 SSH commit signing (`SshCommitSigner`), parent-tip-guarded git push,
//! and `_tsf-artifacts/pr-<m>` orphan branch upload (Spec §1.5, §2.1 #1, ADR-0004).
//!
//! Operates directly on the host bare mirror with zero host `git worktree`s and zero SSH
//! private keys written to disk or exposed to Runners.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use thiserror::Error;
use tsf_policy::ci_workflow_policy::{is_workflow_path, validate_ci_workflow_policy_diff};
use tsf_policy::config::CiAutomationConfig;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    validate_changed_paths, validate_changed_paths_with_ci_policy, validate_tsf_toml_update,
};

use crate::git_mirror::{GitAuth, read_blob_from_git_dir};
use crate::signing::{CommitMetadata, SigningError, SshCommitSigner, TagMetadata};

/// Errors produced during host-side bundle validation, signing, and guarded push.
#[derive(Debug, Error)]
pub enum GitPublishError {
    #[error("bundle file not found at '{0}'")]
    BundleNotFound(PathBuf),

    #[error("bare mirror not found at '{0}'")]
    MirrorNotFound(PathBuf),

    #[error("bundle contains zero commits ahead of base '{base_sha}'")]
    EmptyDiff { base_sha: String },

    #[error("ForbiddenPath violation(s): {}", .0.join("; "))]
    ForbiddenPath(Vec<String>),

    #[error("invalid .tsf.toml update: {0}")]
    InvalidTsfToml(String),

    #[error("remote branch '{branch}' tip mismatch (expected {expected:?}, remote refused lease): {stderr}")]
    ParentTipMismatch {
        branch: String,
        expected: Option<String>,
        stderr: String,
    },

    #[error("non-append-only rework on branch '{branch}': expected parent tip '{expected_tip}' is not an ancestor of bundle HEAD (force-with-lease rebase is allowed solely on pre-review base rebase)")]
    NonAppendOnlyRework {
        branch: String,
        expected_tip: String,
    },

    #[error("in-memory SSH commit signing failed: {0}")]
    Signing(#[from] SigningError),

    #[error("git command failed (`git {args}`): {stderr}")]
    GitCommandFailed { args: String, stderr: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Host-side policy parameters authorizing and constraining `.github/workflows/**` edits
/// during bundle inspection and publication (ADR-0023).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiWorkflowPublishPolicy {
    pub config: CiAutomationConfig,
    /// Locked `VerificationContract.must_touch_globs` from the ticket's planning contract.
    pub authorized_globs: Vec<String>,
}

/// Request to validate, re-author & sign in memory, and push a Run's `workspace-<repo>.bundle`.
#[derive(Debug, Clone)]
pub struct BundlePublishRequest {
    pub mirror_path: PathBuf,
    pub bundle_path: PathBuf,
    pub run_id: RunId,
    pub base_sha: String,
    /// Optional base branch name (e.g., `"main"`). When set, host validation and commit walking
    /// anchor to `merge-base(origin/<base_branch>, staging_ref)` when newer than `base_sha` (`#90`).
    pub base_branch: Option<String>,
    pub branch_name: String,
    /// Expected remote tip SHA on `refs/heads/<branch_name>` (`None` enforces brand-new branch creation).
    pub expected_remote_tip: Option<String>,
    /// Allowed strictly on pre-review base-branch conflict rebase (`false` enforces append-only rework).
    pub allow_force_with_lease_rebase: bool,
    pub remote_url: String,
    pub auth: GitAuth,
    pub committer_name: String,
    pub committer_email: String,
    /// Deterministic Unix seconds timestamp used for re-authored commits so retries produce
    /// byte-for-byte identical commit SHAs.
    pub timestamp_secs: i64,
    pub immutable_globs: Vec<String>,
}

/// Result of signing and pushing a bundle to the remote delivery branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePublishResult {
    pub head_sha: String,
    pub base_sha: String,
    pub branch_name: String,
    pub signed_commit_count: usize,
    pub changed_paths: Vec<String>,
    /// `true` when the remote branch already pointed to `head_sha` (idempotent retry).
    pub already_pushed: bool,
}

/// Request to push staged screenshot artifacts to orphan branch `_tsf-artifacts/pr-<m>`.
#[derive(Debug, Clone)]
pub struct ArtifactBranchPublishRequest {
    pub mirror_path: PathBuf,
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    pub artifacts_dir: PathBuf,
    pub artifact_ids: Vec<String>,
    pub remote_url: String,
    pub auth: GitAuth,
    pub committer_name: String,
    pub committer_email: String,
    pub timestamp_secs: i64,
    /// Optional raw URL base override (defaults to `https://raw.githubusercontent.com`).
    pub raw_url_base: Option<String>,
}

/// Result of publishing staged artifacts to `_tsf-artifacts/pr-<m>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactBranchPublishResult {
    pub branch_name: String,
    pub commit_sha: String,
    pub url_rewrites: BTreeMap<String, String>,
}

struct StagingRefGuard {
    mirror_path: PathBuf,
    ref_name: String,
}

impl Drop for StagingRefGuard {
    fn drop(&mut self) {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&self.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&self.mirror_path)
            .args(["update-ref", "-d", &self.ref_name])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
    }
}

fn resolve_ref_in_git_dir(git_dir: &Path, ref_name: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(["rev-parse", "--verify", "--quiet", ref_name])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then_some(sha)
}

/// Resolve the effective base SHA for `target_rev` inside the host bare mirror (`#85`, `#90`).
///
/// When `base_branch` is provided and `refs/remotes/origin/<base_branch>` or
/// `refs/heads/<base_branch>` exists in `mirror_path`, computes
/// `merge-base(<base_tip>, target_rev)`. If that merge-base is equal to or a descendant of
/// `fallback_base_sha`, returns it; otherwise falls back to `fallback_base_sha`.
pub fn resolve_effective_base_in_git_dir(
    mirror_path: &Path,
    base_branch: Option<&str>,
    target_rev: &str,
    fallback_base_sha: &str,
) -> String {
    let Some(branch) = base_branch.filter(|b| !b.trim().is_empty()) else {
        return fallback_base_sha.to_string();
    };
    let origin_ref = format!("refs/remotes/origin/{branch}");
    let head_ref = format!("refs/heads/{branch}");
    let base_tip = match (
        resolve_ref_in_git_dir(mirror_path, &origin_ref),
        resolve_ref_in_git_dir(mirror_path, &head_ref),
    ) {
        (Some(o), Some(h)) => {
            if o != h && is_ancestor_in_git_dir(mirror_path, &o, &h) {
                h
            } else {
                o
            }
        }
        (Some(o), None) => o,
        (None, Some(h)) => h,
        (None, None) => return fallback_base_sha.to_string(),
    };

    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["merge-base", &base_tip, target_rev])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return fallback_base_sha.to_string();
    };
    if !out.status.success() {
        return fallback_base_sha.to_string();
    }
    let merge_base = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if merge_base.len() != 40 || !merge_base.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fallback_base_sha.to_string();
    }
    if merge_base == fallback_base_sha
        || is_ancestor_in_git_dir(mirror_path, fallback_base_sha, &merge_base)
    {
        merge_base
    } else {
        fallback_base_sha.to_string()
    }
}

fn validate_staged_diff_and_tree(
    mirror_path: &Path,
    commit_walk_base: &str,
    base_sha: &str,
    effective_base_sha: &str,
    staging_ref: &str,
    immutable_globs: &[String],
    ci_policy: Option<&CiWorkflowPublishPolicy>,
) -> Result<Vec<String>, GitPublishError> {
    // Fix #63b: Also treat `staging_ref` as having merged/rebased onto a newer `effective_base_sha`
    // whenever `effective_base_sha` is NOT an ancestor of `commit_walk_base` (e.g. a maintainer
    // landed `.github/workflows/ci.yml` on `main` after the PR branched, and Rework merged
    // `origin/main` into the PR branch). Diffing `commit_walk_base..staging_ref` in that case
    // would falsely blame the agent for base-branch workflow changes (`ForbiddenPath`).
    let merged_newer_base = effective_base_sha != base_sha
        || (commit_walk_base != effective_base_sha
            && !is_ancestor_in_git_dir(mirror_path, effective_base_sha, commit_walk_base));
    let policy_diff_base = if merged_newer_base {
        effective_base_sha
    } else {
        commit_walk_base
    };
    let diff_names_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(mirror_path)
            .args([
                "diff",
                "--name-only",
                &format!("{policy_diff_base}..{staging_ref}"),
            ]);
        run_git_checked(cmd, "diff --name-only base..staging")?
    };
    let changed_paths: Vec<String> = diff_names_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if changed_paths.is_empty() && !merged_newer_base {
        return Err(GitPublishError::EmptyDiff {
            base_sha: commit_walk_base.to_string(),
        });
    }

    let ci_cfg = ci_policy.map(|p| &p.config);
    let auth_globs: &[String] = ci_policy
        .map(|p| p.authorized_globs.as_slice())
        .unwrap_or(&[]);
    validate_changed_paths_with_ci_policy(&changed_paths, immutable_globs, ci_cfg, auth_globs)
        .map_err(GitPublishError::ForbiddenPath)?;

    // ADR-0023: Enforce the deterministic YAML workflow policy floor on every changed
    // `.github/workflows/**` file against its base-anchored blob before pushing.
    let mut workflow_policy_errors = Vec::new();
    for path in &changed_paths {
        if !is_workflow_path(path) {
            continue;
        }
        let Some(policy) = ci_policy.filter(|p| p.config.enabled) else {
            workflow_policy_errors.push(format!(
                "ForbiddenPath: '{path}' touches GitHub Actions workflow without active [ci_automation] policy"
            ));
            continue;
        };
        let base_yaml = match read_blob_from_git_dir(mirror_path, policy_diff_base, path) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(s) => Some(s),
                Err(e) => {
                    workflow_policy_errors.push(format!(
                        "ForbiddenPath: base workflow '{path}' is not valid UTF-8: {e}"
                    ));
                    continue;
                }
            },
            Ok(None) => None,
            Err(e) => {
                workflow_policy_errors.push(format!(
                    "ForbiddenPath: failed to read base workflow '{path}': {e}"
                ));
                continue;
            }
        };
        let head_yaml = match read_blob_from_git_dir(mirror_path, staging_ref, path) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => {
                    workflow_policy_errors.push(format!(
                        "ForbiddenPath: modified workflow '{path}' is not valid UTF-8: {e}"
                    ));
                    continue;
                }
            },
            Ok(None) => {
                workflow_policy_errors.push(format!(
                    "ForbiddenPath: deleting workflow file '{path}' is forbidden by [ci_automation] policy"
                ));
                continue;
            }
            Err(e) => {
                workflow_policy_errors.push(format!(
                    "ForbiddenPath: failed to read modified workflow '{path}': {e}"
                ));
                continue;
            }
        };
        if let Err(errs) = validate_ci_workflow_policy_diff(
            path,
            base_yaml.as_deref(),
            &head_yaml,
            &policy.config,
        ) {
            workflow_policy_errors.extend(errs);
        }
    }
    if !workflow_policy_errors.is_empty() {
        return Err(GitPublishError::ForbiddenPath(workflow_policy_errors));
    }

    // Verify zero TSF-injected ephemeral `.agents/{mcp_config.json,hooks.json}` files exist anywhere
    // in the final commit tree, and reject any newly introduced `.agents/*` file that was not already
    // tracked on `commit_walk_base` or `effective_base_sha` (preserving pre-existing repo-tracked
    // `.agents/skills/*` files, including ones brought in by merging a newer `origin/<base_branch>`).
    let mut base_agents_files: std::collections::BTreeSet<String> = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(mirror_path)
            .args(["ls-tree", "-r", "--name-only", commit_walk_base]);
        run_git_checked(cmd, "ls-tree -r --name-only base")?
            .lines()
            .map(str::trim)
            .filter(|p| *p == ".agents" || p.starts_with(".agents/"))
            .map(str::to_string)
            .collect()
    };
    if effective_base_sha != commit_walk_base {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(mirror_path)
            .args(["ls-tree", "-r", "--name-only", effective_base_sha]);
        for p in run_git_checked(cmd, "ls-tree -r --name-only effective_base")?
            .lines()
            .map(str::trim)
            .filter(|p| *p == ".agents" || p.starts_with(".agents/"))
        {
            base_agents_files.insert(p.to_string());
        }
    }
    let tree_files_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(mirror_path)
            .args(["ls-tree", "-r", "--name-only", staging_ref]);
        run_git_checked(cmd, "ls-tree -r --name-only staging")?
    };
    let leaked_agents: Vec<String> = tree_files_out
        .lines()
        .map(str::trim)
        .filter(|p| *p == ".agents" || p.starts_with(".agents/"))
        .filter(|p| {
            matches!(*p, ".agents/mcp_config.json" | ".agents/hooks.json")
                || !base_agents_files.contains(*p)
        })
        .map(|p| format!("ForbiddenPath: ephemeral harness file '{p}' present in commit tree"))
        .collect();
    if !leaked_agents.is_empty() {
        return Err(GitPublishError::ForbiddenPath(leaked_agents));
    }

    // Re-validate `.tsf.toml` if it was added/modified (enforces non-empty `[[checks]]`).
    if changed_paths.iter().any(|p| p == ".tsf.toml") {
        let raw_bytes = read_blob_from_git_dir(mirror_path, staging_ref, ".tsf.toml")
            .map_err(|e| GitPublishError::InvalidTsfToml(e.to_string()))?
            .ok_or_else(|| {
                GitPublishError::InvalidTsfToml(
                    ".tsf.toml may not be deleted by an agent Run".into(),
                )
            })?;
        let raw_toml = String::from_utf8(raw_bytes)
            .map_err(|e| GitPublishError::InvalidTsfToml(format!("non-UTF8 .tsf.toml: {e}")))?;
        validate_tsf_toml_update(&raw_toml).map_err(GitPublishError::InvalidTsfToml)?;
    }

    Ok(changed_paths)
}

/// Preflight-inspect a Run's `workspace-<repo>.bundle` inside the host bare mirror without
/// pushing any branch to the remote. Enforces `ForbiddenPath`, `.agents/` absence, and `.tsf.toml`
/// validity, returning the changed file paths so callers can run screenshot/schema policy checks
/// across all modified repositories strictly before any remote push (ADR-0006, ADR-0007).
pub fn inspect_bundle_changed_paths(
    mirror_path: &Path,
    bundle_path: &Path,
    run_id: RunId,
    base_sha: &str,
    base_branch: Option<&str>,
    expected_remote_tip: Option<&str>,
    immutable_globs: &[String],
) -> Result<Vec<String>, GitPublishError> {
    inspect_bundle_changed_paths_with_ci_policy(
        mirror_path,
        bundle_path,
        run_id,
        base_sha,
        base_branch,
        expected_remote_tip,
        immutable_globs,
        None,
    )
}

/// Preflight-inspect a Run's `workspace-<repo>.bundle` inside the host bare mirror with optional
/// ADR-0023 `[ci_automation]` workflow policy enforcement.
#[allow(clippy::too_many_arguments)]
pub fn inspect_bundle_changed_paths_with_ci_policy(
    mirror_path: &Path,
    bundle_path: &Path,
    run_id: RunId,
    base_sha: &str,
    base_branch: Option<&str>,
    expected_remote_tip: Option<&str>,
    immutable_globs: &[String],
    ci_policy: Option<&CiWorkflowPublishPolicy>,
) -> Result<Vec<String>, GitPublishError> {
    if !mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(mirror_path.to_path_buf()));
    }
    if !bundle_path.exists() {
        return Err(GitPublishError::BundleNotFound(bundle_path.to_path_buf()));
    }

    let staging_ref = format!("refs/tsf-staging/{run_id}-preflight");
    let _guard = StagingRefGuard {
        mirror_path: mirror_path.to_path_buf(),
        ref_name: staging_ref.clone(),
    };

    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(mirror_path)
            .map_err(|e| GitPublishError::GitCommandFailed {
                args: "acquire mirror sync lock for preflight fetch".into(),
                stderr: e.to_string(),
            })?;
        let mut fetch_cmd = git_cmd(&GitAuth::None, true);
        fetch_cmd
            .arg("--git-dir")
            .arg(mirror_path)
            .args(["fetch", "--quiet", "--no-tags", "--force"])
            .arg(bundle_path)
            .arg(format!("HEAD:{staging_ref}"));
        run_git_checked(fetch_cmd, "fetch bundle into preflight staging ref")?;
    }

    let effective_base_sha =
        resolve_effective_base_in_git_dir(mirror_path, base_branch, &staging_ref, base_sha);
    let commit_walk_base = match expected_remote_tip {
        Some(tip) if is_ancestor_in_git_dir(mirror_path, tip, &staging_ref) => tip,
        _ => effective_base_sha.as_str(),
    };

    validate_staged_diff_and_tree(
        mirror_path,
        commit_walk_base,
        base_sha,
        &effective_base_sha,
        &staging_ref,
        immutable_globs,
        ci_policy,
    )
}

/// Inspect and policy-validate all `.github/workflows/**` files changed between
/// `merge-base(base_rev, head_rev)` and `head_rev` inside a host bare mirror (ADR-0023).
///
/// Used by `ExecuteAutonomousMerge` strictly before minting `workflows: write` tokens or
/// fast-forwarding `main`. Returns the list of modified workflow paths when all policy checks
/// pass (empty when no workflow files were touched).
pub fn validate_mirror_workflow_diff(
    mirror_path: &Path,
    base_rev: &str,
    head_rev: &str,
    ci_config: &CiAutomationConfig,
) -> Result<Vec<String>, GitPublishError> {
    if !mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(mirror_path.to_path_buf()));
    }
    let merge_base = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(mirror_path)
            .args(["merge-base", base_rev, head_rev]);
        match cmd.output() {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if s.is_empty() {
                    base_rev.to_string()
                } else {
                    s
                }
            }
            _ => base_rev.to_string(),
        }
    };

    let diff_names_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(mirror_path).args([
            "diff",
            "--name-only",
            &format!("{merge_base}..{head_rev}"),
        ]);
        run_git_checked(cmd, "diff --name-only merge-base..head for workflow policy")?
    };

    let workflow_paths: Vec<String> = diff_names_out
        .lines()
        .map(str::trim)
        .filter(|p| !p.is_empty() && is_workflow_path(p))
        .map(str::to_string)
        .collect();
    if workflow_paths.is_empty() {
        return Ok(Vec::new());
    }
    if !ci_config.enabled {
        return Err(GitPublishError::ForbiddenPath(
            workflow_paths
                .into_iter()
                .map(|p| {
                    format!(
                        "ForbiddenPath: PR modifies '{p}' while [ci_automation].enabled is false"
                    )
                })
                .collect(),
        ));
    }

    let mut errors = Vec::new();
    for path in &workflow_paths {
        let base_yaml = match read_blob_from_git_dir(mirror_path, &merge_base, path) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(s) => Some(s),
                Err(e) => {
                    errors.push(format!(
                        "ForbiddenPath: base workflow '{path}' is not valid UTF-8: {e}"
                    ));
                    continue;
                }
            },
            Ok(None) => None,
            Err(e) => {
                errors.push(format!(
                    "ForbiddenPath: failed to read base workflow '{path}': {e}"
                ));
                continue;
            }
        };
        let head_yaml = match read_blob_from_git_dir(mirror_path, head_rev, path) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => {
                    errors.push(format!(
                        "ForbiddenPath: PR workflow '{path}' is not valid UTF-8: {e}"
                    ));
                    continue;
                }
            },
            Ok(None) => {
                errors.push(format!(
                    "ForbiddenPath: deleting workflow file '{path}' is forbidden by [ci_automation] policy"
                ));
                continue;
            }
            Err(e) => {
                errors.push(format!(
                    "ForbiddenPath: failed to read PR workflow '{path}': {e}"
                ));
                continue;
            }
        };
        if let Err(errs) =
            validate_ci_workflow_policy_diff(path, base_yaml.as_deref(), &head_yaml, ci_config)
        {
            errors.extend(errs);
        }
    }
    if !errors.is_empty() {
        return Err(GitPublishError::ForbiddenPath(errors));
    }
    Ok(workflow_paths)
}

/// Cumulative `effective_base_sha..HEAD` changed paths and `.tsf.toml` blob inspected from a Run
/// bundle prior to remote push (`#46` AC 1 & AC 2, `#90`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleBaseInspection {
    pub cumulative_changed_paths: Vec<String>,
    pub head_tsf_toml: Option<String>,
    pub effective_base_sha: String,
}

/// Inspect cumulative `effective_base_sha..HEAD` modified paths and `HEAD:.tsf.toml` from
/// `bundle_path` inside `mirror_path` without pushing any remote branch.
pub fn inspect_bundle_against_base(
    mirror_path: &Path,
    bundle_path: &Path,
    run_id: RunId,
    base_sha: &str,
    base_branch: Option<&str>,
) -> Result<BundleBaseInspection, GitPublishError> {
    if !mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(mirror_path.to_path_buf()));
    }
    if !bundle_path.exists() {
        return Err(GitPublishError::BundleNotFound(bundle_path.to_path_buf()));
    }

    let staging_ref = format!("refs/tsf-staging/{run_id}-contract-preflight");
    let _guard = StagingRefGuard {
        mirror_path: mirror_path.to_path_buf(),
        ref_name: staging_ref.clone(),
    };

    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(mirror_path)
            .map_err(|e| GitPublishError::GitCommandFailed {
                args: "acquire mirror sync lock for contract preflight fetch".into(),
                stderr: e.to_string(),
            })?;
        let mut fetch_cmd = git_cmd(&GitAuth::None, true);
        fetch_cmd
            .arg("--git-dir")
            .arg(mirror_path)
            .args(["fetch", "--quiet", "--no-tags", "--force"])
            .arg(bundle_path)
            .arg(format!("HEAD:{staging_ref}"));
        run_git_checked(fetch_cmd, "fetch bundle into contract preflight staging ref")?;
    }

    let effective_base_sha =
        resolve_effective_base_in_git_dir(mirror_path, base_branch, &staging_ref, base_sha);
    let diff_names_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(mirror_path).args([
            "diff",
            "--name-only",
            &format!("{effective_base_sha}..{staging_ref}"),
        ]);
        run_git_checked(cmd, "diff --name-only effective_base_sha..staging")?
    };
    let cumulative_changed_paths: Vec<String> = diff_names_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let head_tsf_toml = if cumulative_changed_paths.iter().any(|p| p == ".tsf.toml") {
        match read_blob_from_git_dir(mirror_path, &staging_ref, ".tsf.toml")
            .map_err(|e| GitPublishError::InvalidTsfToml(e.to_string()))?
        {
            Some(bytes) => Some(
                String::from_utf8(bytes).map_err(|e| {
                    GitPublishError::InvalidTsfToml(format!("non-UTF8 .tsf.toml: {e}"))
                })?,
            ),
            None => None,
        }
    } else {
        None
    };

    Ok(BundleBaseInspection {
        cumulative_changed_paths,
        head_tsf_toml,
        effective_base_sha,
    })
}

/// Unbundle `req.bundle_path` into the host bare mirror, enforce host-side `ForbiddenPath`
/// (`.github/workflows/**`, `.agents/**`, `immutable_globs`) and non-empty `.tsf.toml` `[[checks]]`,
/// re-author and Ed25519-sign every commit in memory via [`SshCommitSigner`], and push
/// `refs/heads/<branch_name>` guarded by `--force-with-lease` against `expected_remote_tip`.
pub fn publish_bundle_signed_and_guarded(
    req: &BundlePublishRequest,
    signer: &SshCommitSigner,
) -> Result<BundlePublishResult, GitPublishError> {
    publish_bundle_signed_and_guarded_with_ci_policy(req, signer, None)
}

/// Unbundle, validate (including optional ADR-0023 CI workflow policy), re-author & Ed25519-sign,
/// and push `refs/heads/<branch_name>` guarded by `--force-with-lease`.
pub fn publish_bundle_signed_and_guarded_with_ci_policy(
    req: &BundlePublishRequest,
    signer: &SshCommitSigner,
    ci_policy: Option<&CiWorkflowPublishPolicy>,
) -> Result<BundlePublishResult, GitPublishError> {
    if !req.mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(req.mirror_path.clone()));
    }
    if !req.bundle_path.exists() {
        return Err(GitPublishError::BundleNotFound(req.bundle_path.clone()));
    }

    let staging_ref = format!("refs/tsf-staging/{}", req.run_id);
    let _guard = StagingRefGuard {
        mirror_path: req.mirror_path.clone(),
        ref_name: staging_ref.clone(),
    };

    // 1. Unbundle HEAD from the Runner's git bundle directly into bare mirror staging ref.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path)
            .map_err(|e| GitPublishError::GitCommandFailed {
                args: "acquire mirror sync lock for staging fetch".into(),
                stderr: e.to_string(),
            })?;
        let mut fetch_cmd = git_cmd(&GitAuth::None, true);
        fetch_cmd
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["fetch", "--quiet", "--no-tags", "--force"])
            .arg(&req.bundle_path)
            .arg(format!("HEAD:{staging_ref}"));
        run_git_checked(fetch_cmd, "fetch bundle into staging ref")?;
    }

    // 2. Enumerate commits in chronological order and enforce append-only Rework vs pre-review rebase.
    let effective_base_sha = resolve_effective_base_in_git_dir(
        &req.mirror_path,
        req.base_branch.as_deref(),
        &staging_ref,
        &req.base_sha,
    );
    let target_ref = format!("refs/heads/{}", req.branch_name);
    let is_local = is_local_git_url(&req.remote_url);
    let (commit_walk_base, initial_parent) =
        if let Some(expected_tip) = req.expected_remote_tip.as_deref() {
            if is_ancestor_in_git_dir(&req.mirror_path, expected_tip, &staging_ref) {
                (expected_tip, expected_tip.to_string())
            } else if req.allow_force_with_lease_rebase {
                (effective_base_sha.as_str(), effective_base_sha.clone())
            } else {
                // Before flagging NonAppendOnlyRework, check if the remote tip moved away from
                // `expected_tip` (e.g., a direct human commit landed concurrently).
                if let Ok(Some(remote_sha)) = ls_remote_ref(
                    &req.mirror_path,
                    &req.remote_url,
                    &target_ref,
                    &req.auth,
                    is_local,
                ) && remote_sha != expected_tip
                {
                    return Err(GitPublishError::ParentTipMismatch {
                        branch: req.branch_name.clone(),
                        expected: req.expected_remote_tip.clone(),
                        stderr: format!(
                            "remote '{target_ref}' is at '{remote_sha}', expected '{expected_tip}'"
                        ),
                    });
                }
                return Err(GitPublishError::NonAppendOnlyRework {
                    branch: req.branch_name.clone(),
                    expected_tip: expected_tip.to_string(),
                });
            }
        } else {
            (effective_base_sha.as_str(), effective_base_sha.clone())
        };

    // Walk `--first-parent` so merging a newer `origin/<base_branch>` only re-signs the PR's new
    // merge/follow-up commits and preserves the base branch second parent verbatim (`#90`).
    let rev_list_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "rev-list",
            "--reverse",
            "--first-parent",
            &format!("{commit_walk_base}..{staging_ref}"),
        ]);
        run_git_checked(cmd, "rev-list base..staging")?
    };
    let commits: Vec<String> = rev_list_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if commits.is_empty() {
        return Err(GitPublishError::EmptyDiff {
            base_sha: commit_walk_base.to_string(),
        });
    }

    // 3. Defense-in-depth host validation across the newly pushed diff AND final tree.
    let changed_paths = validate_staged_diff_and_tree(
        &req.mirror_path,
        commit_walk_base,
        &req.base_sha,
        &effective_base_sha,
        &staging_ref,
        &req.immutable_globs,
        ci_policy,
    )?;

    // 4. Re-author & Ed25519-sign every commit in memory via SshCommitSigner (zero disk keys!).
    let mut current_parent = initial_parent;
    let mut signed_head_sha = current_parent.clone();

    for (idx, orig_sha) in commits.iter().enumerate() {
        let tree_sha = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["rev-parse", &format!("{orig_sha}^{{tree}}")]);
            run_git_checked(cmd, "rev-parse commit tree")?.trim().to_string()
        };
        let extra_parents: Vec<String> = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["rev-list", "--parents", "-n", "1", orig_sha]);
            let line = run_git_checked(cmd, "rev-list --parents -n 1")?;
            line.split_whitespace()
                .skip(2)
                .map(str::to_string)
                .collect()
        };
        let raw_msg = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["log", "-1", "--format=%B", orig_sha]);
            run_git_checked(cmd, "read commit message")?
        };
        let message = if raw_msg.trim().is_empty() {
            format!("Implement changes ({})\n", req.branch_name)
        } else if raw_msg.ends_with('\n') {
            raw_msg
        } else {
            format!("{raw_msg}\n")
        };

        let mut parents = vec![current_parent.clone()];
        for extra in extra_parents {
            if !parents.contains(&extra) {
                parents.push(extra);
            }
        }

        let commit_ts = req.timestamp_secs.saturating_add(idx as i64);
        let meta = CommitMetadata {
            tree: tree_sha,
            parents,
            author_name: req.committer_name.clone(),
            author_email: req.committer_email.clone(),
            author_timestamp_secs: commit_ts,
            author_tz: "+0000".into(),
            committer_name: req.committer_name.clone(),
            committer_email: req.committer_email.clone(),
            committer_timestamp_secs: commit_ts,
            committer_tz: "+0000".into(),
            message,
        };

        signed_head_sha = signer.write_signed_commit(&req.mirror_path, &meta)?;
        current_parent = signed_head_sha.clone();
    }

    // Point staging ref at signed HEAD so push can reference it cleanly.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path)
            .map_err(|e| GitPublishError::GitCommandFailed {
                args: "acquire mirror sync lock for staging update-ref".into(),
                stderr: e.to_string(),
            })?;
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["update-ref", &staging_ref, &signed_head_sha]);
        run_git_checked(cmd, "update staging ref to signed head")?;
    }

    // 5. Idempotency check: if remote branch ALREADY equals `signed_head_sha`, skip re-pushing!
    if let Ok(Some(remote_sha)) =
        ls_remote_ref(&req.mirror_path, &req.remote_url, &target_ref, &req.auth, is_local)
        && remote_sha == signed_head_sha
    {
        // Keep local bare mirror ref updated under the per-mirror sync lock so concurrent
        // `git fetch --prune origin` never races on `refs/heads/<branch>` (`cannot lock ref`).
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["update-ref", &target_ref, &signed_head_sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
        return Ok(BundlePublishResult {
            head_sha: signed_head_sha,
            base_sha: effective_base_sha,
            branch_name: req.branch_name.clone(),
            signed_commit_count: commits.len(),
            changed_paths,
            already_pushed: true,
        });
    }

    // 6. Push guarded by `--force-with-lease=refs/heads/<branch>:<expected_sha>` (empty lease = must be new).
    let expected_lease = req.expected_remote_tip.as_deref().unwrap_or("");
    let lease_arg = format!("--force-with-lease={target_ref}:{expected_lease}");
    let refspec = format!("{signed_head_sha}:{target_ref}");

    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd
        .arg("--git-dir")
        .arg(&req.mirror_path)
        .args(["push", "--quiet", &lease_arg, &req.remote_url, &refspec]);

    let output = push_cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("stale info")
            || lower.contains("rejected")
            || lower.contains("non-fast-forward")
            || lower.contains("fetch first")
            || lower.contains("cannot lock ref")
        {
            return Err(GitPublishError::ParentTipMismatch {
                branch: req.branch_name.clone(),
                expected: req.expected_remote_tip.clone(),
                stderr,
            });
        }
        return Err(GitPublishError::GitCommandFailed {
            args: format!("push {lease_arg} {} {refspec}", req.branch_name),
            stderr,
        });
    }

    // Update local bare mirror's branch ref under the per-mirror sync lock so concurrent
    // `git fetch --prune origin` never races on `refs/heads/<branch>` (`cannot lock ref`).
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["update-ref", &target_ref, &signed_head_sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
    }

    Ok(BundlePublishResult {
        head_sha: signed_head_sha,
        base_sha: effective_base_sha,
        branch_name: req.branch_name.clone(),
        signed_commit_count: commits.len(),
        changed_paths,
        already_pushed: false,
    })
}

/// Publish staged screenshot artifacts onto orphan branch `_tsf-artifacts/pr-<pr_number>`
/// and return the `artifact_id -> raw_url` rewrite table for the Draft PR description.
pub fn publish_staged_artifacts_branch(
    req: &ArtifactBranchPublishRequest,
    signer: &SshCommitSigner,
) -> Result<ArtifactBranchPublishResult, GitPublishError> {
    if !req.mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(req.mirror_path.clone()));
    }

    let branch_name = format!("_tsf-artifacts/pr-{}", req.pr_number);
    let mut mktree_input = String::new();
    let mut url_rewrites = BTreeMap::new();
    let raw_base = req
        .raw_url_base
        .as_deref()
        .unwrap_or("https://raw.githubusercontent.com")
        .trim_end_matches('/');
    let is_forgejo_style_raw = raw_base.ends_with("/raw/branch");

    for artifact_id in &req.artifact_ids {
        let file_path = req.artifacts_dir.join(artifact_id);
        let bytes = fs::read(&file_path)?;
        let blob_sha = write_blob_to_git_dir(&req.mirror_path, &bytes)?;
        mktree_input.push_str(&format!("100644 blob {blob_sha}\t{artifact_id}\n"));
        let raw_url = if is_forgejo_style_raw {
            format!("{raw_base}/{branch_name}/{artifact_id}")
        } else {
            format!("{raw_base}/{}/{}/{branch_name}/{artifact_id}", req.owner, req.repo)
        };
        url_rewrites.insert(artifact_id.clone(), raw_url);
    }

    let tree_sha = write_tree_to_git_dir(&req.mirror_path, mktree_input.as_bytes())?;

    let meta = CommitMetadata {
        tree: tree_sha,
        parents: vec![],
        author_name: req.committer_name.clone(),
        author_email: req.committer_email.clone(),
        author_timestamp_secs: req.timestamp_secs,
        author_tz: "+0000".into(),
        committer_name: req.committer_name.clone(),
        committer_email: req.committer_email.clone(),
        committer_timestamp_secs: req.timestamp_secs,
        committer_tz: "+0000".into(),
        message: format!("Upload staged artifacts for PR #{}\n", req.pr_number),
    };
    let commit_sha = signer.write_signed_commit(&req.mirror_path, &meta)?;

    let target_ref = format!("refs/heads/{branch_name}");
    let is_local = is_local_git_url(&req.remote_url);
    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd
        .arg("--git-dir")
        .arg(&req.mirror_path)
        .args([
            "push",
            "--quiet",
            "--force",
            &req.remote_url,
            &format!("{commit_sha}:{target_ref}"),
        ]);
    run_git_checked(push_cmd, &format!("push artifacts branch {branch_name}"))?;

    Ok(ArtifactBranchPublishResult {
        branch_name,
        commit_sha,
        url_rewrites,
    })
}

/// Query the remote commit SHA of `refs/heads/<branch_name>` using `git ls-remote`.
pub fn ls_remote_branch_sha(
    mirror_path: &Path,
    remote_url: &str,
    branch_name: &str,
    auth: &GitAuth,
) -> Result<Option<String>, GitPublishError> {
    let full_ref = format!("refs/heads/{}", branch_name.trim_start_matches("refs/heads/"));
    let is_local = is_local_git_url(remote_url);
    ls_remote_ref(mirror_path, remote_url, &full_ref, auth, is_local)
}

fn is_ancestor_in_git_dir(mirror_path: &Path, ancestor: &str, descendant: &str) -> bool {
    Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .is_ok_and(|out| out.status.success())
}

fn ls_remote_ref(
    mirror_path: &Path,
    remote_url: &str,
    full_ref: &str,
    auth: &GitAuth,
    is_local: bool,
) -> Result<Option<String>, GitPublishError> {
    let mut cmd = git_cmd(auth, is_local);
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["ls-remote", "--refs", remote_url, full_ref]);
    let out = run_git_checked(cmd, "ls-remote")?;
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(sha), Some(ref_name)) = (parts.next(), parts.next())
            && ref_name == full_ref
        {
            return Ok(Some(sha.to_string()));
        }
    }
    Ok(None)
}

fn write_blob_to_git_dir(git_dir: &Path, bytes: &[u8]) -> Result<String, GitPublishError> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(["hash-object", "-w", "--stdin"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(bytes)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(GitPublishError::GitCommandFailed {
            args: "hash-object -w --stdin".into(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn write_tree_to_git_dir(git_dir: &Path, mktree_entries: &[u8]) -> Result<String, GitPublishError> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(["mktree"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(mktree_entries)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(GitPublishError::GitCommandFailed {
            args: "mktree".into(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn git_cmd(auth: &GitAuth, allow_file_protocol: bool) -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_HTTP_LOW_SPEED_LIMIT", "1000")
        .env("GIT_HTTP_LOW_SPEED_TIME", "20")
        // Isolate factory git operations from user/system ~/.gitconfig (e.g.
        // `url.git@github.com:.insteadOf=https://github.com/`) so HTTPS GitHub App
        // bearer-token pushes never silently rewrite to personal SSH port 22.
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    if allow_file_protocol {
        cmd.args(["-c", "protocol.file.allow=always"]);
    }
    match auth {
        GitAuth::None => {}
        GitAuth::HttpsBearerToken(token) => {
            let encoded = encode_base64(format!("x-access-token:{}", token.as_str()).as_bytes());
            cmd.env("GIT_CONFIG_COUNT", "1");
            cmd.env("GIT_CONFIG_KEY_0", "http.extraHeader");
            cmd.env(
                "GIT_CONFIG_VALUE_0",
                format!("AUTHORIZATION: basic {encoded}"),
            );
        }
        GitAuth::HttpScopedToken {
            origin_prefix,
            username,
            token,
        } => {
            if !origin_prefix.contains(['\r', '\n']) {
                let encoded =
                    encode_base64(format!("{username}:{}", token.as_str()).as_bytes());
                cmd.env("GIT_CONFIG_COUNT", "1");
                cmd.env("GIT_CONFIG_KEY_0", format!("http.{origin_prefix}.extraHeader"));
                cmd.env(
                    "GIT_CONFIG_VALUE_0",
                    format!("Authorization: Basic {encoded}"),
                );
            }
        }
    }
    cmd
}

fn run_git_checked(mut cmd: Command, label: &str) -> Result<String, GitPublishError> {
    let output = cmd.output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(GitPublishError::GitCommandFailed {
            args: label.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }
}

fn is_local_git_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("file://")
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Request to author and push an initial parentless SSH-signed seed commit onto `refs/heads/<branch_name>`
/// for a newly created empty greenfield repository (`ProvisionRepository`, `#35`).
#[derive(Debug, Clone)]
pub struct SeedCommitPublishRequest {
    pub remote_url: String,
    pub auth: GitAuth,
    pub branch_name: String,
    /// Top-level starter files (`README.md`, `AGENTS.md`, `.tsf.toml`) keyed by filename.
    pub files: BTreeMap<String, Vec<u8>>,
    pub committer_name: String,
    pub committer_email: String,
    pub timestamp_secs: i64,
    pub commit_message: String,
}

/// Outcome of publishing (or idempotently detecting) the initial signed seed commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedCommitPublishResult {
    pub commit_sha: String,
    pub pushed: bool,
}

/// Author a parentless root commit in an ephemeral bare git directory, sign it in memory
/// via [`SshCommitSigner`] (`Verified` as `mikeacjones`, zero disk private keys), and push it
/// to `refs/heads/<branch_name>` guarded by an unborn `--force-with-lease` check.
///
/// Idempotent: if `refs/heads/<branch_name>` already exists on `remote_url`, returns the
/// existing remote commit SHA with `pushed = false`.
pub fn publish_signed_seed_commit(
    req: &SeedCommitPublishRequest,
    signer: &SshCommitSigner,
) -> Result<SeedCommitPublishResult, GitPublishError> {
    let temp = tempfile::TempDir::new()?;
    let temp_bare = temp.path().join("seed.git");
    {
        let mut init_cmd = git_cmd(&GitAuth::None, false);
        init_cmd.args([
            "init",
            "--bare",
            &format!("--initial-branch={}", req.branch_name),
            temp_bare.to_str().unwrap_or_default(),
        ]);
        run_git_checked(init_cmd, "init --bare seed.git")?;
    }

    let target_ref = format!("refs/heads/{}", req.branch_name);
    let is_local = is_local_git_url(&req.remote_url);
    if let Ok(Some(existing_sha)) =
        ls_remote_ref(&temp_bare, &req.remote_url, &target_ref, &req.auth, is_local)
    {
        return Ok(SeedCommitPublishResult {
            commit_sha: existing_sha,
            pushed: false,
        });
    }

    let mut mktree_input = String::new();
    for (filename, content) in &req.files {
        let blob_sha = write_blob_to_git_dir(&temp_bare, content)?;
        mktree_input.push_str(&format!("100644 blob {blob_sha}\t{filename}\n"));
    }
    let tree_sha = write_tree_to_git_dir(&temp_bare, mktree_input.as_bytes())?;

    let message = if req.commit_message.ends_with('\n') {
        req.commit_message.clone()
    } else {
        format!("{}\n", req.commit_message)
    };
    let meta = CommitMetadata {
        tree: tree_sha,
        parents: Vec::new(),
        author_name: req.committer_name.clone(),
        author_email: req.committer_email.clone(),
        author_timestamp_secs: req.timestamp_secs,
        author_tz: "+0000".into(),
        committer_name: req.committer_name.clone(),
        committer_email: req.committer_email.clone(),
        committer_timestamp_secs: req.timestamp_secs,
        committer_tz: "+0000".into(),
        message,
    };
    let commit_sha = signer.write_signed_commit(&temp_bare, &meta)?;

    let lease_arg = format!("--force-with-lease={target_ref}:");
    let refspec = format!("{commit_sha}:{target_ref}");
    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd
        .arg("--git-dir")
        .arg(&temp_bare)
        .args(["push", "--quiet", &lease_arg, &req.remote_url, &refspec]);
    let output = push_cmd.output()?;
    if !output.status.success() {
        // If a concurrent retry just created `refs/heads/<branch_name>`, return its SHA idempotently.
        if let Ok(Some(existing_sha)) =
            ls_remote_ref(&temp_bare, &req.remote_url, &target_ref, &req.auth, is_local)
        {
            return Ok(SeedCommitPublishResult {
                commit_sha: existing_sha,
                pushed: false,
            });
        }
        return Err(GitPublishError::GitCommandFailed {
            args: format!("push seed commit {target_ref}"),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }

    Ok(SeedCommitPublishResult {
        commit_sha,
        pushed: true,
    })
}

/// Request to author and push a single `Verified` SSH-signed file commit parented on `base_sha`
/// onto `refs/heads/<branch_name>` directly from the host bare mirror (used by AFK
/// `wayfinder:research` Runs when synthesizing a `research/<slug>` report branch, `#48` AC 3).
#[derive(Debug, Clone)]
pub struct SignedFileCommitRequest {
    pub mirror_path: PathBuf,
    pub base_sha: String,
    pub branch_name: String,
    pub file_path: String,
    pub content: Vec<u8>,
    pub commit_message: String,
    pub committer_name: String,
    pub committer_email: String,
    pub timestamp_secs: i64,
    pub remote_url: String,
    pub auth: GitAuth,
}

/// Outcome of pushing a signed file commit onto `refs/heads/<branch_name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFileCommitResult {
    pub commit_sha: String,
    pub branch_name: String,
    pub pushed: bool,
}

/// Author a single file commit parented on `req.base_sha` inside `req.mirror_path` using an
/// ephemeral `GIT_INDEX_FILE` (zero host `git worktree`s), sign it in memory via [`SshCommitSigner`],
/// and push `refs/heads/<branch_name>` idempotently.
pub fn publish_signed_file_commit_on_base(
    req: &SignedFileCommitRequest,
    signer: &SshCommitSigner,
) -> Result<SignedFileCommitResult, GitPublishError> {
    if !req.mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(req.mirror_path.clone()));
    }
    let clean_path = req.file_path.trim().trim_start_matches("./");
    validate_changed_paths(&[clean_path.to_string()], &[])
        .map_err(GitPublishError::ForbiddenPath)?;

    let target_ref = format!(
        "refs/heads/{}",
        req.branch_name.trim_start_matches("refs/heads/")
    );
    let is_local = is_local_git_url(&req.remote_url);
    let existing_remote =
        ls_remote_ref(&req.mirror_path, &req.remote_url, &target_ref, &req.auth, is_local)?;

    let temp = tempfile::TempDir::new()?;
    let temp_index = temp.path().join("wayfinder.index");

    {
        let mut read_tree = git_cmd(&GitAuth::None, false);
        read_tree
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .env("GIT_INDEX_FILE", &temp_index)
            .args(["read-tree", &req.base_sha]);
        run_git_checked(read_tree, "read-tree base_sha")?;
    }

    let blob_sha = write_blob_to_git_dir(&req.mirror_path, &req.content)?;

    {
        let mut update_idx = git_cmd(&GitAuth::None, false);
        update_idx
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .env("GIT_INDEX_FILE", &temp_index)
            .args([
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{blob_sha},{clean_path}"),
            ]);
        run_git_checked(update_idx, "update-index --add")?;
    }

    let tree_sha = {
        let mut write_tree = git_cmd(&GitAuth::None, false);
        write_tree
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .env("GIT_INDEX_FILE", &temp_index)
            .arg("write-tree");
        run_git_checked(write_tree, "write-tree")?.trim().to_string()
    };

    let message = if req.commit_message.ends_with('\n') {
        req.commit_message.clone()
    } else {
        format!("{}\n", req.commit_message)
    };
    let meta = CommitMetadata {
        tree: tree_sha,
        parents: vec![req.base_sha.clone()],
        author_name: req.committer_name.clone(),
        author_email: req.committer_email.clone(),
        author_timestamp_secs: req.timestamp_secs,
        author_tz: "+0000".into(),
        committer_name: req.committer_name.clone(),
        committer_email: req.committer_email.clone(),
        committer_timestamp_secs: req.timestamp_secs,
        committer_tz: "+0000".into(),
        message,
    };
    let commit_sha = signer.write_signed_commit(&req.mirror_path, &meta)?;

    if existing_remote.as_deref() == Some(commit_sha.as_str()) {
        return Ok(SignedFileCommitResult {
            commit_sha,
            branch_name: req.branch_name.clone(),
            pushed: false,
        });
    }

    let lease_arg = match &existing_remote {
        Some(prev) => format!("--force-with-lease={target_ref}:{prev}"),
        None => format!("--force-with-lease={target_ref}:"),
    };
    let refspec = format!("{commit_sha}:{target_ref}");
    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd
        .arg("--git-dir")
        .arg(&req.mirror_path)
        .args(["push", "--quiet", &lease_arg, &req.remote_url, &refspec]);
    run_git_checked(push_cmd, "push signed file commit")?;

    Ok(SignedFileCommitResult {
        commit_sha,
        branch_name: req.branch_name.clone(),
        pushed: true,
    })
}

/// Request for a zero-token, zero-worktree host-side clean rebase of an open PR branch onto
/// the live tip of `base_branch` using `git merge-tree --write-tree` and in-memory Ed25519
/// SSH signing (Fix #50).
#[derive(Debug, Clone)]
pub struct CleanHostRebaseRequest {
    pub mirror_path: PathBuf,
    pub remote_url: String,
    pub auth: GitAuth,
    pub branch_name: String,
    pub base_branch: String,
    /// Exact expected remote tip SHA on `refs/heads/<branch_name>` (CAS `--force-with-lease`).
    pub expected_head_sha: String,
    pub committer_name: String,
    pub committer_email: String,
    pub timestamp_secs: i64,
}

/// Outcome of [`rebase_clean_signed_branch_in_mirror`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanHostRebaseOutcome {
    /// Branch rebased cleanly onto `new_base_sha` with zero conflicts, SSH-signed in memory,
    /// and pushed via CAS `--force-with-lease`.
    Rebased {
        new_head_sha: String,
        new_base_sha: String,
        signed_commit_count: usize,
        /// `Some(sha256)` iff the rebased PR diff is byte-for-byte identical to the pre-rebase PR
        /// diff, touches zero files modified on `old_merge_base..new_base_sha`, and the base
        /// advance touched no policy/workflow/manifest files (eligible for deterministic-verified
        /// Stage-2 brake carry-forward).
        identical_diff_sha256: Option<String>,
    },
    /// Remote PR branch already moved away from `expected_head_sha` (concurrent push).
    HeadMoved { observed_head_sha: String },
    /// Branch is already fast-forwardable onto `base_branch` (no rebase needed).
    AlreadyUpToDate,
    /// Rebase encountered a genuine merge conflict or merge commit; caller must fall back to
    /// normal `BaseMergeConflict` `Rework`.
    HasConflicts { detail: String },
}

/// Request for a zero-token, zero-worktree host-side clean single-commit squash of an open PR
/// branch onto the live tip of `base_branch`, signed in memory with `SshCommitSigner` and linked
/// to `(#<pr_number>)` (Fix #61).
#[derive(Debug, Clone)]
pub struct CleanHostSquashRequest {
    pub mirror_path: PathBuf,
    pub remote_url: String,
    pub auth: GitAuth,
    pub branch_name: String,
    pub base_branch: String,
    /// Exact expected remote tip SHA on `refs/heads/<branch_name>` (CAS `--force-with-lease`).
    pub expected_head_sha: String,
    pub committer_name: String,
    pub committer_email: String,
    pub timestamp_secs: i64,
    pub pr_number: u64,
    pub pr_title: String,
    pub issue_number: Option<u64>,
}

/// Outcome of [`squash_clean_signed_branch_in_mirror`] (Fix #61).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanHostSquashOutcome {
    /// Branch squashed cleanly into 1 PR-linked SSH-signed commit onto `new_base_sha` and pushed
    /// via strict CAS `--force-with-lease`.
    Squashed {
        new_head_sha: String,
        new_base_sha: String,
        squashed_commit_count: usize,
        /// `Some(sha256)` iff the squashed diff is byte-for-byte identical to the pre-squash diff,
        /// touches zero files modified on `old_merge_base..new_base_sha`, and the base advance
        /// touched no policy/workflow/manifest files (eligible for deterministic-verified Stage-2
        /// brake carry-forward with zero LLM tokens).
        identical_diff_sha256: Option<String>,
    },
    /// Branch is already a single commit directly on top of live `base_branch` whose subject ends
    /// with `(#<pr_number>)` (ready for immediate fast-forward merge).
    AlreadySquashedAndUpToDate,
    /// Remote PR branch already moved away from `expected_head_sha`.
    HeadMoved { observed_head_sha: String },
    /// Squash encountered a genuine merge conflict against live `base_branch`; caller must fall
    /// back to normal `BaseMergeConflict` `Rework`.
    HasConflicts { detail: String },
}

/// Format a PR-linked single-line commit subject `<title> (#<pr_number>)` without duplicating
/// an existing `(#<pr_number>)` suffix (Fix #61).
pub fn format_pr_linked_squash_subject(pr_title: &str, pr_number: u64, branch_name: &str) -> String {
    let trimmed = pr_title.trim();
    let base = if trimmed.is_empty() {
        format!("Merge branch '{branch_name}'")
    } else {
        trimmed.to_string()
    };
    let suffix = format!("(#{pr_number})");
    if base.ends_with(&suffix) {
        base
    } else {
        format!("{base} {suffix}")
    }
}

/// Build the canonical host-signed squash commit message linking `(#<pr_number>)` and optionally
/// `Closes #<issue_number>` (Fix #61).
pub fn build_pr_linked_squash_message(
    pr_title: &str,
    pr_number: u64,
    branch_name: &str,
    issue_number: Option<u64>,
    commit_subjects: &[String],
    single_commit_body: Option<&str>,
) -> String {
    let subject = format_pr_linked_squash_subject(pr_title, pr_number, branch_name);
    let mut sections: Vec<String> = vec![subject];

    if commit_subjects.len() > 1 {
        let mut bullets = Vec::new();
        for s in commit_subjects {
            let line = s.trim();
            if !line.is_empty() {
                bullets.push(format!("- {line}"));
            }
        }
        if !bullets.is_empty() {
            sections.push(bullets.join("\n"));
        }
    } else if let Some(body) = single_commit_body {
        let trimmed_body = body.trim();
        if !trimmed_body.is_empty() {
            sections.push(trimmed_body.to_string());
        }
    }

    if let Some(issue_num) = issue_number {
        let joined = sections.join("\n\n");
        let lower = joined.to_ascii_lowercase();
        let needle_closes = format!("closes #{issue_num}");
        let needle_fixes = format!("fixes #{issue_num}");
        let needle_resolves = format!("resolves #{issue_num}");
        if !lower.contains(&needle_closes)
            && !lower.contains(&needle_fixes)
            && !lower.contains(&needle_resolves)
        {
            sections.push(format!("Closes #{issue_num}"));
        }
    }

    let mut out = sections.join("\n\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn is_policy_or_manifest_path(path: &str) -> bool {
    let p = path.trim();
    if p.starts_with(".github/") || p.starts_with(".tsf/") {
        return true;
    }
    let file_name = p.rsplit('/').next().unwrap_or(p);
    matches!(
        file_name,
        ".tsf.toml"
            | "AGENTS.md"
            | "CLAUDE.md"
            | "blood-lint.json"
            | "workspace.blood"
            | "package.blood"
            | "package.lock"
            | "Cargo.toml"
            | "Cargo.lock"
            | "build.zig"
            | "build.zig.zon"
            | "Package.swift"
            | "Package.resolved"
            | "package.json"
            | "pnpm-lock.yaml"
            | "pyproject.toml"
            | "go.mod"
    )
}

fn git_diff_bytes(mirror_path: &Path, from_rev: &str, to_rev: &str) -> Result<Vec<u8>, GitPublishError> {
    let mut cmd = git_cmd(&GitAuth::None, false);
    cmd.arg("--git-dir").arg(mirror_path).args([
        "diff",
        "--binary",
        "--no-color",
        &format!("{from_rev}..{to_rev}"),
    ]);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(GitPublishError::GitCommandFailed {
            args: format!("diff --binary {from_rev}..{to_rev}"),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out.stdout)
}

fn git_diff_name_set(
    mirror_path: &Path,
    from_rev: &str,
    to_rev: &str,
) -> Result<std::collections::BTreeSet<String>, GitPublishError> {
    let mut cmd = git_cmd(&GitAuth::None, false);
    cmd.arg("--git-dir").arg(mirror_path).args([
        "diff",
        "--name-only",
        &format!("{from_rev}..{to_rev}"),
    ]);
    let stdout = run_git_checked(cmd, "diff --name-only")?;
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// Replay a clean, conflict-free PR branch onto the live tip of `base_branch` purely inside the
/// bare mirror (`git merge-tree --write-tree`), sign every replayed commit in memory with
/// `SshCommitSigner`, and push with strict CAS `--force-with-lease` (Fix #50).
pub fn rebase_clean_signed_branch_in_mirror(
    req: &CleanHostRebaseRequest,
    signer: &SshCommitSigner,
) -> Result<CleanHostRebaseOutcome, GitPublishError> {
    if !req.mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(req.mirror_path.clone()));
    }
    let is_local = is_local_git_url(&req.remote_url);
    let target_ref = format!("refs/heads/{}", req.branch_name);
    let base_remote_ref = format!("refs/remotes/origin/{}", req.base_branch);
    let head_remote_ref = format!("refs/remotes/origin/{}", req.branch_name);

    // 1. Verify remote tip CAS BEFORE fetching/rebasing.
    if let Some(remote_sha) = ls_remote_ref(
        &req.mirror_path,
        &req.remote_url,
        &target_ref,
        &req.auth,
        is_local,
    )? && remote_sha != req.expected_head_sha
    {
        return Ok(CleanHostRebaseOutcome::HeadMoved {
            observed_head_sha: remote_sha,
        });
    }

    // 2. Fetch live base and head refs into bare mirror under the mirror sync lock.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path)
            .map_err(|e| GitPublishError::GitCommandFailed {
                args: "acquire mirror sync lock for clean host rebase".into(),
                stderr: e.to_string(),
            })?;
        let mut fetch_cmd = git_cmd(&req.auth, is_local);
        fetch_cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "fetch",
            "--quiet",
            "--no-tags",
            &req.remote_url,
            &format!("+refs/heads/{}:{base_remote_ref}", req.base_branch),
            &format!("+refs/heads/{}:{head_remote_ref}", req.branch_name),
        ]);
        run_git_checked(fetch_cmd, "fetch base and head refs for clean host rebase")?;
    }

    let Some(live_base_sha) = resolve_ref_in_git_dir(&req.mirror_path, &base_remote_ref) else {
        return Ok(CleanHostRebaseOutcome::HasConflicts {
            detail: format!("could not resolve live base ref '{base_remote_ref}'"),
        });
    };
    let live_head_sha = resolve_ref_in_git_dir(&req.mirror_path, &head_remote_ref);
    if let Some(ref observed) = live_head_sha
        && observed != &req.expected_head_sha
    {
        return Ok(CleanHostRebaseOutcome::HeadMoved {
            observed_head_sha: observed.clone(),
        });
    }

    // 3. Compute old merge-base; short-circuit if already fast-forwardable.
    let old_merge_base = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "merge-base",
            &live_base_sha,
            &req.expected_head_sha,
        ]);
        run_git_checked(cmd, "merge-base for clean host rebase")?
            .trim()
            .to_string()
    };
    if old_merge_base == live_base_sha {
        return Ok(CleanHostRebaseOutcome::AlreadyUpToDate);
    }

    // 4. Reject PRs containing merge commits (fail closed to Rework).
    let merges_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "rev-list",
            "--merges",
            &format!("{old_merge_base}..{}", req.expected_head_sha),
        ]);
        run_git_checked(cmd, "rev-list --merges")?
    };
    if !merges_out.trim().is_empty() {
        return Ok(CleanHostRebaseOutcome::HasConflicts {
            detail: "PR branch contains merge commits; falling back to Rework".into(),
        });
    }

    let rev_list_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "rev-list",
            "--reverse",
            &format!("{old_merge_base}..{}", req.expected_head_sha),
        ]);
        run_git_checked(cmd, "rev-list for clean host rebase")?
    };
    let commits: Vec<String> = rev_list_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if commits.is_empty() {
        return Ok(CleanHostRebaseOutcome::HasConflicts {
            detail: "PR branch has zero commits ahead of merge-base".into(),
        });
    }

    // 5. Replay each commit purely inside the bare mirror via `git merge-tree --write-tree`
    //    and Ed25519 SSH-sign every replayed commit in memory.
    let mut current_parent = live_base_sha.clone();
    let mut signed_commit_count = 0usize;

    for (idx, orig_sha) in commits.iter().enumerate() {
        let orig_parent = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["rev-parse", &format!("{orig_sha}^")]);
            run_git_checked(cmd, "rev-parse commit parent")?
                .trim()
                .to_string()
        };

        let mut mt_cmd = git_cmd(&GitAuth::None, false);
        mt_cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "merge-tree",
            "--write-tree",
            &format!("--merge-base={orig_parent}"),
            &current_parent,
            orig_sha,
        ]);
        let mt_out = mt_cmd.output()?;
        if !mt_out.status.success() {
            let stdout_str = String::from_utf8_lossy(&mt_out.stdout);
            let stderr_str = String::from_utf8_lossy(&mt_out.stderr);
            return Ok(CleanHostRebaseOutcome::HasConflicts {
                detail: format!(
                    "merge-tree conflict replaying commit {}: {} {}",
                    &orig_sha[..orig_sha.len().min(12)],
                    stdout_str.lines().take(6).collect::<Vec<_>>().join(" | "),
                    stderr_str.trim()
                ),
            });
        }
        let merged_tree = String::from_utf8_lossy(&mt_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if merged_tree.len() != 40 || !merged_tree.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(CleanHostRebaseOutcome::HasConflicts {
                detail: format!("unexpected merge-tree output: '{merged_tree}'"),
            });
        }

        // Skip empty cherry-picks whose tree equals the current parent's tree.
        let parent_tree = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["rev-parse", &format!("{current_parent}^{{tree}}")]);
            run_git_checked(cmd, "rev-parse current_parent tree")?
                .trim()
                .to_string()
        };
        if merged_tree == parent_tree {
            continue;
        }

        let raw_msg = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["log", "-1", "--format=%B", orig_sha]);
            run_git_checked(cmd, "read commit message for clean host rebase")?
        };
        let message = if raw_msg.trim().is_empty() {
            format!("Rebase commit ({})\n", req.branch_name)
        } else if raw_msg.ends_with('\n') {
            raw_msg
        } else {
            format!("{raw_msg}\n")
        };

        let commit_ts = req.timestamp_secs.saturating_add(idx as i64);
        let meta = CommitMetadata {
            tree: merged_tree,
            parents: vec![current_parent.clone()],
            author_name: req.committer_name.clone(),
            author_email: req.committer_email.clone(),
            author_timestamp_secs: commit_ts,
            author_tz: "+0000".into(),
            committer_name: req.committer_name.clone(),
            committer_email: req.committer_email.clone(),
            committer_timestamp_secs: commit_ts,
            committer_tz: "+0000".into(),
            message,
        };
        current_parent = signer.write_signed_commit(&req.mirror_path, &meta)?;
        signed_commit_count += 1;
    }

    if signed_commit_count == 0 {
        return Ok(CleanHostRebaseOutcome::HasConflicts {
            detail: "all PR commits became empty after rebasing onto base_branch".into(),
        });
    }
    let signed_head_sha = current_parent;

    // 6. Push guarded by strict CAS `--force-with-lease=refs/heads/<branch>:<expected_head_sha>`.
    let lease_arg = format!("--force-with-lease={target_ref}:{}", req.expected_head_sha);
    let refspec = format!("{signed_head_sha}:{target_ref}");
    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd
        .arg("--git-dir")
        .arg(&req.mirror_path)
        .args(["push", "--quiet", &lease_arg, &req.remote_url, &refspec]);
    let push_out = push_cmd.output()?;
    if !push_out.status.success() {
        let stderr = String::from_utf8_lossy(&push_out.stderr).trim().to_string();
        if let Ok(Some(observed)) = ls_remote_ref(
            &req.mirror_path,
            &req.remote_url,
            &target_ref,
            &req.auth,
            is_local,
        ) && observed != req.expected_head_sha
        {
            return Ok(CleanHostRebaseOutcome::HeadMoved {
                observed_head_sha: observed,
            });
        }
        return Err(GitPublishError::ParentTipMismatch {
            branch: req.branch_name.clone(),
            expected: Some(req.expected_head_sha.clone()),
            stderr,
        });
    }

    // Best-effort update local mirror ref under sync lock.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["update-ref", &target_ref, &signed_head_sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
    }

    // 7. Compute fail-closed Brake carry-forward eligibility:
    //    - byte-for-byte identical binary diff against respective base,
    //    - 100% disjoint changed paths vs base advance,
    //    - base advance touched zero policy/workflow/manifest files.
    let old_diff = git_diff_bytes(&req.mirror_path, &old_merge_base, &req.expected_head_sha)?;
    let new_diff = git_diff_bytes(&req.mirror_path, &live_base_sha, &signed_head_sha)?;
    let old_diff_sha = crate::crypto::sha256_hex(&old_diff);
    let new_diff_sha = crate::crypto::sha256_hex(&new_diff);
    let base_paths = git_diff_name_set(&req.mirror_path, &old_merge_base, &live_base_sha)?;
    let pr_paths = git_diff_name_set(&req.mirror_path, &old_merge_base, &req.expected_head_sha)?;
    let policy_touched = base_paths.iter().any(|p| is_policy_or_manifest_path(p));
    let identical_diff_sha256 =
        if old_diff_sha == new_diff_sha && base_paths.is_disjoint(&pr_paths) && !policy_touched {
            Some(new_diff_sha)
        } else {
            None
        };

    Ok(CleanHostRebaseOutcome::Rebased {
        new_head_sha: signed_head_sha,
        new_base_sha: live_base_sha,
        signed_commit_count,
        identical_diff_sha256,
    })
}

/// Squash an open PR branch cleanly into a single PR-linked (`(#<pr_number>)`) Ed25519 SSH-signed
/// human commit on top of live `base_branch` purely inside the bare mirror (`git merge-tree
/// --write-tree`), and push with strict CAS `--force-with-lease` (Fix #61).
///
/// Portable across GitHub, Forgejo, GitLab, and Gitea with zero bot authorship leaks (`Author =
/// human`, `Committer = human`, `verified = true`). Returns `AlreadySquashedAndUpToDate` when the
/// branch is already 1 commit ahead of live `base_branch` with a subject ending in `(#<pr_number>)`
/// so the caller can immediately fast-forward `base_branch`.
pub fn squash_clean_signed_branch_in_mirror(
    req: &CleanHostSquashRequest,
    signer: &SshCommitSigner,
) -> Result<CleanHostSquashOutcome, GitPublishError> {
    if !req.mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(req.mirror_path.clone()));
    }
    let is_local = is_local_git_url(&req.remote_url);
    let target_ref = format!("refs/heads/{}", req.branch_name);
    let base_remote_ref = format!("refs/remotes/origin/{}", req.base_branch);
    let head_remote_ref = format!("refs/remotes/origin/{}", req.branch_name);

    // 1. Verify remote tip CAS BEFORE fetching/squashing.
    if let Some(remote_sha) = ls_remote_ref(
        &req.mirror_path,
        &req.remote_url,
        &target_ref,
        &req.auth,
        is_local,
    )? && remote_sha != req.expected_head_sha
    {
        return Ok(CleanHostSquashOutcome::HeadMoved {
            observed_head_sha: remote_sha,
        });
    }

    // 2. Fetch live base and head refs into bare mirror under the mirror sync lock.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path)
            .map_err(|e| GitPublishError::GitCommandFailed {
                args: "acquire mirror sync lock for clean host squash".into(),
                stderr: e.to_string(),
            })?;
        let mut fetch_cmd = git_cmd(&req.auth, is_local);
        fetch_cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "fetch",
            "--quiet",
            "--no-tags",
            &req.remote_url,
            &format!("+refs/heads/{}:{base_remote_ref}", req.base_branch),
            &format!("+refs/heads/{}:{head_remote_ref}", req.branch_name),
        ]);
        run_git_checked(fetch_cmd, "fetch base and head refs for clean host squash")?;
    }

    let Some(live_base_sha) = resolve_ref_in_git_dir(&req.mirror_path, &base_remote_ref) else {
        return Ok(CleanHostSquashOutcome::HasConflicts {
            detail: format!("could not resolve live base ref '{base_remote_ref}'"),
        });
    };
    let live_head_sha = resolve_ref_in_git_dir(&req.mirror_path, &head_remote_ref);
    if let Some(ref observed) = live_head_sha
        && observed != &req.expected_head_sha
    {
        return Ok(CleanHostSquashOutcome::HeadMoved {
            observed_head_sha: observed.clone(),
        });
    }

    // 3. Compute old merge-base and inspect commits ahead of merge-base.
    let old_merge_base = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "merge-base",
            &live_base_sha,
            &req.expected_head_sha,
        ]);
        run_git_checked(cmd, "merge-base for clean host squash")?
            .trim()
            .to_string()
    };

    let rev_list_out = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "rev-list",
            "--reverse",
            &format!("{old_merge_base}..{}", req.expected_head_sha),
        ]);
        run_git_checked(cmd, "rev-list for clean host squash")?
    };
    let commits: Vec<String> = rev_list_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if commits.is_empty() {
        return Ok(CleanHostSquashOutcome::HasConflicts {
            detail: "PR branch has zero commits ahead of merge-base".into(),
        });
    }

    let pr_suffix = format!("(#{})", req.pr_number);
    if old_merge_base == live_base_sha && commits.len() == 1 {
        let single_subject = {
            let mut cmd = git_cmd(&GitAuth::None, false);
            cmd.arg("--git-dir")
                .arg(&req.mirror_path)
                .args(["log", "-1", "--format=%s", &req.expected_head_sha]);
            run_git_checked(cmd, "read single commit subject for clean host squash")?
        };
        if single_subject.trim_end().ends_with(&pr_suffix) {
            return Ok(CleanHostSquashOutcome::AlreadySquashedAndUpToDate);
        }
    }

    // 4. Compute the final squashed tree directly in the bare mirror.
    let merged_tree = if old_merge_base == live_base_sha {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["rev-parse", &format!("{}^{{tree}}", req.expected_head_sha)]);
        run_git_checked(cmd, "rev-parse expected_head_sha tree")?
            .trim()
            .to_string()
    } else {
        let mut mt_cmd = git_cmd(&GitAuth::None, false);
        mt_cmd.arg("--git-dir").arg(&req.mirror_path).args([
            "merge-tree",
            "--write-tree",
            &format!("--merge-base={old_merge_base}"),
            &live_base_sha,
            &req.expected_head_sha,
        ]);
        let mt_out = mt_cmd.output()?;
        if !mt_out.status.success() {
            let stdout_str = String::from_utf8_lossy(&mt_out.stdout);
            let stderr_str = String::from_utf8_lossy(&mt_out.stderr);
            return Ok(CleanHostSquashOutcome::HasConflicts {
                detail: format!(
                    "merge-tree conflict squashing PR #{}: {} {}",
                    req.pr_number,
                    stdout_str.lines().take(6).collect::<Vec<_>>().join(" | "),
                    stderr_str.trim()
                ),
            });
        }
        String::from_utf8_lossy(&mt_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    };

    if merged_tree.len() != 40 || !merged_tree.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(CleanHostSquashOutcome::HasConflicts {
            detail: format!("unexpected squash tree hash: '{merged_tree}'"),
        });
    }

    let base_tree = {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["rev-parse", &format!("{live_base_sha}^{{tree}}")]);
        run_git_checked(cmd, "rev-parse live_base_sha tree")?
            .trim()
            .to_string()
    };
    if merged_tree == base_tree {
        return Ok(CleanHostSquashOutcome::HasConflicts {
            detail: "squashed PR tree is identical to live base_branch (empty diff)".into(),
        });
    }

    // 5. Collect commit subjects / single-commit body and build PR-linked SSH-signed commit.
    let mut commit_subjects = Vec::with_capacity(commits.len());
    for sha in &commits {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["log", "-1", "--format=%s", sha]);
        let subj = run_git_checked(cmd, "read commit subject for clean host squash")?;
        commit_subjects.push(subj.trim().to_string());
    }
    let single_commit_body = if commits.len() == 1 {
        let mut cmd = git_cmd(&GitAuth::None, false);
        cmd.arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["log", "-1", "--format=%b", &commits[0]]);
        Some(run_git_checked(cmd, "read single commit body for clean host squash")?)
    } else {
        None
    };

    let message = build_pr_linked_squash_message(
        &req.pr_title,
        req.pr_number,
        &req.branch_name,
        req.issue_number,
        &commit_subjects,
        single_commit_body.as_deref(),
    );

    let meta = CommitMetadata {
        tree: merged_tree,
        parents: vec![live_base_sha.clone()],
        author_name: req.committer_name.clone(),
        author_email: req.committer_email.clone(),
        author_timestamp_secs: req.timestamp_secs,
        author_tz: "+0000".into(),
        committer_name: req.committer_name.clone(),
        committer_email: req.committer_email.clone(),
        committer_timestamp_secs: req.timestamp_secs,
        committer_tz: "+0000".into(),
        message,
    };
    let signed_head_sha = signer.write_signed_commit(&req.mirror_path, &meta)?;

    // 6. Push guarded by strict CAS `--force-with-lease=refs/heads/<branch>:<expected_head_sha>`.
    let lease_arg = format!("--force-with-lease={target_ref}:{}", req.expected_head_sha);
    let refspec = format!("{signed_head_sha}:{target_ref}");
    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd
        .arg("--git-dir")
        .arg(&req.mirror_path)
        .args(["push", "--quiet", &lease_arg, &req.remote_url, &refspec]);
    let push_out = push_cmd.output()?;
    if !push_out.status.success() {
        let stderr = String::from_utf8_lossy(&push_out.stderr).trim().to_string();
        if let Ok(Some(observed)) = ls_remote_ref(
            &req.mirror_path,
            &req.remote_url,
            &target_ref,
            &req.auth,
            is_local,
        ) && observed != req.expected_head_sha
        {
            return Ok(CleanHostSquashOutcome::HeadMoved {
                observed_head_sha: observed,
            });
        }
        return Err(GitPublishError::ParentTipMismatch {
            branch: req.branch_name.clone(),
            expected: Some(req.expected_head_sha.clone()),
            stderr,
        });
    }

    // Best-effort update local mirror ref under sync lock.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["update-ref", &target_ref, &signed_head_sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
    }

    // 7. Compute fail-closed Brake carry-forward eligibility (identical to Fix #50):
    //    - byte-for-byte identical binary diff against respective base,
    //    - 100% disjoint changed paths vs base advance (trivially true when base did not move),
    //    - base advance touched zero policy/workflow/manifest files.
    let old_diff = git_diff_bytes(&req.mirror_path, &old_merge_base, &req.expected_head_sha)?;
    let new_diff = git_diff_bytes(&req.mirror_path, &live_base_sha, &signed_head_sha)?;
    let old_diff_sha = crate::crypto::sha256_hex(&old_diff);
    let new_diff_sha = crate::crypto::sha256_hex(&new_diff);
    let base_paths = git_diff_name_set(&req.mirror_path, &old_merge_base, &live_base_sha)?;
    let pr_paths = git_diff_name_set(&req.mirror_path, &old_merge_base, &req.expected_head_sha)?;
    let policy_touched = base_paths.iter().any(|p| is_policy_or_manifest_path(p));
    let identical_diff_sha256 =
        if old_diff_sha == new_diff_sha && base_paths.is_disjoint(&pr_paths) && !policy_touched {
            Some(new_diff_sha)
        } else {
            None
        };

    Ok(CleanHostSquashOutcome::Squashed {
        new_head_sha: signed_head_sha,
        new_base_sha: live_base_sha,
        squashed_commit_count: commits.len(),
        identical_diff_sha256,
    })
}

/// Request to create an Ed25519 SSH-signed annotated release tag in the host bare mirror and push
/// `refs/tags/<tag_name>` idempotently (ADR-0026, Fix #67).
#[derive(Debug, Clone)]
pub struct SignedTagPublishRequest {
    pub mirror_path: PathBuf,
    pub remote_url: String,
    pub auth: GitAuth,
    pub tag_name: String,
    pub target_commit_sha: String,
    pub tagger_name: String,
    pub tagger_email: String,
    pub timestamp_secs: i64,
    pub message: String,
}

/// Result of pushing an Ed25519 SSH-signed annotated tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTagPublishResult {
    pub tag_name: String,
    pub tag_object_sha: String,
    pub target_commit_sha: String,
    pub already_pushed: bool,
}

/// List SemVer tags in `mirror_path` matching `tag_prefix`, sorted in ascending SemVer order.
pub fn list_semver_tags_in_mirror(
    mirror_path: &Path,
    tag_prefix: &str,
) -> Result<Vec<(tsf_policy::release_pipeline::SemverVersion, String)>, GitPublishError> {
    if !mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(mirror_path.to_path_buf()));
    }
    let mut cmd = git_cmd(&GitAuth::None, false);
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["tag", "--list"]);
    let out = run_git_checked(cmd, "tag --list")?;
    let mut tags: Vec<(tsf_policy::release_pipeline::SemverVersion, String)> = out
        .lines()
        .map(str::trim)
        .filter(|t| !t.is_empty() && (tag_prefix.is_empty() || t.starts_with(tag_prefix)))
        .filter_map(|t| {
            tsf_policy::release_pipeline::SemverVersion::parse_with_prefix(t, tag_prefix)
                .map(|v| (v, t.to_string()))
        })
        .collect();
    tags.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(tags)
}

/// Count commits reachable from `head_rev` since `previous_tag` (or total commits on `head_rev`
/// when `previous_tag` is `None`).
pub fn count_commits_since_tag_in_mirror(
    mirror_path: &Path,
    previous_tag: Option<&str>,
    head_rev: &str,
) -> Result<usize, GitPublishError> {
    if !mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(mirror_path.to_path_buf()));
    }
    let range = match previous_tag {
        Some(tag) if !tag.trim().is_empty() => format!("{tag}..{head_rev}"),
        _ => head_rev.to_string(),
    };
    let mut cmd = git_cmd(&GitAuth::None, false);
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["rev-list", "--count", &range]);
    let out = run_git_checked(cmd, "rev-list --count")?;
    Ok(out.trim().parse::<usize>().unwrap_or(0))
}

/// Create an Ed25519 SSH-signed annotated Git tag in memory via [`SshCommitSigner`] and push
/// `refs/tags/<tag_name>` idempotently (refusing if remote already has `<tag_name>` pointing to a
/// different commit).
pub fn publish_signed_annotated_tag(
    req: &SignedTagPublishRequest,
    signer: &SshCommitSigner,
) -> Result<SignedTagPublishResult, GitPublishError> {
    if !req.mirror_path.exists() {
        return Err(GitPublishError::MirrorNotFound(req.mirror_path.clone()));
    }
    let clean_tag = req.tag_name.trim().trim_start_matches("refs/tags/");
    let full_ref = format!("refs/tags/{clean_tag}");
    let is_local = is_local_git_url(&req.remote_url);

    // 1. Check remote idempotently via `ls-remote --refs` (+ dereferenced `^{}` for annotated tags).
    let mut ls_cmd = git_cmd(&req.auth, is_local);
    ls_cmd.arg("--git-dir").arg(&req.mirror_path).args([
        "ls-remote",
        &req.remote_url,
        &full_ref,
        &format!("{full_ref}^{{}}"),
    ]);
    let ls_out = run_git_checked(ls_cmd, "ls-remote release tag")?;
    let mut remote_tag_sha: Option<String> = None;
    let mut remote_peeled_sha: Option<String> = None;
    for line in ls_out.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(sha), Some(ref_name)) = (parts.next(), parts.next()) {
            if ref_name == full_ref {
                remote_tag_sha = Some(sha.to_string());
            } else if ref_name == format!("{full_ref}^{{}}") {
                remote_peeled_sha = Some(sha.to_string());
            }
        }
    }
    if let Some(existing_tag_sha) = remote_tag_sha {
        let target_on_remote = remote_peeled_sha.as_deref().unwrap_or(&existing_tag_sha);
        if target_on_remote == req.target_commit_sha {
            return Ok(SignedTagPublishResult {
                tag_name: clean_tag.to_string(),
                tag_object_sha: existing_tag_sha,
                target_commit_sha: req.target_commit_sha.clone(),
                already_pushed: true,
            });
        }
        return Err(GitPublishError::GitCommandFailed {
            args: format!("push {full_ref}"),
            stderr: format!(
                "release tag '{clean_tag}' already exists on remote pointing to '{target_on_remote}' (expected '{}'); refusing to overwrite immutable release tag",
                req.target_commit_sha
            ),
        });
    }

    // 2. Sign annotated tag object strictly in memory (zero private key on disk!).
    let tag_object_sha = signer.write_signed_tag(
        &req.mirror_path,
        &TagMetadata {
            object_sha: req.target_commit_sha.clone(),
            tag_name: clean_tag.to_string(),
            tagger_name: req.tagger_name.clone(),
            tagger_email: req.tagger_email.clone(),
            timestamp_secs: req.timestamp_secs,
            tz: "+0000".into(),
            message: req.message.clone(),
        },
    )?;

    // 3. Push annotated tag ref (never `--force` on release tags!).
    let mut push_cmd = git_cmd(&req.auth, is_local);
    push_cmd.arg("--git-dir").arg(&req.mirror_path).args([
        "push",
        "--quiet",
        &req.remote_url,
        &format!("{tag_object_sha}:{full_ref}"),
    ]);
    run_git_checked(push_cmd, &format!("push signed release tag {clean_tag}"))?;

    // 4. Update local bare mirror tag ref under sync lock.
    {
        let _sync_lock = crate::git_mirror::MirrorSyncLockGuard::acquire(&req.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&req.mirror_path)
            .args(["update-ref", &full_ref, &tag_object_sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
    }

    Ok(SignedTagPublishResult {
        tag_name: clean_tag.to_string(),
        tag_object_sha,
        target_commit_sha: req.target_commit_sha.clone(),
        already_pushed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn git_cmd_isolates_global_and_system_gitconfig_from_host_ssh_rewrites() {
        let cmd = git_cmd(&GitAuth::None, false);
        let envs: BTreeMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("GIT_CONFIG_GLOBAL")).copied(),
            Some(Some(OsStr::new("/dev/null")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_CONFIG_NOSYSTEM")).copied(),
            Some(Some(OsStr::new("1")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_TERMINAL_PROMPT")).copied(),
            Some(Some(OsStr::new("0")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_CONFIG")).copied(),
            Some(None),
            "GIT_CONFIG must be explicitly cleared"
        );
    }
}
