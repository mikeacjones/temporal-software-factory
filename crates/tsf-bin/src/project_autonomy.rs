//! `tsf ctl project set-autonomy <project> <human_merge|autonomous_squash> [--json]`
//! implementation (`#52` AC 2, Spec §2.1 #5, §2.3, §3.4 Rung 3, ADR-0012).
//!
//! Refuses graduation to `autonomous_squash` unless every Rung-3 SQL readiness criterion passes
//! in `runs-ledger.db` + `.tsf.toml`, and reconciles `tsf-default-branch` via `gh api` (`0`
//! required approving reviews, `require_code_owner_review: false`, `require_last_push_approval:
//! false`, zero bot bypass, `allowed_merge_methods: ["squash"]`, and all three required check
//! contexts `tsf/check`, `tsf/adversarial-verify`, `tsf/automated-review`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use serde::Serialize;
use tsf_adapters::gh_rulesets::{
    GhCliRulesetClient, ReconcileRepoProtectionsRequest, RepoProtectionReport,
};
use tsf_adapters::git_mirror::{
    BareMirrorStore, GitAuth, MirrorSyncRequest, git_commit_exists,
    read_remote_blob_at_commit_ephemeral_with_file_protocol,
    resolve_remote_default_head_with_file_protocol, verify_mirror_local_config_clean,
};
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_adapters::host_checks::HostConfigFlockGuard;
use tsf_policy::config::{
    AutonomyMode, ConfigError, ProjectEntry, ProjectRepoEntry, RepoConfig, RepoRole,
};
use tsf_policy::protection::{ProtectionIntent, evaluate_protection_floor};
use tsf_policy::readiness::{ProjectReadinessReport, RungReadinessVerdict};

use crate::project::{
    ProjectCliError, load_optional_host_app_ids, read_projects_config_with_revision,
    resolve_onboard_git_auth,
};
use crate::project_readiness::evaluate_enrolled_project_readiness_with_pinned_configs;

#[derive(Debug, Clone, Args)]
pub struct ProjectSetAutonomyArgs {
    /// Enrolled Project ID in `projects.toml`.
    pub project_id: String,

    /// Target autonomy mode (`human_merge` or `autonomous_squash`).
    pub mode: String,

    /// Preview Rung-3 readiness, GitHub Rulesets, and `projects.toml` changes without applying them.
    #[arg(long)]
    pub dry_run: bool,

    /// Override `gh` CLI executable path (defaults to `/opt/homebrew/bin/gh` or `gh`).
    #[arg(long)]
    pub gh_bin: Option<PathBuf>,

    /// Emit structured JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetProjectAutonomyOptions {
    /// Test-only root directory under which local bare repository remotes
    /// (`{root}/{owner}/{repo}[.git]` or `file://{root}/{owner}/{repo}[.git]`)
    /// are trusted as enrolled repository identity (P1 #6).
    ///
    /// Production CLI (`tsf ctl project set-autonomy`) ALWAYS leaves this `None`,
    /// rejecting all local filesystem paths and `file://` URLs fail-closed.
    pub trusted_local_remotes_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetAutonomyRepoReport {
    pub repo: String,
    pub role: RepoRole,
    pub protections: RepoProtectionReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetProjectAutonomyReport {
    pub project_id: String,
    pub dry_run: bool,
    pub previous_autonomy_mode: AutonomyMode,
    pub autonomy_mode: AutonomyMode,
    pub registry_path: PathBuf,
    pub registry_applied: bool,
    pub readiness: Option<ProjectReadinessReport>,
    pub repos: Vec<SetAutonomyRepoReport>,
}

pub fn parse_autonomy_mode_arg(raw: &str) -> Result<AutonomyMode, ProjectCliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "human_merge" => Ok(AutonomyMode::HumanMerge),
        "autonomous_squash" => Ok(AutonomyMode::AutonomousSquash),
        other => Err(ConfigError::Validation(format!(
            "invalid autonomy mode '{other}': expected 'human_merge' or 'autonomous_squash'"
        ))
        .into()),
    }
}

fn collect_failed_rung_criteria(verdicts: &[&RungReadinessVerdict]) -> Vec<String> {
    let mut failed = Vec::new();
    for v in verdicts {
        for c in &v.criteria {
            if !c.passed {
                failed.push(format!(
                    "[Rung {}] {}: observed={} (required {})",
                    v.rung, c.name, c.observed, c.required
                ));
            }
        }
    }
    failed
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn strip_suffix_ascii_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let start = s.len().checked_sub(suffix.len())?;
    let tail = s.get(start..)?;
    if tail.eq_ignore_ascii_case(suffix) {
        s.get(..start)
    } else {
        None
    }
}

fn strip_git_suffix_ci(s: &str) -> &str {
    strip_suffix_ascii_ci(s, ".git").unwrap_or(s)
}

/// Redact embedded credentials (`userinfo@`), query strings, fragments, and control characters
/// from a remote URL before embedding it in diagnostics or error messages (P2 #4).
pub(crate) fn sanitize_remote_url_for_diagnostics(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_qf = trimmed
        .split_once('?')
        .map_or(trimmed, |(before, _)| before);
    let without_qf = without_qf
        .split_once('#')
        .map_or(without_qf, |(before, _)| before);

    let sanitized = if let Some((scheme, rest)) = without_qf.split_once("://") {
        let (authority, path_opt) = match rest.split_once('/') {
            Some((auth, path)) => (auth, Some(path)),
            None => (rest, None),
        };
        let clean_authority = match authority.rsplit_once('@') {
            Some((_, host_port)) => format!("<redacted>@{host_port}"),
            None => authority.to_string(),
        };
        match path_opt {
            Some(path) => format!("{scheme}://{clean_authority}/{path}"),
            None => format!("{scheme}://{clean_authority}"),
        }
    } else if !without_qf.starts_with('/')
        && let Some((_, after_at)) = without_qf.rsplit_once('@')
    {
        format!("<redacted>@{after_at}")
    } else {
        without_qf.to_string()
    };

    sanitized
        .chars()
        .map(|c| if c.is_ascii_control() { '?' } else { c })
        .collect()
}

/// Strictly verify that `remote_url` identifies the enrolled repository `{owner}/{name}` (P1 #2, P1 #6, P2 #3).
///
/// - When `trusted_local_remotes_root` is `None` (ALL production invocations): ONLY canonical
///   GitHub HTTPS (`https://github.com/{owner}/{name}[.git]`) and GitHub SSH
///   (`git@github.com:{owner}/{name}[.git]`, `ssh://[git@]github.com/{owner}/{name}[.git]`)
///   remotes for the exact enrolled `{owner}/{name}` are accepted; ALL local filesystem paths
///   and `file://` URLs are rejected fail-closed.
/// - When `trusted_local_remotes_root` is `Some(root)` (test fixtures only): local paths and
///   `file://` URLs are additionally accepted ONLY if canonicalizing both `root` and the remote
///   path proves the remote resides strictly inside `canonical_root` with exact relative path
///   `{owner}/{name}[.git]`.
/// - Rejects spoofed hosts/userinfo, query/fragment, control characters, and `..` traversal,
///   and never slices on non-UTF-8 boundaries.
pub(crate) fn remote_url_matches_enrolled_repo(
    url: &str,
    owner: &str,
    name: &str,
    trusted_local_remotes_root: Option<&Path>,
) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }

    // 1. Canonical GitHub HTTPS URL: https://github.com/<owner>/<repo>(.git)?
    if let Some(rest) = strip_prefix_ascii_ci(trimmed, "https://") {
        let Some((authority, raw_path)) = rest.split_once('/') else {
            return false;
        };
        if authority.contains('@') || !authority.eq_ignore_ascii_case("github.com") {
            return false;
        }
        let path = strip_git_suffix_ci(raw_path.trim_end_matches('/'));
        let segments: Vec<&str> = path.split('/').collect();
        return segments.len() == 2
            && segments[0].eq_ignore_ascii_case(owner)
            && segments[1].eq_ignore_ascii_case(name);
    }

    // 2. Canonical GitHub SSH URL: ssh://[git@]github.com/<owner>/<repo>(.git)?
    if let Some(rest) = strip_prefix_ascii_ci(trimmed, "ssh://") {
        let Some((authority, raw_path)) = rest.split_once('/') else {
            return false;
        };
        let host = strip_prefix_ascii_ci(authority, "git@").unwrap_or(authority);
        if host.contains('@') || !host.eq_ignore_ascii_case("github.com") {
            return false;
        }
        let path = strip_git_suffix_ci(raw_path.trim_end_matches('/'));
        let segments: Vec<&str> = path.split('/').collect();
        return segments.len() == 2
            && segments[0].eq_ignore_ascii_case(owner)
            && segments[1].eq_ignore_ascii_case(name);
    }

    // 3. SCP-style GitHub SSH URL: git@github.com:<owner>/<repo>(.git)?
    if let Some(raw_path) = strip_prefix_ascii_ci(trimmed, "git@github.com:") {
        let path = strip_git_suffix_ci(raw_path.trim_end_matches('/'));
        let segments: Vec<&str> = path.split('/').collect();
        return segments.len() == 2
            && segments[0].eq_ignore_ascii_case(owner)
            && segments[1].eq_ignore_ascii_case(name);
    }

    // 4. Local filesystem / file:// path: ONLY allowed when test fixture explicitly supplies
    //    `trusted_local_remotes_root` (ALWAYS `None` in production CLI).
    let Some(trusted_root) = trusted_local_remotes_root else {
        return false;
    };

    let local_path_str = if let Some(rest) = strip_prefix_ascii_ci(trimmed, "file://") {
        if !rest.starts_with('/') {
            return false;
        }
        rest
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return false;
    };

    let path = Path::new(local_path_str);
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => {
                if seg.to_str().is_none() {
                    return false;
                }
            }
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => return false,
        }
    }

    let Ok(canonical_root) = std::fs::canonicalize(trusted_root) else {
        return false;
    };
    let Ok(canonical_remote) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(rel) = canonical_remote.strip_prefix(&canonical_root) else {
        return false;
    };

    let mut rel_segments: Vec<&str> = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let Some(s) = seg.to_str() else {
                    return false;
                };
                rel_segments.push(s);
            }
            _ => return false,
        }
    }
    if rel_segments.len() != 2 {
        return false;
    }
    rel_segments[0].eq_ignore_ascii_case(owner)
        && strip_git_suffix_ci(rel_segments[1]).eq_ignore_ascii_case(name)
}

fn derive_canonical_enrolled_remote_url(
    owner: &str,
    name: &str,
    trusted_local_remotes_root: Option<&Path>,
) -> String {
    if let Some(root) = trusted_local_remotes_root {
        let bare_candidate = root.join(owner).join(format!("{name}.git"));
        if bare_candidate.symlink_metadata().is_ok() {
            return format!("file://{}", bare_candidate.display());
        }
        let plain_candidate = root.join(owner).join(name);
        if plain_candidate.symlink_metadata().is_ok() {
            return format!("file://{}", plain_candidate.display());
        }
        return format!("file://{}", bare_candidate.display());
    }
    crate::project::github_clone_url(owner, name)
}

fn resolve_and_verify_mirror_remote_url(
    mirror_dir: &Path,
    owner: &str,
    name: &str,
    trusted_local_remotes_root: Option<&Path>,
) -> Result<String, ProjectCliError> {
    let slug = format!("{owner}/{name}");
    if mirror_dir.exists() {
        // P1 #3: Inspect existing bare mirror local config fail-closed BEFORE trusting origin URL
        // or running `git ls-remote` / `git fetch`, rejecting any local `url.*`, `insteadOf`,
        // `include.*`, or `protocol.*` entries.
        verify_mirror_local_config_clean(mirror_dir).map_err(|source| {
            ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            }
        })?;
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_dir)
            .args(["config", "--local", "--get-all", "remote.origin.url"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .map_err(ProjectCliError::Io)?;
        if out.status.success() {
            let urls: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if urls.len() > 1 {
                return Err(ProjectCliError::MirrorRemoteIdentityMismatch {
                    repo: slug,
                    remote_url: urls
                        .iter()
                        .map(|u| sanitize_remote_url_for_diagnostics(u))
                        .collect::<Vec<_>>()
                        .join(", "),
                });
            }
            if let Some(url) = urls.into_iter().next() {
                if !remote_url_matches_enrolled_repo(&url, owner, name, trusted_local_remotes_root)
                {
                    return Err(ProjectCliError::MirrorRemoteIdentityMismatch {
                        repo: slug,
                        remote_url: sanitize_remote_url_for_diagnostics(&url),
                    });
                }
                return Ok(url);
            }
        } else if out.status.code() != Some(1) {
            return Err(ProjectCliError::Mirror {
                repo: slug,
                source: tsf_adapters::git_mirror::GitMirrorError::GitCommandFailed {
                    args: "config --local --get-all remote.origin.url".into(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                },
            });
        }
    }
    // P2 #2: ALWAYS validate the derived canonical remote URL via `remote_url_matches_enrolled_repo`
    // (which canonicalizes symlinks and enforces strict containment inside
    // `trusted_local_remotes_root`) BEFORE running `git ls-remote` or ephemeral fetch!
    let derived = derive_canonical_enrolled_remote_url(owner, name, trusted_local_remotes_root);
    if !remote_url_matches_enrolled_repo(&derived, owner, name, trusted_local_remotes_root) {
        return Err(ProjectCliError::MirrorRemoteIdentityMismatch {
            repo: slug,
            remote_url: sanitize_remote_url_for_diagnostics(&derived),
        });
    }
    Ok(derived)
}

fn validate_tsf_toml_at_pinned_sha(
    mirror_store: &BareMirrorStore,
    project: &ProjectEntry,
    repo: &ProjectRepoEntry,
    remote_url: &str,
    auth: &GitAuth,
    pinned_sha: &str,
    allow_file_protocol: bool,
) -> Result<RepoConfig, ProjectCliError> {
    let slug = repo.full_name();
    let mirror_path = mirror_store
        .repo_mirror_path(&repo.owner, &repo.name)
        .map_err(|source| ProjectCliError::Mirror {
            repo: slug.clone(),
            source,
        })?;
    let bytes = if git_commit_exists(&mirror_path, pinned_sha) {
        mirror_store
            .read_blob(&repo.owner, &repo.name, pinned_sha, ".tsf.toml")
            .map_err(|source| ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            })?
    } else {
        // P2 #3, P2 #7 & P1 #3: Read remote commits read-only via an ephemeral `0700` temporary
        // bare clone with explicit `protocol.file.allow` enforcement (`never` in production) and
        // clean gitconfig env without creating or mutating the persistent host bare mirror!
        read_remote_blob_at_commit_ephemeral_with_file_protocol(
            remote_url,
            auth,
            pinned_sha,
            ".tsf.toml",
            allow_file_protocol,
        )
        .map_err(|source| ProjectCliError::Mirror {
            repo: slug.clone(),
            source,
        })?
    }
    .ok_or_else(|| ProjectCliError::MissingRepoConfig { repo: slug.clone() })?;
    let raw = String::from_utf8(bytes).map_err(|err| ProjectCliError::InvalidRepoConfig {
        repo: slug.clone(),
        message: format!(".tsf.toml is not valid UTF-8: {err}"),
    })?;
    let repo_cfg =
        RepoConfig::from_toml_str(&raw).map_err(|err| ProjectCliError::InvalidRepoConfig {
            repo: slug.clone(),
            message: err.to_string(),
        })?;
    repo_cfg
        .validate_against_project(project)
        .map_err(|err| ProjectCliError::InvalidRepoConfig {
            repo: slug,
            message: err.to_string(),
        })?;
    Ok(repo_cfg)
}

fn reverify_pinned_working_repos(
    mirror_store: &BareMirrorStore,
    project: &ProjectEntry,
    pinned_working_repos: &[(ProjectRepoEntry, String, GitAuth, String)],
    allow_file_protocol: bool,
) -> Result<(), ProjectCliError> {
    for (repo, remote_url, auth, expected_sha) in pinned_working_repos {
        let slug = repo.full_name();
        let live_sha = resolve_remote_default_head_with_file_protocol(
            remote_url,
            auth,
            allow_file_protocol,
        )
        .map_err(|source| ProjectCliError::Mirror {
            repo: slug.clone(),
            source,
        })?;
        if !live_sha.eq_ignore_ascii_case(expected_sha) {
            return Err(ProjectCliError::RemoteHeadChanged {
                repo: slug,
                expected: expected_sha.clone(),
                actual: live_sha,
            });
        }
        validate_tsf_toml_at_pinned_sha(
            mirror_store,
            project,
            repo,
            remote_url,
            auth,
            expected_sha,
            allow_file_protocol,
        )?;
    }
    Ok(())
}

/// Immediately roll back GitHub protections on `mutated_repos` back to `restore_mode` and verify
/// each repository's live remote protection state matches `restore_mode` (`dry_run: true` check
/// reports zero pending changes) before returning the graduation failure error (P1 #1).
fn rollback_and_verify_github_protections(
    gh_client: &GhCliRulesetClient,
    mutated_repos: &[&ProjectRepoEntry],
    restore_mode: AutonomyMode,
    host_app_ids: &BTreeMap<String, u64>,
    cause: ProjectCliError,
) -> ProjectCliError {
    if mutated_repos.is_empty() {
        return cause;
    }
    let mut rollback_errors: Vec<String> = Vec::new();
    for repo_entry in mutated_repos {
        let slug = repo_entry.full_name();
        let app_integration_id = host_app_ids
            .get(&repo_entry.owner.to_ascii_lowercase())
            .copied();
        let restore_req = ReconcileRepoProtectionsRequest {
            owner: repo_entry.owner.clone(),
            repo: repo_entry.name.clone(),
            role: repo_entry.role,
            autonomy_mode: restore_mode,
            app_integration_id,
            dry_run: false,
        };
        if let Err(err) = gh_client.reconcile_repo_protections(&restore_req) {
            rollback_errors.push(format!("{slug}: rollback reconcile failed: {err}"));
            continue;
        }
        let verify_req = ReconcileRepoProtectionsRequest {
            dry_run: true,
            ..restore_req
        };
        match gh_client.reconcile_repo_protections(&verify_req) {
            Ok(verify_report) => {
                let mut mismatches = Vec::new();
                if verify_report.default_branch.action != "unchanged" {
                    mismatches.push(format!(
                        "default_branch={}",
                        verify_report.default_branch.action
                    ));
                }
                if verify_report.immutable_tags.action != "unchanged" {
                    mismatches.push(format!(
                        "immutable_tags={}",
                        verify_report.immutable_tags.action
                    ));
                }
                if verify_report.immutable_releases.action != "already_enabled" {
                    mismatches.push(format!(
                        "immutable_releases={}",
                        verify_report.immutable_releases.action
                    ));
                }
                if !mismatches.is_empty() {
                    rollback_errors.push(format!(
                        "{slug}: post-rollback verification did not match restored mode {restore_mode:?} ({})",
                        mismatches.join(", ")
                    ));
                }
            }
            Err(err) => {
                rollback_errors.push(format!("{slug}: post-rollback verification failed: {err}"));
            }
        }
    }
    if rollback_errors.is_empty() {
        cause
    } else {
        ProjectCliError::AutonomyRollbackFailed {
            cause: Box::new(cause),
            rollback_errors: rollback_errors.join("; "),
        }
    }
}

/// Evaluate Rung-3 readiness (when graduating to `autonomous_squash`), reconcile GitHub Rulesets
/// across all Project repositories, and atomically update `autonomy_mode` in `<state_dir>/projects.toml`.
pub fn set_project_autonomy(
    state_dir: &Path,
    args: ProjectSetAutonomyArgs,
) -> Result<SetProjectAutonomyReport, ProjectCliError> {
    set_project_autonomy_with_options(state_dir, args, SetProjectAutonomyOptions::default())
}

/// Variant of [`set_project_autonomy`] accepting explicit [`SetProjectAutonomyOptions`]
/// (used by hermetic integration tests to scope trusted local bare remotes; production CLI
/// ALWAYS passes `SetProjectAutonomyOptions::default()` with `trusted_local_remotes_root: None`).
pub fn set_project_autonomy_with_options(
    state_dir: &Path,
    args: ProjectSetAutonomyArgs,
    options: SetProjectAutonomyOptions,
) -> Result<SetProjectAutonomyReport, ProjectCliError> {
    let target_mode = parse_autonomy_mode_arg(&args.mode)?;
    // P1 #3 & P2 #11: Snapshot `projects.toml` and its SHA-256 CAS revision BEFORE network ops
    // (read-only without lock in `--dry-run`; under `RegistryFlockGuard` in live mode).
    let (cfg, initial_rev) = if args.dry_run {
        read_projects_config_with_revision(state_dir)?
    } else {
        let _lock = RegistryFlockGuard::acquire(state_dir)
            .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
        read_projects_config_with_revision(state_dir)?
    };
    let proj_idx = cfg
        .projects
        .iter()
        .position(|p| p.project_id == args.project_id)
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{}' is not enrolled in projects.toml",
                args.project_id
            ))
        })?;

    let mirror_store = BareMirrorStore::in_state_dir(state_dir);
    let allow_file_protocol = options.trusted_local_remotes_root.is_some();
    let mut pinned_working_repos: Vec<(ProjectRepoEntry, String, GitAuth, String)> = Vec::new();
    let mut pinned_revs: BTreeMap<String, String> = BTreeMap::new();
    let mut pinned_configs: BTreeMap<String, RepoConfig> = BTreeMap::new();

    let readiness = if target_mode == AutonomyMode::AutonomousSquash {
        let project = &cfg.projects[proj_idx];
        // P1 #2, P1 #3, P1 #4, P2 #2, P2 #3: Bind every working repo's remote URL to the enrolled
        // `{owner}/{repo}` identity, resolve its remote default branch `HEAD` SHA (`pinned_sha`),
        // and validate `.tsf.toml` at `pinned_sha` (strictly read-only in `--dry-run`, syncing
        // persistent mirror only in live mode; `protocol.file.allow=never` in production).
        for repo in project
            .repos
            .iter()
            .filter(|r| matches!(r.role, RepoRole::Primary | RepoRole::CompanionWorking))
        {
            let slug = repo.full_name();
            let mirror_path = mirror_store
                .repo_mirror_path(&repo.owner, &repo.name)
                .map_err(|source| ProjectCliError::Mirror {
                    repo: slug.clone(),
                    source,
                })?;
            if args.dry_run {
                // P2 #7: Even when the persistent local mirror directory does not exist yet,
                // derive the canonical enrolled remote URL, resolve remote HEAD, and validate
                // `.tsf.toml` ephemerally (zero persistent mirror created!).
                let remote_url = resolve_and_verify_mirror_remote_url(
                    &mirror_path,
                    &repo.owner,
                    &repo.name,
                    options.trusted_local_remotes_root.as_deref(),
                )?;
                let auth = resolve_onboard_git_auth(
                    state_dir,
                    &remote_url,
                    &repo.owner,
                    &repo.name,
                    args.gh_bin.as_deref(),
                );
                let pinned_sha = resolve_remote_default_head_with_file_protocol(
                    &remote_url,
                    &auth,
                    allow_file_protocol,
                )
                .map_err(|source| ProjectCliError::Mirror {
                    repo: slug.clone(),
                    source,
                })?;
                let repo_cfg = validate_tsf_toml_at_pinned_sha(
                    &mirror_store,
                    project,
                    repo,
                    &remote_url,
                    &auth,
                    &pinned_sha,
                    allow_file_protocol,
                )?;
                pinned_revs.insert(slug.to_ascii_lowercase(), pinned_sha);
                pinned_configs.insert(slug.to_ascii_lowercase(), repo_cfg);
            } else {
                let remote_url = resolve_and_verify_mirror_remote_url(
                    &mirror_path,
                    &repo.owner,
                    &repo.name,
                    options.trusted_local_remotes_root.as_deref(),
                )?;
                let auth = resolve_onboard_git_auth(
                    state_dir,
                    &remote_url,
                    &repo.owner,
                    &repo.name,
                    args.gh_bin.as_deref(),
                );
                let pinned_sha = resolve_remote_default_head_with_file_protocol(
                    &remote_url,
                    &auth,
                    allow_file_protocol,
                )
                .map_err(|source| ProjectCliError::Mirror {
                    repo: slug.clone(),
                    source,
                })?;
                mirror_store
                    .sync_repo(&MirrorSyncRequest {
                        owner: repo.owner.clone(),
                        repo: repo.name.clone(),
                        remote_url: remote_url.clone(),
                        auth: auth.clone(),
                        extra_refspecs: Vec::new(),
                        target_rev: Some(pinned_sha.clone()),
                    })
                    .map_err(|source| ProjectCliError::Mirror {
                        repo: slug.clone(),
                        source,
                    })?;
                let repo_cfg = validate_tsf_toml_at_pinned_sha(
                    &mirror_store,
                    project,
                    repo,
                    &remote_url,
                    &auth,
                    &pinned_sha,
                    allow_file_protocol,
                )?;
                pinned_revs.insert(slug.to_ascii_lowercase(), pinned_sha.clone());
                pinned_configs.insert(slug.to_ascii_lowercase(), repo_cfg);
                pinned_working_repos.push((repo.clone(), remote_url, auth, pinned_sha));
            }
        }

        // P2 #3 & P2 #6: In `--dry-run`, evaluate readiness strictly read-only without ever creating
        // `runs-ledger.db` or `-wal`/`-shm` sidecars, using `pinned_configs` validated at remote
        // `HEAD` so valid newer remote commits pass without mutating persistent local mirrors.
        let report = evaluate_enrolled_project_readiness_with_pinned_configs(
            state_dir,
            &args.project_id,
            args.dry_run,
            &pinned_revs,
            &pinned_configs,
        )?;
        if !report.rung3.passed {
            let failed =
                collect_failed_rung_criteria(&[&report.rung1, &report.rung2, &report.rung3]);
            return Err(ProjectCliError::AutonomyGraduationRefused {
                project_id: args.project_id,
                failed_criteria: failed.join("; "),
            });
        }
        Some(report)
    } else {
        None
    };

    let gh_client = match &args.gh_bin {
        Some(path) => GhCliRulesetClient::new(path)
            .with_expected_operator_login(tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN),
        None => GhCliRulesetClient::resolve_default(),
    };

    let previous_autonomy_mode = cfg.projects[proj_idx].autonomy_mode;
    let repos_snapshot = cfg.projects[proj_idx].repos.clone();

    // Global lock order: `HostConfigFlockGuard` -> `RegistryFlockGuard`.
    // Acquire both BEFORE mutating live GitHub protections, reload authoritative `host.toml`
    // App IDs inside `HostConfigFlockGuard`, verify `live_rev == initial_rev` AND re-verify
    // every pinned working repo's remote `HEAD == pinned_sha` and `.tsf.toml` validity INSIDE
    // the locks BEFORE mutating GitHub protections, and hold BOTH locks continuously across
    // GitHub mutations, post-reconciliation recheck/rollback, and final `projects.toml` commit.
    let (_host_lock, registry_lock, host_app_ids) = if !args.dry_run {
        let host_lock = HostConfigFlockGuard::acquire(state_dir)
            .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
        let app_ids = load_optional_host_app_ids(state_dir)?;
        let lock = RegistryFlockGuard::acquire(state_dir)
            .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
        let (_, live_rev) = read_projects_config_with_revision(state_dir)?;
        if live_rev != initial_rev {
            return Err(ProjectCliError::RegistryConflict {
                expected: initial_rev,
                actual: live_rev,
            });
        }
        if target_mode == AutonomyMode::AutonomousSquash {
            reverify_pinned_working_repos(
                &mirror_store,
                &cfg.projects[proj_idx],
                &pinned_working_repos,
                allow_file_protocol,
            )?;
        }
        (Some(host_lock), Some(lock), app_ids)
    } else {
        (None, None, load_optional_host_app_ids(state_dir)?)
    };

    // P1 #3: Fail closed BEFORE mutating GitHub protections or `projects.toml` when graduating
    // to `autonomous_squash` without a verified GitHub App `integration_id` configured in
    // `host.toml` for every working repository owner.
    if target_mode == AutonomyMode::AutonomousSquash {
        for repo_entry in &repos_snapshot {
            if repo_entry.role == RepoRole::PublicRelease {
                continue;
            }
            let verified_app_id = host_app_ids
                .get(&repo_entry.owner.to_ascii_lowercase())
                .copied()
                .filter(|id| *id > 0);
            if verified_app_id.is_none() {
                return Err(ProjectCliError::ProtectionFloorFailed {
                    project_id: args.project_id,
                    repo: repo_entry.full_name(),
                    reasons: format!(
                        "missing verified GitHub App integration_id in host.toml for owner '{}'; source-pinned required status checks cannot be enforced for autonomous_squash",
                        repo_entry.owner
                    ),
                });
            }
        }
    }

    let mut repo_reports = Vec::with_capacity(repos_snapshot.len());
    let mut mutated_repos: Vec<&ProjectRepoEntry> = Vec::new();
    // P1 #1: Roll back GitHub protections whenever a live graduation (`-> autonomous_squash`)
    // fails after relaxing approvals so remote protections never stay weakened.
    let should_rollback_on_failure = !args.dry_run
        && target_mode == AutonomyMode::AutonomousSquash
        && previous_autonomy_mode != target_mode;

    for repo_entry in &repos_snapshot {
        let slug = repo_entry.full_name();
        let app_integration_id = host_app_ids
            .get(&repo_entry.owner.to_ascii_lowercase())
            .copied()
            .filter(|id| *id > 0);
        // P1 #1: Record `repo_entry` BEFORE calling `reconcile_repo_protections` so if a partial
        // failure occurs mid-reconciliation (e.g. `tsf-default-branch` relaxed to 0 approvals,
        // then `immutable-releases` failed), rollback STILL reconciles this repo back to
        // `previous_autonomy_mode` AND verifies restoration via `dry_run: true`!
        if !args.dry_run {
            mutated_repos.push(repo_entry);
        }
        let protections = match gh_client.reconcile_repo_protections(
            &ReconcileRepoProtectionsRequest {
                owner: repo_entry.owner.clone(),
                repo: repo_entry.name.clone(),
                role: repo_entry.role,
                autonomy_mode: target_mode,
                app_integration_id,
                dry_run: args.dry_run,
            },
        ) {
            Ok(p) => p,
            Err(source) => {
                let err = ProjectCliError::GitHubProtections {
                    repo: slug.clone(),
                    source,
                };
                if should_rollback_on_failure {
                    return Err(rollback_and_verify_github_protections(
                        &gh_client,
                        &mutated_repos,
                        previous_autonomy_mode,
                        &host_app_ids,
                        err,
                    ));
                }
                return Err(err);
            }
        };

        // P1 #3: Verify live post-reconciliation GitHub rulesets + immutable releases against
        // `tsf_policy::protection::evaluate_protection_floor` BEFORE committing `projects.toml`!
        if target_mode == AutonomyMode::AutonomousSquash && !args.dry_run {
            let intent = match repo_entry.role {
                RepoRole::PublicRelease => ProtectionIntent::for_public_release(),
                RepoRole::Primary | RepoRole::CompanionWorking => {
                    ProtectionIntent::for_working_repository(target_mode)
                }
            };
            let live_report = match gh_client.inspect_live_protection_report(
                &repo_entry.owner,
                &repo_entry.name,
                &intent,
                app_integration_id,
            ) {
                Ok(report) => report,
                Err(source) => {
                    let err = ProjectCliError::GitHubProtections {
                        repo: slug.clone(),
                        source,
                    };
                    if should_rollback_on_failure {
                        return Err(rollback_and_verify_github_protections(
                            &gh_client,
                            &mutated_repos,
                            previous_autonomy_mode,
                            &host_app_ids,
                            err,
                        ));
                    }
                    return Err(err);
                }
            };
            let eval = evaluate_protection_floor(&intent, &live_report, target_mode, false);
            if !eval.eligible {
                let reasons = if eval.blocking_reasons.is_empty() {
                    live_report.diagnostics.join("; ")
                } else {
                    eval.blocking_reasons.join("; ")
                };
                let err = ProjectCliError::ProtectionFloorFailed {
                    project_id: args.project_id.clone(),
                    repo: slug.clone(),
                    reasons,
                };
                if should_rollback_on_failure {
                    return Err(rollback_and_verify_github_protections(
                        &gh_client,
                        &mutated_repos,
                        previous_autonomy_mode,
                        &host_app_ids,
                        err,
                    ));
                }
                return Err(err);
            }
        }

        repo_reports.push(SetAutonomyRepoReport {
            repo: slug,
            role: repo_entry.role,
            protections,
        });
    }

    // Still holding the SAME `HostConfigFlockGuard` + `RegistryFlockGuard` from before GitHub
    // protection mutations, re-verify pinned remote HEAD & `.tsf.toml`, confirm
    // `live_rev == initial_rev` CAS check, apply `autonomy_mode`, and atomically persist
    // `projects.toml`. On ANY failure after live GitHub mutations (P1 #1), IMMEDIATELY roll back
    // GitHub protections to `previous_autonomy_mode` and verify restoration before returning!
    if let Some(lock) = registry_lock.as_ref() {
        let commit_result: Result<(), ProjectCliError> = (|| {
            if target_mode == AutonomyMode::AutonomousSquash {
                reverify_pinned_working_repos(
                    &mirror_store,
                    &cfg.projects[proj_idx],
                    &pinned_working_repos,
                    allow_file_protocol,
                )?;
            }
            let (mut live_cfg, live_rev) = read_projects_config_with_revision(state_dir)?;
            if live_rev != initial_rev {
                return Err(ProjectCliError::RegistryConflict {
                    expected: initial_rev,
                    actual: live_rev,
                });
            }
            let live_idx = live_cfg
                .projects
                .iter()
                .position(|p| p.project_id == args.project_id)
                .ok_or_else(|| {
                    ConfigError::Validation(format!(
                        "project '{}' is not enrolled in projects.toml",
                        args.project_id
                    ))
                })?;
            live_cfg.projects[live_idx].autonomy_mode = target_mode;
            live_cfg.validate()?;
            write_projects_toml_unlocked(state_dir, &live_cfg, lock)
                .map_err(ProjectCliError::Serialize)?;
            Ok(())
        })();
        if let Err(err) = commit_result {
            if should_rollback_on_failure {
                return Err(rollback_and_verify_github_protections(
                    &gh_client,
                    &mutated_repos,
                    previous_autonomy_mode,
                    &host_app_ids,
                    err,
                ));
            }
            return Err(err);
        }
    }
    drop(registry_lock);
    drop(_host_lock);

    Ok(SetProjectAutonomyReport {
        project_id: args.project_id,
        dry_run: args.dry_run,
        previous_autonomy_mode,
        autonomy_mode: target_mode,
        registry_path: state_dir.join("projects.toml"),
        registry_applied: !args.dry_run,
        readiness,
        repos: repo_reports,
    })
}

/// Execute `tsf ctl project set-autonomy <project> <mode> [--json]`.
pub fn run_ctl_project_set_autonomy(
    state_dir: &Path,
    args: ProjectSetAutonomyArgs,
) -> Result<(), ProjectCliError> {
    let emit_json = args.json;
    let report = set_project_autonomy(state_dir, args)?;
    if emit_json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        let mode_label = match report.autonomy_mode {
            AutonomyMode::HumanMerge => "human_merge",
            AutonomyMode::AutonomousSquash => "autonomous_squash",
        };
        let prev_label = match report.previous_autonomy_mode {
            AutonomyMode::HumanMerge => "human_merge",
            AutonomyMode::AutonomousSquash => "autonomous_squash",
        };
        println!(
            "project '{}' autonomy_mode: {} -> {} (applied={})",
            report.project_id, prev_label, mode_label, report.registry_applied
        );
        for repo in &report.repos {
            println!(
                "  - {}: default-branch={}, immutable-tags={}, immutable-releases={}",
                repo.repo,
                repo.protections.default_branch.action,
                repo.protections.immutable_tags.action,
                repo.protections.immutable_releases.action,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_r3_p1_2_and_r4_p1_6_remote_url_identity_matching_enforces_exact_enrolled_repo() {
        // Canonical GitHub HTTPS & SSH URLs for enrolled `mikeacjones/demo-pin`
        assert!(remote_url_matches_enrolled_repo(
            "https://github.com/mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin",
            None
        ));
        assert!(remote_url_matches_enrolled_repo(
            "https://github.com/MikeACJones/Demo-Pin",
            "mikeacjones",
            "demo-pin",
            None
        ));
        assert!(remote_url_matches_enrolled_repo(
            "git@github.com:mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin",
            None
        ));
        assert!(remote_url_matches_enrolled_repo(
            "ssh://git@github.com/mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin",
            None
        ));

        // P1 #6: In production (`trusted_local_remotes_root == None`), ALL local paths and
        // `file://` URLs MUST be rejected fail-closed even if named `{owner}/{repo}.git`!
        for local_in_prod in [
            "file:///tmp/state/origin-mikeacjones-demo-pin.git",
            "file:///tmp/repos/mikeacjones/demo-pin.git",
            "/tmp/backup/mikeacjones/demo-pin.git",
            "/tmp/mirrors/mikeacjones__demo-pin.git",
        ] {
            assert!(
                !remote_url_matches_enrolled_repo(local_in_prod, "mikeacjones", "demo-pin", None),
                "P1 #6: local remote '{local_in_prod}' MUST be rejected when trusted_local_remotes_root is None!"
            );
        }

        // P1 #6: With `trusted_local_remotes_root = Some(root)`, ONLY canonicalized paths
        // strictly inside `root` matching `{owner}/{repo}[.git]` are accepted!
        let tmp = tempfile::TempDir::new().unwrap();
        let trusted_root = tmp.path().join("trusted-remotes");
        let enrolled_local = trusted_root.join("mikeacjones").join("demo-pin.git");
        let outside_backup = tmp
            .path()
            .join("unrelated-backup")
            .join("mikeacjones")
            .join("demo-pin.git");
        let nested_spoof = trusted_root
            .join("sub")
            .join("mikeacjones")
            .join("demo-pin.git");
        let decoy_inside = trusted_root.join("mikeacjones").join("other-repo.git");
        std::fs::create_dir_all(&enrolled_local).unwrap();
        std::fs::create_dir_all(&outside_backup).unwrap();
        std::fs::create_dir_all(&nested_spoof).unwrap();
        std::fs::create_dir_all(&decoy_inside).unwrap();

        assert!(remote_url_matches_enrolled_repo(
            &format!("file://{}", enrolled_local.display()),
            "mikeacjones",
            "demo-pin",
            Some(&trusted_root),
        ));
        assert!(remote_url_matches_enrolled_repo(
            &enrolled_local.display().to_string(),
            "mikeacjones",
            "demo-pin",
            Some(&trusted_root),
        ));
        assert!(
            !remote_url_matches_enrolled_repo(
                &format!("file://{}", outside_backup.display()),
                "mikeacjones",
                "demo-pin",
                Some(&trusted_root),
            ),
            "P1 #6: backup outside trusted_local_remotes_root MUST be rejected even with matching owner/repo name!"
        );
        assert!(
            !remote_url_matches_enrolled_repo(
                &format!("file://{}", nested_spoof.display()),
                "mikeacjones",
                "demo-pin",
                Some(&trusted_root),
            ),
            "P1 #6: nested subdirectory inside trusted_local_remotes_root MUST be rejected!"
        );
        assert!(!remote_url_matches_enrolled_repo(
            &format!("file://{}", decoy_inside.display()),
            "mikeacjones",
            "demo-pin",
            Some(&trusted_root),
        ));

        // Mismatched repos, spoofed hosts/userinfo, extra segments, queries, or traversal MUST fail closed
        for bad in [
            "https://github.com/mikeacjones/other-repo.git",
            "https://github.com/attacker/demo-pin.git",
            "https://github.com@evil.com/mikeacjones/demo-pin.git",
            "https://evil.com/mikeacjones/demo-pin.git",
            "http://github.com/mikeacjones/demo-pin.git",
            "https://github.com/mikeacjones/demo-pin/extra.git",
            "https://github.com/mikeacjones/demo-pin.git?foo=bar",
            "https://github.com/mikeacjones/demo-pin.git#frag",
            "git@github.com:attacker/demo-pin.git",
            "ssh://git@evil.com/mikeacjones/demo-pin.git",
            "file:///tmp/state/origin-mikeacjones-other-repo.git",
            "file:///tmp/state/origin-attacker-demo-pin.git",
            "file:///tmp/repos/other/demo-pin.git",
            "file:///tmp/repos/mikeacjones/../other/demo-pin.git",
            "file://github.com/mikeacjones/demo-pin.git",
        ] {
            assert!(
                !remote_url_matches_enrolled_repo(bad, "mikeacjones", "demo-pin", Some(&trusted_root)),
                "P1 #2: mismatched/spoofed remote URL '{bad}' MUST be rejected!"
            );
        }
    }

    #[test]
    fn codex_r4_p2_3_unicode_mirror_urls_never_panic_during_validation() {
        let unicode_urls = [
            "file:///日本語/mikeacjones/demo-rb.git",
            "日本語://github.com/mikeacjones/demo-rb.git",
            "https://github.com/mikeacjones/日本語",
            "日本語日本語日本語日本語",
            "🦀🦀🦀🦀🦀",
            "git@日本語:mikeacjones/demo-rb.git",
            "ssh://日本語/mikeacjones/demo-rb.git",
            "éééééééééééééééé",
            "a日本語",
        ];
        for url in unicode_urls {
            assert!(
                !remote_url_matches_enrolled_repo(url, "mikeacjones", "demo-rb", None),
                "P2 #3: Unicode URL '{url}' must be cleanly rejected without panicking"
            );
            let sanitized = sanitize_remote_url_for_diagnostics(url);
            assert!(!sanitized.is_empty());
        }
        assert_eq!(strip_git_suffix_ci("日本語"), "日本語");
        assert_eq!(strip_git_suffix_ci("日本語.GIT"), "日本語");
        assert_eq!(strip_git_suffix_ci("🦀"), "🦀");
    }

    #[test]
    fn codex_r4_p2_4_rejected_mirror_urls_redact_embedded_credentials_in_diagnostics() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mirror_dir = tmp.path().join("mirror.git");
        assert!(
            Command::new("git")
                .args(["init", "--bare"])
                .arg(&mirror_dir)
                .status()
                .unwrap()
                .success()
        );
        let secret_url =
            "https://x-access-token:ghs_SECRET123@github.com/other/repo.git?token=query_secret#frag_secret";
        assert!(
            Command::new("git")
                .arg("--git-dir")
                .arg(&mirror_dir)
                .args(["remote", "add", "origin", secret_url])
                .status()
                .unwrap()
                .success()
        );

        let err = resolve_and_verify_mirror_remote_url(&mirror_dir, "mikeacjones", "demo-rb", None)
            .expect_err("mismatched remote URL with credentials must fail closed");
        let rendered = err.to_string();
        assert!(
            !rendered.contains("ghs_SECRET123"),
            "P2 #4: error diagnostic MUST NOT leak token secret: {rendered}"
        );
        assert!(
            !rendered.contains("x-access-token"),
            "P2 #4: error diagnostic MUST NOT leak userinfo username: {rendered}"
        );
        assert!(
            !rendered.contains("query_secret") && !rendered.contains("frag_secret"),
            "P2 #4: error diagnostic MUST NOT leak query/fragment: {rendered}"
        );
        assert!(
            rendered.contains("https://<redacted>@github.com/other/repo.git"),
            "P2 #4: expected sanitized URL in diagnostic, got: {rendered}"
        );

        // Also test password containing `@` and SCP-style credentials.
        let at_pw = sanitize_remote_url_for_diagnostics(
            "https://user:p@ss_SECRET@github.com/other/repo.git",
        );
        assert_eq!(at_pw, "https://<redacted>@github.com/other/repo.git");
        let scp_secret = sanitize_remote_url_for_diagnostics(
            "x-access-token:ghs_SECRET123@github.com:other/repo.git",
        );
        assert_eq!(scp_secret, "<redacted>@github.com:other/repo.git");
    }
}
