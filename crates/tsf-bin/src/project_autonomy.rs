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
    BareMirrorStore, GitAuth, MirrorSyncRequest, git_commit_exists, read_blob_from_git_dir,
    read_remote_blob_at_commit_ephemeral, resolve_remote_default_head,
};
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_adapters::host_checks::HostConfigFlockGuard;
use tsf_policy::config::{
    AutonomyMode, ConfigError, ProjectEntry, ProjectRepoEntry, RepoConfig, RepoRole,
};
use tsf_policy::readiness::{ProjectReadinessReport, RungReadinessVerdict};

use crate::project::{
    ProjectCliError, load_optional_host_app_ids, local_git_dir_from_url,
    read_projects_config_with_revision, resolve_onboard_git_auth,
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

fn strip_git_suffix_ci(s: &str) -> &str {
    if s.len() >= 4 && s[s.len() - 4..].eq_ignore_ascii_case(".git") {
        &s[..s.len() - 4]
    } else {
        s
    }
}

/// Strictly verify that `remote_url` identifies the enrolled repository `{owner}/{name}` (P1 #2).
///
/// Accepts canonical GitHub HTTPS (`https://github.com/{owner}/{name}[.git]`), GitHub SSH
/// (`git@github.com:{owner}/{name}[.git]`, `ssh://[git@]github.com/{owner}/{name}[.git]`), and
/// local/test absolute paths (`file:///...` or `/...`) whose final path identity matches
/// `{owner}/{name}`, `{owner}__{name}`, or `origin-{owner}-{name}` (with optional `.git` suffix).
/// Rejects any URL pointing to a different repository, spoofed host/userinfo, query/fragment, or
/// `..` traversal.
pub(crate) fn remote_url_matches_enrolled_repo(url: &str, owner: &str, name: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }

    // 1. Canonical GitHub HTTPS URL: https://github.com/<owner>/<repo>(.git)?
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        let rest = &trimmed[8..];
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
    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("ssh://") {
        let rest = &trimmed[6..];
        let Some((authority, raw_path)) = rest.split_once('/') else {
            return false;
        };
        let host = authority.strip_prefix("git@").unwrap_or(authority);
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
    if trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case("git@github.com:") {
        let raw_path = &trimmed[15..];
        let path = strip_git_suffix_ci(raw_path.trim_end_matches('/'));
        let segments: Vec<&str> = path.split('/').collect();
        return segments.len() == 2
            && segments[0].eq_ignore_ascii_case(owner)
            && segments[1].eq_ignore_ascii_case(name);
    }

    // 4. Local filesystem / file:// path (used in local test harnesses).
    let local_path_str = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let rest = &trimmed[7..];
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
    let mut normal_segments: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(seg) => {
                let Some(s) = seg.to_str() else {
                    return false;
                };
                normal_segments.push(s);
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => return false,
        }
    }
    let Some(last_raw) = normal_segments.last().copied() else {
        return false;
    };
    let last_stem = strip_git_suffix_ci(last_raw);

    if normal_segments.len() >= 2 {
        let parent = normal_segments[normal_segments.len() - 2];
        if parent.eq_ignore_ascii_case(owner) && last_stem.eq_ignore_ascii_case(name) {
            return true;
        }
    }
    let mirror_style = format!("{owner}__{name}");
    if last_stem.eq_ignore_ascii_case(&mirror_style) {
        return true;
    }
    let fixture_style = format!("origin-{owner}-{name}");
    last_stem.eq_ignore_ascii_case(&fixture_style)
}

fn resolve_and_verify_mirror_remote_url(
    mirror_dir: &Path,
    owner: &str,
    name: &str,
) -> Result<String, ProjectCliError> {
    if mirror_dir.exists()
        && let Ok(out) = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_dir)
            .args(["config", "--get", "remote.origin.url"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
        && out.status.success()
    {
        let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !url.is_empty() {
            if !remote_url_matches_enrolled_repo(&url, owner, name) {
                return Err(ProjectCliError::MirrorRemoteIdentityMismatch {
                    repo: format!("{owner}/{name}"),
                    remote_url: url,
                });
            }
            return Ok(url);
        }
    }
    Ok(format!("https://github.com/{owner}/{name}.git"))
}

fn validate_tsf_toml_at_pinned_sha(
    mirror_store: &BareMirrorStore,
    project: &ProjectEntry,
    repo: &ProjectRepoEntry,
    remote_url: &str,
    auth: &GitAuth,
    pinned_sha: &str,
) -> Result<RepoConfig, ProjectCliError> {
    let slug = repo.full_name();
    let mirror_path = mirror_store
        .repo_mirror_path(&repo.owner, &repo.name)
        .map_err(|source| ProjectCliError::Mirror {
            repo: slug.clone(),
            source,
        })?;
    let bytes = if let Some(local_git_dir) = local_git_dir_from_url(remote_url) {
        read_blob_from_git_dir(&local_git_dir, pinned_sha, ".tsf.toml").map_err(|source| {
            ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            }
        })?
    } else if git_commit_exists(&mirror_path, pinned_sha) {
        mirror_store
            .read_blob(&repo.owner, &repo.name, pinned_sha, ".tsf.toml")
            .map_err(|source| ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            })?
    } else {
        // P2 #3: Read newer remote commits read-only via an ephemeral temporary bare clone
        // without creating or mutating the persistent host bare mirror!
        read_remote_blob_at_commit_ephemeral(remote_url, auth, pinned_sha, ".tsf.toml").map_err(
            |source| ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            },
        )?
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
) -> Result<(), ProjectCliError> {
    for (repo, remote_url, auth, expected_sha) in pinned_working_repos {
        let slug = repo.full_name();
        let live_sha = resolve_remote_default_head(remote_url, auth).map_err(|source| {
            ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            }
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
    let mut pinned_working_repos: Vec<(ProjectRepoEntry, String, GitAuth, String)> = Vec::new();
    let mut pinned_revs: BTreeMap<String, String> = BTreeMap::new();
    let mut pinned_configs: BTreeMap<String, RepoConfig> = BTreeMap::new();

    let readiness = if target_mode == AutonomyMode::AutonomousSquash {
        let project = &cfg.projects[proj_idx];
        // P1 #2, P1 #4, P2 #3: Bind every working repo's remote URL to the enrolled `{owner}/{repo}`
        // identity, resolve its remote default branch `HEAD` SHA (`pinned_sha`), and validate
        // `.tsf.toml` at `pinned_sha` (strictly read-only in `--dry-run`, syncing persistent mirror
        // only in live mode).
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
                if mirror_path.exists() {
                    let remote_url = resolve_and_verify_mirror_remote_url(
                        &mirror_path,
                        &repo.owner,
                        &repo.name,
                    )?;
                    let auth = resolve_onboard_git_auth(
                        state_dir,
                        &remote_url,
                        &repo.owner,
                        &repo.name,
                        args.gh_bin.as_deref(),
                    );
                    let pinned_sha =
                        resolve_remote_default_head(&remote_url, &auth).map_err(|source| {
                            ProjectCliError::Mirror {
                                repo: slug.clone(),
                                source,
                            }
                        })?;
                    let repo_cfg = validate_tsf_toml_at_pinned_sha(
                        &mirror_store,
                        project,
                        repo,
                        &remote_url,
                        &auth,
                        &pinned_sha,
                    )?;
                    pinned_revs.insert(slug.to_ascii_lowercase(), pinned_sha);
                    pinned_configs.insert(slug.to_ascii_lowercase(), repo_cfg);
                }
            } else {
                let remote_url =
                    resolve_and_verify_mirror_remote_url(&mirror_path, &repo.owner, &repo.name)?;
                let auth = resolve_onboard_git_auth(
                    state_dir,
                    &remote_url,
                    &repo.owner,
                    &repo.name,
                    args.gh_bin.as_deref(),
                );
                let pinned_sha =
                    resolve_remote_default_head(&remote_url, &auth).map_err(|source| {
                        ProjectCliError::Mirror {
                            repo: slug.clone(),
                            source,
                        }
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
        Some(path) => GhCliRulesetClient::new(path),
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
        let app_ids = load_optional_host_app_ids(state_dir);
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
            )?;
        }
        (Some(host_lock), Some(lock), app_ids)
    } else {
        (None, None, load_optional_host_app_ids(state_dir))
    };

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
            .copied();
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
        if !args.dry_run {
            mutated_repos.push(repo_entry);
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
    fn codex_r3_p1_2_remote_url_identity_matching_enforces_exact_enrolled_repo() {
        // Canonical GitHub HTTPS & SSH URLs for enrolled `mikeacjones/demo-pin`
        assert!(remote_url_matches_enrolled_repo(
            "https://github.com/mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin"
        ));
        assert!(remote_url_matches_enrolled_repo(
            "https://github.com/MikeACJones/Demo-Pin",
            "mikeacjones",
            "demo-pin"
        ));
        assert!(remote_url_matches_enrolled_repo(
            "git@github.com:mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin"
        ));
        assert!(remote_url_matches_enrolled_repo(
            "ssh://git@github.com/mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin"
        ));
        // Local test fixture paths matching enrolled identity
        assert!(remote_url_matches_enrolled_repo(
            "file:///tmp/state/origin-mikeacjones-demo-pin.git",
            "mikeacjones",
            "demo-pin"
        ));
        assert!(remote_url_matches_enrolled_repo(
            "file:///tmp/repos/mikeacjones/demo-pin.git",
            "mikeacjones",
            "demo-pin"
        ));
        assert!(remote_url_matches_enrolled_repo(
            "/tmp/mirrors/mikeacjones__demo-pin.git",
            "mikeacjones",
            "demo-pin"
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
                !remote_url_matches_enrolled_repo(bad, "mikeacjones", "demo-pin"),
                "P1 #2: mismatched/spoofed remote URL '{bad}' MUST be rejected!"
            );
        }
    }
}
