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
    BareMirrorStore, GitAuth, MirrorSyncRequest, read_blob_from_git_dir,
    resolve_remote_default_head,
};
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_policy::config::{
    AutonomyMode, ConfigError, ProjectEntry, ProjectRepoEntry, RepoConfig, RepoRole,
};
use tsf_policy::readiness::{ProjectReadinessReport, RungReadinessVerdict};

use crate::project::{
    ProjectCliError, load_optional_host_app_ids, local_git_dir_from_url,
    read_projects_config_with_revision, resolve_onboard_git_auth,
};
use crate::project_readiness::evaluate_enrolled_project_readiness_at_revs;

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

fn resolve_mirror_remote_url(mirror_dir: &Path, owner: &str, name: &str) -> String {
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
            return url;
        }
    }
    format!("https://github.com/{owner}/{name}.git")
}

fn validate_tsf_toml_at_pinned_sha(
    mirror_store: &BareMirrorStore,
    project: &ProjectEntry,
    repo: &ProjectRepoEntry,
    remote_url: &str,
    pinned_sha: &str,
) -> Result<(), ProjectCliError> {
    let slug = repo.full_name();
    let bytes = if let Some(local_git_dir) = local_git_dir_from_url(remote_url) {
        read_blob_from_git_dir(&local_git_dir, pinned_sha, ".tsf.toml").map_err(|source| {
            ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            }
        })?
    } else {
        mirror_store
            .read_blob(&repo.owner, &repo.name, pinned_sha, ".tsf.toml")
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
    Ok(())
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
        validate_tsf_toml_at_pinned_sha(mirror_store, project, repo, remote_url, expected_sha)?;
    }
    Ok(())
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

    let readiness = if target_mode == AutonomyMode::AutonomousSquash {
        let project = &cfg.projects[proj_idx];
        // P1 #4: Resolve every working repo's remote default branch `HEAD` SHA (`pinned_sha`) and
        // validate `.tsf.toml` at `pinned_sha` during `autonomous_squash` readiness evaluation so
        // removing `.tsf.toml` or advancing remote `HEAD` fails closed before graduation!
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
                    let remote_url = resolve_mirror_remote_url(&mirror_path, &repo.owner, &repo.name);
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
                    validate_tsf_toml_at_pinned_sha(
                        &mirror_store,
                        project,
                        repo,
                        &remote_url,
                        &pinned_sha,
                    )?;
                    pinned_revs.insert(slug.to_ascii_lowercase(), pinned_sha);
                }
            } else {
                let remote_url = resolve_mirror_remote_url(&mirror_path, &repo.owner, &repo.name);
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
                validate_tsf_toml_at_pinned_sha(
                    &mirror_store,
                    project,
                    repo,
                    &remote_url,
                    &pinned_sha,
                )?;
                pinned_revs.insert(slug.to_ascii_lowercase(), pinned_sha.clone());
                pinned_working_repos.push((repo.clone(), remote_url, auth, pinned_sha));
            }
        }

        // P2 #6: In `--dry-run`, evaluate readiness strictly read-only without ever creating
        // `runs-ledger.db` or `-wal`/`-shm` sidecars, and pin `.tsf.toml` evaluation to `pinned_revs`.
        let report = evaluate_enrolled_project_readiness_at_revs(
            state_dir,
            &args.project_id,
            args.dry_run,
            &pinned_revs,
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
    let host_app_ids = load_optional_host_app_ids(state_dir);

    let previous_autonomy_mode = cfg.projects[proj_idx].autonomy_mode;
    let repos_snapshot = cfg.projects[proj_idx].repos.clone();

    // P1 #1, #2 & #4: Acquire `RegistryFlockGuard` BEFORE mutating live GitHub protections, verify
    // `live_rev == initial_rev` AND re-verify every pinned working repo's remote `HEAD == pinned_sha`
    // and `.tsf.toml` validity INSIDE the lock BEFORE mutating GitHub protections, and keep that
    // SAME `RegistryFlockGuard` held continuously across GitHub mutations AND final `projects.toml`
    // commit!
    let registry_lock = if !args.dry_run {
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
            reverify_pinned_working_repos(&mirror_store, &cfg.projects[proj_idx], &pinned_working_repos)?;
        }
        Some(lock)
    } else {
        None
    };

    let mut repo_reports = Vec::with_capacity(repos_snapshot.len());

    for repo_entry in &repos_snapshot {
        let slug = repo_entry.full_name();
        let app_integration_id = host_app_ids
            .get(&repo_entry.owner.to_ascii_lowercase())
            .copied();
        let protections = gh_client
            .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
                owner: repo_entry.owner.clone(),
                repo: repo_entry.name.clone(),
                role: repo_entry.role,
                autonomy_mode: target_mode,
                app_integration_id,
                dry_run: args.dry_run,
            })
            .map_err(|source| ProjectCliError::GitHubProtections {
                repo: slug.clone(),
                source,
            })?;
        repo_reports.push(SetAutonomyRepoReport {
            repo: slug,
            role: repo_entry.role,
            protections,
        });
    }

    // Still holding the SAME `RegistryFlockGuard` from before GitHub protection mutations,
    // re-verify pinned remote HEAD & `.tsf.toml`, confirm `live_rev == initial_rev` CAS check,
    // apply `autonomy_mode`, and atomically persist `projects.toml`.
    if let Some(lock) = registry_lock.as_ref() {
        if target_mode == AutonomyMode::AutonomousSquash {
            reverify_pinned_working_repos(&mirror_store, &cfg.projects[proj_idx], &pinned_working_repos)?;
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
    }
    drop(registry_lock);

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
