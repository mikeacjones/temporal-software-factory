//! `tsf ctl project set-autonomy <project> <human_merge|autonomous_squash> [--json]`
//! implementation (`#52` AC 2, Spec §2.1 #5, §2.3, §3.4 Rung 3, ADR-0012).
//!
//! Refuses graduation to `autonomous_squash` unless every Rung-3 SQL readiness criterion passes
//! in `runs-ledger.db` + `.tsf.toml`, and reconciles `tsf-default-branch` via `gh api` (`0`
//! required approving reviews, `require_code_owner_review: false`, `require_last_push_approval:
//! false`, zero bot bypass, `allowed_merge_methods: ["squash"]`, and all three required check
//! contexts `tsf/check`, `tsf/adversarial-verify`, `tsf/automated-review`).

use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;
use tsf_adapters::gh_rulesets::{
    GhCliRulesetClient, ReconcileRepoProtectionsRequest, RepoProtectionReport,
};
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_policy::config::{AutonomyMode, ConfigError, RepoRole};
use tsf_policy::readiness::{ProjectReadinessReport, RungReadinessVerdict};

use crate::project::{
    ProjectCliError, load_optional_host_app_ids, read_projects_config_with_revision,
};
use crate::project_readiness::{
    evaluate_enrolled_project_readiness, evaluate_enrolled_project_readiness_read_only,
};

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

    let readiness = if target_mode == AutonomyMode::AutonomousSquash {
        // P2 #6: In `--dry-run`, evaluate readiness strictly read-only without ever creating
        // `runs-ledger.db` or running schema migration writes.
        let report = if args.dry_run {
            evaluate_enrolled_project_readiness_read_only(state_dir, &args.project_id)?
        } else {
            evaluate_enrolled_project_readiness(state_dir, &args.project_id)?
        };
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

    // P1 #1 & #2: Acquire `RegistryFlockGuard` BEFORE mutating live GitHub protections, verify
    // `live_rev == initial_rev` inside the lock, and keep that SAME `RegistryFlockGuard` held
    // continuously across GitHub protection mutations AND the final `projects.toml` atomic commit
    // so concurrent enrollments/demotions can NEVER interleave!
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

    // Still holding the SAME `RegistryFlockGuard` from before GitHub protection mutations, confirm
    // `live_rev == initial_rev` CAS check, apply `autonomy_mode`, and atomically persist `projects.toml`.
    if let Some(lock) = registry_lock.as_ref() {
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
