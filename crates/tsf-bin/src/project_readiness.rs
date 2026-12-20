//! `tsf ctl project readiness <project> [--json]` SQL graduation gate (`#50` AC 1, Spec §3.4).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use clap::Args;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::config::{
    AdversarialProbeMode, AutonomyMode, ConfigError, ProjectEntry, ProjectsConfig, RepoConfig,
    RepoRole,
};
use tsf_policy::readiness::{
    ProjectReadinessMetrics, ProjectReadinessReport, RungReadinessVerdict,
    evaluate_project_readiness,
};

use crate::project::ProjectCliError;

#[derive(Debug, Clone, Args)]
pub struct ProjectReadinessArgs {
    /// Enrolled Project ID in `projects.toml` to evaluate across Rung 1, Rung 2, and Rung 3.
    pub project_id: String,

    /// Emit structured JSON instead of a human-readable readiness table.
    #[arg(long)]
    pub json: bool,
}

/// Evaluate Rung 1, Rung 2, and Rung 3 SQL graduation criteria for an enrolled Project from
/// `<state_dir>/projects.toml`, bare working-repo `.tsf.toml` (`[[checks]]`, `[adversarial]`),
/// and `<state_dir>/runs-ledger.db` (`#50` AC 1, Spec §3.4).
pub fn evaluate_enrolled_project_readiness(
    state_dir: &Path,
    project_id: &str,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    evaluate_enrolled_project_readiness_at_revs(state_dir, project_id, false, &BTreeMap::new())
}

/// Strictly read-only variant of [`evaluate_enrolled_project_readiness`] for `--dry-run` paths
/// (P2 #6): never creates `<state_dir>/runs-ledger.db` if absent (evaluates 0 runs directly) and
/// opens an existing ledger with `SQLITE_OPEN_READ_ONLY` + zero schema migrations.
pub fn evaluate_enrolled_project_readiness_read_only(
    state_dir: &Path,
    project_id: &str,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    evaluate_enrolled_project_readiness_at_revs(state_dir, project_id, true, &BTreeMap::new())
}

/// Evaluate Rung 1–3 readiness while reading each working repo's `.tsf.toml` at an explicitly
/// pinned commit SHA (`pinned_revs`, keyed by lowercased `owner/repo`) when supplied (P1 #4).
#[allow(dead_code)]
pub(crate) fn evaluate_enrolled_project_readiness_at_revs(
    state_dir: &Path,
    project_id: &str,
    read_only: bool,
    pinned_revs: &BTreeMap<String, String>,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    evaluate_enrolled_project_readiness_with_pinned_configs(
        state_dir,
        project_id,
        read_only,
        pinned_revs,
        &BTreeMap::new(),
    )
}

/// Evaluate Rung 1–3 readiness using pre-validated working-repo `.tsf.toml` configs at pinned
/// remote commits (`pinned_configs`, keyed by lowercased `owner/repo`) when supplied so `--dry-run`
/// evaluates newer remote commits accurately without mutating persistent local mirrors (P2 #3).
pub(crate) fn evaluate_enrolled_project_readiness_with_pinned_configs(
    state_dir: &Path,
    project_id: &str,
    read_only: bool,
    pinned_revs: &BTreeMap<String, String>,
    pinned_configs: &BTreeMap<String, RepoConfig>,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    let projects_path = state_dir.join("projects.toml");
    if !projects_path.exists() {
        return Err(ConfigError::Validation(format!(
            "projects.toml not found at '{}'; project '{project_id}' is not enrolled",
            projects_path.display()
        ))
        .into());
    }
    let raw_projects = fs::read_to_string(&projects_path)?;
    let projects_cfg = ProjectsConfig::from_toml_str(&raw_projects)?;
    let project = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{project_id}' is not enrolled in projects.toml"
            ))
        })?;

    let mirror_store = BareMirrorStore::in_state_dir(state_dir);
    let ledger_path = state_dir.join("runs-ledger.db");
    if read_only {
        if !ledger_path.exists() {
            let (has_non_empty_checks, adversarial_stage1_enabled, adversarial_stage2_enabled) =
                inspect_project_repo_readiness_flags_with_pinned(
                    Some(&mirror_store),
                    project,
                    pinned_revs,
                    pinned_configs,
                )?;
            let metrics = ProjectReadinessMetrics {
                project_id: project.project_id.clone(),
                has_non_empty_checks,
                adversarial_stage1_enabled,
                adversarial_stage2_enabled,
                merged_delivery_prs: 0,
                post_merge_base_branch_breaks: 0,
                trailing_20_post_merge_breaks: 0,
                human_reverts: 0,
                trailing_20_human_reverts: 0,
                total_runs: 0,
                ci_refused_or_runner_fault_runs: 0,
                consecutive_triaged_scheduled_tickets: 0,
                accepted_triaged_scheduled_tickets: 0,
                duplicate_escapes: 0,
                trailing_ready_for_review_prs: 0,
                clean_human_merge_accepted_prs: 0,
                total_check_evaluations: 0,
                flaky_rerun_sightings: 0,
                trailing_adversarial_pass_streak: 0,
            };
            return Ok(evaluate_project_readiness(&metrics));
        }
        let ledger = RunsLedger::open_read_only(&ledger_path).map_err(|e| {
            ProjectCliError::Serialize(format!("failed to open runs-ledger.db read-only: {e}"))
        })?;
        return evaluate_project_readiness_with_ledger_and_pinned(
            &ledger,
            Some(&mirror_store),
            project,
            pinned_revs,
            pinned_configs,
        );
    }

    let ledger = RunsLedger::open(&ledger_path)
        .map_err(|e| ProjectCliError::Serialize(format!("failed to open runs-ledger.db: {e}")))?;
    evaluate_project_readiness_with_ledger_and_pinned(
        &ledger,
        Some(&mirror_store),
        project,
        pinned_revs,
        pinned_configs,
    )
}

/// Inspect working-repo `.tsf.toml` readiness flags (`[[checks]]`, `[adversarial]`) from bare mirrors.
pub(crate) fn inspect_project_repo_readiness_flags(
    mirror_store: Option<&BareMirrorStore>,
    project: &ProjectEntry,
) -> Result<(bool, bool, bool), ProjectCliError> {
    inspect_project_repo_readiness_flags_with_pinned(
        mirror_store,
        project,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
}

/// Inspect working-repo `.tsf.toml` readiness flags at pinned commit SHAs (`pinned_revs`, keyed by
/// lowercased `owner/repo`) or pre-validated `pinned_configs`, defaulting to `"HEAD"` when not
/// explicitly pinned (P1 #4, P2 #3).
pub(crate) fn inspect_project_repo_readiness_flags_with_pinned(
    mirror_store: Option<&BareMirrorStore>,
    project: &ProjectEntry,
    pinned_revs: &BTreeMap<String, String>,
    pinned_configs: &BTreeMap<String, RepoConfig>,
) -> Result<(bool, bool, bool), ProjectCliError> {
    let working_repos: Vec<_> = project
        .repos
        .iter()
        .filter(|r| matches!(r.role, RepoRole::Primary | RepoRole::CompanionWorking))
        .collect();

    let mut has_non_empty_checks = !working_repos.is_empty();
    let mut adversarial_stage1_enabled = !working_repos.is_empty();
    let mut adversarial_stage2_enabled = !working_repos.is_empty();

    let apply_repo_cfg = |repo_cfg: &RepoConfig,
                          has_non_empty_checks: &mut bool,
                          adversarial_stage1_enabled: &mut bool,
                          adversarial_stage2_enabled: &mut bool| {
        *has_non_empty_checks &= !repo_cfg.checks.is_empty();
        let adv_s1 = repo_cfg.adversarial.as_ref().is_some_and(|a| a.enabled);
        let adv_s2 = repo_cfg.adversarial.as_ref().is_some_and(|a| {
            a.enabled
                && match project.autonomy_mode {
                    AutonomyMode::HumanMerge => a.probe == AdversarialProbeMode::Always,
                    AutonomyMode::AutonomousSquash => matches!(
                        a.probe,
                        AdversarialProbeMode::AutonomousOnly | AdversarialProbeMode::Always
                    ),
                }
        });
        *adversarial_stage1_enabled &= adv_s1;
        *adversarial_stage2_enabled &= adv_s2;
    };

    for repo in working_repos {
        let slug_key = repo.full_name().to_ascii_lowercase();
        if let Some(repo_cfg) = pinned_configs.get(&slug_key) {
            repo_cfg.validate_against_project(project).map_err(|err| {
                ProjectCliError::InvalidRepoConfig {
                    repo: repo.full_name(),
                    message: err.to_string(),
                }
            })?;
            apply_repo_cfg(
                repo_cfg,
                &mut has_non_empty_checks,
                &mut adversarial_stage1_enabled,
                &mut adversarial_stage2_enabled,
            );
            continue;
        }
        let Some(mirror_store) = mirror_store else {
            return Ok((false, false, false));
        };
        let rev = pinned_revs
            .get(&slug_key)
            .map(String::as_str)
            .unwrap_or("HEAD");
        match mirror_store.read_blob(&repo.owner, &repo.name, rev, ".tsf.toml") {
            Ok(Some(bytes)) => {
                let raw =
                    String::from_utf8(bytes).map_err(|err| ProjectCliError::InvalidRepoConfig {
                        repo: repo.full_name(),
                        message: format!(".tsf.toml is not valid UTF-8: {err}"),
                    })?;
                let repo_cfg = RepoConfig::from_toml_str(&raw).map_err(|err| {
                    ProjectCliError::InvalidRepoConfig {
                        repo: repo.full_name(),
                        message: err.to_string(),
                    }
                })?;
                repo_cfg.validate_against_project(project).map_err(|err| {
                    ProjectCliError::InvalidRepoConfig {
                        repo: repo.full_name(),
                        message: err.to_string(),
                    }
                })?;
                apply_repo_cfg(
                    &repo_cfg,
                    &mut has_non_empty_checks,
                    &mut adversarial_stage1_enabled,
                    &mut adversarial_stage2_enabled,
                );
            }
            Ok(None) | Err(_) => {
                has_non_empty_checks = false;
                adversarial_stage1_enabled = false;
                adversarial_stage2_enabled = false;
            }
        }
    }

    Ok((
        has_non_empty_checks,
        adversarial_stage1_enabled,
        adversarial_stage2_enabled,
    ))
}

/// Evaluate Rung 1–3 SQL readiness using an already-open [`RunsLedger`] and optional [`BareMirrorStore`].
pub fn evaluate_project_readiness_with_ledger(
    ledger: &RunsLedger,
    mirror_store: Option<&BareMirrorStore>,
    project: &ProjectEntry,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    evaluate_project_readiness_with_ledger_and_pinned(
        ledger,
        mirror_store,
        project,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
}

fn evaluate_project_readiness_with_ledger_and_pinned(
    ledger: &RunsLedger,
    mirror_store: Option<&BareMirrorStore>,
    project: &ProjectEntry,
    pinned_revs: &BTreeMap<String, String>,
    pinned_configs: &BTreeMap<String, RepoConfig>,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    let (has_non_empty_checks, adversarial_stage1_enabled, adversarial_stage2_enabled) =
        inspect_project_repo_readiness_flags_with_pinned(
            mirror_store,
            project,
            pinned_revs,
            pinned_configs,
        )?;
    evaluate_project_readiness_with_flags(
        ledger,
        &project.project_id,
        has_non_empty_checks,
        adversarial_stage1_enabled,
        adversarial_stage2_enabled,
    )
}

/// Evaluate Rung 1–3 SQL readiness using pre-inspected `.tsf.toml` flags so callers need not hold
/// the `RunsLedger` lock across bare-mirror `git` reads.
pub(crate) fn evaluate_project_readiness_with_flags(
    ledger: &RunsLedger,
    project_id: &str,
    has_non_empty_checks: bool,
    adversarial_stage1_enabled: bool,
    adversarial_stage2_enabled: bool,
) -> Result<ProjectReadinessReport, ProjectCliError> {
    let metrics = ledger
        .query_project_readiness_metrics(
            project_id,
            has_non_empty_checks,
            adversarial_stage1_enabled,
            adversarial_stage2_enabled,
        )
        .map_err(|e| {
            ProjectCliError::Serialize(format!("failed to query project readiness metrics: {e}"))
        })?;

    Ok(evaluate_project_readiness(&metrics))
}

/// Execute `tsf ctl project readiness <project> [--json]`.
pub fn run_ctl_project_readiness(
    state_dir: &Path,
    args: ProjectReadinessArgs,
) -> Result<(), ProjectCliError> {
    let report = evaluate_enrolled_project_readiness(state_dir, &args.project_id)?;
    if args.json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        print_project_readiness_report(&report);
    }
    Ok(())
}

fn print_project_readiness_report(report: &ProjectReadinessReport) {
    println!(
        "Project '{}' readiness (max_eligible_rung = Rung {}):",
        report.project_id, report.max_eligible_rung
    );
    print_rung_verdict(&report.rung1);
    print_rung_verdict(&report.rung2);
    print_rung_verdict(&report.rung3);
}

fn print_rung_verdict(verdict: &RungReadinessVerdict) {
    let badge = if verdict.passed { "PASS" } else { "FAIL" };
    println!("\n  [{badge}] {}", verdict.title);
    for c in &verdict.criteria {
        let mark = if c.passed { "ok" } else { "NO" };
        println!(
            "    [{mark}] {:<34} observed={} (required: {})",
            c.name, c.observed, c.required
        );
    }
}
