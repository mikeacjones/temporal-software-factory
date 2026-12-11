//! `tsf ctl project readiness <project> [--json]` SQL graduation gate (`#50` AC 1, Spec §3.4).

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
    ProjectReadinessReport, RungReadinessVerdict, evaluate_project_readiness,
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
    let ledger = RunsLedger::open(state_dir.join("runs-ledger.db"))
        .map_err(|e| ProjectCliError::Serialize(format!("failed to open runs-ledger.db: {e}")))?;
    evaluate_project_readiness_with_ledger(&ledger, Some(&mirror_store), project)
}

/// Inspect working-repo `.tsf.toml` readiness flags (`[[checks]]`, `[adversarial]`) from bare mirrors.
pub(crate) fn inspect_project_repo_readiness_flags(
    mirror_store: Option<&BareMirrorStore>,
    project: &ProjectEntry,
) -> Result<(bool, bool, bool), ProjectCliError> {
    let working_repos: Vec<_> = project
        .repos
        .iter()
        .filter(|r| matches!(r.role, RepoRole::Primary | RepoRole::CompanionWorking))
        .collect();

    let mut has_non_empty_checks = !working_repos.is_empty();
    let mut adversarial_stage1_enabled = !working_repos.is_empty();
    let mut adversarial_stage2_enabled = !working_repos.is_empty();

    let Some(mirror_store) = mirror_store else {
        return Ok((false, false, false));
    };

    for repo in working_repos {
        match mirror_store.read_blob(&repo.owner, &repo.name, "HEAD", ".tsf.toml") {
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
                has_non_empty_checks &= !repo_cfg.checks.is_empty();
                let adv_s1 = repo_cfg.adversarial.as_ref().is_some_and(|a| a.enabled);
                let adv_s2 = repo_cfg.adversarial.as_ref().is_some_and(|a| {
                    a.enabled
                        && match project.autonomy_mode {
                            AutonomyMode::HumanMerge => a.probe == AdversarialProbeMode::Always,
                            AutonomyMode::AutonomousSquash => matches!(
                                a.probe,
                                AdversarialProbeMode::AutonomousOnly
                                    | AdversarialProbeMode::Always
                            ),
                        }
                });
                adversarial_stage1_enabled &= adv_s1;
                adversarial_stage2_enabled &= adv_s2;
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
    let (has_non_empty_checks, adversarial_stage1_enabled, adversarial_stage2_enabled) =
        inspect_project_repo_readiness_flags(mirror_store, project)?;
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
