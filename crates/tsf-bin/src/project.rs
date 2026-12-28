//! `tsf ctl project {new,onboard,list,pause,resume,publish-public}` implementation
//! (Spec §1.4, §2.1 #5, §2.1 #12, §3.1, ADR-0004, ADR-0011, `#45`).

use std::collections::BTreeMap;
use std::fs;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, Subcommand};
use serde::Serialize;
use temporalio_client::WorkflowStartOptions;
use thiserror::Error;
use tsf_adapters::gh_operator::{GhCliOperatorClient, GhOperatorError};
use tsf_adapters::gh_rulesets::{
    GhCliRulesetClient, GhRulesetsError, ReconcileRepoProtectionsRequest, RepoProtectionReport,
};
use tsf_adapters::git_mirror::{
    BareMirrorStore, GitAuth, GitMirrorError, MirrorSyncRequest, read_blob_from_git_dir,
    resolve_remote_default_head,
};
use tsf_adapters::github::{GitHubAppClient, TokenScope};
use tsf_adapters::github_git_host::GitHubGitHost;
use tsf_adapters::github_inception::{
    ProjectsRegistryReadError, RegistryFlockGuard, read_projects_registry_raw_and_revision,
    write_projects_toml_unlocked,
};
use tsf_adapters::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use tsf_adapters::host_checks::HostConfigFlockGuard;
use tsf_adapters::keychain::{FactoryKeychain, KeychainError, default_state_dir};
use tsf_adapters::time::{current_unix_ms, current_unix_secs};
use tsf_policy::config::{
    AutonomyMode, ConfigError, HostConfig, ProjectEntry, ProjectRepoEntry, ProjectUpsertOutcome,
    ProjectsConfig, PublicSanitizationConfig, RepoConfig, RepoRole, RunnerPool,
    ScheduledTicketPolicy,
};
use tsf_policy::identity::{GitHostId, RepositoryRef, WorkItemIdentity};
use tsf_policy::public_release::{SemverReleaseTag, workitem_release_workflow_id};
use tsf_policy::trigger::CheckoutTarget;
use tsf_policy::webhook::RoutedWebhookDetail;
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::scheduled::{
    ScheduledPostMergeBaseCheckInput, ScheduledTaskKind, ScheduledTriggerInput,
    ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput};
use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use crate::temporal::connect_temporal_client;

pub use crate::project_autonomy::{
    ProjectSetAutonomyArgs, SetProjectAutonomyOptions, SetProjectAutonomyReport,
    run_ctl_project_set_autonomy, set_project_autonomy, set_project_autonomy_with_options,
};
pub use crate::project_new::{NewProjectReport, ProjectNewArgs, run_project_new_with_io};
pub use crate::project_readiness::{
    ProjectReadinessArgs, evaluate_enrolled_project_readiness, run_ctl_project_readiness,
};

#[derive(Debug, Error)]
pub enum ProjectCliError {
    #[error("{0}")]
    Config(#[from] ConfigError),

    #[error("keychain/state-dir error: {0}")]
    StateDir(#[from] KeychainError),

    #[error("mirror sync error for '{repo}': {source}")]
    Mirror {
        repo: String,
        #[source]
        source: GitMirrorError,
    },

    #[error(
        "working repository '{repo}' is missing required '.tsf.toml' v1 at default branch HEAD"
    )]
    MissingRepoConfig { repo: String },

    #[error("working repository '{repo}' has invalid '.tsf.toml' v1: {message}")]
    InvalidRepoConfig { repo: String, message: String },

    #[error("GitHub protection reconciliation failed for '{repo}': {source}")]
    GitHubProtections {
        repo: String,
        #[source]
        source: GhRulesetsError,
    },

    #[error("invalid --repo-url override '{0}': expected '<owner>/<repo>=<url>'")]
    InvalidRepoUrlOverride(String),

    #[error("failed to serialize TOML/JSON: {0}")]
    Serialize(String),

    #[error("Temporal error: {0}")]
    Temporal(String),

    #[error("greenfield project inception failed: {0}")]
    Inception(String),

    #[error(
        "refusing to graduate project '{project_id}' to `autonomous_squash` — Rung 3 SQL readiness failed: {failed_criteria}"
    )]
    AutonomyGraduationRefused {
        project_id: String,
        failed_criteria: String,
    },

    #[error(
        "refusing to graduate project '{project_id}' to `autonomous_squash` — native protection floor failed for '{repo}': {reasons}"
    )]
    ProtectionFloorFailed {
        project_id: String,
        repo: String,
        reasons: String,
    },

    #[error(
        "concurrent edit conflict on projects.toml: expected revision '{expected}', found '{actual}'; re-run after reviewing the concurrent change"
    )]
    RegistryConflict { expected: String, actual: String },

    #[error(
        "remote default branch HEAD for '{repo}' changed during onboarding: validated '{expected}', live HEAD is now '{actual}'; re-run onboarding against the updated commit"
    )]
    RemoteHeadChanged {
        repo: String,
        expected: String,
        actual: String,
    },

    #[error(
        "bare mirror for enrolled repository '{repo}' points to mismatched remote '{remote_url}'; refusing to validate or graduate against a different repository"
    )]
    MirrorRemoteIdentityMismatch { repo: String, remote_url: String },

    #[error(
        "{cause}; WARNING: GitHub protection rollback/verification to restore prior autonomy mode failed: {rollback_errors}"
    )]
    AutonomyRollbackFailed {
        #[source]
        cause: Box<ProjectCliError>,
        rollback_errors: String,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Args)]
pub struct ProjectArgs {
    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: ProjectCommands,
}

#[derive(Debug, Subcommand)]
pub enum ProjectCommands {
    /// Bootstrap a zero-repository greenfield Project in two stages (`workitem/inception/<ulid>`:
    /// 3 live-collision-checked slug proposals -> operator choice / `--yes` -> `ProvisionRepository`).
    New(Box<ProjectNewArgs>),

    /// Onboard a 1..N repository Project (validate `.tsf.toml` v1, warm bare + submodule mirrors,
    /// reconcile immutable GitHub Rulesets & Releases, and register in `projects.toml`).
    Onboard(Box<ProjectOnboardArgs>),

    /// List enrolled Projects from `projects.toml`.
    List(ProjectListArgs),

    /// Pause an enrolled Project (`enabled = false` in `projects.toml`).
    Pause(ProjectToggleArgs),

    /// Resume a paused Project (`enabled = true` in `projects.toml`).
    Resume(ProjectToggleArgs),

    /// Evaluate Rung 1, Rung 2, and Rung 3 SQL graduation criteria from `runs-ledger.db` + `.tsf.toml` (`#50`).
    Readiness(ProjectReadinessArgs),

    /// Graduate an enrolled Project to `autonomous_squash` (enforcing Rung-3 SQL readiness and
    /// reconciling `tsf-default-branch` to `0` required human approvals) or demote to `human_merge` (`#52`).
    SetAutonomy(ProjectSetAutonomyArgs),

    /// Trigger the two-step zero-bot `Public Release` pipeline (`workitem/<owner>/<primary>/release/<vX.Y.Z>`)
    /// for an enrolled paired `primary` ↔ `public_release` Project (`#45`).
    PublishPublic(ProjectPublishPublicArgs),

    /// Dispatch a fresh same-SHA `BaseBranch` `tsf/check` verification run on the Project's
    /// default branch `HEAD` with a unique rerun Temporal workflow ID (Round 9 P1-3).
    RecheckBase(ProjectRecheckBaseArgs),
}

#[derive(Debug, Args)]
pub struct ProjectRecheckBaseArgs {
    /// Logical Project ID in `projects.toml`.
    pub project_id: String,

    /// Optional explicit 40-hex commit SHA (verified to equal live default-branch HEAD).
    #[arg(long)]
    pub sha: Option<String>,

    /// Optional branch override (defaults to live repository `default_branch`).
    #[arg(long)]
    pub branch: Option<String>,

    /// Override `gh` CLI executable path (defaults to `/opt/homebrew/bin/gh` or `gh`).
    #[arg(long)]
    pub gh_bin: Option<PathBuf>,

    /// Temporal gRPC address override.
    #[arg(long)]
    pub address: Option<String>,

    /// Temporal namespace override.
    #[arg(long)]
    pub namespace: Option<String>,

    /// Temporal CLI profile name (default: `default`).
    #[arg(long, default_value = "default")]
    pub profile: String,

    /// Emit structured JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecheckBaseReport {
    pub project_id: String,
    pub repo: String,
    pub branch: String,
    pub head_sha: String,
    pub workflow_id: String,
}

#[derive(Debug, Args)]
pub struct ProjectOnboardArgs {
    /// Logical Project ID (defaults to the primary repository name when omitted).
    #[arg(long)]
    pub project_id: Option<String>,

    /// Primary working repository (`<owner>/<repo>`).
    #[arg(long)]
    pub primary: String,

    /// Optional companion working repository (`<owner>/<repo>`, repeatable).
    #[arg(long = "companion")]
    pub companions: Vec<String>,

    /// Optional passive public release repository (`<owner>/<repo>`).
    #[arg(long)]
    pub public_release: Option<String>,

    /// Whitelisted archive paths for `public_release` sanitization (repeatable; required with `--public-release`).
    #[arg(long = "include-path")]
    pub include_paths: Vec<String>,

    /// Public-owned paths preserved across releases (repeatable).
    #[arg(long = "public-owned-path")]
    pub public_owned_paths: Vec<String>,

    /// Forbidden leak-scan regex/literal patterns (repeatable; required with `--public-release`).
    #[arg(long = "forbidden-pattern")]
    pub forbidden_patterns: Vec<String>,

    /// GitHub Pages URLs verified HTTP 200 after public release merge (repeatable).
    #[arg(long = "public-pages-url")]
    pub public_pages_urls: Vec<String>,

    /// Route public release repo issues into private `tsf:intake` tickets.
    #[arg(long)]
    pub ingest_public_issues: bool,

    /// Maximum Run timeout ceiling in minutes (`1..=40`, default `35`).
    #[arg(long, default_value_t = 35)]
    pub max_timeout_minutes: u32,

    /// Maximum concurrent active Work items for this Project (default `2`).
    #[arg(long, default_value_t = 2)]
    pub max_concurrent_workitems: u32,

    /// Maximum scheduled Runs per day once schedules are enabled (default `4`).
    #[arg(long, default_value_t = 4)]
    pub max_scheduled_runs_per_day: u32,

    /// Enroll the Project initially paused (`enabled = false`).
    #[arg(long)]
    pub paused: bool,

    /// Preview planned mirror, `.tsf.toml`, Ruleset, and `projects.toml` actions without mutating anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Override `gh` CLI executable path (defaults to `/opt/homebrew/bin/gh` or `gh`).
    #[arg(long)]
    pub gh_bin: Option<PathBuf>,

    /// Override git clone/fetch URL for a specific repo (`<owner>/<repo>=<url>`, repeatable).
    #[arg(long = "repo-url")]
    pub repo_urls: Vec<String>,

    /// Emit structured JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProjectListArgs {
    /// Emit structured JSON instead of human-readable table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProjectToggleArgs {
    /// Enrolled Project ID to pause or resume.
    pub project_id: String,

    /// Emit structured JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ProjectPublishPublicArgs {
    /// Enrolled Project ID in `projects.toml` with a paired `public_release` repository.
    pub project_id: String,

    /// Optional positional SemVer release tag (`vMAJOR.MINOR.PATCH`, e.g. `v1.2.0`).
    pub tag_pos: Option<String>,

    /// SemVer release tag (`vMAJOR.MINOR.PATCH`, e.g. `--tag v1.2.0`).
    #[arg(long = "tag")]
    pub tag_flag: Option<String>,

    /// Temporal envconfig profile name (default: `factory`).
    #[arg(long, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides `--profile`).
    #[arg(long)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Emit structured JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct PublishPublicReport {
    pub project_id: String,
    pub primary_repo: String,
    pub public_release_repo: String,
    pub tag: String,
    pub workflow_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoMirrorReport {
    pub mirror_path: PathBuf,
    pub action: String,
    pub applied: bool,
    pub head_sha: Option<String>,
    pub submodules_synced: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoConfigCheckReport {
    pub status: String,
    pub runner_pool: Option<String>,
    pub checks_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OnboardedRepoReport {
    pub repo: String,
    pub role: RepoRole,
    pub remote_url: String,
    pub mirror: RepoMirrorReport,
    pub repo_config: RepoConfigCheckReport,
    pub protections: RepoProtectionReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct OnboardProjectReport {
    pub project_id: String,
    pub dry_run: bool,
    pub enabled: bool,
    pub autonomy_mode: AutonomyMode,
    pub registry_path: PathBuf,
    pub registry_action: String,
    pub registry_applied: bool,
    pub repos: Vec<OnboardedRepoReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToggleProjectReport {
    pub project_id: String,
    pub enabled: bool,
    pub previously_enabled: bool,
    pub registry_path: PathBuf,
}

/// Dispatch `tsf ctl project {new,onboard,list,pause,resume}`.
pub async fn run_ctl_project(args: ProjectArgs) -> Result<(), ProjectCliError> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };

    match args.command {
        ProjectCommands::New(new_args) => crate::project_new::execute_project_new(*new_args).await,
        ProjectCommands::Onboard(onboard_args) => {
            let emit_json = onboard_args.json;
            let report = onboard_project(&state_dir, *onboard_args)?;
            if emit_json {
                let rendered = serde_json::to_string_pretty(&report)
                    .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
                println!("{rendered}");
            } else {
                print_onboard_report(&report);
            }
            Ok(())
        }
        ProjectCommands::List(list_args) => {
            let cfg = load_projects_config_or_empty(&state_dir)?;
            if list_args.json {
                let rendered = serde_json::to_string_pretty(&cfg.projects)
                    .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
                println!("{rendered}");
            } else if cfg.projects.is_empty() {
                println!("no projects enrolled");
            } else {
                println!(
                    "{:<24}  {:<8}  {:<18}  REPOS",
                    "PROJECT_ID", "ENABLED", "AUTONOMY"
                );
                for project in &cfg.projects {
                    let repos: Vec<String> = project
                        .repos
                        .iter()
                        .map(|r| format!("{} ({})", r.full_name(), format_role(r.role)))
                        .collect();
                    let autonomy = match project.autonomy_mode {
                        AutonomyMode::HumanMerge => "human_merge",
                        AutonomyMode::AutonomousSquash => "autonomous_squash",
                    };
                    println!(
                        "{:<24}  {:<8}  {:<18}  {}",
                        project.project_id,
                        project.enabled,
                        autonomy,
                        repos.join(", ")
                    );
                }
            }
            Ok(())
        }
        ProjectCommands::Pause(toggle_args) => {
            let report = toggle_project(&state_dir, &toggle_args.project_id, false)?;
            let sync = sync_project_pause_with_live_temporal(&state_dir, &toggle_args.project_id, false).await;
            emit_toggle_report_with_sync(&report, sync.as_ref(), toggle_args.json)
        }
        ProjectCommands::Resume(toggle_args) => {
            let report = toggle_project(&state_dir, &toggle_args.project_id, true)?;
            let sync = sync_project_pause_with_live_temporal(&state_dir, &toggle_args.project_id, true).await;
            emit_toggle_report_with_sync(&report, sync.as_ref(), toggle_args.json)
        }
        ProjectCommands::Readiness(readiness_args) => {
            run_ctl_project_readiness(&state_dir, readiness_args)
        }
        ProjectCommands::SetAutonomy(autonomy_args) => {
            run_ctl_project_set_autonomy(&state_dir, autonomy_args)
        }
        ProjectCommands::PublishPublic(pub_args) => {
            let emit_json = pub_args.json;
            let report = publish_public_project(&state_dir, pub_args).await?;
            if emit_json {
                let rendered = serde_json::to_string_pretty(&report)
                    .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
                println!("{rendered}");
            } else {
                println!(
                    "dispatched public release '{}' for project '{}' ({} -> {}): {}",
                    report.tag,
                    report.project_id,
                    report.primary_repo,
                    report.public_release_repo,
                    report.workflow_id
                );
            }
            Ok(())
        }
        ProjectCommands::RecheckBase(recheck_args) => {
            let emit_json = recheck_args.json;
            let report = recheck_base_project(&state_dir, recheck_args).await?;
            if emit_json {
                let rendered = serde_json::to_string_pretty(&report)
                    .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
                println!("{rendered}");
            } else {
                println!(
                    "dispatched base-branch tsf/check recheck for project '{}' ({} @ {} {}): {}",
                    report.project_id,
                    report.repo,
                    report.branch,
                    &report.head_sha[..report.head_sha.len().min(12)],
                    report.workflow_id
                );
            }
            Ok(())
        }
    }
}

/// Validated project & primary repo metadata for `tsf ctl project recheck-base`.
#[derive(Debug, Clone)]
pub struct ValidatedRecheckBaseProject {
    pub project: ProjectEntry,
    pub primary: ProjectRepoEntry,
    pub owner: String,
    pub repo: String,
}

/// Validate `host.toml` + `projects.toml` before dispatching a same-SHA base-branch recheck
/// (Round 9 P1-3 + Round 10 P1-3): fails closed unless project exists, `enabled == true`,
/// `ci.publish_base_checks == true`, primary repo resolves canonical `(owner, repo)` via
/// `effective_owner_and_name()`, and host is bound to standard `github.com`.
pub fn validate_recheck_base_project(
    state_dir: &Path,
    project_id: &str,
) -> Result<ValidatedRecheckBaseProject, ProjectCliError> {
    let trimmed_pid = project_id.trim();
    if trimmed_pid.is_empty() {
        return Err(ConfigError::Validation("project_id must not be empty".into()).into());
    }
    let _host_lock = HostConfigFlockGuard::acquire(state_dir)
        .map_err(|e| ConfigError::Validation(format!("failed acquiring host.toml lock: {e}")))?;
    let host_toml_path = state_dir.join("host.toml");
    let host_raw = fs::read_to_string(&host_toml_path).map_err(|e| {
        ConfigError::Validation(format!("failed reading {}: {e}", host_toml_path.display()))
    })?;
    let host_cfg = HostConfig::from_toml_str(&host_raw)?;

    let _reg_lock = RegistryFlockGuard::acquire(state_dir)
        .map_err(|e| ConfigError::Validation(format!("failed acquiring projects.toml lock: {e}")))?;
    let projects_path = state_dir.join("projects.toml");
    let projects_raw = fs::read_to_string(&projects_path).map_err(|e| {
        ConfigError::Validation(format!("failed reading {}: {e}", projects_path.display()))
    })?;
    let projects_cfg = ProjectsConfig::from_toml_str(&projects_raw)?;
    let project = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == trimmed_pid)
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{trimmed_pid}' not found in {}",
                projects_path.display()
            ))
        })?
        .clone();
    tsf_adapters::onboarding_receipt::validate_project_repos_github_com_configured(
        &project,
        Some(&host_cfg),
    )
    .map_err(ConfigError::Validation)?;
    if !project.enabled {
        return Err(ConfigError::Validation(format!(
            "project '{}' is disabled/paused; re-enable it before running recheck-base",
            project.project_id
        ))
        .into());
    }
    if !project.ci.publish_base_checks {
        return Err(ConfigError::Validation(format!(
            "project '{}' has [projects.ci].publish_base_checks = false; enable base-branch checks first",
            project.project_id
        ))
        .into());
    }
    let primary = project
        .primary_repo()
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{}' has no primary repository configured",
                project.project_id
            ))
        })?
        .clone();
    if primary.effective_git_host_id() != GitHostId::github() {
        return Err(ConfigError::Validation(format!(
            "project '{}' primary repository '{}' is not bound to github.com",
            project.project_id,
            primary.full_name()
        ))
        .into());
    }
    let (owner, repo) = primary
        .effective_owner_and_name()
        .map(|(o, r)| (o.to_string(), r.to_string()))
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{}' primary repository '{}' could not resolve canonical owner/name",
                project.project_id,
                primary.full_name()
            ))
        })?;
    Ok(ValidatedRecheckBaseProject {
        project,
        primary,
        owner,
        repo,
    })
}

/// Format a unique Temporal workflow ID for a same-SHA base-branch `tsf/check` recheck so
/// Temporal never rejects an operator rerun with `WorkflowExecutionAlreadyStarted` (Round 9 P1-3).
pub fn format_recheck_base_workflow_id(
    project_id: &str,
    git_host: &str,
    owner: &str,
    repo: &str,
    head_sha: &str,
    rerun_token: &str,
) -> String {
    let short_sha = &head_sha[..head_sha.len().min(12)];
    let clean_token: String = rerun_token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(36)
        .collect();
    let token = if clean_token.is_empty() {
        "rerun".to_string()
    } else {
        clean_token
    };
    format!(
        "sched/{project_id}/post-merge-base-check-{git_host}/{}/{}/{short_sha}/recheck-{token}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase(),
    )
}

fn query_live_github_default_branch_and_head(
    owner: &str,
    repo: &str,
    branch_assertion: Option<&str>,
    gh_bin: Option<&Path>,
) -> Result<(String, String), ProjectCliError> {
    let gh = gh_bin.map(PathBuf::from).unwrap_or_else(|| {
        let homebrew = Path::new("/opt/homebrew/bin/gh");
        if homebrew.is_file() {
            homebrew.to_path_buf()
        } else {
            PathBuf::from("gh")
        }
    });
    // Round 10 P1-2: ALWAYS fetch the repository's authoritative live default branch from
    // github.com; treat `--branch` strictly as an assertion against it so a feature branch
    // can NEVER receive a `BaseBranch` verdict!
    let out = std::process::Command::new(&gh)
        .env("GH_HOST", "github.com")
        .args([
            "api",
            "--hostname",
            "github.com",
            &format!("repos/{owner}/{repo}"),
            "--jq",
            ".default_branch",
        ])
        .output()?;
    if !out.status.success() {
        return Err(ConfigError::Validation(format!(
            "gh api repos/{owner}/{repo} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
        .into());
    }
    let default_branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if default_branch.is_empty() {
        return Err(ConfigError::Validation(format!(
            "empty default_branch returned for '{owner}/{repo}'"
        ))
        .into());
    }
    if let Some(expected_branch) = branch_assertion.map(str::trim).filter(|s| !s.is_empty())
        && expected_branch != default_branch
    {
        return Err(ConfigError::Validation(format!(
            "--branch '{expected_branch}' does not match authoritative default_branch '{default_branch}' for '{owner}/{repo}'; refusing to run BaseBranch check on a non-default branch"
        ))
        .into());
    }
    let head_out = std::process::Command::new(&gh)
        .env("GH_HOST", "github.com")
        .args([
            "api",
            "--hostname",
            "github.com",
            &format!("repos/{owner}/{repo}/git/ref/heads/{default_branch}"),
            "--jq",
            ".object.sha",
        ])
        .output()?;
    if !head_out.status.success() {
        return Err(ConfigError::Validation(format!(
            "gh api repos/{owner}/{repo}/git/ref/heads/{default_branch} failed: {}",
            String::from_utf8_lossy(&head_out.stderr).trim()
        ))
        .into());
    }
    let head_sha = String::from_utf8_lossy(&head_out.stdout)
        .trim()
        .to_ascii_lowercase();
    if head_sha.len() != 40 || !head_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConfigError::Validation(format!(
            "unexpected non-40-hex HEAD SHA '{head_sha}' for '{owner}/{repo}@{default_branch}'"
        ))
        .into());
    }
    Ok((default_branch, head_sha))
}

/// Execute `tsf ctl project recheck-base <PROJECT_ID>` (Round 9 P1-3 + Round 10 P1-2/P1-3):
/// validates the enrolled project, resolves canonical `(owner, repo)` via
/// `effective_owner_and_name()`, queries live `github.com` authoritative default-branch `HEAD`,
/// and starts a fresh `ScheduledTriggerWorkflow` (`PostMergeBaseCheck`) with a unique rerun
/// workflow ID so a fresh `BaseBranch` `tsf/check` Brake publication is recorded on that `HEAD`.
pub async fn recheck_base_project(
    state_dir: &Path,
    args: ProjectRecheckBaseArgs,
) -> Result<RecheckBaseReport, ProjectCliError> {
    let validated = validate_recheck_base_project(state_dir, &args.project_id)?;
    let owner = validated.owner.clone();
    let repo = validated.repo.clone();
    let branch_assertion = args.branch.clone();
    let gh_bin = args.gh_bin.clone();

    let (branch, live_head_sha) = tokio::task::spawn_blocking(move || {
        query_live_github_default_branch_and_head(
            &owner,
            &repo,
            branch_assertion.as_deref(),
            gh_bin.as_deref(),
        )
    })
    .await
    .map_err(|e| ProjectCliError::Temporal(format!("github head lookup task failed: {e}")))??;

    if let Some(ref requested_sha) = args.sha {
        let req_norm = requested_sha.trim().to_ascii_lowercase();
        if req_norm != live_head_sha {
            return Err(ConfigError::Validation(format!(
                "requested --sha '{req_norm}' does not match live '{}/{}@{branch}' HEAD '{live_head_sha}'",
                validated.owner, validated.repo
            ))
            .into());
        }
    }

    let rerun_token = format!("{}-{}", current_unix_ms(), std::process::id());
    let workflow_id = format_recheck_base_workflow_id(
        &validated.project.project_id,
        "github",
        &validated.owner,
        &validated.repo,
        &live_head_sha,
        &rerun_token,
    );
    let short_sha = &live_head_sha[..live_head_sha.len().min(12)];
    let input = ScheduledTriggerInput {
        schedule_name: format!("recheck-base-{short_sha}-{rerun_token}"),
        project_id: validated.project.project_id.clone(),
        task_kind: ScheduledTaskKind::PostMergeBaseCheck(ScheduledPostMergeBaseCheckInput {
            owner: validated.owner.clone(),
            repo: validated.repo.clone(),
            git_host: Some("github".to_string()),
            base_sha: live_head_sha.clone(),
            pool: RunnerPool::LinuxStandard,
            autonomy_mode: validated.project.autonomy_mode,
            publish_base_checks: Some(true),
        }),
        timing: WorkflowTimingConfig::default(),
    };

    let client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await
    .map_err(|e| ProjectCliError::Temporal(e.to_string()))?;

    client
        .start_workflow(
            ScheduledTriggerWorkflow::run,
            input,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &workflow_id).build(),
        )
        .await
        .map_err(|e| ProjectCliError::Temporal(e.to_string()))?;

    Ok(RecheckBaseReport {
        project_id: validated.project.project_id,
        repo: validated.primary.full_name(),
        branch,
        head_sha: live_head_sha,
        workflow_id,
    })
}

/// Validate enrolled paired `primary` ↔ `public_release` configuration + SemVer `<vX.Y.Z>` tag and
/// dispatch `workitem/<owner>/<primary>/release/<vX.Y.Z>` on `ORCHESTRATOR_TASK_QUEUE` (`#45` AC 5).
pub async fn publish_public_project(
    state_dir: &Path,
    args: ProjectPublishPublicArgs,
) -> Result<PublishPublicReport, ProjectCliError> {
    let raw_tag = match (&args.tag_pos, &args.tag_flag) {
        (Some(pos), Some(flag)) if pos != flag => {
            return Err(ConfigError::Validation(format!(
                "conflicting SemVer release tags: positional '{pos}' != --tag '{flag}'"
            ))
            .into());
        }
        (Some(pos), _) => pos.trim().to_string(),
        (None, Some(flag)) => flag.trim().to_string(),
        (None, None) => {
            return Err(ConfigError::Validation(
                "missing SemVer release tag: provide `<vMAJOR.MINOR.PATCH>` or `--tag <vMAJOR.MINOR.PATCH>`".into(),
            )
            .into());
        }
    };

    let _ = validate_publish_public_inputs(state_dir, &args.project_id, &raw_tag)?;

    let client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await
    .map_err(|e| ProjectCliError::Temporal(e.to_string()))?;

    dispatch_publish_public_with_client(&client, state_dir, &args.project_id, &raw_tag).await
}

struct ValidatedPublishPublic {
    semver: SemverReleaseTag,
    project: ProjectEntry,
    primary: ProjectRepoEntry,
    public_release: ProjectRepoEntry,
}

fn validate_publish_public_inputs(
    state_dir: &Path,
    project_id: &str,
    raw_tag: &str,
) -> Result<ValidatedPublishPublic, ProjectCliError> {
    let trimmed_tag = raw_tag.trim();
    let semver = SemverReleaseTag::parse(trimmed_tag).ok_or_else(|| {
        ConfigError::Validation(format!(
            "invalid SemVer release tag '{trimmed_tag}': expected strict `vMAJOR.MINOR.PATCH` (e.g. `v1.2.0`)"
        ))
    })?;

    let cfg = load_projects_config_or_empty(state_dir)?;
    let project = cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{project_id}' is not enrolled in projects.toml"
            ))
        })?
        .clone();

    if !project.enabled {
        return Err(ConfigError::Validation(format!(
            "project '{}' is paused (`enabled = false`); resume it before publishing a public release",
            project.project_id
        ))
        .into());
    }

    let primary = project
        .primary_repo()
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{}' has no primary repository configured",
                project.project_id
            ))
        })?
        .clone();
    let public_release = project
        .public_release_repo()
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "project '{}' has no `public_release` repository configured in projects.toml",
                project.project_id
            ))
        })?
        .clone();
    if project.public_sanitization.is_none() {
        return Err(ConfigError::Validation(format!(
            "project '{}' is missing `[projects.public_sanitization]` configuration",
            project.project_id
        ))
        .into());
    }

    Ok(ValidatedPublishPublic {
        semver,
        project,
        primary,
        public_release,
    })
}

/// Validate enrolled paired `primary` ↔ `public_release` configuration + SemVer `<vX.Y.Z>` tag and
/// dispatch `workitem/<owner>/<primary>/release/<vX.Y.Z>` using an existing connected Temporal client.
pub async fn dispatch_publish_public_with_client(
    client: &temporalio_client::Client,
    state_dir: &Path,
    project_id: &str,
    raw_tag: &str,
) -> Result<PublishPublicReport, ProjectCliError> {
    let ValidatedPublishPublic {
        semver,
        project,
        primary,
        public_release,
    } = validate_publish_public_inputs(state_dir, project_id, raw_tag)?;

    let workflow_id = workitem_release_workflow_id(&primary.owner, &primary.name, &semver);
    let payload_summary = serde_json::to_string(&RoutedWebhookDetail::PublicReleaseTag {
        tag: semver.tag().to_string(),
        target_sha: None,
    })
    .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;

    let wf_input = WorkItemWorkflowInput {
        workitem_id: workflow_id.clone(),
        project_id: project.project_id.clone(),
        owner: primary.owner.clone(),
        repo: primary.name.clone(),
        kind: WorkItemKind::PublicRelease,
        timing: WorkflowTimingConfig::default(),
        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.to_string()),
        enable_check_execution: true,
        enable_implement_execution: true,
        enable_rework_execution: true,
        autonomy_mode: project.autonomy_mode,
        default_pool: RunnerPool::LinuxStandard,
        max_project_workitems: project.max_concurrent_workitems.max(1),
        operator_login: DEFAULT_OPERATOR_LOGIN.to_string(),
        base_branch: "main".to_string(),
        branch_prefix: String::new(),
        continue_as_new_event_threshold: None,
        carried_state: None,
        inception: None,
        enable_explore_execution: false,
        explore_auto_ready: project.explore_auto_ready,
    };

    let signal = WorkItemSignal {
        delivery_id: format!("cli-publish-public-{}-{}", project.project_id, semver.tag()),
        event_type: "cli.publish_public".to_string(),
        action: Some("trigger".to_string()),
        payload_summary,
        source_owner: Some(primary.owner.clone()),
        source_repo: Some(primary.name.clone()),
        received_at_ms: Some(current_unix_ms()),
        ..WorkItemSignal::default()
    };

    client
        .signal_with_start_workflow(
            WorkItemWorkflow::run,
            wf_input,
            WorkItemWorkflow::on_trigger,
            signal,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, workflow_id.clone()).build(),
        )
        .await
        .map_err(|e| ProjectCliError::Temporal(e.to_string()))?;

    Ok(PublishPublicReport {
        project_id: project.project_id.clone(),
        primary_repo: primary.full_name(),
        public_release_repo: public_release.full_name(),
        tag: semver.tag().to_string(),
        workflow_id,
    })
}

/// Execute `tsf ctl project onboard` (live or `--dry-run`) against `state_dir`.
pub fn onboard_project(
    state_dir: &Path,
    args: ProjectOnboardArgs,
) -> Result<OnboardProjectReport, ProjectCliError> {
    let url_overrides = parse_repo_url_overrides(&args.repo_urls)?;

    let primary_repo = ProjectRepoEntry::parse_slug(&args.primary, RepoRole::Primary)?;
    let project_id = args
        .project_id
        .clone()
        .unwrap_or_else(|| primary_repo.name.clone());

    let mut repos = vec![primary_repo];
    for comp in &args.companions {
        repos.push(ProjectRepoEntry::parse_slug(
            comp,
            RepoRole::CompanionWorking,
        )?);
    }
    let has_public_release = if let Some(pub_slug) = &args.public_release {
        repos.push(ProjectRepoEntry::parse_slug(
            pub_slug,
            RepoRole::PublicRelease,
        )?);
        true
    } else {
        false
    };

    let has_any_sanitization_flag = !args.include_paths.is_empty()
        || !args.public_owned_paths.is_empty()
        || !args.forbidden_patterns.is_empty()
        || !args.public_pages_urls.is_empty()
        || args.ingest_public_issues;

    // P1 #2 & P2 #11 (Spec §6.2):
    // - In `--dry-run` mode, read `projects.toml` purely read-only without acquiring
    //   `RegistryFlockGuard`, creating `.projects.toml.lock`, or `chmod`ing `state_dir`.
    // - In live mode, snapshot `projects.toml` and its SHA-256 CAS revision under
    //   `RegistryFlockGuard` BEFORE network operations so any concurrent edit (e.g. emergency
    //   demotion or console enrollment) is detected BEFORE mutating GitHub AND before writing
    //   `projects.toml`.
    let (mut projects_cfg, initial_registry_revision) = if args.dry_run {
        read_projects_config_with_revision(state_dir)?
    } else {
        let _lock = RegistryFlockGuard::acquire(state_dir)
            .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
        read_projects_config_with_revision(state_dir)?
    };
    let existing_project = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id);

    let public_sanitization = if has_public_release && has_any_sanitization_flag {
        Some(PublicSanitizationConfig {
            include_paths: args.include_paths.clone(),
            public_owned_paths: args.public_owned_paths.clone(),
            forbidden_patterns: args.forbidden_patterns.clone(),
            public_pages_urls: args.public_pages_urls.clone(),
            ingest_public_issues: args.ingest_public_issues,
            asset_copies: existing_project
                .and_then(|p| p.public_sanitization.as_ref())
                .map(|s| s.asset_copies.clone())
                .unwrap_or_default(),
        })
    } else if has_any_sanitization_flag {
        return Err(
            ConfigError::Validation("sanitization flags require --public-release".into()).into(),
        );
    } else {
        None
    };

    let entry = ProjectEntry {
        project_id: project_id.clone(),
        enabled: !args.paused,
        autonomy_mode: existing_project
            .map(|p| p.autonomy_mode)
            .unwrap_or(AutonomyMode::HumanMerge),
        max_timeout_minutes: args.max_timeout_minutes,
        max_concurrent_workitems: args.max_concurrent_workitems,
        explore_auto_ready: existing_project.is_some_and(|p| p.explore_auto_ready),
        schedules_enabled: existing_project.is_some_and(|p| p.schedules_enabled),
        max_scheduled_runs_per_day: args.max_scheduled_runs_per_day,
        scheduled_ticket_policy: existing_project
            .map(|p| p.scheduled_ticket_policy)
            .unwrap_or(ScheduledTicketPolicy::Intake),
        repos: repos.clone(),
        public_sanitization,
        testflight: existing_project.and_then(|p| p.testflight.clone()),
        feature_planning: None,
        ci: existing_project.map(|p| p.ci.clone()).unwrap_or_default(),
        ticket_tracker: existing_project.and_then(|p| p.ticket_tracker.clone()),
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: existing_project.and_then(|p| p.models.clone()),
    };

    // Validate candidate registry state before touching mirrors, GitHub, or disk.
    let mut upsert_outcome = projects_cfg.upsert_project(entry.clone())?;

    let mirror_store = BareMirrorStore::in_state_dir(state_dir);
    let gh_client = match &args.gh_bin {
        Some(path) => GhCliRulesetClient::new(path)
            .with_expected_operator_login(tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN),
        None => GhCliRulesetClient::resolve_default(),
    };

    // Phase 1: Pin remote default-branch HEAD SHA (live mode), sync/plan bare mirrors, and
    // validate every working repo's `.tsf.toml` v1 at that exact pinned commit BEFORE mutating
    // any GitHub repository protections or writing `projects.toml` (P1 #4).
    let mut prepared_repos = Vec::with_capacity(repos.len());
    for repo in &repos {
        let slug = repo.full_name();
        let remote_url = resolve_remote_url(repo, &url_overrides);
        let mirror_path = mirror_store
            .repo_mirror_path(&repo.owner, &repo.name)
            .map_err(|source| ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            })?;

        let (pinned_head, auth_for_recheck, mirror_report) = if args.dry_run {
            (
                None,
                GitAuth::None,
                RepoMirrorReport {
                    action: if mirror_path.exists() {
                        "fetch".into()
                    } else {
                        "clone".into()
                    },
                    mirror_path,
                    applied: false,
                    head_sha: None,
                    submodules_synced: 0,
                },
            )
        } else {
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
            let sync = mirror_store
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
            (
                Some(pinned_sha),
                auth,
                RepoMirrorReport {
                    mirror_path: sync.mirror_path,
                    action: if sync.created {
                        "clone".into()
                    } else {
                        "fetch".into()
                    },
                    applied: true,
                    head_sha: Some(sync.head_sha),
                    submodules_synced: sync.submodules.len(),
                },
            )
        };

        let repo_config = match repo.role {
            RepoRole::Primary | RepoRole::CompanionWorking => {
                let raw_tsf_toml = read_working_repo_tsf_toml(
                    repo,
                    &remote_url,
                    &mirror_store,
                    &gh_client,
                    args.dry_run,
                    pinned_head.as_deref(),
                )?;
                let parsed = RepoConfig::from_toml_str(&raw_tsf_toml).map_err(|err| {
                    ProjectCliError::InvalidRepoConfig {
                        repo: slug.clone(),
                        message: err.to_string(),
                    }
                })?;
                parsed.validate_against_project(&entry).map_err(|err| {
                    ProjectCliError::InvalidRepoConfig {
                        repo: slug.clone(),
                        message: err.to_string(),
                    }
                })?;
                RepoConfigCheckReport {
                    status: "valid".into(),
                    runner_pool: Some(format!("{:?}", parsed.runner.pool)),
                    checks_count: Some(parsed.checks.len()),
                }
            }
            RepoRole::PublicRelease => RepoConfigCheckReport {
                status: "skipped_public_release".into(),
                runner_pool: None,
                checks_count: None,
            },
        };

        prepared_repos.push((
            repo.clone(),
            remote_url,
            auth_for_recheck,
            pinned_head,
            mirror_report,
            repo_config,
        ));
    }

    // P1 #1, #2, #5 & P2 #5 (global lock order: `HostConfigFlockGuard` -> `RegistryFlockGuard`):
    // Acquire `HostConfigFlockGuard` FIRST (before `RegistryFlockGuard`), reload authoritative
    // `host.toml` App IDs inside `HostConfigFlockGuard` (failing closed on malformed `host.toml`),
    // then acquire `RegistryFlockGuard`, verify `live_rev == initial_registry_revision` AND
    // re-verify EVERY pinned repo's remote `HEAD == pinned_sha` BEFORE Phase 2 GitHub mutations,
    // and keep BOTH locks held continuously across Phase 2 GitHub mutations, Phase 3 pinned HEAD
    // re-verification, and atomic `projects.toml` commit!
    let (_host_lock, registry_lock, host_app_ids) = if !args.dry_run {
        let host_lock = HostConfigFlockGuard::acquire(state_dir)
            .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
        let app_ids = load_optional_host_app_ids(state_dir)?;
        let lock = RegistryFlockGuard::acquire(state_dir)
            .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
        let (_, live_rev) = read_projects_config_with_revision(state_dir)?;
        if live_rev != initial_registry_revision {
            return Err(ProjectCliError::RegistryConflict {
                expected: initial_registry_revision,
                actual: live_rev,
            });
        }
        for (repo, remote_url, auth_for_recheck, pinned_head, _, _) in &prepared_repos {
            if let Some(expected_sha) = pinned_head {
                let slug = repo.full_name();
                let live_sha =
                    resolve_remote_default_head(remote_url, auth_for_recheck).map_err(|source| {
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
            }
        }
        (Some(host_lock), Some(lock), app_ids)
    } else {
        (None, None, load_optional_host_app_ids(state_dir)?)
    };

    // Phase 2: Reconcile GitHub protections (read-only in `--dry-run`, live under `registry_lock` otherwise).
    let mut repo_reports = Vec::with_capacity(prepared_repos.len());
    let mut pinned_rechecks = Vec::with_capacity(prepared_repos.len());
    for (repo, remote_url, auth_for_recheck, pinned_head, mirror_report, repo_config) in
        prepared_repos
    {
        let slug = repo.full_name();
        let app_integration_id = host_app_ids
            .get(&repo.owner.trim().to_ascii_lowercase())
            .copied();
        let merge_method = BareMirrorStore::in_state_dir(state_dir)
            .read_repo_merge_method(&repo.owner, &repo.name, pinned_head.as_deref())
            .unwrap_or_default();
        let protections = gh_client
            .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
                owner: repo.owner.clone(),
                repo: repo.name.clone(),
                role: repo.role,
                autonomy_mode: entry.autonomy_mode,
                app_integration_id,
                merge_method,
                dry_run: args.dry_run,
            })
            .map_err(|source| ProjectCliError::GitHubProtections {
                repo: slug.clone(),
                source,
            })?;

        if let Some(expected_sha) = pinned_head {
            pinned_rechecks.push((slug.clone(), remote_url.clone(), auth_for_recheck, expected_sha));
        }

        repo_reports.push(OnboardedRepoReport {
            repo: slug,
            role: repo.role,
            remote_url,
            mirror: mirror_report,
            repo_config,
            protections,
        });
    }

    // Phase 3: Still holding the SAME `RegistryFlockGuard` from before Phase 2, re-verify every
    // remote default branch still resolves to its validated `pinned_sha`, confirm CAS against
    // `initial_registry_revision`, re-apply upsert, and atomically persist `projects.toml`.
    let registry_path = state_dir.join("projects.toml");
    if let Some(lock) = registry_lock.as_ref() {
        for (slug, remote_url, auth, expected_sha) in &pinned_rechecks {
            let live_sha = resolve_remote_default_head(remote_url, auth).map_err(|source| {
                ProjectCliError::Mirror {
                    repo: slug.clone(),
                    source,
                }
            })?;
            if !live_sha.eq_ignore_ascii_case(expected_sha) {
                return Err(ProjectCliError::RemoteHeadChanged {
                    repo: slug.clone(),
                    expected: expected_sha.clone(),
                    actual: live_sha,
                });
            }
        }

        let (mut live_cfg, live_rev) = read_projects_config_with_revision(state_dir)?;
        if live_rev != initial_registry_revision {
            return Err(ProjectCliError::RegistryConflict {
                expected: initial_registry_revision,
                actual: live_rev,
            });
        }
        upsert_outcome = live_cfg.upsert_project(entry.clone())?;
        live_cfg.validate()?;
        write_projects_toml_unlocked(state_dir, &live_cfg, lock)
            .map_err(ProjectCliError::Serialize)?;
    }
    drop(registry_lock);
    drop(_host_lock);

    let registry_action = match upsert_outcome {
        ProjectUpsertOutcome::Registered => "registered",
        ProjectUpsertOutcome::Updated => "updated",
    };

    Ok(OnboardProjectReport {
        project_id,
        dry_run: args.dry_run,
        enabled: entry.enabled,
        autonomy_mode: entry.autonomy_mode,
        registry_path,
        registry_action: registry_action.into(),
        registry_applied: !args.dry_run,
        repos: repo_reports,
    })
}

/// Toggle `enabled` for an enrolled Project in `<state_dir>/projects.toml`.
pub fn toggle_project(
    state_dir: &Path,
    project_id: &str,
    enabled: bool,
) -> Result<ToggleProjectReport, ProjectCliError> {
    let lock = RegistryFlockGuard::acquire(state_dir)
        .map_err(|e| ProjectCliError::Io(std::io::Error::other(e)))?;
    let mut cfg = load_projects_config_or_empty(state_dir)?;
    let previously_enabled = cfg.set_project_enabled(project_id, enabled)?;
    cfg.validate()?;
    write_projects_toml_unlocked(state_dir, &cfg, &lock).map_err(ProjectCliError::Serialize)?;
    Ok(ToggleProjectReport {
        project_id: project_id.to_string(),
        enabled,
        previously_enabled,
        registry_path: state_dir.join("projects.toml"),
    })
}

fn read_working_repo_tsf_toml(
    repo: &ProjectRepoEntry,
    remote_url: &str,
    mirror_store: &BareMirrorStore,
    gh_client: &GhCliRulesetClient,
    dry_run: bool,
    pinned_rev: Option<&str>,
) -> Result<String, ProjectCliError> {
    let slug = repo.full_name();
    if !dry_run {
        let rev = pinned_rev.unwrap_or("HEAD");
        let bytes = mirror_store
            .read_blob(&repo.owner, &repo.name, rev, ".tsf.toml")
            .map_err(|source| ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            })?
            .ok_or_else(|| ProjectCliError::MissingRepoConfig { repo: slug.clone() })?;
        return String::from_utf8(bytes).map_err(|err| ProjectCliError::InvalidRepoConfig {
            repo: slug,
            message: format!(".tsf.toml is not valid UTF-8: {err}"),
        });
    }

    // Dry-run path: never create or mutate mirrors/.
    if let Some(local_git_dir) = local_git_dir_from_url(remote_url) {
        let bytes = read_blob_from_git_dir(&local_git_dir, "HEAD", ".tsf.toml")
            .map_err(|source| ProjectCliError::Mirror {
                repo: slug.clone(),
                source,
            })?
            .ok_or_else(|| ProjectCliError::MissingRepoConfig { repo: slug.clone() })?;
        return String::from_utf8(bytes).map_err(|err| ProjectCliError::InvalidRepoConfig {
            repo: slug,
            message: format!(".tsf.toml is not valid UTF-8: {err}"),
        });
    }

    let raw = gh_client
        .fetch_repo_file_raw(&repo.owner, &repo.name, ".tsf.toml")
        .map_err(|source| ProjectCliError::GitHubProtections {
            repo: slug.clone(),
            source,
        })?
        .ok_or(ProjectCliError::MissingRepoConfig { repo: slug })?;
    Ok(raw)
}

pub(crate) fn local_git_dir_from_url(url: &str) -> Option<PathBuf> {
    let trimmed = url.trim();
    let candidate = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    let path = PathBuf::from(candidate);
    if path.exists() {
        let dot_git = path.join(".git");
        if dot_git.is_dir() {
            Some(dot_git)
        } else {
            Some(path)
        }
    } else {
        None
    }
}

fn parse_repo_url_overrides(raw: &[String]) -> Result<BTreeMap<String, String>, ProjectCliError> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((slug, url)) = item.split_once('=') else {
            return Err(ProjectCliError::InvalidRepoUrlOverride(item.clone()));
        };
        let parsed = ProjectRepoEntry::parse_slug(slug, RepoRole::Primary)?;
        let url = url.trim();
        if url.is_empty() {
            return Err(ProjectCliError::InvalidRepoUrlOverride(item.clone()));
        }
        map.insert(parsed.full_name().to_ascii_lowercase(), url.to_string());
    }
    Ok(map)
}

/// Derive the canonical GitHub HTTPS clone URL via `GitHubGitHost::checkout_refspec_for_target`
/// (keeping provider URL formatting centralized inside `tsf-adapters`).
pub(crate) fn github_clone_url(owner: &str, repo: &str) -> String {
    if let Ok(repo_ref) = RepositoryRef::new(GitHostId::github(), format!("{owner}/{repo}"), None)
        && let Ok(src) = GitHubGitHost::checkout_refspec_for_target(
            DEFAULT_GITHUB_WEB_BASE_URL,
            &CheckoutTarget::BaseBranch {
                repository: repo_ref,
                branch: "HEAD".to_string(),
                expected_sha: None,
            },
        )
    {
        return src.remote_url;
    }
    format!("{DEFAULT_GITHUB_WEB_BASE_URL}/{owner}/{repo}.git")
}

fn resolve_remote_url(repo: &ProjectRepoEntry, overrides: &BTreeMap<String, String>) -> String {
    let key = repo.full_name().to_ascii_lowercase();
    if let Some(url) = overrides.get(&key) {
        url.clone()
    } else {
        github_clone_url(&repo.owner, &repo.name)
    }
}

pub(crate) fn read_projects_config_with_revision(
    state_dir: &Path,
) -> Result<(ProjectsConfig, String), ProjectCliError> {
    let snap = read_projects_registry_raw_and_revision(state_dir).map_err(|err| match err {
        ProjectsRegistryReadError::Symlink { path } => ProjectCliError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to follow or overwrite symlink at '{}'",
                path.display()
            ),
        )),
        ProjectsRegistryReadError::Io { source, .. } => ProjectCliError::Io(source),
    })?;
    match snap.bytes {
        None => Ok((
            ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            },
            snap.revision,
        )),
        Some(bytes) => {
            let raw = String::from_utf8(bytes).map_err(|e| {
                ProjectCliError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            })?;
            let cfg = ProjectsConfig::from_toml_str(&raw)?;
            Ok((cfg, snap.revision))
        }
    }
}

pub(crate) fn load_projects_config_or_empty(
    state_dir: &Path,
) -> Result<ProjectsConfig, ProjectCliError> {
    let (cfg, _) = read_projects_config_with_revision(state_dir)?;
    Ok(cfg)
}

/// Resolve HTTPS git credentials for `tsf ctl project onboard` mirror sync (Spec §1.4, #28).
///
/// - Local paths / `file://` URLs always use [`GitAuth::None`].
/// - For HTTPS GitHub URLs, tries a configured [`GitHubAppClient`] `contents: read` installation
///   token first, then falls back to `gh auth token`, and finally [`GitAuth::None`] for
///   unauthenticated public repositories.
pub fn resolve_onboard_git_auth(
    state_dir: &Path,
    remote_url: &str,
    owner: &str,
    repo: &str,
    gh_bin: Option<&Path>,
) -> GitAuth {
    resolve_onboard_git_auth_for_host(state_dir, remote_url, owner, repo, gh_bin, None)
}

/// Hostname-aware variant of [`resolve_onboard_git_auth`] that pins `gh auth token` (and operator
/// identity verification) to `hostname` (e.g. `Some("github.com")`) when falling back to host
/// `gh` credentials for HTTPS onboarding fetch, while keeping `None` for frozen v1 callers.
pub(crate) fn resolve_onboard_git_auth_for_host(
    state_dir: &Path,
    remote_url: &str,
    owner: &str,
    repo: &str,
    gh_bin: Option<&Path>,
    hostname: Option<&str>,
) -> GitAuth {
    let trimmed = remote_url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return GitAuth::None;
    }

    // 1. Try minting a scoped `contents: read` GitHub App token if `host.toml` configures an app for `owner`.
    if let Some(auth) = try_mint_app_read_token(state_dir, owner, repo) {
        return auth;
    }

    // 2. Fall back to host `gh auth token` (operator CLI session) for private repos during onboarding.
    if let Some(auth) = try_gh_auth_token_for_host(gh_bin, hostname) {
        return auth;
    }

    // 3. Fall back cleanly to unauthenticated fetch for public repos.
    GitAuth::None
}

fn try_mint_app_read_token(state_dir: &Path, owner: &str, repo: &str) -> Option<GitAuth> {
    let raw = fs::read_to_string(state_dir.join("host.toml")).ok()?;
    let cfg = HostConfig::from_toml_str(&raw).ok()?;
    cfg.github.app_for_owner(owner)?;
    let kc = Arc::new(FactoryKeychain::in_dir(state_dir));
    let gh = GitHubAppClient::new(cfg.github.apps, kc).ok()?;
    let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
    let owner_owned = owner.trim().to_ascii_lowercase();

    // Execute async token minting safely whether or not a Tokio runtime is active on this thread.
    let tok = if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(gh.installation_token(&owner_owned, &scope, current_unix_secs()))
                .ok()
        })
        .join()
        .ok()
        .flatten()
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        rt.block_on(gh.installation_token(&owner_owned, &scope, current_unix_secs()))
            .ok()
    }?;
    Some(GitAuth::HttpsBearerToken(tok))
}

fn try_gh_auth_token_for_host(gh_bin: Option<&Path>, hostname: Option<&str>) -> Option<GitAuth> {
    let pin = |client: GhCliOperatorClient| -> GhCliOperatorClient {
        match hostname {
            Some(host) => client.with_hostname(host),
            None => client,
        }
    };

    if let Some(bin) = gh_bin {
        return pin(GhCliOperatorClient::new(bin, DEFAULT_OPERATOR_LOGIN))
            .operator_auth_token()
            .ok()
            .flatten()
            .map(GitAuth::https_bearer_token);
    }

    match pin(GhCliOperatorClient::resolve_default()).operator_auth_token() {
        Ok(Some(token)) => Some(GitAuth::https_bearer_token(token)),
        Ok(None) => None,
        Err(GhOperatorError::Spawn { .. }) => {
            pin(GhCliOperatorClient::new("/usr/local/bin/gh", DEFAULT_OPERATOR_LOGIN))
                .operator_auth_token()
                .ok()
                .flatten()
                .map(GitAuth::https_bearer_token)
        }
        Err(_) => None,
    }
}

pub(crate) fn load_optional_host_app_ids(
    state_dir: &Path,
) -> Result<BTreeMap<String, u64>, ProjectCliError> {
    let path = state_dir.join("host.toml");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(ProjectCliError::Io(e)),
        Ok(_) => {
            let raw = fs::read_to_string(&path)?;
            let cfg = HostConfig::from_toml_str(&raw)?;
            Ok(cfg.github.app_ids_by_owner())
        }
    }
}

fn format_role(role: RepoRole) -> &'static str {
    match role {
        RepoRole::Primary => "primary",
        RepoRole::CompanionWorking => "companion_working",
        RepoRole::PublicRelease => "public_release",
    }
}

fn print_onboard_report(report: &OnboardProjectReport) {
    let mode = if report.dry_run { "dry-run" } else { "live" };
    println!(
        "project '{}' onboard ({mode}): registry={} (applied={})",
        report.project_id, report.registry_action, report.registry_applied
    );
    for repo in &report.repos {
        println!(
            "  - {} [{}]: mirror={} (applied={}, submodules={}), .tsf.toml={}, default-branch={}, immutable-tags={}, immutable-releases={}",
            repo.repo,
            format_role(repo.role),
            repo.mirror.action,
            repo.mirror.applied,
            repo.mirror.submodules_synced,
            repo.repo_config.status,
            repo.protections.default_branch.action,
            repo.protections.immutable_tags.action,
            repo.protections.immutable_releases.action,
        );
    }
}

/// Summary of live Temporal synchronization performed when pausing or resuming a Project.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProjectTemporalSyncSummary {
    pub schedules_paused: usize,
    pub workitems_signaled: usize,
}

/// Return `true` when `workflow_id` belongs to an active `WorkItemWorkflow` for any repository
/// enrolled under `project`.
pub(crate) fn workitem_belongs_to_project(workflow_id: &str, project: &ProjectEntry) -> bool {
    if let Ok(identity) = WorkItemIdentity::from_workflow_id(workflow_id) {
        let repo_ref = identity.repository();
        return project.repos.iter().any(|r| {
            r.effective_git_host_id() == repo_ref.git_host
                && r.canonical_repository()
                    .eq_ignore_ascii_case(repo_ref.repository.trim())
        });
    }
    if let Some(rest) = workflow_id.strip_prefix("workitem/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 4 && parts[2] == "release" {
            let slug = format!("{}/{}", parts[0], parts[1]);
            return project.repos.iter().any(|r| {
                r.effective_git_host_id() == GitHostId::github()
                    && r.canonical_repository().eq_ignore_ascii_case(&slug)
            });
        }
    }
    false
}

/// Signal `coordinator/mac-studio` with `set_project_paused(!enabled)` so queued `RunWorkflow`
/// leases for a paused Project are never admitted while the Project is paused, and resume
/// immediately when re-enabled.
pub(crate) async fn sync_project_coordinator_pause_state(
    client: &temporalio_client::Client,
    project_id: &str,
    enabled: bool,
) -> Result<(), String> {
    use temporalio_client::WorkflowSignalOptions;
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, SetProjectPausedRequest};

    let coord = client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
    coord
        .signal(
            CapacityCoordinatorWorkflow::set_project_paused,
            SetProjectPausedRequest {
                project_id: project_id.to_string(),
                paused: !enabled,
            },
            WorkflowSignalOptions::default(),
        )
        .await
        .map_err(|e| format!("failed signaling {COORDINATOR_WORKFLOW_ID} set_project_paused: {e}"))
}

/// Signal every running `WorkItemWorkflow` belonging to `project` with `set_project_paused(!enabled)`
/// so pausing a Project cleanly suspends active Work items (and resuming wakes them) without ever
/// causing terminal `WorkflowExecutionFailed` crashes.
pub(crate) async fn sync_project_workitems_pause_state(
    client: &temporalio_client::Client,
    project: &ProjectEntry,
    enabled: bool,
) -> Result<usize, String> {
    use futures::StreamExt as _;
    use temporalio_client::{WorkflowListOptions, WorkflowSignalOptions};

    let mut stream = client.list_workflows(
        "WorkflowType = 'WorkItemWorkflow' AND ExecutionStatus = 'Running'",
        WorkflowListOptions::default(),
    );
    let mut signaled = 0usize;
    while let Some(item) = stream.next().await {
        let info = item.map_err(|e| format!("failed listing running WorkItemWorkflows: {e}"))?;
        let wf_id = info.id().to_string();
        if !workitem_belongs_to_project(&wf_id, project) {
            continue;
        }
        let handle = client.get_workflow_handle::<WorkItemWorkflow>(wf_id.clone());
        match handle
            .signal(
                WorkItemWorkflow::set_project_paused,
                !enabled,
                WorkflowSignalOptions::default(),
            )
            .await
        {
            Ok(()) => signaled += 1,
            Err(err) => {
                tracing::warn!(
                    workflow_id = %wf_id,
                    project_id = %project.project_id,
                    enabled,
                    error = %err,
                    "failed signaling WorkItemWorkflow set_project_paused during project toggle"
                );
            }
        }
    }
    Ok(signaled)
}

/// Best-effort live Temporal synchronization (schedules + running `WorkItemWorkflow`s) invoked by
/// `tsf ctl project pause` / `tsf ctl project resume`. Returns `None` if `host.toml` is absent or
/// Temporal is not running (e.g. offline CLI invocation before daemon bootstrap).
async fn sync_project_pause_with_live_temporal(
    state_dir: &Path,
    project_id: &str,
    enabled: bool,
) -> Option<ProjectTemporalSyncSummary> {
    let host_path = state_dir.join("host.toml");
    // Only connect to a live Temporal Server when this `state_dir` is a live bootstrapped
    // daemon state directory (`host.toml` + `temporal.db` present) or an explicit
    // `TSF_TEMPORAL_ADDRESS` override is provided. Prevents offline CLI invocations and temp-dir
    // tests from signaling the host's live production Temporal daemon on `127.0.0.1:7333`.
    let has_explicit_addr = std::env::var("TSF_TEMPORAL_ADDRESS")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    if !host_path.exists() || (!state_dir.join("temporal.db").exists() && !has_explicit_addr) {
        return None;
    }
    let profile = fs::read_to_string(&host_path)
        .ok()
        .and_then(|raw| HostConfig::from_toml_str(&raw).ok())
        .map(|cfg| cfg.temporal.profile)
        .unwrap_or_else(|| "factory".to_string());

    let client = match connect_temporal_client(None, None, &profile).await {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(
                project_id,
                enabled,
                error = %err,
                "skipping live Temporal pause/resume sync (Temporal unreachable)"
            );
            return None;
        }
    };

    let mut summary = ProjectTemporalSyncSummary::default();
    if let Err(err) = sync_project_coordinator_pause_state(&client, project_id, enabled).await {
        tracing::warn!(
            project_id,
            enabled,
            error = %err,
            "failed signaling CapacityCoordinatorWorkflow set_project_paused during project toggle"
        );
    }
    if let Err(err) =
        crate::schedule::reconcile_project_schedules(&client, state_dir, Some(project_id)).await
    {
        tracing::warn!(
            project_id,
            enabled,
            error = %err,
            "failed reconciling project schedules during project toggle"
        );
    }
    if !enabled
        && let Ok(entries) =
            crate::schedule::list_schedules_entries(&client, Some(project_id)).await
    {
        for entry in entries {
            if !entry.paused
                && client
                    .get_schedule_handle(&entry.schedule_id)
                    .pause(
                        Some("Paused via `tsf ctl project pause`"),
                        Default::default(),
                    )
                    .await
                    .is_ok()
            {
                summary.schedules_paused += 1;
            }
        }
    }

    if let Ok(cfg) = load_projects_config_or_empty(state_dir)
        && let Some(project) = cfg.projects.iter().find(|p| p.project_id == project_id)
    {
        match sync_project_workitems_pause_state(&client, project, enabled).await {
            Ok(n) => summary.workitems_signaled = n,
            Err(err) => {
                tracing::warn!(
                    project_id,
                    enabled,
                    error = %err,
                    "failed signaling running WorkItemWorkflows during project toggle"
                );
            }
        }
    }

    Some(summary)
}

fn emit_toggle_report_with_sync(
    report: &ToggleProjectReport,
    sync: Option<&ProjectTemporalSyncSummary>,
    json: bool,
) -> Result<(), ProjectCliError> {
    if json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        let state = if report.enabled { "enabled" } else { "paused" };
        println!("project '{}' is now {state}", report.project_id);
        if let Some(s) = sync
            && (s.schedules_paused > 0 || s.workitems_signaled > 0)
        {
            let verb = if report.enabled { "resumed" } else { "paused" };
            println!(
                "  temporal sync: {verb} {} running workitem(s), paused {} schedule(s)",
                s.workitems_signaled, s.schedules_paused
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workitem_belongs_to_project_matches_legacy_v2_and_release_ids() {
        let project = ProjectEntry {
            project_id: "temporal-sdk-zig".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 35,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: false,
            max_scheduled_runs_per_day: 4,
            scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
            ticket_tracker: None,
            ticket_tracker_repository: None,
            ci: Default::default(),
            public_sanitization: None,
            testflight: None,
            feature_planning: Default::default(),
            operator_acknowledged_protection_limitations: false,
            models: None,
            repos: vec![
                ProjectRepoEntry::parse_slug("mikeacjones/temporal-sdk-zig", RepoRole::Primary)
                    .unwrap(),
            ],
        };

        assert!(workitem_belongs_to_project(
            "workitem/mikeacjones/temporal-sdk-zig/issue/794",
            &project
        ));
        assert!(workitem_belongs_to_project(
            "workitem/mikeacjones/temporal-sdk-zig/pr/795",
            &project
        ));
        assert!(workitem_belongs_to_project(
            "workitem/mikeacjones/temporal-sdk-zig/release/v0.2.0",
            &project
        ));
        assert!(!workitem_belongs_to_project(
            "workitem/mikeacjones/other-repo/issue/1",
            &project
        ));
        assert!(!workitem_belongs_to_project(
            "workitem/inception/01TEST",
            &project
        ));
    }

    #[test]
    fn resolve_onboard_git_auth_uses_gh_auth_token_for_https_and_none_for_local() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let mock_gh = tmp.path().join("mock-gh.sh");
        fs::write(&mock_gh, "#!/bin/sh\necho ghp_mock_private_token_12345\n").unwrap();
        fs::set_permissions(&mock_gh, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Local file:// and filesystem paths always stay GitAuth::None
        assert!(matches!(
            resolve_onboard_git_auth(
                &state_dir,
                "file:///tmp/local.git",
                "mikeacjones",
                "private-repo",
                Some(&mock_gh),
            ),
            GitAuth::None
        ));
        assert!(matches!(
            resolve_onboard_git_auth(
                &state_dir,
                "/tmp/local.git",
                "mikeacjones",
                "private-repo",
                Some(&mock_gh),
            ),
            GitAuth::None
        ));

        // 2. HTTPS GitHub remote resolves bearer token via `gh auth token`
        match resolve_onboard_git_auth(
            &state_dir,
            "https://github.com/mikeacjones/private-repo.git",
            "mikeacjones",
            "private-repo",
            Some(&mock_gh),
        ) {
            GitAuth::HttpsBearerToken(tok) => {
                assert_eq!(tok.as_str(), "ghp_mock_private_token_12345");
            }
            other => panic!("expected HttpsBearerToken from mock gh auth token, got {other:?}"),
        }

        // 3. Failing `gh` falls back cleanly to GitAuth::None for unauthenticated public repos
        let failing_gh = tmp.path().join("fail-gh.sh");
        fs::write(&failing_gh, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&failing_gh, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            resolve_onboard_git_auth(
                &state_dir,
                "https://github.com/mikeacjones/public-repo.git",
                "mikeacjones",
                "public-repo",
                Some(&failing_gh),
            ),
            GitAuth::None
        ));
    }

    #[test]
    fn resolve_onboard_git_auth_for_host_pins_github_com_under_ambient_gh_host() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let log_file = tmp.path().join("fetch-auth.log");
        let mock_gh = tmp.path().join("mock-gh-pin.sh");
        let script = format!(
            r#"#!/bin/sh
set -eu
printf 'GH_HOST=%s | ARGS=%s\n' "${{GH_HOST:-}}" "$*" >> "{log}"
case "$*" in
  "auth token --hostname github.com")
    echo ghp_pinned_github_com_fetch_token
    ;;
  "api --hostname github.com --method GET user")
    printf '{{"login":"mikeacjones"}}\n'
    ;;
  *)
    printf 'unexpected gh call: GH_HOST=%s ARGS=%s\n' "${{GH_HOST:-}}" "$*" >&2
    exit 1
    ;;
esac
"#,
            log = log_file.display(),
        );
        fs::write(&mock_gh, script).unwrap();
        fs::set_permissions(&mock_gh, fs::Permissions::from_mode(0o755)).unwrap();

        match resolve_onboard_git_auth_for_host(
            &state_dir,
            "https://github.com/mikeacjones/private-repo.git",
            "mikeacjones",
            "private-repo",
            Some(&mock_gh),
            Some("github.com"),
        ) {
            GitAuth::HttpsBearerToken(tok) => {
                assert_eq!(tok.as_str(), "ghp_pinned_github_com_fetch_token");
            }
            other => panic!("expected pinned HttpsBearerToken, got {other:?}"),
        }

        let log = fs::read_to_string(&log_file).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "expected auth token + user identity check, got:\n{log}");
        for line in lines {
            assert!(
                line.starts_with("GH_HOST=github.com | ") && line.contains("--hostname github.com"),
                "HTTPS fetch auth fallback must pin GH_HOST=github.com and --hostname github.com, got: {line}"
            );
        }
    }

    #[test]
    fn round9_p1_3_recheck_base_cli_validation_and_unique_workflow_id() {
        use clap::Parser as _;

        #[derive(Debug, clap::Parser)]
        struct TestCli {
            #[command(flatten)]
            project: ProjectArgs,
        }

        let parsed = TestCli::try_parse_from([
            "tsf",
            "recheck-base",
            "shelfarr",
            "--sha",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "--json",
        ])
        .expect("recheck-base CLI args should parse cleanly");
        match parsed.project.command {
            ProjectCommands::RecheckBase(args) => {
                assert_eq!(args.project_id, "shelfarr");
                assert_eq!(
                    args.sha.as_deref(),
                    Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b")
                );
                assert!(args.json);
            }
            other => panic!("expected RecheckBase, got {other:?}"),
        }

        let wf_a = format_recheck_base_workflow_id(
            "shelfarr",
            "github",
            "MikeAcJones",
            "Shelfarr",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "1766000001-1",
        );
        let wf_b = format_recheck_base_workflow_id(
            "shelfarr",
            "github",
            "MikeAcJones",
            "Shelfarr",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "1766000002-2",
        );
        assert_eq!(
            wf_a,
            "sched/shelfarr/post-merge-base-check-github/mikeacjones/shelfarr/9f86d081884c/recheck-1766000001-1"
        );
        assert_ne!(wf_a, wf_b, "same-SHA reruns MUST produce unique workflow IDs");

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path();
        fs::write(
            state_dir.join("host.toml"),
            r#"
version = 1
[temporal]
profile = "tsf"
[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]
[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15
[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[git_hosts.github]
adapter = "github"
[ticket_trackers.github]
adapter = "github"
"#,
        )
        .unwrap();

        let mk_projects = |enabled: bool, publish_base_checks: bool| {
            format!(
                r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = {enabled}
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
[projects.ci]
publish_base_checks = {publish_base_checks}
[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shelfarr"
role = "primary"
"#
            )
        };

        // Disabled project -> fails closed.
        fs::write(state_dir.join("projects.toml"), mk_projects(false, true)).unwrap();
        assert!(validate_recheck_base_project(state_dir, "shelfarr").is_err());

        // publish_base_checks = false -> fails closed.
        fs::write(state_dir.join("projects.toml"), mk_projects(true, false)).unwrap();
        assert!(validate_recheck_base_project(state_dir, "shelfarr").is_err());

        // Enabled + publish_base_checks = true with ONLY canonical `repository = "mikeacjones/shelfarr"`
        // (no legacy owner/name fields!) -> resolves canonical owner/repo cleanly (Round 10 P1-3)!
        fs::write(state_dir.join("projects.toml"), mk_projects(true, true)).unwrap();
        let validated = validate_recheck_base_project(state_dir, "shelfarr").unwrap();
        assert_eq!(validated.project.project_id, "shelfarr");
        assert_eq!(validated.owner, "mikeacjones");
        assert_eq!(validated.repo, "shelfarr");
        assert_eq!(validated.primary.full_name(), "mikeacjones/shelfarr");

        // Round 10 P1-2 & P1-3: Mock `gh` script verifying:
        // 1. Canonical owner/repo (`repos/mikeacjones/shelfarr`) is queried (never `repos//`),
        // 2. `--branch feature/not-default` fails closed against authoritative `main`,
        // 3. `--branch main` or `None` succeeds and resolves live `HEAD` SHA!
        let gh_log = tmp.path().join("gh-recheck.log");
        let mock_gh = tmp.path().join("mock-gh-recheck.sh");
        let gh_script = format!(
            r#"#!/bin/sh
set -eu
printf 'GH_HOST=%s | ARGS=%s\n' "${{GH_HOST:-}}" "$*" >> "{log}"
case "$*" in
  "api --hostname github.com repos/mikeacjones/shelfarr --jq .default_branch")
    echo main
    ;;
  "api --hostname github.com repos/mikeacjones/shelfarr/git/ref/heads/main --jq .object.sha")
    echo 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b
    ;;
  *)
    printf 'unexpected gh call: %s\n' "$*" >&2
    exit 1
    ;;
esac
"#,
            log = gh_log.display(),
        );
        fs::write(&mock_gh, gh_script).unwrap();
        fs::set_permissions(&mock_gh, fs::Permissions::from_mode(0o755)).unwrap();

        let err_feature = query_live_github_default_branch_and_head(
            &validated.owner,
            &validated.repo,
            Some("feature/not-default"),
            Some(&mock_gh),
        )
        .expect_err("--branch feature/not-default MUST fail closed against authoritative default_branch");
        assert!(
            err_feature
                .to_string()
                .contains("does not match authoritative default_branch 'main'"),
            "unexpected error: {err_feature}"
        );

        let (resolved_branch, resolved_sha) = query_live_github_default_branch_and_head(
            &validated.owner,
            &validated.repo,
            Some("main"),
            Some(&mock_gh),
        )
        .expect("matching --branch main should resolve live HEAD");
        assert_eq!(resolved_branch, "main");
        assert_eq!(resolved_sha, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b");

        let logged = fs::read_to_string(&gh_log).unwrap();
        assert!(
            logged.contains("GH_HOST=github.com | ARGS=api --hostname github.com repos/mikeacjones/shelfarr --jq .default_branch"),
            "expected canonical repos/mikeacjones/shelfarr lookup, got:\n{logged}"
        );
        assert!(
            !logged.contains("feature/not-default"),
            "feature branch ref MUST NEVER be queried:\n{logged}"
        );
    }
}
