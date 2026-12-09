//! `tsf ctl project {onboard,list,pause,resume}` implementation
//! (Spec §1.4, §3.1, ADR-0004, ADR-0011).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde::Serialize;
use thiserror::Error;
use tsf_adapters::gh_rulesets::{
    GhCliRulesetClient, GhRulesetsError, ReconcileRepoProtectionsRequest, RepoProtectionReport,
};
use tsf_adapters::git_mirror::{
    BareMirrorStore, GitAuth, GitMirrorError, MirrorSyncRequest, read_blob_from_git_dir,
};
use tsf_adapters::keychain::{KeychainError, default_state_dir};
use tsf_policy::config::{
    AutonomyMode, ConfigError, HostConfig, ProjectEntry, ProjectRepoEntry, ProjectUpsertOutcome,
    ProjectsConfig, PublicSanitizationConfig, RepoConfig, RepoRole, ScheduledTicketPolicy,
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

    #[error("working repository '{repo}' is missing required '.tsf.toml' v1 at default branch HEAD")]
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
    /// Onboard a 1..N repository Project (validate `.tsf.toml` v1, warm bare + submodule mirrors,
    /// reconcile immutable GitHub Rulesets & Releases, and register in `projects.toml`).
    Onboard(Box<ProjectOnboardArgs>),

    /// List enrolled Projects from `projects.toml`.
    List(ProjectListArgs),

    /// Pause an enrolled Project (`enabled = false` in `projects.toml`).
    Pause(ProjectToggleArgs),

    /// Resume a paused Project (`enabled = true` in `projects.toml`).
    Resume(ProjectToggleArgs),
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

/// Dispatch `tsf ctl project {onboard,list,pause,resume}`.
pub fn run_ctl_project(args: ProjectArgs) -> Result<(), ProjectCliError> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };

    match args.command {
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
            emit_toggle_report(&report, toggle_args.json)
        }
        ProjectCommands::Resume(toggle_args) => {
            let report = toggle_project(&state_dir, &toggle_args.project_id, true)?;
            emit_toggle_report(&report, toggle_args.json)
        }
    }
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

    let public_sanitization = if has_public_release && has_any_sanitization_flag {
        Some(PublicSanitizationConfig {
            include_paths: args.include_paths.clone(),
            public_owned_paths: args.public_owned_paths.clone(),
            forbidden_patterns: args.forbidden_patterns.clone(),
            public_pages_urls: args.public_pages_urls.clone(),
            ingest_public_issues: args.ingest_public_issues,
        })
    } else if has_any_sanitization_flag {
        return Err(ConfigError::Validation(
            "sanitization flags require --public-release".into(),
        )
        .into());
    } else {
        None
    };

    let mut projects_cfg = load_projects_config_or_empty(state_dir)?;
    let existing_project = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id);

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
    };

    // Validate candidate registry state before touching mirrors, GitHub, or disk.
    let upsert_outcome = projects_cfg.upsert_project(entry.clone())?;

    let host_app_ids = load_optional_host_app_ids(state_dir);
    let mirror_store = BareMirrorStore::in_state_dir(state_dir);
    let gh_client = match &args.gh_bin {
        Some(path) => GhCliRulesetClient::new(path),
        None => GhCliRulesetClient::resolve_default(),
    };

    // Phase 1: Sync/plan bare mirrors AND validate every working repo's `.tsf.toml` v1
    // BEFORE mutating any GitHub repository protections or writing `projects.toml`.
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

        let mirror_report = if args.dry_run {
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
            }
        } else {
            let sync = mirror_store
                .sync_repo(&MirrorSyncRequest {
                    owner: repo.owner.clone(),
                    repo: repo.name.clone(),
                    remote_url: remote_url.clone(),
                    auth: GitAuth::None,
                    extra_refspecs: Vec::new(),
                    target_rev: None,
                })
                .map_err(|source| ProjectCliError::Mirror {
                    repo: slug.clone(),
                    source,
                })?;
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
            }
        };

        let repo_config = match repo.role {
            RepoRole::Primary | RepoRole::CompanionWorking => {
                let raw_tsf_toml = read_working_repo_tsf_toml(
                    repo,
                    &remote_url,
                    &mirror_store,
                    &gh_client,
                    args.dry_run,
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

        prepared_repos.push((repo.clone(), remote_url, mirror_report, repo_config));
    }

    // Phase 2: Reconcile GitHub protections (read-only in `--dry-run`, live otherwise).
    let mut repo_reports = Vec::with_capacity(prepared_repos.len());
    for (repo, remote_url, mirror_report, repo_config) in prepared_repos {
        let slug = repo.full_name();
        let app_integration_id = host_app_ids.get(&repo.owner).copied();
        let protections = gh_client
            .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
                owner: repo.owner.clone(),
                repo: repo.name.clone(),
                role: repo.role,
                autonomy_mode: entry.autonomy_mode,
                app_integration_id,
                dry_run: args.dry_run,
            })
            .map_err(|source| ProjectCliError::GitHubProtections {
                repo: slug.clone(),
                source,
            })?;

        repo_reports.push(OnboardedRepoReport {
            repo: slug,
            role: repo.role,
            remote_url,
            mirror: mirror_report,
            repo_config,
            protections,
        });
    }

    // Phase 3: Atomically persist `projects.toml` unless `--dry-run`.
    let registry_path = state_dir.join("projects.toml");
    if !args.dry_run {
        write_projects_config_atomic(state_dir, &projects_cfg)?;
    }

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
    let mut cfg = load_projects_config_or_empty(state_dir)?;
    let previously_enabled = cfg.set_project_enabled(project_id, enabled)?;
    write_projects_config_atomic(state_dir, &cfg)?;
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
) -> Result<String, ProjectCliError> {
    let slug = repo.full_name();
    if !dry_run {
        let bytes = mirror_store
            .read_blob(&repo.owner, &repo.name, "HEAD", ".tsf.toml")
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

fn local_git_dir_from_url(url: &str) -> Option<PathBuf> {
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

fn parse_repo_url_overrides(
    raw: &[String],
) -> Result<BTreeMap<String, String>, ProjectCliError> {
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

fn resolve_remote_url(repo: &ProjectRepoEntry, overrides: &BTreeMap<String, String>) -> String {
    let key = repo.full_name().to_ascii_lowercase();
    if let Some(url) = overrides.get(&key) {
        url.clone()
    } else {
        format!("https://github.com/{}/{}.git", repo.owner, repo.name)
    }
}

fn load_projects_config_or_empty(state_dir: &Path) -> Result<ProjectsConfig, ProjectCliError> {
    let path = state_dir.join("projects.toml");
    if !path.exists() {
        return Ok(ProjectsConfig {
            version: 1,
            projects: Vec::new(),
        });
    }
    let raw = fs::read_to_string(&path)?;
    Ok(ProjectsConfig::from_toml_str(&raw)?)
}

fn write_projects_config_atomic(
    state_dir: &Path,
    cfg: &ProjectsConfig,
) -> Result<(), ProjectCliError> {
    cfg.validate()?;
    fs::create_dir_all(state_dir)?;
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;

    let rendered =
        toml::to_string_pretty(cfg).map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
    let path = state_dir.join("projects.toml");
    let tmp = state_dir.join(format!(".projects.toml.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(rendered.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn load_optional_host_app_ids(state_dir: &Path) -> BTreeMap<String, u64> {
    let path = state_dir.join("host.toml");
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let Ok(cfg) = HostConfig::from_toml_str(&raw) else {
        return BTreeMap::new();
    };
    cfg.github
        .apps
        .into_iter()
        .filter(|(_, app)| app.app_id > 0)
        .map(|(owner, app)| (owner, app.app_id))
        .collect()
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

fn emit_toggle_report(report: &ToggleProjectReport, json: bool) -> Result<(), ProjectCliError> {
    if json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        let state = if report.enabled { "enabled" } else { "paused" };
        println!("project '{}' is now {state}", report.project_id);
    }
    Ok(())
}
