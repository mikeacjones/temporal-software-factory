//! Unified `tsf` CLI command structure and dispatch.

use std::path::PathBuf;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use thiserror::Error;
use tsf_policy::config::{HostConfig, ProjectsConfig, RepoConfig, repo_config_json_schema};

use crate::auth::{AuthCommands, AuthError, run_auth_bootstrap};
use crate::build_id::current_build_id;
use crate::doctor::{DoctorArgs, DoctorError, run_doctor};
use crate::history::{ExportHistoryError, export_workflow_history};
use crate::replay::{
    ReplayVerifyError, collect_history_files, verify_live_running_workflows, verify_replay_files,
};
use crate::runs::{RunsArgs, RunsCliError, run_ctl_runs};
use crate::temporal::{TemporalConnectError, connect_temporal_client};

#[derive(Debug, Error)]
pub enum CliError {
    #[error("failed to compute BuildID: {0}")]
    BuildId(#[from] std::io::Error),

    #[error("configuration error in '{path}': {message}")]
    Config { path: PathBuf, message: String },

    #[error("{0}")]
    Replay(#[from] ReplayVerifyError),

    #[error("{0}")]
    Temporal(#[from] TemporalConnectError),

    #[error("{0}")]
    ExportHistory(#[from] ExportHistoryError),

    #[error("{0}")]
    Auth(#[from] AuthError),

    #[error("{0}")]
    Doctor(#[from] DoctorError),

    #[error("{0}")]
    Runs(#[from] RunsCliError),

    #[error("{0}")]
    Unsupported(String),
}

#[derive(Debug, Parser)]
#[command(name = "tsf", about = "Temporal Software Factory Orchestrator CLI")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the Temporal worker supervisor or offline/live replay verification.
    Worker(WorkerArgs),

    /// Control-plane operator utilities (`schema`, `build-id`, `validate-config`, `export-history`, `runs`).
    Ctl {
        #[command(subcommand)]
        command: CtlCommands,
    },

    /// Factory Keychain, local codesign, SSH signing, and credential bootstrap commands.
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },

    /// Verify host readiness (Keychain, softnet SUID, SSD floor, GitHub App, gh CLI),
    /// dual-CLI wire contracts, and CLI binary upgrades.
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
pub struct WorkerArgs {
    /// Verify workflow determinism against golden fixtures (and optionally live Running workflows).
    #[arg(long)]
    pub verify_replay: bool,

    /// Directory of snake_case WorkflowHistory JSON fixtures to verify.
    #[arg(long, default_value = "testdata/histories")]
    pub histories_dir: PathBuf,

    /// Explicit WorkflowHistory JSON file(s) to verify (overrides scanning --histories-dir).
    #[arg(long = "history")]
    pub history_files: Vec<PathBuf>,

    /// Also fetch and replay live `ExecutionStatus = 'Running'` workflows from Temporal.
    #[arg(long)]
    pub live: bool,

    /// Temporal envconfig profile name (default: factory).
    #[arg(long, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides --profile).
    #[arg(long)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long)]
    pub namespace: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum CtlCommands {
    /// Print the deterministic `BuildID` (`<ver>+<git12>[.dirty.<exe_sha8>]`) for this binary.
    BuildId,

    /// Print the `.tsf.toml` v1 JSON Schema to stdout.
    Schema,

    /// Validate `host.toml`, `projects.toml`, and/or `.tsf.toml` files.
    ValidateConfig(ValidateConfigArgs),

    /// Export a workflow's history as replay-compatible snake_case JSON (`WorkflowHistory::to_json`).
    ExportHistory(ExportHistoryArgs),

    /// Inspect and full-text search persisted Runs in `runs-ledger.db` (`list`, `show`, `search`).
    Runs(RunsArgs),
}

#[derive(Debug, Args)]
pub struct ValidateConfigArgs {
    /// Path to `host.toml`.
    #[arg(long)]
    pub host: Option<PathBuf>,

    /// Path to `projects.toml`.
    #[arg(long)]
    pub projects: Option<PathBuf>,

    /// Path to a repository `.tsf.toml`.
    #[arg(long)]
    pub repo: Option<PathBuf>,

    /// Project ID in `projects.toml` to cross-check `.tsf.toml` timeout ceilings against.
    #[arg(long)]
    pub project_id: Option<String>,
}

#[derive(Debug, Args)]
pub struct ExportHistoryArgs {
    /// Temporal Workflow ID to export.
    pub workflow_id: String,

    /// Output path for the exported snake_case WorkflowHistory JSON.
    #[arg(short = 'o', long = "output")]
    pub output: PathBuf,

    /// Temporal envconfig profile name (default: factory).
    #[arg(long, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides --profile).
    #[arg(long)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long)]
    pub namespace: Option<String>,
}

/// Parse CLI arguments with the dynamically computed `BuildID` stamped into `--version`.
pub fn parse_cli() -> Result<Cli, CliError> {
    let build_id = current_build_id()?;
    let cmd = Cli::command().version(build_id);
    let matches = cmd.get_matches();
    let cli = Cli::from_arg_matches(&matches).expect("clap argument extraction");
    Ok(cli)
}

/// Execute a parsed CLI command.
pub async fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Worker(args) => run_worker(args).await,
        Commands::Ctl { command } => run_ctl(command).await,
        Commands::Auth { command } => match command {
            AuthCommands::Bootstrap(args) => Ok(run_auth_bootstrap(args).await?),
        },
        Commands::Doctor(args) => run_doctor(args).await.map_err(CliError::from),
    }
}

async fn run_worker(args: WorkerArgs) -> Result<(), CliError> {
    if !args.verify_replay {
        return Err(CliError::Unsupported(
            "tsf worker daemon mode is implemented in ticket #26; pass --verify-replay for offline/live replay verification".into(),
        ));
    }

    let files = if !args.history_files.is_empty() {
        args.history_files
    } else if args.histories_dir.exists() {
        collect_history_files(&args.histories_dir)?
    } else {
        Vec::new()
    };

    let mut verified = 0usize;
    if !files.is_empty() {
        verified += verify_replay_files(&files).await?;
    } else if !args.live {
        return Err(ReplayVerifyError::NoHistories.into());
    }

    if args.live {
        let client = connect_temporal_client(
            args.address.as_deref(),
            args.namespace.as_deref(),
            &args.profile,
        )
        .await?;
        verified += verify_live_running_workflows(&client).await?;
    }

    println!("replay verified: {verified} workflow history(ies) passed");
    Ok(())
}

async fn run_ctl(command: CtlCommands) -> Result<(), CliError> {
    match command {
        CtlCommands::BuildId => {
            println!("{}", current_build_id()?);
            Ok(())
        }
        CtlCommands::Schema => {
            let schema = repo_config_json_schema();
            let rendered = serde_json::to_string_pretty(&schema)
                .expect("JSON schema serialization cannot fail");
            println!("{rendered}");
            Ok(())
        }
        CtlCommands::ValidateConfig(args) => run_validate_config(args),
        CtlCommands::ExportHistory(args) => {
            let client = connect_temporal_client(
                args.address.as_deref(),
                args.namespace.as_deref(),
                &args.profile,
            )
            .await?;
            let bytes_written =
                export_workflow_history(&client, &args.workflow_id, &args.output).await?;
            println!(
                "exported {} ({bytes_written} bytes) -> {}",
                args.workflow_id,
                args.output.display()
            );
            Ok(())
        }
        CtlCommands::Runs(args) => Ok(run_ctl_runs(args)?),
    }
}

fn run_validate_config(args: ValidateConfigArgs) -> Result<(), CliError> {
    if args.host.is_none() && args.projects.is_none() && args.repo.is_none() {
        return Err(CliError::Unsupported(
            "provide at least one of --host, --projects, or --repo".into(),
        ));
    }

    if let Some(host_path) = &args.host {
        let raw = std::fs::read_to_string(host_path).map_err(|e| CliError::Config {
            path: host_path.clone(),
            message: e.to_string(),
        })?;
        HostConfig::from_toml_str(&raw).map_err(|e| CliError::Config {
            path: host_path.clone(),
            message: e.to_string(),
        })?;
    }

    let projects_cfg = if let Some(projects_path) = &args.projects {
        let raw = std::fs::read_to_string(projects_path).map_err(|e| CliError::Config {
            path: projects_path.clone(),
            message: e.to_string(),
        })?;
        Some(
            ProjectsConfig::from_toml_str(&raw).map_err(|e| CliError::Config {
                path: projects_path.clone(),
                message: e.to_string(),
            })?,
        )
    } else {
        None
    };

    if let Some(repo_path) = &args.repo {
        let raw = std::fs::read_to_string(repo_path).map_err(|e| CliError::Config {
            path: repo_path.clone(),
            message: e.to_string(),
        })?;
        let repo_cfg = RepoConfig::from_toml_str(&raw).map_err(|e| CliError::Config {
            path: repo_path.clone(),
            message: e.to_string(),
        })?;

        if let (Some(projects), Some(project_id)) = (&projects_cfg, &args.project_id) {
            let project = projects
                .projects
                .iter()
                .find(|p| p.project_id == *project_id)
                .ok_or_else(|| CliError::Config {
                    path: repo_path.clone(),
                    message: format!("project_id '{project_id}' not found in projects.toml"),
                })?;
            repo_cfg
                .validate_against_project(project)
                .map_err(|e| CliError::Config {
                    path: repo_path.clone(),
                    message: e.to_string(),
                })?;
        }
    }

    println!("configuration valid");
    Ok(())
}
