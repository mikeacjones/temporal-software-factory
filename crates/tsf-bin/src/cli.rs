//! Unified `tsf` CLI command structure and dispatch.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use temporalio_client::{Client, NamespacedClient as _};
use thiserror::Error;
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::check::{
    LiveCheckEffectsPublisher, RunnerCheckRunConfig, RunnerCheckRunExecutor,
    RunnerReapOrphanExecutor,
};
use tsf_activities::execution_plan::LiveExecutionPlanResolver;
use tsf_activities::implement::{
    ImplementPublisherConfig, LiveImplementEffectsPublisher, LiveWorkItemContextFetcher,
};
use tsf_activities::reaper::LiveOrphanReconcileExecutor;
use tsf_activities::release_staging::{
    DefaultHostReleaseCommandRunner, KeychainAscClientProvider, LiveReleaseStagingExecutor,
    OrchestratorReleaseStagingConfig, OrchestratorReleaseStagingExecutor,
};
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher,
};
use tsf_activities::upstream_watch::{LiveUpstreamWatchConfig, LiveUpstreamWatchExecutor};
use tsf_activities::webhook::{
    FileProjectsProvider, GitHubWebhookReplayer, TemporalTriggerClient, WebhookProcessor,
};
use tsf_activities::{
    MaintenanceActivitiesImpl, OpsAlertSink, OrchestratorActivitiesImpl, ReporterOpsAlertSink,
    RunnerActivitiesImpl, TrustedReleaseActivitiesImpl, WebhookReplayExecutor,
};
use tsf_adapters::git_host::GitHost;
use tsf_adapters::github::{
    CheckPublishSurface, GitHubAppClient, HumanSurface, NoopNotifier, OpsFaultReporter,
    TerminalNotifier,
};
use tsf_adapters::github_git_host::GitHubGitHost;
use tsf_adapters::github_ticket_tracker::GitHubTicketTracker;
use tsf_adapters::keychain::{FactoryKeychain, SecretStore, default_state_dir};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig, default_cache_dir};
use tsf_adapters::runner_backend::RunnerBackendRegistry;
use tsf_adapters::ticket_tracker::TicketTracker;
use tsf_adapters::upstream_watch::UpstreamSourceClient;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{HostConfig, ProjectsConfig, RepoConfig};
use tsf_policy::harness::QuotaReserves;
use tsf_workflows::COORDINATOR_WORKFLOW_ID;

use crate::auth::{AuthCommands, AuthError, run_auth_bootstrap};
use crate::build_id::current_build_id;
use crate::ctl_contract::{
    ContractArgs, ContractCliError, SchemaArgs, run_ctl_contract, run_ctl_schema,
};
use crate::ctl_deploy::{DeployArgs, DeployError, DrainArgs, run_ctl_deploy, run_ctl_drain};
use crate::ctl_release::{ReleaseArgs, ReleaseCliError, run_ctl_release};
use crate::doctor::{DoctorArgs, DoctorError, run_doctor};
use crate::history::{ExportHistoryError, export_workflow_history};
use crate::ingress::{IngressArgs, IngressError, run_ingress_daemon};
use crate::project::{ProjectArgs, ProjectCliError, run_ctl_project};
use crate::replay::{
    ReplayVerifyError, collect_history_files, verify_live_running_workflows, verify_replay_files,
};
use crate::runs::{RunsArgs, RunsCliError, run_ctl_runs};
use crate::schedule::{ScheduleArgs, ScheduleCliError, run_ctl_schedule};
use crate::temporal::{TemporalConnectError, connect_temporal_client};
use crate::ui::cli::{ConsoleArgs, ConsoleCliError, run_console_command};
use crate::worker::{
    WorkerSupervisorConfig, WorkerSupervisorError, run_worker_supervisor_with_telemetry,
    spawn_unix_shutdown_listener,
};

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
    Worker(#[from] WorkerSupervisorError),

    #[error("{0}")]
    Ingress(#[from] IngressError),

    #[error("{0}")]
    Deploy(#[from] DeployError),

    #[error("{0}")]
    Project(#[from] ProjectCliError),

    #[error("{0}")]
    Schedule(#[from] ScheduleCliError),

    #[error("{0}")]
    Release(#[from] ReleaseCliError),

    #[error("{0}")]
    Console(#[from] ConsoleCliError),

    #[error("{0}")]
    Contract(#[from] ContractCliError),

    #[error("tsf-mcp-session error: {0}")]
    McpSession(String),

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

    /// Run the always-up dual-listener GitHub webhook (:7335) and headless Operator console API/health (:7334) daemon.
    Ingress(IngressArgs),

    /// Orchestrator operator utilities (`schema`, `build-id`, `validate-config`, `export-history`, `runs`, `project`, `deploy`, `drain`).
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

    /// Pair TSFConsole (native macOS / iOS / iPadOS Operator console) with the headless :7334 Bearer API.
    Console(ConsoleArgs),

    /// Serve the dedicated stdio JSON-RPC 2.0 MCP server (`tsf-mcp-session`) for an Interactive Agent Session.
    McpSession(McpSessionArgs),
}

#[derive(Debug, Args)]
pub struct McpSessionArgs {
    /// Interactive session ID (`ses_*`).
    #[arg(long)]
    pub session_id: String,

    /// Active interactive turn ID (`trn_*`, required for `session_propose_action`).
    #[arg(long)]
    pub turn_id: Option<String>,

    /// Immutable session trust profile (`host_onboarding`|`host_bootstrap`|`repo_onboarding`|`pipeline_authoring`|`project_assist`).
    #[arg(long)]
    pub profile: String,

    /// Optional workspace root confining `session_read_file`, `session_search_code`, and `session_git_*`.
    #[arg(long)]
    pub workspace_root: Option<PathBuf>,

    /// Host state directory (`~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Explicit path to `runs-ledger.db` (defaults to `<state_dir>/runs-ledger.db`).
    #[arg(long)]
    pub ledger: Option<PathBuf>,

    /// Authorized principal bound onto created `ApprovalManifest`s.
    #[arg(long)]
    pub authorized_principal: Option<String>,

    /// Optional project ID scope for watches, releases, and features queries.
    #[arg(long)]
    pub project_id: Option<String>,

    /// Optional mounted host-broker Unix domain socket path (`/run/tsf-mcp/broker.sock`).
    /// When set, forwards JSON-RPC 2.0 stdio directly to the host [`McpSessionHostBroker`]
    /// instead of opening a container-local `runs-ledger.db`.
    #[arg(long)]
    pub broker_socket: Option<PathBuf>,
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

    /// Host state directory (`~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Optional on-disk golden CLI contract fixtures directory checked on startup when CLI binary
    /// versions drifted (defaults to built-in compile-time embedded fixtures when omitted).
    #[arg(long)]
    pub contracts_dir: Option<PathBuf>,

    /// Override Stage-A runner graceful shutdown window in seconds (default: `2400` = 40m).
    #[arg(long)]
    pub drain_timeout_secs: Option<u64>,

    /// Disable polling `runner-macos` queue (useful when `macos_slots = 0`).
    #[arg(long)]
    pub disable_runner_macos: bool,
}

#[derive(Debug, Subcommand)]
pub enum CtlCommands {
    /// Print the deterministic `BuildID` (`<ver>+<git12>[.dirty.<exe_sha8>]`) for this binary.
    BuildId,

    /// Print the `.tsf.toml` v1 (`--target repo-config`, default) or Console API (`--target console-api`) JSON Schema to stdout.
    Schema(SchemaArgs),

    /// Export golden Console API contract fixtures (`export-fixtures --out <dir>`).
    Contract(ContractArgs),

    /// Validate `host.toml`, `projects.toml`, and/or `.tsf.toml` files.
    ValidateConfig(ValidateConfigArgs),

    /// Export a workflow's history as replay-compatible snake_case JSON (`WorkflowHistory::to_json`).
    ExportHistory(ExportHistoryArgs),

    /// Inspect and full-text search persisted Runs in `runs-ledger.db` (`list`, `show`, `search`).
    Runs(RunsArgs),

    /// Onboard, list, pause, resume, and check readiness of enrolled Projects (`onboard`, `list`, `pause`, `resume`, `readiness`).
    Project(ProjectArgs),

    /// Inspect, trigger, reassess, retry, pause, and resume Temporal Schedules (`list`, `trigger`, `reassess`, `retry`, `pause`, `resume`).
    Schedule(ScheduleArgs),

    /// Explicitly stage, inspect, or restage pre-tag iOS / `SpokenShelf` releases (`stage`, `status`, `restage`).
    Release(ReleaseArgs),

    /// Build, codesign on a fresh Mach-O inode, verify golden + live replay, rename, and kickstart `tsf worker` (plus `tsf ingress` when loaded).
    Deploy(DeployArgs),

    /// Cleanly quiesce `tsf worker` via `launchctl bootout` for Temporal SQLite maintenance.
    Drain(DrainArgs),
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
        Commands::Ingress(args) => {
            let state_dir = args.state_dir.clone().or_else(|| default_state_dir().ok());
            let ops_sink = state_dir.as_deref().and_then(build_ops_alert_sink);
            Ok(run_ingress_daemon(args, ops_sink).await?)
        }
        Commands::Ctl { command } => run_ctl(command).await,
        Commands::Auth { command } => match command {
            AuthCommands::Bootstrap(args) => Ok(run_auth_bootstrap(args).await?),
        },
        Commands::Doctor(args) => run_doctor(args).await.map_err(CliError::from),
        Commands::Console(args) => Ok(run_console_command(args).await?),
        Commands::McpSession(args) => run_mcp_session(args).await,
    }
}

async fn run_mcp_session(args: McpSessionArgs) -> Result<(), CliError> {
    if let Some(broker_socket) = args.broker_socket {
        return tokio::task::spawn_blocking(move || {
            let stdin = std::io::BufReader::new(std::io::stdin());
            let stdout = std::io::stdout();
            tsf_adapters::mcp_session::proxy_stdio_to_broker_socket_blocking(
                &broker_socket,
                stdin,
                stdout,
            )
        })
        .await
        .map_err(|e| CliError::McpSession(format!("broker proxy task failed: {e}")))?
        .map_err(|e| CliError::McpSession(format!("broker socket proxy failed: {e}")));
    }

    let profile = tsf_adapters::mcp_session::parse_session_profile_str(&args.profile).ok_or_else(
        || {
            CliError::McpSession(format!(
                "invalid session profile '{}'; expected host_onboarding (or host_bootstrap), repo_onboarding, pipeline_authoring, or project_assist",
                args.profile
            ))
        },
    )?;

    let state_dir = args.state_dir.or_else(|| default_state_dir().ok());
    let ledger_path = match args.ledger {
        Some(path) => path,
        None => {
            let dir = state_dir
                .clone()
                .ok_or_else(|| CliError::McpSession("unable to determine state_dir for runs-ledger.db".into()))?;
            dir.join("runs-ledger.db")
        }
    };

    let ledger = RunsLedger::open(&ledger_path)
        .map_err(|e| CliError::McpSession(format!("failed to open {}: {e}", ledger_path.display())))?;
    let principal = args
        .authorized_principal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            ledger
                .get_interactive_session(&args.session_id)
                .ok()
                .flatten()
                .map(|s| format!("device:{}", s.created_by_device))
        })
        .unwrap_or_else(|| format!("session:{}", args.session_id));

    let mut ctx =
        tsf_adapters::mcp_session::McpSessionContext::new(args.session_id, profile, principal);
    if let Some(turn_id) = args.turn_id {
        ctx = ctx.with_turn_id(turn_id);
    }
    if let Some(project_id) = args.project_id {
        ctx = ctx.with_project_id(project_id);
    }
    if let Some(workspace_root) = args.workspace_root {
        ctx = ctx.with_workspace_root(workspace_root);
    }
    if let Some(state_dir) = state_dir {
        ctx = ctx.with_state_dir(state_dir);
    }

    let server = tsf_adapters::mcp_session::McpSessionServer::new(ctx, Arc::new(Mutex::new(ledger)));
    tokio::task::spawn_blocking(move || {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        server.serve_stdio_blocking(stdin.lock(), stdout.lock())
    })
    .await
    .map_err(|e| CliError::McpSession(format!("stdio server task failed: {e}")))?
    .map_err(|e| CliError::McpSession(e.to_string()))
}

async fn run_worker(args: WorkerArgs) -> Result<(), CliError> {
    if !args.verify_replay {
        return run_worker_daemon(args).await;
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

async fn run_worker_daemon(args: WorkerArgs) -> Result<(), CliError> {
    let build_id = current_build_id()?;
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir().map_err(|e| CliError::Unsupported(e.to_string()))?,
    };
    let client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await?;
    let namespace = client.namespace();

    let host_cfg = std::fs::read_to_string(state_dir.join("host.toml"))
        .ok()
        .and_then(|raw| HostConfig::from_toml_str(&raw).ok());
    let cache_dir = default_cache_dir().unwrap_or_else(|_| state_dir.join("cache"));

    let ops_sink = build_ops_alert_sink(&state_dir);
    let webhook_replayer = build_webhook_replayer(&state_dir, client.clone(), ops_sink.clone());

    let mut cfg =
        WorkerSupervisorConfig::production(build_id, namespace.clone(), state_dir.clone());
    cfg.cache_dir = cache_dir.clone();
    if let Some(hc) = &host_cfg {
        cfg.coordinator_budget = CapacityBudget::from(hc);
    }
    cfg.contracts_dir = args.contracts_dir;
    if let Some(secs) = args.drain_timeout_secs {
        cfg.runner_graceful_shutdown_period = Duration::from_secs(secs);
    }
    if args.disable_runner_macos {
        cfg.enable_runner_macos = false;
    }
    cfg.ops_sink = ops_sink.clone();

    let gh_client: Option<Arc<GitHubAppClient>> = host_cfg.as_ref().and_then(|hc| {
        if hc.github.apps.is_empty() {
            return None;
        }
        let kc = Arc::new(FactoryKeychain::in_dir(&state_dir));
        GitHubAppClient::new(hc.github.apps.clone(), kc)
            .ok()
            .map(Arc::new)
    });

    let shared_ledger = match RunsLedger::open(state_dir.join("runs-ledger.db")) {
        Ok(l) => Some(Arc::new(Mutex::new(l))),
        Err(err) => {
            tracing::error!(
                path = %state_dir.join("runs-ledger.db").display(),
                error = %err,
                "failed to open runs-ledger.db on worker startup (TartLinux VM launches will fail closed without durable ownership ledger)"
            );
            None
        }
    };

    let runner_backend_registry: Option<Arc<RunnerBackendRegistry>> = host_cfg.as_ref().map(|hc| {
        Arc::new(RunnerBackendRegistry::from_host_config_with_ledger(
            hc,
            None,
            None,
            None,
            shared_ledger.clone(),
        ))
    });

    let mut docker_cfg = DockerRunnerConfig::default();
    if std::env::var_os(tsf_adapters::runner::LINUX_RUNNER_IMAGE_ENV).is_none()
        && let Some(hc) = &host_cfg
        && let Some(primary_image) = hc
            .effective_runner_platforms()
            .into_iter()
            .filter(|p| p.adapter == tsf_policy::config::RunnerAdapterKind::Docker)
            .find_map(|p| p.image)
    {
        docker_cfg.image = primary_image;
    }
    let docker = DockerRunner::new(docker_cfg);
    let mut check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), docker.clone());
    let mut adv_cfg = tsf_activities::adversarial::RunnerAdversarialStage1Config::new(
        state_dir.clone(),
        cache_dir.clone(),
        docker.clone(),
    );
    if let Some(hc) = &host_cfg {
        check_cfg.free_ssd_floor_gib = u64::from(hc.capacity.free_ssd_floor_gib);
        adv_cfg.free_ssd_floor_gib = u64::from(hc.capacity.free_ssd_floor_gib);
    }
    check_cfg.github_client = gh_client.clone();
    adv_cfg.github_client = gh_client.clone();
    check_cfg.ledger = shared_ledger.clone();
    adv_cfg.ledger = shared_ledger.clone();
    check_cfg.runner_backend_registry = runner_backend_registry.clone();
    adv_cfg.runner_backend_registry = runner_backend_registry.clone();

    let mut linux_reap_exec = RunnerReapOrphanExecutor::new(docker.clone(), cache_dir.clone());
    if let Some(ref reg) = runner_backend_registry {
        linux_reap_exec = linux_reap_exec.with_runner_backend_registry(Arc::clone(reg));
    }
    if let Some(ref ledger) = shared_ledger {
        linux_reap_exec = linux_reap_exec.with_ledger(Arc::clone(ledger));
    }

    let mut runner_impl = RunnerActivitiesImpl::with_drain_flag(cfg.drain_deadline_expired.clone())
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(check_cfg)))
        .with_adversarial_executor(Arc::new(
            tsf_activities::adversarial::RunnerAdversarialStage1Executor::new(adv_cfg),
        ))
        .with_reap_executor(Arc::new(linux_reap_exec));

    let mut tart_cfg = tsf_adapters::tart_runner::TartRunnerConfig {
        runner_caches_dir: Some(cache_dir.join("runner-caches")),
        ..Default::default()
    };
    if let Some(hc) = &host_cfg
        && !hc.capacity.tart_base_image.trim().is_empty()
    {
        tart_cfg.base_image = hc.capacity.tart_base_image.clone();
    }
    let tart = tsf_adapters::tart_runner::TartRunner::new(tart_cfg);
    let mut macos_check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), tart.clone());
    let mut macos_adv_cfg = tsf_activities::adversarial::RunnerAdversarialStage1Config::new(
        state_dir.clone(),
        cache_dir.clone(),
        tart.clone(),
    );
    if let Some(hc) = &host_cfg {
        macos_check_cfg.free_ssd_floor_gib = u64::from(hc.capacity.free_ssd_floor_gib);
        macos_adv_cfg.free_ssd_floor_gib = u64::from(hc.capacity.free_ssd_floor_gib);
    }
    macos_check_cfg.github_client = gh_client.clone();
    macos_adv_cfg.github_client = gh_client.clone();
    macos_check_cfg.ledger = shared_ledger.clone();
    macos_adv_cfg.ledger = shared_ledger.clone();
    macos_check_cfg.runner_backend_registry = runner_backend_registry.clone();
    macos_adv_cfg.runner_backend_registry = runner_backend_registry.clone();
    let mut macos_reap_exec = RunnerReapOrphanExecutor::new(tart.clone(), cache_dir.clone());
    if let Some(ref reg) = runner_backend_registry {
        macos_reap_exec = macos_reap_exec.with_runner_backend_registry(Arc::clone(reg));
    }
    if let Some(ref ledger) = shared_ledger {
        macos_reap_exec = macos_reap_exec.with_ledger(Arc::clone(ledger));
    }
    let mut macos_runner_impl =
        RunnerActivitiesImpl::with_drain_flag(cfg.drain_deadline_expired.clone())
            .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(macos_check_cfg)))
            .with_adversarial_executor(Arc::new(
                tsf_activities::adversarial::RunnerAdversarialStage1Executor::new(macos_adv_cfg),
            ))
            .with_reap_executor(Arc::new(macos_reap_exec));

    if let Some(ledger) = &shared_ledger {
        let host_home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.clone());
        let mut agent_cfg = RunnerAgentRunConfig::new(
            state_dir.clone(),
            cache_dir.clone(),
            host_home.clone(),
            docker.clone(),
            Arc::clone(ledger),
        );
        if let Some(hc) = &host_cfg {
            agent_cfg.free_ssd_floor_gib = u64::from(hc.capacity.free_ssd_floor_gib);
            agent_cfg.max_concurrent_agy = hc.capacity.max_concurrent_agy;
            agent_cfg.max_concurrent_claude = hc.capacity.max_concurrent_claude;
            agent_cfg.max_concurrent_codex = hc.capacity.max_concurrent_codex;
            agent_cfg.quota_reserves = QuotaReserves::from(&hc.capacity);
            agent_cfg.committer_name = hc.signing.committer_name.clone();
            agent_cfg.committer_email = hc.signing.committer_email.clone();
        }
        agent_cfg.github_client = gh_client.clone();
        agent_cfg.secret_store = Some(Arc::new(FactoryKeychain::in_dir(&state_dir)));
        agent_cfg.embedded_linux_musl_relay =
            Some(Arc::from(crate::relay_assets::EMBEDDED_LINUX_MUSL_RELAY));
        agent_cfg.runner_backend_registry = runner_backend_registry.clone();
        runner_impl =
            runner_impl.with_agent_executor(Arc::new(RunnerAgentRunExecutor::new(agent_cfg)));

        let mut macos_agent_cfg = RunnerAgentRunConfig::new(
            state_dir.clone(),
            cache_dir.clone(),
            host_home,
            tart.clone(),
            Arc::clone(ledger),
        );
        if let Some(hc) = &host_cfg {
            macos_agent_cfg.free_ssd_floor_gib = u64::from(hc.capacity.free_ssd_floor_gib);
            macos_agent_cfg.max_concurrent_agy = hc.capacity.max_concurrent_agy;
            macos_agent_cfg.max_concurrent_claude = hc.capacity.max_concurrent_claude;
            macos_agent_cfg.max_concurrent_codex = hc.capacity.max_concurrent_codex;
            macos_agent_cfg.quota_reserves = QuotaReserves::from(&hc.capacity);
            macos_agent_cfg.committer_name = hc.signing.committer_name.clone();
            macos_agent_cfg.committer_email = hc.signing.committer_email.clone();
        }
        macos_agent_cfg.github_client = gh_client.clone();
        macos_agent_cfg.secret_store = Some(Arc::new(FactoryKeychain::in_dir(&state_dir)));
        macos_agent_cfg.embedded_macos_darwin_relay =
            Some(Arc::from(crate::relay_assets::EMBEDDED_MACOS_DARWIN_RELAY));
        macos_agent_cfg.runner_backend_registry = runner_backend_registry.clone();
        macos_runner_impl = macos_runner_impl
            .with_agent_executor(Arc::new(RunnerAgentRunExecutor::new(macos_agent_cfg)));
    }
    cfg.macos_runner_activities = Some(macos_runner_impl);

    let mut orch_impl = OrchestratorActivitiesImpl::default();
    if let (Some(hc), Some(reg)) = (&host_cfg, &runner_backend_registry) {
        let mut plan_resolver =
            LiveExecutionPlanResolver::new(state_dir.clone(), Arc::clone(reg), hc)
                .with_sync_mirror_if_missing(true);
        if let Some(gh) = &gh_client {
            plan_resolver = plan_resolver.with_github_client(Some(Arc::clone(gh)));
        }
        orch_impl = orch_impl.with_execution_plan_resolver(Arc::new(plan_resolver));
    }
    if let Some(sink) = &ops_sink {
        orch_impl = orch_impl.with_ops_sink(Arc::clone(sink));
    }
    let mut cache_pruner = None;
    if let Some(ledger) = shared_ledger {
        orch_impl = orch_impl.with_ledger(Arc::clone(&ledger));
        let mut session_docker_cfg =
            tsf_adapters::session_runtime::DockerSessionContainerConfig::default()
                .with_state_dir(&state_dir)
                .with_ledger(Arc::clone(&ledger))
                .with_egress_network(
                    tsf_adapters::session_runtime::DEFAULT_BOOTSTRAP_EGRESS_NETWORK,
                )
                .with_turn_timeout(tsf_adapters::session_runtime::DEFAULT_SESSION_TURN_TIMEOUT);
        if let Ok(container_tsf_bin) = std::env::var("TSF_CONTAINER_TSF_BIN") {
            let trimmed = container_tsf_bin.trim();
            if !trimmed.is_empty() {
                session_docker_cfg = session_docker_cfg.with_tsf_bin_container_path(trimmed);
            }
        }
        if let Ok(host_tsf_bin) = std::env::var("TSF_CONTAINER_TSF_BIN_HOST_MOUNT") {
            let trimmed = host_tsf_bin.trim();
            if !trimmed.is_empty() {
                session_docker_cfg =
                    session_docker_cfg.with_tsf_bin_host_mount(PathBuf::from(trimmed));
            }
        } else {
            let staged_linux_bin = state_dir.join("bin").join("tsf-linux");
            if staged_linux_bin.is_file() {
                session_docker_cfg = session_docker_cfg.with_tsf_bin_host_mount(staged_linux_bin);
            }
        }
        let session_caps = host_cfg
            .as_ref()
            .map(|hc| tsf_adapters::session_runtime::SessionConcurrencyCaps {
                max_concurrent_agy: hc.capacity.max_concurrent_agy as usize,
                max_concurrent_codex: hc.capacity.max_concurrent_codex as usize,
                max_concurrent_claude: hc.capacity.max_concurrent_claude as usize,
            })
            .unwrap_or_default();
        let mut session_turn_exec =
            tsf_adapters::session_runtime::RunnerSessionTurnExecutor::new(Arc::new(
                tsf_adapters::runner::DockerRunner::new(
                    tsf_adapters::runner::DockerRunnerConfig::default(),
                ),
            ))
            .with_docker_config(session_docker_cfg);
        if let Ok(tart_mcp_bin) = std::env::var("TSF_TART_MCP_CLIENT_BIN") {
            let trimmed = tart_mcp_bin.trim();
            if !trimmed.is_empty() {
                session_turn_exec =
                    session_turn_exec.with_tart_mcp_client_bin(PathBuf::from(trimmed));
            }
        } else if cfg!(target_os = "macos")
            && let Ok(host_exe) = std::env::current_exe()
            && host_exe.is_file()
        {
            session_turn_exec = session_turn_exec.with_tart_mcp_client_bin(host_exe);
        }
        if let Some(reg) = &runner_backend_registry {
            session_turn_exec = session_turn_exec.with_runner_backend_registry(Arc::clone(reg));
        }
        let mut session_runtime_builder =
            tsf_adapters::session_runtime::InteractiveSessionRuntime::new(
                Arc::clone(&ledger),
                &state_dir,
                Arc::new(session_turn_exec),
            )
            .with_concurrency_caps(session_caps);
        if let Some(reg) = &runner_backend_registry {
            session_runtime_builder =
                session_runtime_builder.with_runner_backend_registry(Arc::clone(reg));
        }
        let session_runtime = Arc::new(session_runtime_builder);
        orch_impl = orch_impl.with_interactive_session_runtime(session_runtime);
        let human_surface_opt: Option<Arc<dyn HumanSurface>> = gh_client
            .as_ref()
            .map(|c| Arc::clone(c) as Arc<dyn HumanSurface>);
        let mut pruner = tsf_activities::prune::LiveCacheArchivePruneExecutor::for_host(
            state_dir.clone(),
            cache_dir.clone(),
            Arc::clone(&ledger),
            human_surface_opt.clone(),
        );
        if let Some(hc) = &host_cfg {
            const GIB_BYTES: u64 = 1024 * 1024 * 1024;
            pruner = pruner.with_default_ceilings(
                u64::from(hc.capacity.runner_cache_ceiling_gib).saturating_mul(GIB_BYTES),
                u64::from(hc.capacity.run_archive_ceiling_gib).saturating_mul(GIB_BYTES),
            );
        }
        cache_pruner = Some(Arc::new(pruner));

        let app_ids_for_breaker = host_cfg
            .as_ref()
            .map(|hc| hc.github.app_ids_by_owner())
            .unwrap_or_default();
        let circuit_breaker = Arc::new(
            tsf_activities::automerge::AutonomyCircuitBreakerController::new(
                state_dir.clone(),
                Arc::clone(&ledger),
                Arc::new(tsf_activities::automerge::LiveGhRulesetProtectionReconciler::default()),
                ops_sink.clone(),
                app_ids_for_breaker.clone(),
            ),
        );

        let git_host_opt: Option<Arc<dyn GitHost>> = gh_client.as_ref().map(|gh| {
            Arc::new(
                GitHubGitHost::new(Arc::clone(gh))
                    .with_app_integration_ids(app_ids_for_breaker.clone()),
            ) as Arc<dyn GitHost>
        });
        let ticket_tracker_opt: Option<Arc<dyn TicketTracker>> = gh_client
            .as_ref()
            .map(|gh| Arc::new(GitHubTicketTracker::new(Arc::clone(gh))) as Arc<dyn TicketTracker>);

        // Build multi-provider GitHost & TicketTracker registries from `host.toml` + Keychain
        // so production workers independently serve GitHub, Forgejo, and hybrid Projects (`P4H`).
        let mut git_hosts_registry: std::collections::BTreeMap<
            tsf_policy::identity::GitHostId,
            Arc<dyn GitHost>,
        > = std::collections::BTreeMap::new();
        let mut ticket_trackers_registry: std::collections::BTreeMap<
            tsf_policy::identity::TicketTrackerId,
            Arc<dyn TicketTracker>,
        > = std::collections::BTreeMap::new();
        if let Some(gh_host) = git_host_opt.as_ref() {
            git_hosts_registry.insert(gh_host.host_id().clone(), Arc::clone(gh_host));
        }
        if let Some(gh_tracker) = ticket_tracker_opt.as_ref() {
            ticket_trackers_registry.insert(gh_tracker.tracker_id().clone(), Arc::clone(gh_tracker));
        }
        if let Some(hc) = host_cfg.as_ref() {
            let kc = Arc::new(FactoryKeychain::in_dir(&state_dir));
            for (id, cfg) in &hc.git_hosts {
                if cfg.adapter == tsf_policy::config::GitHostAdapterKind::Forgejo
                    && let Some(base_url) = cfg
                        .base_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    && let Ok(host_id) = tsf_policy::identity::GitHostId::new(id)
                    && let Ok(mut fclient) = tsf_adapters::forgejo_client::ForgejoClient::new(base_url)
                {
                    let token_acct = cfg
                        .credential_account
                        .clone()
                        .unwrap_or_else(|| format!("forgejo-factory-token-{id}"));
                    if let Ok(tok) = kc.read_secret(&token_acct)
                        && let Ok(tok_s) = std::str::from_utf8(&tok)
                        && !tok_s.trim().is_empty()
                    {
                        fclient = fclient.with_factory_token(tok_s.trim());
                    }
                    let op_acct = format!("forgejo-operator-token-{id}");
                    if let Ok(op_tok) = kc.read_secret(&op_acct)
                        && let Ok(op_s) = std::str::from_utf8(&op_tok)
                        && !op_s.trim().is_empty()
                    {
                        fclient = fclient.with_operator_token(op_s.trim());
                    }
                    git_hosts_registry.insert(
                        host_id.clone(),
                        Arc::new(tsf_adapters::forgejo_git_host::ForgejoGitHost::new(
                            host_id,
                            Arc::new(fclient),
                        )) as Arc<dyn GitHost>,
                    );
                }
            }
            for (id, cfg) in &hc.ticket_trackers {
                if cfg.adapter == tsf_policy::config::TicketTrackerAdapterKind::Forgejo
                    && let Some(base_url) = cfg
                        .base_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    && let Ok(tracker_id) = tsf_policy::identity::TicketTrackerId::new(id)
                    && let Ok(mut fclient) = tsf_adapters::forgejo_client::ForgejoClient::new(base_url)
                {
                    let token_acct = cfg
                        .credential_account
                        .clone()
                        .unwrap_or_else(|| format!("forgejo-factory-token-{id}"));
                    if let Ok(tok) = kc.read_secret(&token_acct)
                        && let Ok(tok_s) = std::str::from_utf8(&tok)
                        && !tok_s.trim().is_empty()
                    {
                        fclient = fclient.with_factory_token(tok_s.trim());
                    }
                    ticket_trackers_registry.insert(
                        tracker_id.clone(),
                        Arc::new(
                            tsf_adapters::forgejo_ticket_tracker::ForgejoTicketTracker::new(
                                tracker_id,
                                Arc::new(fclient),
                            ),
                        ) as Arc<dyn TicketTracker>,
                    );
                }
            }
        }

        let gh_surface: Option<Arc<dyn CheckPublishSurface>> = gh_client
            .as_ref()
            .map(|c| Arc::clone(c) as Arc<dyn CheckPublishSurface>);
        let mut check_publisher = LiveCheckEffectsPublisher::new(
            Arc::clone(&ledger),
            gh_surface.clone(),
            ops_sink.clone(),
        )
        .with_state_dir(state_dir.clone())
        .with_circuit_breaker(Arc::clone(&circuit_breaker))
        .with_git_hosts(git_hosts_registry.clone());
        if let Some(gh) = gh_client.as_ref() {
            check_publisher =
                check_publisher.with_human_surface(Arc::clone(gh) as Arc<dyn HumanSurface>);
        }
        if let Some(git_host) = git_host_opt.as_ref() {
            check_publisher = check_publisher.with_git_host(Arc::clone(git_host));
        }
        orch_impl = orch_impl
            .with_check_publisher(Arc::new(check_publisher))
            .with_adversarial_publisher(Arc::new(
                tsf_activities::adversarial::LiveAdversarialEffectsPublisher::new(
                    tsf_activities::adversarial::AdversarialPublisherConfig {
                        ledger: Arc::clone(&ledger),
                        github: gh_surface,
                        ops_sink: ops_sink.clone(),
                    },
                )
                .with_state_dir(state_dir.clone())
                .with_git_hosts(git_hosts_registry.clone())
                .with_ticket_trackers(ticket_trackers_registry.clone()),
            ));

        if let Some(gh) = gh_client {
            let human_surface: Arc<dyn HumanSurface> = Arc::clone(&gh) as Arc<dyn HumanSurface>;
            orch_impl = orch_impl.with_rework_context_fetcher(Arc::new(
                tsf_activities::rework::LiveReworkContextFetcher::new_multi_provider(
                    state_dir.clone(),
                    Arc::clone(&ledger),
                    human_surface_opt.or_else(|| Some(Arc::clone(&human_surface))),
                    git_hosts_registry.clone(),
                    ticket_trackers_registry.clone(),
                )
                .with_github_app_client(Arc::clone(&gh)),
            ));
            orch_impl = orch_impl
                .with_review_context_fetcher(Arc::new(
                    LiveReviewContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        Some(Arc::clone(&human_surface)),
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    )
                    .with_github_app_client(Arc::clone(&gh)),
                ))
                .with_adversarial_stage2_context_fetcher(Arc::new(
                    tsf_activities::adversarial::LiveAdversarialStage2ContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        Some(Arc::clone(&human_surface)),
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    )
                    .with_github_app_client(Arc::clone(&gh)),
                ))
                .with_autonomous_merge_executor(Arc::new({
                    let mut exec = tsf_activities::automerge::LiveAutonomousMergeExecutor::new(
                        tsf_activities::automerge::LiveAutonomousMergeExecutorConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            trigger_client: Some(Arc::new(
                                tsf_activities::webhook::TemporalTriggerClient::new(client.clone())
                                    .with_coordinator(tsf_workflows::COORDINATOR_WORKFLOW_ID),
                            )),
                        },
                    );
                    if let Some(git_host) = git_host_opt.as_ref() {
                        exec = exec.with_git_host(Arc::clone(git_host));
                    }
                    if let Some(hc) = &host_cfg {
                        exec = exec.with_clean_rebase_signer(
                            tsf_activities::automerge::CleanRebaseSigningConfig {
                                secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                                signing_key_account: hc
                                    .signing
                                    .ssh_signing_keychain_account
                                    .clone(),
                                committer_name: hc.signing.committer_name.clone(),
                                committer_email: hc.signing.committer_email.clone(),
                                github_app_client: Arc::clone(&gh),
                                git_remote_base_url: None,
                            },
                        );
                    }
                    exec
                }))
                .with_review_publisher(Arc::new(
                    LiveReviewEffectsPublisher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        Some(Arc::clone(&human_surface)),
                        ops_sink.clone(),
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ));

            let trigger_client: Arc<dyn tsf_activities::webhook::WebhookTriggerClient> =
                Arc::new(
                    TemporalTriggerClient::new(client.clone())
                        .with_coordinator(COORDINATOR_WORKFLOW_ID),
                );
            orch_impl = orch_impl
                .with_context_fetcher(Arc::new(LiveWorkItemContextFetcher::new_multi_provider(
                    state_dir.clone(),
                    Arc::clone(&ledger),
                    Some(Arc::clone(&human_surface)),
                    git_hosts_registry.clone(),
                    ticket_trackers_registry.clone(),
                )))
                .with_explore_context_fetcher(Arc::new(
                    tsf_activities::explore::LiveExploreContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        Some(Arc::clone(&human_surface)),
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_explore_publisher(Arc::new(
                    tsf_activities::explore::LiveExploreEffectsPublisher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        Some(Arc::clone(&human_surface)),
                        ops_sink.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_decompose_executor(Arc::new({
                    let mut exec = tsf_activities::decompose::LiveDecomposeExecutor::new(
                        tsf_activities::decompose::LiveDecomposeConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            trigger_client: Some(Arc::clone(&trigger_client)),
                            ops_sink: ops_sink.clone(),
                        },
                    );
                    if let Some(tracker) = ticket_tracker_opt.as_ref() {
                        exec = exec.with_ticket_tracker(Arc::clone(tracker));
                    }
                    exec
                }));
            match UpstreamSourceClient::new(Some(state_dir.clone())) {
                Ok(upstream_client) => {
                    let kc = FactoryKeychain::in_dir(&state_dir);
                    let upstream_client = upstream_client.with_pat_from_secret_store(&kc);
                    orch_impl = orch_impl.with_upstream_watch_executor(Arc::new(
                        LiveUpstreamWatchExecutor::new(LiveUpstreamWatchConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            upstream_client,
                            git_remote_base_url: None,
                        }),
                    ));
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to initialize UpstreamSourceClient; upstream watch activities disabled"
                    );
                }
            }
            if let Some(hc) = &host_cfg {
                let app_ids_by_owner = hc.github.app_ids_by_owner();
                orch_impl = orch_impl.with_implement_publisher(Arc::new(
                    LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
                        state_dir: state_dir.clone(),
                        ledger: Arc::clone(&ledger),
                        github: Arc::clone(&human_surface),
                        secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                        signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                        committer_name: hc.signing.committer_name.clone(),
                        committer_email: hc.signing.committer_email.clone(),
                        git_remote_base_url: None,
                        raw_artifact_url_base: None,
                        ops_sink: ops_sink.clone(),
                    })
                    .with_git_hosts(git_hosts_registry.clone())
                    .with_ticket_trackers(ticket_trackers_registry.clone())
                    .with_circuit_breaker(Arc::clone(&circuit_breaker)),
                ));
                orch_impl = orch_impl.with_provision_repository(Arc::new(
                    tsf_activities::inception::LiveProvisionRepositoryExecutor::new(
                        tsf_activities::inception::LiveProvisionRepositoryConfig {
                            state_dir: state_dir.clone(),
                            github: Arc::clone(&human_surface),
                            secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                            signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                            committer_name: hc.signing.committer_name.clone(),
                            committer_email: hc.signing.committer_email.clone(),
                            gh_bin: None,
                            git_remote_base_url: None,
                            app_integration_id: None,
                        },
                    )
                    .with_app_ids_by_owner(app_ids_by_owner)
                    .with_trigger_client(Arc::clone(&trigger_client)),
                ));
                orch_impl = orch_impl.with_wayfinder_executor(Arc::new(
                    tsf_activities::wayfinder::LiveWayfinderExecutor::new(
                        tsf_activities::wayfinder::LiveWayfinderConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                            signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                            committer_name: hc.signing.committer_name.clone(),
                            committer_email: hc.signing.committer_email.clone(),
                            git_remote_base_url: None,
                            trigger_client: Some(trigger_client),
                            ops_sink: ops_sink.clone(),
                        },
                    ),
                ));
                let public_release_exec = Arc::new(
                    tsf_activities::public_release::LivePublicReleaseExecutor::new(
                        tsf_activities::public_release::LivePublicReleaseConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                            signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                            committer_name: hc.signing.committer_name.clone(),
                            committer_email: hc.signing.committer_email.clone(),
                            gh_bin: None,
                            git_remote_base_url: None,
                            git_host_override: None,
                        },
                    ),
                );
                orch_impl = orch_impl
                    .with_public_release_executor(
                        Arc::clone(&public_release_exec)
                            as Arc<dyn tsf_activities::public_release::PublicReleaseExecutor>,
                    )
                    .with_release_staging_executor(Arc::new(
                        OrchestratorReleaseStagingExecutor::new(OrchestratorReleaseStagingConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                            signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                            committer_name: hc.signing.committer_name.clone(),
                            committer_email: hc.signing.committer_email.clone(),
                            git_remote_base_url: None,
                            public_release: public_release_exec,
                        }),
                    ))
                    .with_release_steward_executor(Arc::new(
                        tsf_activities::release_pipeline::LiveLibraryReleaseExecutor::new(
                            tsf_activities::release_pipeline::LiveLibraryReleaseConfig {
                                state_dir: state_dir.clone(),
                                ledger: Arc::clone(&ledger),
                                secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                                signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                                committer_name: hc.signing.committer_name.clone(),
                                committer_email: hc.signing.committer_email.clone(),
                                github: Arc::clone(&gh)
                                    as Arc<
                                        dyn tsf_activities::release_pipeline::LibraryReleaseGitHubSurface,
                                    >,
                                step_runner: Arc::new(
                                    tsf_activities::release_pipeline::ScratchCheckoutReleaseRunner::new(
                                        hc.runner_platforms
                                            .iter()
                                            .find(|p| {
                                                p.adapter
                                                    == tsf_policy::config::RunnerAdapterKind::Docker
                                            })
                                            .and_then(|p| p.image.clone()),
                                    ),
                                ),
                            },
                        ),
                    ));
                orch_impl = orch_impl.with_scout_retro_executor(Arc::new(
                    tsf_activities::scout_retro::LiveScoutRetroExecutor::new(
                        tsf_activities::scout_retro::LiveScoutRetroConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: Arc::clone(&human_surface),
                            secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                            signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                            committer_name: hc.signing.committer_name.clone(),
                            committer_email: hc.signing.committer_email.clone(),
                            git_remote_base_url: None,
                            sweep_runner: Some(Arc::new(
                                tsf_activities::scout_retro::DisposableRunnerRetroBaseSweep::new(
                                    Arc::new(docker.clone()),
                                )
                                .with_macos_runner(Arc::new(tart.clone())),
                            )),
                        },
                    ),
                ));
                orch_impl = orch_impl.with_climb_executor(Arc::new({
                    let mut exec = tsf_activities::climb::LiveClimbExecutor::new(
                        tsf_activities::climb::LiveClimbConfig {
                            state_dir: state_dir.clone(),
                            ledger: Arc::clone(&ledger),
                            github: human_surface,
                            secret_store: Arc::new(FactoryKeychain::in_dir(&state_dir)),
                            signing_key_account: hc.signing.ssh_signing_keychain_account.clone(),
                            committer_name: hc.signing.committer_name.clone(),
                            committer_email: hc.signing.committer_email.clone(),
                            git_remote_base_url: None,
                        },
                    );
                    if let Some(git_host) = git_host_opt.as_ref() {
                        exec = exec.with_git_host(Arc::clone(git_host));
                    }
                    exec
                }));
            }
        } else if !git_hosts_registry.is_empty() || !ticket_trackers_registry.is_empty() {
            orch_impl = orch_impl
                .with_adversarial_stage2_context_fetcher(Arc::new(
                    tsf_activities::adversarial::LiveAdversarialStage2ContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        None,
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_rework_context_fetcher(Arc::new(
                    tsf_activities::rework::LiveReworkContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        None,
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_context_fetcher(Arc::new(LiveWorkItemContextFetcher::new_multi_provider(
                    state_dir.clone(),
                    Arc::clone(&ledger),
                    None,
                    git_hosts_registry.clone(),
                    ticket_trackers_registry.clone(),
                )))
                .with_explore_context_fetcher(Arc::new(
                    tsf_activities::explore::LiveExploreContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        None,
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_explore_publisher(Arc::new(
                    tsf_activities::explore::LiveExploreEffectsPublisher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        None,
                        ops_sink.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_review_context_fetcher(Arc::new(
                    LiveReviewContextFetcher::new_multi_provider(
                        state_dir.clone(),
                        None,
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ))
                .with_review_publisher(Arc::new(
                    LiveReviewEffectsPublisher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        None,
                        ops_sink.clone(),
                        git_hosts_registry.clone(),
                        ticket_trackers_registry.clone(),
                    ),
                ));
            if let Some(hc) = &host_cfg {
                orch_impl = orch_impl.with_implement_publisher(Arc::new(
                    LiveImplementEffectsPublisher::new_multi_provider(
                        state_dir.clone(),
                        Arc::clone(&ledger),
                        None,
                        Arc::new(FactoryKeychain::in_dir(&state_dir)),
                        hc.signing.ssh_signing_keychain_account.clone(),
                        hc.signing.committer_name.clone(),
                        hc.signing.committer_email.clone(),
                        None,
                        None,
                        ops_sink.clone(),
                        git_hosts_registry,
                        ticket_trackers_registry,
                    )
                    .with_circuit_breaker(Arc::clone(&circuit_breaker)),
                ));
            }
        }

        if cfg!(target_os = "macos") {
            let release_kc: Arc<dyn tsf_adapters::keychain::SecretStore> =
                Arc::new(FactoryKeychain::in_dir(&state_dir));
            cfg.trusted_release_activities = Some(
                TrustedReleaseActivitiesImpl::default().with_executor(Arc::new(
                    LiveReleaseStagingExecutor::new(
                        Arc::new(ProjectsConfig {
                            version: 1,
                            projects: Vec::new(),
                        }),
                        Arc::clone(&ledger),
                        Arc::new(KeychainAscClientProvider::new(Arc::clone(&release_kc))),
                        Arc::new(DefaultHostReleaseCommandRunner::new(
                            state_dir.clone(),
                            release_kc,
                        )),
                    )
                    .with_projects_path(state_dir.join("projects.toml")),
                )),
            );
        }
    }

    let orphan_reconciler = Arc::new(LiveOrphanReconcileExecutor::for_host(
        client.clone(),
        namespace,
        &state_dir,
        cache_dir,
    ));
    let mut maint_impl = match ops_sink {
        Some(sink) => MaintenanceActivitiesImpl::with_ops_sink(sink),
        None => MaintenanceActivitiesImpl::default(),
    }
    .with_orphan_reconciler(orphan_reconciler);
    if let Some(replayer) = webhook_replayer {
        maint_impl = maint_impl.with_webhook_replayer(replayer);
    }
    if let Some(pruner) = cache_pruner {
        maint_impl = maint_impl.with_cache_pruner(pruner);
    }

    let otlp_exporter = crate::telemetry::init_host_otlp_exporter(host_cfg.as_ref(), &cfg.build_id);
    let shutdown_rx = spawn_unix_shutdown_listener();
    let report = run_worker_supervisor_with_telemetry(
        client,
        cfg,
        orch_impl,
        maint_impl,
        runner_impl,
        otlp_exporter,
        None,
        shutdown_rx,
    )
    .await?;

    tracing::info!(
        build_id = %report.promoted_build_id,
        drain_stalled = report.drain_stalled,
        "tsf worker exited cleanly"
    );
    Ok(())
}

fn build_webhook_replayer(
    state_dir: &std::path::Path,
    client: Client,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
) -> Option<Arc<dyn WebhookReplayExecutor>> {
    let host_toml = state_dir.join("host.toml");
    let raw = std::fs::read_to_string(&host_toml).ok()?;
    let host_cfg = HostConfig::from_toml_str(&raw).ok()?;
    if host_cfg.github.apps.is_empty() {
        return None;
    }
    let kc: Arc<dyn tsf_adapters::keychain::SecretStore> =
        Arc::new(FactoryKeychain::in_dir(state_dir));
    let gh = Arc::new(GitHubAppClient::new(host_cfg.github.apps.clone(), Arc::clone(&kc)).ok()?);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).ok()?,
    ));
    let projects = Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml")));
    let sched_reconciler = Arc::new(
        crate::schedule::TemporalProjectScheduleReconciler::new(
            client.clone(),
            state_dir.to_path_buf(),
        )
        .with_github(Arc::clone(&gh)),
    );
    let trigger_client =
        Arc::new(TemporalTriggerClient::new(client).with_coordinator(COORDINATOR_WORKFLOW_ID));
    let gh_surface: Arc<dyn HumanSurface> = Arc::clone(&gh) as Arc<dyn HumanSurface>;
    let resolver = Arc::new(tsf_activities::webhook::LiveBlockerDependencyResolver::new(
        Arc::clone(&gh_surface),
    ));
    let gh_tracker: Arc<dyn tsf_adapters::ticket_tracker::TicketTracker> =
        Arc::new(tsf_adapters::github_ticket_tracker::GitHubTicketTracker::new(
            Arc::clone(&gh),
        ));
    let mut processor_builder = WebhookProcessor::new(ledger, projects, trigger_client)
        .with_dependency_resolver(resolver)
        .with_github_surface(gh_surface)
        .with_ticket_tracker(gh_tracker)
        .with_schedule_reconciler(sched_reconciler)
        .with_state_dir(state_dir.to_path_buf());

    // P1-1 (Round 9): Share Forgejo TicketTracker & blocker dependency resolver registration
    // with live ingress so scheduled GitHub webhook replay recovers hybrid PR merge ticket
    // closures durably!
    let mut tracker_provider_configs: std::collections::BTreeMap<
        String,
        (Option<String>, Option<String>),
    > = std::collections::BTreeMap::new();
    for (id, cfg) in &host_cfg.ticket_trackers {
        if cfg.adapter == tsf_policy::config::TicketTrackerAdapterKind::Forgejo {
            tracker_provider_configs.insert(
                id.clone(),
                (cfg.base_url.clone(), cfg.credential_account.clone()),
            );
        }
    }
    for (id, cfg) in &host_cfg.git_hosts {
        if cfg.adapter == tsf_policy::config::GitHostAdapterKind::Forgejo {
            tracker_provider_configs
                .entry(id.clone())
                .or_insert_with(|| (cfg.base_url.clone(), cfg.credential_account.clone()));
        }
    }
    for (provider_id, (base_url_opt, cred_acct_opt)) in tracker_provider_configs {
        let Some(base_url) = base_url_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let token_acct = cred_acct_opt
            .clone()
            .unwrap_or_else(|| format!("forgejo-factory-token-{provider_id}"));
        if let Ok(token_bytes) = kc.read_secret(&token_acct)
            && let Ok(token) = std::str::from_utf8(&token_bytes)
            && !token.trim().is_empty()
            && let Ok(fclient) = tsf_adapters::forgejo_client::ForgejoClient::new(base_url)
        {
            let fclient = Arc::new(fclient.with_factory_token(token.trim()));
            if let Ok(tracker_id) = tsf_policy::identity::TicketTrackerId::new(&provider_id) {
                processor_builder = processor_builder.with_ticket_tracker(Arc::new(
                    tsf_adapters::forgejo_ticket_tracker::ForgejoTicketTracker::new(
                        tracker_id,
                        Arc::clone(&fclient),
                    ),
                ));
            }
            processor_builder = processor_builder.with_provider_dependency_resolver(
                provider_id,
                Arc::new(
                    tsf_activities::webhook::ForgejoBlockerDependencyResolver::new(fclient),
                ),
            );
        }
    }
    let processor = Arc::new(processor_builder);
    let mut replayer = GitHubWebhookReplayer::new(gh, processor);
    if let Some(sink) = ops_sink {
        replayer = replayer.with_ops_sink(sink);
    }
    Some(Arc::new(replayer))
}

fn build_ops_alert_sink(state_dir: &std::path::Path) -> Option<Arc<dyn OpsAlertSink>> {
    let host_toml = state_dir.join("host.toml");
    let raw = std::fs::read_to_string(&host_toml).ok()?;
    let host_cfg = HostConfig::from_toml_str(&raw).ok()?;
    if host_cfg.github.apps.is_empty() {
        return None;
    }
    let kc = Arc::new(FactoryKeychain::in_dir(state_dir));
    let gh = GitHubAppClient::new(host_cfg.github.apps, kc).ok()?;
    let ops_repo = host_cfg.observability.ops_repo;
    let desktop = host_cfg.observability.desktop_notifications;
    if desktop {
        Some(Arc::new(ReporterOpsAlertSink::new(OpsFaultReporter::new(
            ops_repo,
            true,
            gh,
            TerminalNotifier::default(),
        ))))
    } else {
        Some(Arc::new(ReporterOpsAlertSink::new(OpsFaultReporter::new(
            ops_repo,
            false,
            gh,
            NoopNotifier,
        ))))
    }
}

async fn run_ctl(command: CtlCommands) -> Result<(), CliError> {
    match command {
        CtlCommands::BuildId => {
            println!("{}", current_build_id()?);
            Ok(())
        }
        CtlCommands::Schema(args) => Ok(run_ctl_schema(args)?),
        CtlCommands::Contract(args) => Ok(run_ctl_contract(args)?),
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
        CtlCommands::Project(args) => Ok(run_ctl_project(args).await?),
        CtlCommands::Schedule(args) => Ok(run_ctl_schedule(args).await?),
        CtlCommands::Release(args) => Ok(run_ctl_release(args).await?),
        CtlCommands::Deploy(args) => {
            let state_dir_override = args.state_dir.clone();
            let report = run_ctl_deploy(args)?;
            if report.ingress_kickstarted {
                let state_dir = state_dir_override
                    .or_else(|| tsf_adapters::keychain::default_state_dir().ok());
                let host_cfg = state_dir.as_deref().and_then(|dir| {
                    std::fs::read_to_string(dir.join("host.toml"))
                        .ok()
                        .and_then(|raw| HostConfig::from_toml_str(&raw).ok())
                });
                let mut ingress_health_detail = "unverified".to_string();
                let mut ingress_healthy = false;
                for attempt in 0..12 {
                    let check =
                        crate::doctor_host::check_local_ingress_health(host_cfg.as_ref()).await;
                    ingress_health_detail = check.detail;
                    if check.status == tsf_adapters::host_checks::CheckStatus::Pass {
                        ingress_healthy = true;
                        break;
                    }
                    if attempt < 11 {
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
                if !ingress_healthy {
                    tracing::warn!(
                        detail = %ingress_health_detail,
                        "ingress LaunchAgent kickstarted but local /ui/health probe did not pass within retry window"
                    );
                }
                println!(
                    "deployed {} (codesigned={}, services=[{}], ingress_health={})",
                    report.target_bin.display(),
                    report.codesigned,
                    report.kickstarted_services.join(", "),
                    ingress_health_detail
                );
            } else {
                println!(
                    "deployed {} (codesigned={}, service={}, ingress=skipped(not loaded))",
                    report.target_bin.display(),
                    report.codesigned,
                    report.service_target
                );
            }
            Ok(())
        }
        CtlCommands::Drain(args) => {
            let report = run_ctl_drain(args)?;
            println!("drained {}", report.service_target);
            Ok(())
        }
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
