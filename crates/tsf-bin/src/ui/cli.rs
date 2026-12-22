//! `tsf console` CLI subcommands (Spec §3.2, §5.3, ADR-0014 amended, ADR-0017):
//! - `tsf console pair [--qr]`: requests an ingress-owned 120s single-use pairing challenge over
//!   `ingress-control.sock` and emits `tsf-console://pair?v=2&lan=...&local=...&challenge=...&pin=...`
//!   (NEVER embedding a reusable Bearer token!).
//! - `tsf console devices {list, revoke <device_id>}`: lists or revokes paired devices over
//!   `ingress-control.sock` with synchronous immediate SSE stream teardown.
//! - `tsf console helper [--capability-fd <fd> | --stdio]`: serves `/local/v1/*` HTTP/1.1 JSON + SSE
//!   exclusively over `0600` `console-local.sock` (`0700` dir, `flock`, `LOCAL_PEERCRED` +
//!   `X-TSF-Local-Capability`, never TCP, never root).

use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Args, Subcommand};
use thiserror::Error;
use tsf_activities::webhook::FileProjectsProvider;
use tsf_adapters::console_auth::{
    ConsoleAuthError, build_pair_v2_uri, ensure_console_tls_identity,
};
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::keychain::{FactoryKeychain, KeychainError, SecretStore, default_state_dir};
use tsf_adapters::ledger::{LedgerError, RunsLedger};
use tsf_policy::config::HostConfig;
use tsf_policy::console_contracts::ConsoleDevicePlatform;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::{CidrAllowlist, CidrRange};
use tsf_workflows::COORDINATOR_WORKFLOW_ID;
use zeroize::Zeroizing;

use crate::temporal::connect_temporal_client;
use crate::ui::helper_uds::{
    HelperUdsError, default_console_local_lock_path, default_console_local_socket_path,
    read_capability_from_fd, run_helper_stdio_loop, spawn_console_helper_uds_server,
};
use crate::ui::ingress_control::{
    IngressControlError, IngressControlRequest, IngressControlResponse,
    default_ingress_control_socket_path, send_ingress_control_request,
};
use crate::ui::actions::LazyTemporalUiOrchestratorClient;
use crate::ui::console_routes::{BoxTemporalTurnClientFuture, TemporalTurnClientConnector};
use crate::ui::qr::{QrError, encode_qr_matrix, render_qr_unicode};
use crate::ui::{
    InteractiveTurnWorkflowClient, LiveSessionTurnDispatcher, TemporalInteractiveTurnClient,
    TemporalUiReleaseClient, TemporalUiScheduleClient, TemporalUiScheduleReconciler,
    UiConsoleConfig, UiConsoleState,
};
use crate::worker::spawn_unix_shutdown_listener;

/// Default macOS LaunchServices opener binary (`/usr/bin/open`).
pub const DEFAULT_MACOS_OPEN_BIN: &str = "/usr/bin/open";

#[derive(Debug, Error)]
pub enum ConsoleCliError {
    #[error("unable to resolve state directory: {0}")]
    StateDir(String),

    #[error("keychain error: {0}")]
    Keychain(#[from] KeychainError),

    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("console auth error: {0}")]
    Auth(#[from] ConsoleAuthError),

    #[error("ingress-control.sock IPC error: {0}")]
    ControlIpc(#[from] IngressControlError),

    #[error("tsf ingress is not running (control socket '{}' unavailable); start `tsf ingress` before pairing or revoking devices", socket_path.display())]
    IngressUnavailable { socket_path: PathBuf },

    #[error("local helper error: {0}")]
    Helper(#[from] HelperUdsError),

    #[error("QR encoding failed: {0}")]
    Qr(#[from] QrError),

    #[error("failed to launch TSFConsole.app via `tsf-console://pair` ({0}); install TSFConsole.app or run `tsf console pair --qr` to pair iPhone/iPad via Camera")]
    Launch(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Args)]
pub struct ConsoleArgs {
    #[command(subcommand)]
    pub command: ConsoleCommands,
}

#[derive(Debug, Subcommand)]
pub enum ConsoleCommands {
    /// Pair TSFConsole (native macOS / iOS / iPadOS Operator console) using a 120s single-use challenge.
    Pair(ConsolePairArgs),

    /// Serve `/local/v1/*` over `0600` `console-local.sock` (`LOCAL_PEERCRED` + `--capability-fd`, never TCP, never root).
    Helper(ConsoleHelperArgs),

    /// List or revoke paired TSFConsole devices over `ingress-control.sock`.
    Devices(ConsoleDevicesArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ConsolePairArgs {
    /// Render a terminal Unicode QR code for iPhone/iPad Camera pairing instead of invoking LaunchServices.
    #[arg(long)]
    pub qr: bool,

    /// Human-readable display name hint for the pairing challenge.
    #[arg(long, default_value = "TSFConsole Device")]
    pub name: String,

    /// Explicit LAN/WireGuard IPv4 or host override (defaults to auto-detected `192.168.1.0/24` LAN IP).
    #[arg(long)]
    pub lan_host: Option<String>,

    /// Explicit `:7334` Operator console API port override (defaults to `host.toml` `[ingress].ui_bind` port or `7334`).
    #[arg(long)]
    pub port: Option<u16>,

    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Override `ingress-control.sock` path (defaults to `<state_dir>/run/ingress-control.sock`).
    #[arg(long)]
    pub control_socket: Option<PathBuf>,

    /// Override URL-scheme launcher executable (defaults to `/usr/bin/open`).
    #[arg(long, hide = true)]
    pub opener: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct ConsoleHelperArgs {
    /// Inherited file descriptor carrying the 256-bit ephemeral per-launch capability token (Spec §5.3).
    #[arg(long)]
    pub capability_fd: Option<i32>,

    /// Run deterministic newline-delimited JSON test-harness mode over stdin/stdout instead of binding a persistent UDS.
    #[arg(long)]
    pub stdio: bool,

    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Override `console-local.sock` path (defaults to `<state_dir>/run/console-local.sock`).
    #[arg(long)]
    pub socket_path: Option<PathBuf>,

    /// Override `ingress-control.sock` path (defaults to `<state_dir>/run/ingress-control.sock`).
    #[arg(long)]
    pub control_socket: Option<PathBuf>,

    /// Temporal gRPC address (defaults to envconfig profile or `127.0.0.1:7333` when reachable).
    #[arg(long)]
    pub address: Option<String>,

    /// Temporal namespace (defaults to `factory`).
    #[arg(long, default_value = "factory")]
    pub namespace: String,

    /// Temporal envconfig profile name (defaults to `factory`).
    #[arg(long, default_value = "factory")]
    pub profile: String,
}

#[derive(Debug, Args)]
pub struct ConsoleDevicesArgs {
    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    /// Override `ingress-control.sock` path.
    #[arg(long, global = true)]
    pub control_socket: Option<PathBuf>,

    #[command(subcommand)]
    pub command: ConsoleDevicesCommands,
}

#[derive(Debug, Subcommand)]
pub enum ConsoleDevicesCommands {
    /// List paired and revoked console devices.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Revoke a console device and immediately terminate all active SSE streams.
    Revoke {
        device_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

/// Injectable seam for opening custom `tsf-console://` URL schemes via LaunchServices.
pub trait UrlSchemeOpener: Send + Sync {
    fn open_url(&self, url: &str) -> Result<(), std::io::Error>;
}

/// Production macOS `/usr/bin/open` URL-scheme launcher.
pub struct CommandUrlSchemeOpener {
    program: PathBuf,
}

impl CommandUrlSchemeOpener {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl UrlSchemeOpener for CommandUrlSchemeOpener {
    fn open_url(&self, url: &str) -> Result<(), std::io::Error> {
        let output = Command::new(&self.program).arg(url).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr.is_empty() {
                format!("'{}' exited with {}", self.program.display(), output.status)
            } else {
                format!(
                    "'{}' exited with {}: {}",
                    self.program.display(),
                    output.status,
                    stderr
                )
            };
            return Err(std::io::Error::other(detail));
        }
        Ok(())
    }
}

/// Entrypoint dispatched by `tsf console ...`.
pub async fn run_console_command(args: ConsoleArgs) -> Result<(), ConsoleCliError> {
    match args.command {
        ConsoleCommands::Pair(pair_args) => run_console_pair(pair_args).await,
        ConsoleCommands::Helper(helper_args) => run_console_helper(helper_args).await,
        ConsoleCommands::Devices(dev_args) => run_console_devices(dev_args).await,
    }
}

async fn run_console_pair(pair_args: ConsolePairArgs) -> Result<(), ConsoleCliError> {
    let state_dir = match &pair_args.state_dir {
        Some(d) => d.clone(),
        None => default_state_dir().map_err(|e| ConsoleCliError::StateDir(e.to_string()))?,
    };
    let control_socket = pair_args
        .control_socket
        .clone()
        .unwrap_or_else(|| default_ingress_control_socket_path(&state_dir));
    if !control_socket.exists() {
        return Err(ConsoleCliError::IngressUnavailable {
            socket_path: control_socket,
        });
    }
    let opener_bin = pair_args
        .opener
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_MACOS_OPEN_BIN));
    let opener: Arc<dyn UrlSchemeOpener> = Arc::new(CommandUrlSchemeOpener::new(opener_bin));
    let mut stdout = std::io::stdout();

    execute_console_pair_via_control_socket(pair_args, &control_socket, Some(opener), &mut stdout)
        .await
}

async fn run_console_helper(args: ConsoleHelperArgs) -> Result<(), ConsoleCliError> {
    let state_dir = match &args.state_dir {
        Some(d) => d.clone(),
        None => default_state_dir().map_err(|e| ConsoleCliError::StateDir(e.to_string()))?,
    };
    fs::create_dir_all(&state_dir)?;
    let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));

    let ledger = Arc::new(Mutex::new(RunsLedger::open(
        state_dir.join("runs-ledger.db"),
    )?));
    let projects = Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml")));
    let kc: Arc<dyn SecretStore> = Arc::new(FactoryKeychain::in_dir(&state_dir));
    let allowlist = CidrAllowlist::from_strings(&["127.0.0.0/8".into()])
        .expect("loopback CIDR allowlist");

    let control_socket = args
        .control_socket
        .clone()
        .unwrap_or_else(|| default_ingress_control_socket_path(&state_dir));

    let tls_pin = ensure_console_tls_identity(
        &state_dir.join("tls"),
        &["127.0.0.1".to_string()],
        &["localhost".to_string()],
    )
    .ok()
    .map(|id| id.spki_pin_sha256);

    let mut caps = tsf_adapters::session_runtime::SessionConcurrencyCaps::default();
    let parsed_host_cfg = fs::read_to_string(state_dir.join("host.toml"))
        .ok()
        .and_then(|raw_host| HostConfig::from_toml_str(&raw_host).ok());
    if let Some(ref host_cfg) = parsed_host_cfg {
        caps = tsf_adapters::session_runtime::SessionConcurrencyCaps {
            max_concurrent_agy: host_cfg.capacity.max_concurrent_agy as usize,
            max_concurrent_codex: host_cfg.capacity.max_concurrent_codex as usize,
            max_concurrent_claude: host_cfg.capacity.max_concurrent_claude as usize,
        };
    }
    let session_docker_cfg = build_helper_session_docker_config(&state_dir, Arc::clone(&ledger));
    let session_runtime = Arc::new(
        tsf_adapters::session_runtime::InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            &state_dir,
            Arc::new(
                tsf_adapters::session_runtime::RunnerSessionTurnExecutor::new(Arc::new(
                    tsf_adapters::runner::DockerRunner::new(
                        tsf_adapters::runner::DockerRunnerConfig::default(),
                    ),
                ))
                .with_docker_config(session_docker_cfg),
            ),
        )
        .with_concurrency_caps(caps),
    );

    let mut state_builder = UiConsoleState::new(UiConsoleConfig {
        ledger,
        projects,
        secret_store: kc,
        ui_allowed_cidrs: allowlist,
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 200,
        default_long_poll_timeout_ms: 25_000,
    })
    .with_state_dir(state_dir.clone())
    .with_ingress_control_socket(control_socket.clone())
    .with_gh_operator(Arc::new(GhCliOperatorClient::resolve_default()))
    .with_ruleset_reconciler(Arc::new(
        tsf_activities::automerge::LiveGhRulesetProtectionReconciler::default(),
    ));
    if let Some(host_cfg) = parsed_host_cfg {
        let runner_registry = Arc::new(
            tsf_adapters::runner_backend::RunnerBackendRegistry::from_host_config(
                &host_cfg, None, None, None,
            ),
        );
        state_builder = state_builder
            .with_app_ids_by_owner(host_cfg.github.app_ids_by_owner())
            .with_host_config(host_cfg)
            .with_runner_registry(runner_registry);
    }

    // Best-effort connect live Temporal client so `/local/v1/schedules/reconcile`,
    // `/local/v1/releases/*`, `/local/v1/projects/*/publish-public`, inception actions, and
    // interactive turns route through Temporal P3 capacity admission when reachable while still
    // starting cleanly during pre-Temporal bootstrap B0-B4 (`BootstrapContainer` only).
    // Never freeze Temporal availability at startup: attach a lazy reconnectable connector +
    // post-bootstrap marker paths (`state_dir` / `control_socket`) so once Temporal or B5+
    // host markers appear, ALL turns (including `host_onboarding`) require Temporal (#8).
    let temporal_client = connect_helper_temporal_best_effort(
        args.address.as_deref(),
        Some(args.namespace.as_str()),
        &args.profile,
    )
    .await;
    let mut session_dispatcher = LiveSessionTurnDispatcher::new(session_runtime)
        .with_require_temporal_for_disposable_runner(true)
        .with_state_dir(state_dir.clone())
        .with_ingress_control_socket(control_socket)
        .with_temporal_connector(Arc::new(HelperTemporalTurnClientConnector {
            address: args.address.clone(),
            namespace: Some(args.namespace.clone()),
            profile: args.profile.clone(),
        }));
    if let Some(ref client) = temporal_client {
        session_dispatcher = session_dispatcher.with_temporal_client(Arc::new(
            TemporalInteractiveTurnClient::new(client.clone())
                .with_coordinator(COORDINATOR_WORKFLOW_ID),
        ));
    }
    // Always wire a lazily reconnecting `LazyTemporalUiOrchestratorClient` so even a helper
    // launched during pre-Temporal bootstrap (B0-B4) automatically connects to Temporal once
    // B5 brings up `:7333` and NEVER silently bypasses Temporal after B5 (#12).
    let mut lazy_orchestrator = LazyTemporalUiOrchestratorClient::new(
        args.address.clone(),
        args.namespace.clone(),
        state_dir.clone(),
    )
    .with_profile(args.profile.clone())
    .with_coordinator(COORDINATOR_WORKFLOW_ID);
    if let Some(ref client) = temporal_client {
        lazy_orchestrator = lazy_orchestrator.with_initial_client(client.clone());
    }
    state_builder = state_builder
        .with_session_dispatcher(Arc::new(session_dispatcher))
        .with_orchestrator(Arc::new(lazy_orchestrator));
    if let Some(client) = temporal_client {
        state_builder = state_builder
            .with_schedules(Arc::new(TemporalUiScheduleClient::new(
                client.clone(),
                state_dir.clone(),
            )))
            .with_release_client(Arc::new(TemporalUiReleaseClient::new(
                client.clone(),
                state_dir.clone(),
            )))
            .with_schedule_reconciler(Arc::new(TemporalUiScheduleReconciler::new(
                client,
                state_dir.clone(),
            )));
    }

    if let Some(pin) = tls_pin {
        state_builder = state_builder.with_tls_spki_pin(pin);
    }
    let state = Arc::new(state_builder);
    let _ = state.reconcile_interrupted_approvals().await;

    if args.stdio {
        let cap = match args.capability_fd {
            Some(fd) => Some(read_capability_from_fd(fd)?),
            None => None,
        };
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        run_helper_stdio_loop(state, cap, stdin.lock(), stdout.lock()).await?;
        return Ok(());
    }

    let cap_fd = args
        .capability_fd
        .ok_or(HelperUdsError::MissingCapabilityFd)?;
    let capability = read_capability_from_fd(cap_fd)?;
    let socket_path = args
        .socket_path
        .unwrap_or_else(|| default_console_local_socket_path(&state_dir));
    let lock_path = default_console_local_lock_path(&state_dir);
    let shutdown_rx = spawn_unix_shutdown_listener();

    let bound = spawn_console_helper_uds_server(
        socket_path,
        lock_path,
        state,
        capability,
        shutdown_rx,
    )?;
    tracing::info!(
        socket = %bound.socket_path.display(),
        "tsf console helper listening on console-local.sock"
    );
    bound
        .server_task
        .await
        .map_err(|e| HelperUdsError::Serve(format!("helper task join failed: {e}")))??;
    Ok(())
}

/// Build the [`tsf_adapters::session_runtime::DockerSessionContainerConfig`] used by
/// `tsf console helper`, wiring `state_dir` and `ledger` (matching `ingress.rs`) so pre-Temporal
/// `BootstrapContainer` turns can synthesize refreshless Codex credentials from `<state_dir>/auth`.
pub(crate) fn build_helper_session_docker_config(
    state_dir: &Path,
    ledger: Arc<Mutex<RunsLedger>>,
) -> tsf_adapters::session_runtime::DockerSessionContainerConfig {
    let mut cfg = tsf_adapters::session_runtime::DockerSessionContainerConfig::default()
        .with_state_dir(state_dir.to_path_buf())
        .with_ledger(ledger)
        .with_turn_timeout(tsf_adapters::session_runtime::DEFAULT_SESSION_TURN_TIMEOUT);
    // Spec #16: NEVER snapshot `<state_dir>/bootstrap-checkpoint.json` into `bootstrap_image` at
    // helper startup! Only explicit `TSF_BOOTSTRAP_CONTAINER_IMAGE` (read by `Default`) populates
    // `cfg.bootstrap_image`; `state_dir` is always wired so `resolve_bootstrap_container_image`
    // reads `<state_dir>/bootstrap-checkpoint.json` fresh on EVERY Stage B3 turn launch.
    if let Ok(container_tsf_bin) = std::env::var("TSF_CONTAINER_TSF_BIN") {
        let trimmed = container_tsf_bin.trim();
        if !trimmed.is_empty() {
            cfg = cfg.with_tsf_bin_container_path(trimmed);
        }
    }
    if let Ok(host_tsf_bin) = std::env::var("TSF_CONTAINER_TSF_BIN_HOST_MOUNT") {
        let trimmed = host_tsf_bin.trim();
        if !trimmed.is_empty() {
            cfg = cfg.with_tsf_bin_host_mount(PathBuf::from(trimmed));
        }
    } else {
        let staged_linux_bin = state_dir.join("bin").join("tsf-linux");
        if staged_linux_bin.is_file() {
            cfg = cfg.with_tsf_bin_host_mount(staged_linux_bin);
        }
    }
    cfg
}

struct HelperTemporalTurnClientConnector {
    address: Option<String>,
    namespace: Option<String>,
    profile: String,
}

impl TemporalTurnClientConnector for HelperTemporalTurnClientConnector {
    fn connect<'a>(&'a self) -> BoxTemporalTurnClientFuture<'a> {
        Box::pin(async move {
            let client = connect_helper_temporal_best_effort(
                self.address.as_deref(),
                self.namespace.as_deref(),
                &self.profile,
            )
            .await?;
            Some(Arc::new(
                TemporalInteractiveTurnClient::new(client)
                    .with_coordinator(COORDINATOR_WORKFLOW_ID),
            ) as Arc<dyn InteractiveTurnWorkflowClient>)
        })
    }
}

/// Best-effort bounded Temporal connection for `tsf console helper` so production local ops
/// have live Temporal clients when `:7333` is up without blocking pre-Temporal bootstrap B0–B4.
async fn connect_helper_temporal_best_effort(
    address: Option<&str>,
    namespace: Option<&str>,
    profile: &str,
) -> Option<temporalio_client::Client> {
    const HELPER_TEMPORAL_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);

    if let Some(addr) = address {
        return match tokio::time::timeout(
            HELPER_TEMPORAL_CONNECT_TIMEOUT,
            connect_temporal_client(Some(addr), namespace, profile),
        )
        .await
        {
            Ok(Ok(client)) => Some(client),
            Ok(Err(err)) => {
                tracing::debug!(address = %addr, error = %err, "tsf console helper Temporal connection unavailable; continuing in bootstrap-compatible mode");
                None
            }
            Err(_) => {
                tracing::debug!(address = %addr, "tsf console helper Temporal connection timed out; continuing in bootstrap-compatible mode");
                None
            }
        };
    }

    if let Ok(Ok(client)) = tokio::time::timeout(
        HELPER_TEMPORAL_CONNECT_TIMEOUT,
        connect_temporal_client(None, namespace, profile),
    )
    .await
    {
        return Some(client);
    }

    match tokio::time::timeout(
        HELPER_TEMPORAL_CONNECT_TIMEOUT,
        connect_temporal_client(Some("127.0.0.1:7333"), namespace, profile),
    )
    .await
    {
        Ok(Ok(client)) => Some(client),
        _ => {
            tracing::debug!(
                "tsf console helper Temporal server not yet reachable at 127.0.0.1:7333; starting in bootstrap-compatible mode"
            );
            None
        }
    }
}

async fn run_console_devices(args: ConsoleDevicesArgs) -> Result<(), ConsoleCliError> {
    let state_dir = match &args.state_dir {
        Some(d) => d.clone(),
        None => default_state_dir().map_err(|e| ConsoleCliError::StateDir(e.to_string()))?,
    };
    let control_socket = args
        .control_socket
        .unwrap_or_else(|| default_ingress_control_socket_path(&state_dir));

    match args.command {
        ConsoleDevicesCommands::List { json } => {
            let devices = if control_socket.exists() {
                match send_ingress_control_request(
                    &control_socket,
                    &IngressControlRequest::ListDevices,
                )
                .await?
                {
                    IngressControlResponse::Devices { devices } => devices.devices,
                    other => {
                        return Err(ConsoleCliError::ControlIpc(IngressControlError::Remote(
                            format!("unexpected list response: {other:?}"),
                        )));
                    }
                }
            } else {
                let ledger = RunsLedger::open(state_dir.join("runs-ledger.db"))?;
                ledger.list_console_devices()?
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&devices).unwrap_or_else(|_| "[]".into())
                );
            } else if devices.is_empty() {
                println!("no console devices paired");
            } else {
                println!(
                    "{:<24}  {:<22}  {:<12}  {:<10}",
                    "DEVICE_ID", "DISPLAY_NAME", "PLATFORM", "STATUS"
                );
                for dev in devices {
                    let status = if dev.revoked_at_ms.is_some() {
                        "revoked"
                    } else {
                        "active"
                    };
                    println!(
                        "{:<24}  {:<22}  {:<12}  {:<10}",
                        dev.device_id,
                        dev.display_name,
                        dev.platform.as_db_str(),
                        status
                    );
                }
            }
            Ok(())
        }
        ConsoleDevicesCommands::Revoke {
            device_id,
            reason,
            json,
        } => {
            let revocation = if control_socket.exists() {
                match send_ingress_control_request(
                    &control_socket,
                    &IngressControlRequest::RevokeDevice {
                        device_id: device_id.clone(),
                        reason: reason.clone(),
                    },
                )
                .await?
                {
                    IngressControlResponse::Revoked { revocation } => revocation,
                    other => {
                        return Err(ConsoleCliError::ControlIpc(IngressControlError::Remote(
                            format!("unexpected revoke response: {other:?}"),
                        )));
                    }
                }
            } else {
                let ledger = RunsLedger::open(state_dir.join("runs-ledger.db"))?;
                let now_ms = crate::ui::auth::current_unix_ms();
                let dto = ledger.revoke_console_device(&device_id, reason.as_deref(), now_ms)?;
                let released_leases = ledger
                    .release_device_writer_leases(&device_id, now_ms)
                    .map_err(|e| ConsoleCliError::Auth(ConsoleAuthError::LeaseRelease(e.to_string())))?;
                tsf_policy::console_contracts::RevokeDeviceResponse {
                    device_id: dto.device_id,
                    revoked: true,
                    closed_streams: 0,
                    released_leases,
                    revoked_at_ms: dto.revoked_at_ms.unwrap_or(now_ms),
                }
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&revocation).unwrap_or_default()
                );
            } else {
                println!(
                    "revoked {} (closed_streams={}, released_leases={})",
                    revocation.device_id, revocation.closed_streams, revocation.released_leases
                );
            }
            Ok(())
        }
    }
}

/// Request an ingress-owned 120s single-use challenge over `ingress-control.sock` and emit the
/// Phase 3 `v=2` QR or LaunchServices deep link (NEVER containing any reusable Bearer token).
pub async fn execute_console_pair_via_control_socket(
    args: ConsolePairArgs,
    control_socket: &std::path::Path,
    opener: Option<Arc<dyn UrlSchemeOpener>>,
    out: &mut dyn Write,
) -> Result<(), ConsoleCliError> {
    let state_dir = match &args.state_dir {
        Some(d) => d.clone(),
        None => default_state_dir().map_err(|e| ConsoleCliError::StateDir(e.to_string()))?,
    };
    let (lan_host, port) = resolve_console_lan_host_and_port(&args, &state_dir);
    let platform_hint = if args.qr {
        Some(ConsoleDevicePlatform::Ios)
    } else {
        Some(ConsoleDevicePlatform::MacosLan)
    };
    let resp = send_ingress_control_request(
        control_socket,
        &IngressControlRequest::CreatePairChallenge {
            display_name: args.name.clone(),
            platform_hint,
            lan_host: lan_host.clone(),
            port,
        },
    )
    .await?;
    let challenge = match resp {
        IngressControlResponse::PairChallenge { challenge } => challenge,
        other => {
            return Err(ConsoleCliError::ControlIpc(IngressControlError::Remote(
                format!("unexpected create_pair_challenge response: {other:?}"),
            )));
        }
    };
    emit_pair_challenge_output(
        &args,
        &lan_host,
        port,
        &challenge.pair_uri,
        &challenge.challenge,
        opener,
        out,
    )
}

fn emit_pair_challenge_output(
    args: &ConsolePairArgs,
    lan_host: &str,
    port: u16,
    pair_uri: &str,
    challenge_secret: &str,
    opener: Option<Arc<dyn UrlSchemeOpener>>,
    out: &mut dyn Write,
) -> Result<(), ConsoleCliError> {
    let formatted_lan = format_url_host(lan_host);
    if args.qr {
        let matrix = encode_qr_matrix(pair_uri)?;
        let qr_art = render_qr_unicode(&matrix);

        writeln!(
            out,
            "TSFConsole pairing QR (v=2 single-use 120s challenge, lan={formatted_lan}:{port}, local=127.0.0.1:{port})"
        )?;
        writeln!(
            out,
            "Scan with iPhone or iPad Camera to pair TSFConsole over home Wi-Fi or WireGuard:\n"
        )?;
        write!(out, "{qr_art}")?;
        out.flush()?;
        return Ok(());
    }

    let opener =
        opener.ok_or_else(|| ConsoleCliError::Launch("no URL scheme opener configured".into()))?;
    if let Err(err) = opener.open_url(pair_uri) {
        let encoded_c = percent_encode_query_component(challenge_secret);
        let sanitized = err
            .to_string()
            .replace(challenge_secret, "<redacted>")
            .replace(encoded_c.as_str(), "<redacted>");
        return Err(ConsoleCliError::Launch(sanitized));
    }

    writeln!(
        out,
        "Opened TSFConsole pairing deep link (v=2 single-use 120s challenge, lan={formatted_lan}:{port}, local=127.0.0.1:{port})"
    )?;
    out.flush()?;
    Ok(())
}

fn resolve_console_lan_host_and_port(args: &ConsolePairArgs, state_dir: &Path) -> (String, u16) {
    let host_cfg = fs::read_to_string(state_dir.join("host.toml"))
        .ok()
        .and_then(|raw| HostConfig::from_toml_str(&raw).ok());
    let ui_bind = host_cfg
        .as_ref()
        .map(|c| c.ingress.ui_bind.as_str())
        .unwrap_or("0.0.0.0:7334");
    let port = args
        .port
        .or_else(|| parse_bind_port(ui_bind))
        .unwrap_or(7334);

    let cidrs = host_cfg
        .as_ref()
        .map(|c| c.ingress.ui_allowed_cidrs.clone())
        .unwrap_or_else(|| {
            vec![
                "127.0.0.0/8".into(),
                "192.168.3.0/24".into(),
                "192.168.1.0/24".into(),
            ]
        });
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap_or_else(|_| {
        CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).expect("loopback CIDR")
    });
    let detected_ips = detect_active_ipv4_addrs();
    let lan_host =
        select_console_lan_host(args.lan_host.as_deref(), ui_bind, &allowlist, &detected_ips);
    (lan_host, port)
}

/// Resolve the real detected/configured reachable LAN/WireGuard host and `:7334` port for
/// helper-generated pairing URIs (returns `None` if only loopback is available).
pub fn resolve_reachable_console_lan_host_and_port(
    state_dir: Option<&Path>,
) -> Option<(String, u16)> {
    let host_cfg = state_dir
        .and_then(|d| fs::read_to_string(d.join("host.toml")).ok())
        .and_then(|raw| HostConfig::from_toml_str(&raw).ok());
    let ui_bind = host_cfg
        .as_ref()
        .map(|c| c.ingress.ui_bind.as_str())
        .unwrap_or("0.0.0.0:7334");
    let port = parse_bind_port(ui_bind).unwrap_or(7334);
    let cidrs = host_cfg
        .as_ref()
        .map(|c| c.ingress.ui_allowed_cidrs.clone())
        .unwrap_or_else(|| {
            vec![
                "127.0.0.0/8".into(),
                "192.168.3.0/24".into(),
                "192.168.1.0/24".into(),
            ]
        });
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap_or_else(|_| {
        CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).expect("loopback CIDR")
    });
    let detected_ips = detect_active_ipv4_addrs();
    let candidate = select_console_lan_host(None, ui_bind, &allowlist, &detected_ips);
    if !is_loopback_host(&candidate) {
        return Some((candidate, port));
    }
    if let Some(first_lan) = detected_ips
        .into_iter()
        .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
    {
        return Some((first_lan.to_string(), port));
    }
    None
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let clean = strip_host_port(host);
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// Build the Phase 3 `tsf-console://pair?v=2&lan=<lan_ip>:<port>&local=127.0.0.1:<port>&challenge=<c>&pin=<spki_pin>` URI.
pub fn build_console_pair_v2_uri(
    lan_host: &str,
    port: u16,
    challenge: &str,
    spki_pin: &str,
) -> String {
    build_pair_v2_uri(&strip_host_port(lan_host), port, challenge, spki_pin)
}

/// Percent-encode a query parameter value according to RFC 3986 §2.3 unreserved characters.
pub fn percent_encode_query_component(raw: &str) -> Zeroizing<String> {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    Zeroizing::new(out)
}

/// Choose the optimal LAN host/IP for `tsf console pair`.
pub fn select_console_lan_host(
    explicit_lan_host: Option<&str>,
    ui_bind: &str,
    allowed_cidrs: &CidrAllowlist,
    detected_ipv4s: &[Ipv4Addr],
) -> String {
    if let Some(h) = explicit_lan_host.map(str::trim).filter(|s| !s.is_empty()) {
        return strip_host_port(h);
    }

    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        let ip = sock.ip();
        if !ip.is_unspecified() && !ip.is_loopback() && allowed_cidrs.contains(ip) {
            return ip.to_string();
        }
    }

    let lan_cidr = CidrRange::parse("192.168.1.0/24").expect("valid LAN CIDR");
    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if lan_cidr.contains(addr) && allowed_cidrs.contains(addr) {
            return ip.to_string();
        }
    }

    let wg_cidr = CidrRange::parse("192.168.3.0/24").expect("valid WireGuard CIDR");
    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if wg_cidr.contains(addr) && allowed_cidrs.contains(addr) {
            return ip.to_string();
        }
    }

    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if !ip.is_loopback() && !ip.is_unspecified() && allowed_cidrs.contains(addr) {
            return ip.to_string();
        }
    }

    "127.0.0.1".to_string()
}

fn parse_bind_port(ui_bind: &str) -> Option<u16> {
    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        return Some(sock.port());
    }
    ui_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.trim().parse::<u16>().ok())
}

fn strip_host_port(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && inner.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return inner.to_string();
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return trimmed.to_string();
    }
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':')
        && !host_part.is_empty()
        && !host_part.contains(':')
        && port_part.parse::<u16>().is_ok()
    {
        return host_part.to_string();
    }
    trimmed.to_string()
}

fn format_url_host(host: &str) -> String {
    let clean = strip_host_port(host);
    if clean.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{clean}]")
    } else {
        clean
    }
}

pub fn detect_active_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    // SAFETY: `getifaddrs` allocates a linked list of interface descriptors owned until `freeifaddrs`.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            let is_up = (ifa.ifa_flags as i32 & libc::IFF_UP) != 0;
            if is_up && !ifa.ifa_addr.is_null() {
                let family = i32::from((*ifa.ifa_addr).sa_family);
                if family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(test)]
mod helper_runtime_wiring_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn build_helper_session_docker_config_wires_state_dir_ledger_and_staged_bin() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let staged_bin = state_dir.join("bin").join("tsf-linux");
        fs::create_dir_all(staged_bin.parent().unwrap()).unwrap();
        fs::write(&staged_bin, b"#!/bin/sh\n").unwrap();

        let cfg = build_helper_session_docker_config(state_dir, Arc::clone(&ledger));
        assert_eq!(
            cfg.state_dir.as_deref(),
            Some(state_dir),
            "tsf console helper MUST pass real state_dir into DockerSessionContainerConfig for bootstrap credential staging (#6)"
        );
        assert!(
            cfg.ledger.is_some(),
            "tsf console helper MUST attach RunsLedger to DockerSessionContainerConfig"
        );
        if std::env::var("TSF_CONTAINER_TSF_BIN_HOST_MOUNT")
            .ok()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            assert_eq!(cfg.tsf_bin_host_mount.as_deref(), Some(staged_bin.as_path()));
        }

        // Spec #16: Helper config MUST NOT freeze `<state_dir>/bootstrap-checkpoint.json` into
        // `bootstrap_image` at startup; re-verifying Stage B1 to a new `@sha256:` digest MUST take
        // effect immediately on the next B3 turn resolution without recreating the helper config!
        let pinned_v1 = "ghcr.io/example/tsf-bootstrap@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let pinned_v2 = "ghcr.io/example/tsf-bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let write_cp = |img: &str, digest: &str| {
            let cp = tsf_adapters::session_runtime::BootstrapCheckpointFile {
                version: 1,
                verified_bootstrap_image: Some(img.to_string()),
                verified_bootstrap_image_digest: Some(digest.to_string()),
                verified_bootstrap_egress_network: None,
                b2_skipped: false,
                operations: std::collections::BTreeMap::new(),
                updated_at_ms: 1_765_400_000_000,
            };
            tsf_adapters::session_runtime::write_bootstrap_checkpoint_file_atomic_0600(
                state_dir, &cp,
            )
            .unwrap();
        };
        write_cp(
            pinned_v1,
            "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        );
        let cfg_with_b1 = build_helper_session_docker_config(state_dir, ledger);
        if std::env::var(tsf_adapters::session_runtime::BOOTSTRAP_CONTAINER_IMAGE_ENV)
            .ok()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            assert!(
                cfg_with_b1.bootstrap_image.is_empty(),
                "helper startup MUST leave bootstrap_image empty when TSF_BOOTSTRAP_CONTAINER_IMAGE is unset"
            );
            let explicit_opt = Some(cfg_with_b1.bootstrap_image.as_str())
                .filter(|s| !s.trim().is_empty());
            assert_eq!(
                tsf_adapters::session_runtime::resolve_bootstrap_container_image(
                    explicit_opt,
                    cfg_with_b1.state_dir.as_deref(),
                )
                .unwrap(),
                pinned_v1
            );
            // Re-verify B1 to a new digest -> SAME helper config immediately resolves pinned_v2!
            write_cp(
                pinned_v2,
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
            assert_eq!(
                tsf_adapters::session_runtime::resolve_bootstrap_container_image(
                    explicit_opt,
                    cfg_with_b1.state_dir.as_deref(),
                )
                .unwrap(),
                pinned_v2
            );
        }
    }
}
