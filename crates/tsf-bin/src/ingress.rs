//! Always-up dual-listener `tsf ingress` daemon (`axum 0.8.9`) hosting two
//! physically isolated TCP listeners in one lightweight process (Spec §1.2, §1.4, ADR-0004):
//!
//! 1. **Webhook listener (`:7335`)**: Serves strictly `POST /webhooks/github` (`404` on all
//!    other methods/paths), checks `ConnectInfo<SocketAddr>` against `trusted_webhook_proxies`
//!    (`403`), verifies raw-`Bytes` `X-Hub-Signature-256` HMAC-SHA256 across all configured
//!    owner App secrets before JSON deserialization (`401`), deduplicates `X-GitHub-Delivery`
//!    in `runs-ledger.db` (`7d` TTL), drops unenrolled/paused repos quietly, and dispatches
//!    Temporal `signal_with_start` (`202`).
//! 2. **Headless Operator console API & health listener (`:7334`)**: Enforces
//!    `ConnectInfo<SocketAddr>` subnet allowlisting (`ui_allowed_cidrs` → `403` otherwise),
//!    rejects any browser `Origin` or `Sec-Fetch-*` header (`403`), serves `GET /ui/health` (`200`)
//!    and stateless Bearer-authenticated `/api/v1/*` JSON endpoints, and returns `404` on `/`,
//!    `/ui/app.*`, `/ui/api/*`, and `/webhooks/*` (ADR-0014).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::serve::{IncomingStream, Listener};
use clap::Args;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tsf_activities::webhook::{
    FileProjectsProvider, ForgejoBlockerDependencyResolver, ForgejoWebhookEndpoint,
    GitHubWebhookReplayer, IncomingWebhookDelivery, TemporalTriggerClient, WebhookProcessError,
    WebhookProcessOutcome, WebhookProcessor,
};
use tsf_activities::{OpsAlertSink, WebhookReplayExecutor};
use tsf_adapters::console_auth::{
    ConsoleAuthError, ConsoleTlsIdentity, build_console_tls_acceptor, detect_console_san_ips,
    ensure_console_tls_identity,
};
use tsf_adapters::crypto::matching_webhook_secret_owners;
use tsf_adapters::forgejo_client::ForgejoClient;
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::keychain::{FactoryKeychain, SecretStore, default_state_dir};
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::config::{GitHostAdapterKind, HostConfig, TicketTrackerAdapterKind};
use tsf_policy::identity::GitHostId;
use tsf_policy::webhook::{CidrAllowlist, IpPolicyError, is_trusted_webhook_proxy};
use tsf_workflows::COORDINATOR_WORKFLOW_ID;
use tsf_workflows::activities::ReplayMissedWebhooksInput;
use zeroize::Zeroizing;

use crate::temporal::connect_temporal_client;
use crate::ui::ingress_control::{
    IngressControlError, default_ingress_control_socket_path, spawn_ingress_control_server,
};
use crate::ui::{
    LiveSessionTurnDispatcher, TemporalInteractiveTurnClient, TemporalUiOrchestratorClient,
    TemporalUiReleaseClient,
    TemporalUiScheduleClient, TemporalUiScheduleReconciler, UiConsoleConfig, UiConsoleState,
    build_console_router,
};
use crate::worker::spawn_unix_shutdown_listener;

/// Default lookback window (`2h = 120m`) for startup missed-delivery reconciliation (ADR-0004).
pub const DEFAULT_STARTUP_REPLAY_LOOKBACK_MINUTES: u32 = 120;

#[derive(Debug, Error)]
pub enum IngressError {
    #[error("unable to resolve state directory: {0}")]
    StateDir(String),

    #[error("configuration error in '{path}': {message}")]
    Config { path: PathBuf, message: String },

    #[error("invalid ingress CIDR configuration: {0}")]
    IpPolicy(#[from] IpPolicyError),

    #[error("failed to bind listener on '{addr}': {source}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },

    #[error("runs-ledger.db error: {0}")]
    Ledger(#[from] tsf_adapters::ledger::LedgerError),

    #[error("keychain secret load error: {0}")]
    Keychain(#[from] tsf_adapters::keychain::KeychainError),

    #[error("GitHub client initialization error: {0}")]
    GitHub(#[from] tsf_adapters::github::GitHubError),

    #[error("Temporal connection error: {0}")]
    Temporal(#[from] crate::temporal::TemporalConnectError),

    #[error("ingress HTTP server error: {0}")]
    Serve(String),

    #[error("ingress control IPC error: {0}")]
    ControlIpc(#[from] IngressControlError),

    #[error("console TLS initialization error: {0}")]
    Tls(String),
}

impl From<ConsoleAuthError> for IngressError {
    fn from(err: ConsoleAuthError) -> Self {
        Self::Tls(err.to_string())
    }
}

/// CLI arguments for `tsf ingress`.
#[derive(Debug, Args)]
pub struct IngressArgs {
    /// Host state directory (`~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Temporal envconfig profile name (default: factory).
    #[arg(long, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides --profile).
    #[arg(long)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Override webhook listener bind address (defaults to `host.toml` `[ingress].webhook_bind`).
    #[arg(long)]
    pub webhook_bind: Option<String>,

    /// Override UI/health listener bind address (defaults to `host.toml` `[ingress].ui_bind`).
    #[arg(long)]
    pub ui_bind: Option<String>,

    /// Skip startup `GET /app/hook/deliveries` reconciliation on launch.
    #[arg(long)]
    pub skip_startup_replay: bool,
}

/// Shared state for the `:7335` GitHub webhook listener.
pub struct WebhookListenerState {
    pub trusted_webhook_proxies: Vec<String>,
    pub webhook_secrets: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub processor: Arc<WebhookProcessor>,
}

/// Shared state for the `:7334` operator UI & health listener.
pub struct UiListenerState {
    pub ui_allowed_cidrs: CidrAllowlist,
}

/// Configuration for [`run_ingress_servers`].
pub struct IngressRuntimeConfig {
    pub webhook_bind: String,
    pub ui_bind: String,
    pub trusted_webhook_proxies: Vec<String>,
    pub ui_allowed_cidrs: Vec<String>,
    pub webhook_secrets: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub processor: Arc<WebhookProcessor>,
    pub startup_replayer: Option<Arc<GitHubWebhookReplayer>>,
    pub startup_replay_lookback_minutes: u32,
}

/// Production TLS acceptor abstraction for `:7334` HTTPS termination (Spec §3.2).
///
/// Production hosts provision an ECDSA P-256 leaf certificate and RFC 7469 SPKI SHA-256 pin via
/// [`ensure_console_tls_identity`] and terminate real TLS via [`tokio_rustls::TlsAcceptor`].
pub trait ConsoleTlsAcceptor: Send + Sync {
    fn tls_identity(&self) -> &ConsoleTlsIdentity;
    fn rustls_acceptor(&self) -> TlsAcceptor;
}

/// Concrete `rustls` / `tokio-rustls` TLS acceptor terminating `:7334` HTTPS connections.
#[derive(Clone)]
pub struct RustlsConsoleTlsAcceptor {
    identity: ConsoleTlsIdentity,
    acceptor: TlsAcceptor,
}

impl RustlsConsoleTlsAcceptor {
    pub fn from_identity(identity: ConsoleTlsIdentity) -> Result<Self, IngressError> {
        let acceptor = build_console_tls_acceptor(&identity)?;
        Ok(Self { identity, acceptor })
    }
}

impl ConsoleTlsAcceptor for RustlsConsoleTlsAcceptor {
    fn tls_identity(&self) -> &ConsoleTlsIdentity {
        &self.identity
    }

    fn rustls_acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }
}

/// `axum::serve::Listener` wrapping a bound [`TcpListener`] and [`TlsAcceptor`] so `:7334`
/// terminates real TLS with concurrent non-blocking per-connection handshakes.
struct TlsTcpListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsTcpListener {
    fn new(tcp_listener: TcpListener, local_addr: SocketAddr, acceptor: TlsAcceptor) -> Self {
        let (tx, rx) = mpsc::channel(128);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    accept_res = tcp_listener.accept() => {
                        match accept_res {
                            Ok((tcp_stream, peer_addr)) => {
                                let acceptor = acceptor.clone();
                                let tx = tx.clone();
                                tokio::spawn(async move {
                                    match tokio::time::timeout(
                                        Duration::from_secs(10),
                                        acceptor.accept(tcp_stream),
                                    )
                                    .await
                                    {
                                        Ok(Ok(tls_stream)) => {
                                            let _ = tx.send((tls_stream, peer_addr)).await;
                                        }
                                        Ok(Err(err)) => {
                                            tracing::debug!(
                                                peer = %peer_addr,
                                                error = %err,
                                                "rejected :7334 connection failing TLS handshake"
                                            );
                                        }
                                        Err(_) => {
                                            tracing::debug!(
                                                peer = %peer_addr,
                                                "timed out :7334 TLS handshake"
                                            );
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, ":7334 TCP accept error");
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
        });
        Self { local_addr, rx }
    }
}

impl Listener for TlsTcpListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

#[derive(Clone, Copy, Debug)]
struct TlsPeerAddr(SocketAddr);

impl Connected<IncomingStream<'_, TlsTcpListener>> for TlsPeerAddr {
    fn connect_info(stream: IncomingStream<'_, TlsTcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

/// Handle returned by [`run_ingress_servers`] once listeners are bound and serving.
pub struct BoundIngressServers {
    pub webhook_addr: SocketAddr,
    pub ui_addr: SocketAddr,
    pub control_socket_path: Option<PathBuf>,
    pub server_task: JoinHandle<Result<(), IngressError>>,
}

/// Build the physically isolated `:7335` webhook router serving `POST /webhooks/github` and
/// configured `POST /webhooks/forgejo/{provider_id}` endpoints (404 on unconfigured providers
/// and all other paths).
pub fn build_webhook_router(state: Arc<WebhookListenerState>) -> Router {
    Router::new()
        .route("/webhooks/github", post(handle_github_webhook))
        .route("/webhooks/forgejo/{provider_id}", post(handle_forgejo_webhook))
        .method_not_allowed_fallback(not_found_handler)
        .fallback(not_found_handler)
        .with_state(state)
}

/// Build the physically isolated `:7334` operator UI & health router (`GET /ui/health`, `404` on `/webhooks/*`).
pub fn build_ui_router(state: Arc<UiListenerState>) -> Router {
    build_ui_router_with_console(state, None)
}

/// Build the physically isolated `:7334` operator UI & health router, optionally mounting the
/// pure-Rust **`tsf ui`** Board console (`#43`, `#44`) while preserving `/webhooks/*` `404` isolation.
pub fn build_ui_router_with_console(
    state: Arc<UiListenerState>,
    console: Option<Arc<UiConsoleState>>,
) -> Router {
    let mut router = Router::new().route("/ui/health", get(handle_ui_health));
    if let Some(console_state) = console {
        router = router.merge(build_console_router(console_state));
    }
    router
        .method_not_allowed_fallback(not_found_handler)
        .fallback(not_found_handler)
        .layer(middleware::from_fn_with_state(state, enforce_ui_cidr))
}

/// Bind and serve both isolated listeners concurrently (test-only plaintext `:7334` helper).
/// Production daemons MUST use [`run_ingress_servers_with_tls`].
pub async fn run_ingress_servers(
    cfg: IngressRuntimeConfig,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ui_server_plaintext_for_test(cfg, None, None, shutdown_rx).await
}

/// Bind and serve both isolated listeners concurrently (test-only plaintext `:7334` helper).
/// Production daemons MUST use [`run_ingress_servers_with_tls`].
pub async fn run_ingress_servers_with_ui(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ui_server_plaintext_for_test(cfg, ui_console, None, shutdown_rx).await
}

/// Bind and serve `:7335` webhook, `:7334` Operator console (plaintext HTTP), and `ingress-control.sock`.
/// Strictly for existing plaintext unit tests — production `run_ingress_daemon` ALWAYS terminates
/// real TLS via [`run_ingress_servers_with_tls`].
pub async fn run_ui_server_plaintext_for_test(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    control_socket_path: Option<PathBuf>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ingress_servers_internal(cfg, ui_console, control_socket_path, None, shutdown_rx).await
}

/// Test-only alias preserving existing test call sites while keeping production strictly TLS-only.
pub async fn run_ingress_servers_with_ui_and_control(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    control_socket_path: Option<PathBuf>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ui_server_plaintext_for_test(cfg, ui_console, control_socket_path, shutdown_rx).await
}

/// Production entrypoint: bind and serve `:7335` webhook, `:7334` Operator console over **REAL TLS**
/// (`tokio_rustls::TlsAcceptor`), and `0600` `ingress-control.sock` IPC. Never falls back to plaintext.
pub async fn run_ingress_servers_with_tls(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    control_socket_path: Option<PathBuf>,
    tls_acceptor: Arc<dyn ConsoleTlsAcceptor>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ingress_servers_internal(
        cfg,
        ui_console,
        control_socket_path,
        Some(tls_acceptor),
        shutdown_rx,
    )
    .await
}

async fn run_ingress_servers_internal(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    control_socket_path: Option<PathBuf>,
    tls_acceptor: Option<Arc<dyn ConsoleTlsAcceptor>>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    let ui_allowed_cidrs = CidrAllowlist::from_strings(&cfg.ui_allowed_cidrs)?;

    let webhook_listener = TcpListener::bind(&cfg.webhook_bind)
        .await
        .map_err(|source| IngressError::Bind {
            addr: cfg.webhook_bind.clone(),
            source,
        })?;
    let ui_listener =
        TcpListener::bind(&cfg.ui_bind)
            .await
            .map_err(|source| IngressError::Bind {
                addr: cfg.ui_bind.clone(),
                source,
            })?;

    let webhook_addr = webhook_listener
        .local_addr()
        .map_err(|source| IngressError::Bind {
            addr: cfg.webhook_bind.clone(),
            source,
        })?;
    let ui_addr = ui_listener
        .local_addr()
        .map_err(|source| IngressError::Bind {
            addr: cfg.ui_bind.clone(),
            source,
        })?;

    let webhook_router = build_webhook_router(Arc::new(WebhookListenerState {
        trusted_webhook_proxies: cfg.trusted_webhook_proxies,
        webhook_secrets: cfg.webhook_secrets,
        processor: cfg.processor,
    }));
    let ui_router = build_ui_router_with_console(
        Arc::new(UiListenerState { ui_allowed_cidrs }),
        ui_console.clone(),
    );

    let (ctrl_tx, ctrl_rx) = oneshot::channel::<()>();
    let bound_control = match (control_socket_path, ui_console) {
        (Some(sock_path), Some(console_state)) => {
            Some(spawn_ingress_control_server(sock_path, console_state, ctrl_rx)?)
        }
        _ => None,
    };
    let active_control_path = bound_control.as_ref().map(|c| c.socket_path.clone());

    if let Some(replayer) = cfg.startup_replayer {
        let lookback_minutes = cfg.startup_replay_lookback_minutes;
        tokio::spawn(async move {
            match replayer
                .replay(ReplayMissedWebhooksInput {
                    owner_filter: None,
                    lookback_minutes,
                })
                .await
            {
                Ok(out) => {
                    tracing::info!(
                        scanned = out.scanned,
                        replayed = out.replayed,
                        deduplicated = out.deduplicated,
                        "tsf ingress startup missed-webhook reconciliation completed"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = ?err,
                        "tsf ingress startup missed-webhook reconciliation failed (3-minute schedule will retry)"
                    );
                }
            }
        });
    }

    let (wh_tx, wh_rx) = oneshot::channel::<()>();
    let (ui_tx, ui_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = shutdown_rx.await;
        let _ = wh_tx.send(());
        let _ = ui_tx.send(());
        let _ = ctrl_tx.send(());
    });

    let server_task = tokio::spawn(async move {
        let wh_srv = axum::serve(
            webhook_listener,
            webhook_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = wh_rx.await;
        });

        let ui_srv = async move {
            match tls_acceptor {
                Some(tls) => {
                    let tls_listener =
                        TlsTcpListener::new(ui_listener, ui_addr, tls.rustls_acceptor());
                    let tls_ui_router = ui_router.layer(middleware::from_fn(
                        |ConnectInfo(TlsPeerAddr(peer)): ConnectInfo<TlsPeerAddr>,
                         mut req: Request,
                         next: Next| async move {
                            req.extensions_mut().insert(ConnectInfo(peer));
                            next.run(req).await
                        },
                    ));
                    axum::serve(
                        tls_listener,
                        tls_ui_router.into_make_service_with_connect_info::<TlsPeerAddr>(),
                    )
                    .with_graceful_shutdown(async move {
                        let _ = ui_rx.await;
                    })
                    .await
                }
                None => {
                    axum::serve(
                        ui_listener,
                        ui_router.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .with_graceful_shutdown(async move {
                        let _ = ui_rx.await;
                    })
                    .await
                }
            }
        };

        let (wh_res, ui_res) = tokio::join!(wh_srv, ui_srv);
        if let Some(ctrl) = bound_control {
            let _ = ctrl.task.await;
        }
        wh_res.map_err(|e| IngressError::Serve(format!("webhook listener: {e}")))?;
        ui_res.map_err(|e| IngressError::Serve(format!("ui listener: {e}")))?;
        Ok(())
    });

    Ok(BoundIngressServers {
        webhook_addr,
        ui_addr,
        control_socket_path: active_control_path,
        server_task,
    })
}

/// Entrypoint for `tsf ingress` CLI daemon.
pub async fn run_ingress_daemon(
    args: IngressArgs,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
) -> Result<(), IngressError> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir().map_err(|e| IngressError::StateDir(e.to_string()))?,
    };

    let host_toml_path = state_dir.join("host.toml");
    let raw_host = std::fs::read_to_string(&host_toml_path).map_err(|e| IngressError::Config {
        path: host_toml_path.clone(),
        message: e.to_string(),
    })?;
    let host_cfg = HostConfig::from_toml_str(&raw_host).map_err(|e| IngressError::Config {
        path: host_toml_path,
        message: e.to_string(),
    })?;

    let kc = Arc::new(FactoryKeychain::in_dir(&state_dir));
    let mut webhook_secrets = Vec::new();
    for (owner, app_cfg) in &host_cfg.github.apps {
        match kc.read_secret(&app_cfg.webhook_secret_keychain_account) {
            Ok(secret) => webhook_secrets.push((owner.clone(), secret)),
            Err(err) => {
                tracing::warn!(
                    owner = %owner,
                    account = %app_cfg.webhook_secret_keychain_account,
                    error = %err,
                    "webhook secret unavailable in keychain for owner"
                );
            }
        }
    }

    let temporal_client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await?;

    let ledger = Arc::new(Mutex::new(RunsLedger::open(
        state_dir.join("runs-ledger.db"),
    )?));
    let projects: Arc<dyn tsf_activities::webhook::ProjectsProvider> =
        Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml")));
    let trigger_client = Arc::new(
        TemporalTriggerClient::new(temporal_client.clone())
            .with_coordinator(COORDINATOR_WORKFLOW_ID),
    );
    let ui_orchestrator = Arc::new(
        TemporalUiOrchestratorClient::new(temporal_client.clone())
            .with_coordinator(COORDINATOR_WORKFLOW_ID),
    );
    let secret_store: Arc<dyn SecretStore> = Arc::clone(&kc) as Arc<dyn SecretStore>;
    let gh_client = if !host_cfg.github.apps.is_empty() {
        Some(Arc::new(GitHubAppClient::new(
            host_cfg.github.apps.clone(),
            kc,
        )?))
    } else {
        None
    };

    let circuit_breaker = Arc::new(
        tsf_activities::automerge::AutonomyCircuitBreakerController::new(
            state_dir.clone(),
            Arc::clone(&ledger),
            Arc::new(tsf_activities::automerge::LiveGhRulesetProtectionReconciler::default()),
            ops_sink.clone(),
            host_cfg.github.app_ids_by_owner(),
        ),
    );
    let mut sched_reconciler = crate::schedule::TemporalProjectScheduleReconciler::new(
        temporal_client.clone(),
        state_dir.clone(),
    );
    if let Some(gh) = &gh_client {
        sched_reconciler = sched_reconciler.with_github(Arc::clone(gh));
    }
    let mut processor_builder =
        WebhookProcessor::new(Arc::clone(&ledger), Arc::clone(&projects), trigger_client)
            .with_state_dir(state_dir.clone())
            .with_circuit_breaker(circuit_breaker)
            .with_schedule_reconciler(Arc::new(sched_reconciler));
    if let Some(gh) = &gh_client {
        let gh_surface: Arc<dyn tsf_adapters::github::HumanSurface> =
            Arc::clone(gh) as Arc<dyn tsf_adapters::github::HumanSurface>;
        let resolver = Arc::new(tsf_activities::webhook::LiveBlockerDependencyResolver::new(
            Arc::clone(&gh_surface),
        ));
        let gh_tracker: Arc<dyn tsf_adapters::ticket_tracker::TicketTracker> =
            Arc::new(tsf_adapters::github_ticket_tracker::GitHubTicketTracker::new(
                Arc::clone(gh),
            ));
        processor_builder = processor_builder
            .with_dependency_resolver(resolver)
            .with_github_surface(gh_surface)
            .with_ticket_tracker(gh_tracker);
    }

    // Wire configured Forgejo Git hosts and Ticket trackers from `host.toml` + Keychain
    // into `:7335` `POST /webhooks/forgejo/{provider_id}` and per-provider reverse-dependency
    // resolution (`P4H` P1-2, ADR-0020). Keep `git_hosts` and `ticket_trackers` independent so
    // same-ID entries with distinct `base_url` / `credential_account` never overwrite each other.
    let mut webhook_endpoints_by_id: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (id, cfg) in &host_cfg.git_hosts {
        if cfg.adapter == GitHostAdapterKind::Forgejo
            && let Some(base_url) = cfg
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            webhook_endpoints_by_id.insert(id.clone(), base_url.to_string());
        }
    }
    for (id, cfg) in &host_cfg.ticket_trackers {
        if cfg.adapter == TicketTrackerAdapterKind::Forgejo
            && let Some(base_url) = cfg
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            if let Some(existing_url) = webhook_endpoints_by_id.get(id) {
                if !existing_url.eq_ignore_ascii_case(base_url) {
                    tracing::warn!(
                        provider_id = %id,
                        git_host_base_url = %existing_url,
                        ticket_tracker_base_url = %base_url,
                        "same provider_id configured in both [git_hosts] and [ticket_trackers] with different base_url; webhook endpoint retains git_hosts base_url while ticket tracker client uses ticket_trackers config"
                    );
                }
            } else {
                webhook_endpoints_by_id.insert(id.clone(), base_url.to_string());
            }
        }
    }
    for (provider_id, base_url) in &webhook_endpoints_by_id {
        let Ok(git_host) = GitHostId::new(provider_id) else {
            continue;
        };
        let secret_acct = format!("forgejo-webhook-secret-{provider_id}");
        if let Ok(secret) = secret_store.read_secret(&secret_acct)
            && !secret.is_empty()
        {
            processor_builder =
                processor_builder.with_forgejo_webhook_endpoint(ForgejoWebhookEndpoint {
                    git_host,
                    web_base_url: base_url.clone(),
                    webhook_secret: secret.to_vec(),
                    tracker_bindings: Vec::new(),
                });
        }
    }

    // Build Ticket tracker clients & reverse-dependency resolvers strictly from `ticket_trackers`
    // first, falling back to `git_hosts` ONLY when no dedicated `ticket_trackers[id]` entry exists.
    let mut tracker_provider_configs: std::collections::BTreeMap<
        String,
        (Option<String>, Option<String>),
    > = std::collections::BTreeMap::new();
    for (id, cfg) in &host_cfg.ticket_trackers {
        if cfg.adapter == TicketTrackerAdapterKind::Forgejo {
            tracker_provider_configs.insert(
                id.clone(),
                (cfg.base_url.clone(), cfg.credential_account.clone()),
            );
        }
    }
    for (id, cfg) in &host_cfg.git_hosts {
        if cfg.adapter == GitHostAdapterKind::Forgejo {
            tracker_provider_configs.entry(id.clone()).or_insert_with(|| {
                (cfg.base_url.clone(), cfg.credential_account.clone())
            });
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
        if let Ok(token_bytes) = secret_store.read_secret(&token_acct)
            && let Ok(token) = std::str::from_utf8(&token_bytes)
            && !token.trim().is_empty()
            && let Ok(client) = ForgejoClient::new(base_url)
        {
            let client = Arc::new(client.with_factory_token(token.trim()));
            if let Ok(tracker_id) = tsf_policy::identity::TicketTrackerId::new(&provider_id) {
                processor_builder = processor_builder.with_ticket_tracker(Arc::new(
                    tsf_adapters::forgejo_ticket_tracker::ForgejoTicketTracker::new(
                        tracker_id,
                        Arc::clone(&client),
                    ),
                ));
            }
            processor_builder = processor_builder.with_provider_dependency_resolver(
                provider_id,
                Arc::new(ForgejoBlockerDependencyResolver::new(client)),
            );
        }
    }
    let processor = Arc::new(processor_builder);

    let console_host_cfg = host_cfg.clone();
    let webhook_bind = args.webhook_bind.unwrap_or(host_cfg.ingress.webhook_bind);
    let ui_bind = args.ui_bind.unwrap_or(host_cfg.ingress.ui_bind);

    // Production `:7334` MUST provision ECDSA P-256 TLS leaf cert with loopback + LAN/WireGuard SANs
    // and build a real `TlsAcceptor` — fail startup cleanly on any error (NEVER fall back to plaintext).
    let mut san_ips = detect_console_san_ips();
    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        let ip = sock.ip();
        if !ip.is_unspecified() {
            let ip_s = ip.to_string();
            if !san_ips.contains(&ip_s) {
                san_ips.push(ip_s);
            }
        }
    }
    let tls_identity = ensure_console_tls_identity(
        &state_dir.join("tls"),
        &san_ips,
        &["localhost".to_string()],
    )?;
    let tls_spki_pin = tls_identity.spki_pin_sha256.clone();
    let tls_acceptor: Arc<dyn ConsoleTlsAcceptor> =
        Arc::new(RustlsConsoleTlsAcceptor::from_identity(tls_identity)?);
    let control_socket_path = default_ingress_control_socket_path(&state_dir);

    let mut session_docker_cfg =
        tsf_adapters::session_runtime::DockerSessionContainerConfig::default()
            .with_state_dir(state_dir.clone())
            .with_ledger(Arc::clone(&ledger))
            .with_egress_network(tsf_adapters::session_runtime::DEFAULT_BOOTSTRAP_EGRESS_NETWORK)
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
            session_docker_cfg = session_docker_cfg.with_tsf_bin_host_mount(PathBuf::from(trimmed));
        }
    } else {
        let staged_linux_bin = state_dir.join("bin").join("tsf-linux");
        if staged_linux_bin.is_file() {
            session_docker_cfg = session_docker_cfg.with_tsf_bin_host_mount(staged_linux_bin);
        }
    }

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
        .with_concurrency_caps(tsf_adapters::session_runtime::SessionConcurrencyCaps {
            max_concurrent_agy: host_cfg.capacity.max_concurrent_agy as usize,
            max_concurrent_codex: host_cfg.capacity.max_concurrent_codex as usize,
            max_concurrent_claude: host_cfg.capacity.max_concurrent_claude as usize,
        }),
    );

    let ui_allowed_cidrs_parsed = CidrAllowlist::from_strings(&host_cfg.ingress.ui_allowed_cidrs)?;
    let mut ui_console_builder = UiConsoleState::new(UiConsoleConfig {
        ledger,
        projects: projects as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        secret_store,
        ui_allowed_cidrs: ui_allowed_cidrs_parsed,
        quota_reserves: tsf_policy::harness::QuotaReserves::from(&host_cfg.capacity),
        poll_interval_ms: 200,
        default_long_poll_timeout_ms: 25_000,
    })
    .with_state_dir(state_dir.clone())
    .with_session_dispatcher(Arc::new(
        LiveSessionTurnDispatcher::new(session_runtime)
            .with_require_temporal_for_disposable_runner(true)
            .with_state_dir(state_dir.clone())
            .with_ingress_control_socket(control_socket_path.clone())
            .with_temporal_client(Arc::new(
                TemporalInteractiveTurnClient::new(temporal_client.clone())
                    .with_coordinator(COORDINATOR_WORKFLOW_ID),
            )),
    ))
    .with_gh_operator(Arc::new(GhCliOperatorClient::resolve_default()))
    .with_webhook_processor(Arc::clone(&processor))
    .with_orchestrator(ui_orchestrator)
    .with_ruleset_reconciler(Arc::new(
        tsf_activities::automerge::LiveGhRulesetProtectionReconciler::default(),
    ))
    .with_app_ids_by_owner(host_cfg.github.app_ids_by_owner())
    .with_runner_registry(Arc::new(
        tsf_adapters::runner_backend::RunnerBackendRegistry::from_host_config(
            &console_host_cfg,
            None,
            None,
            None,
        ),
    ))
    .with_host_config(console_host_cfg)
    .with_schedules(Arc::new(TemporalUiScheduleClient::new(
        temporal_client.clone(),
        state_dir.clone(),
    )))
    .with_release_client(Arc::new(TemporalUiReleaseClient::new(
        temporal_client.clone(),
        state_dir.clone(),
    )))
    .with_schedule_reconciler(Arc::new(TemporalUiScheduleReconciler::new(
        temporal_client,
        state_dir,
    )))
    .with_tls_spki_pin(tls_spki_pin);
    if let Some(gh) = &gh_client {
        ui_console_builder = ui_console_builder.with_pr_github(
            Arc::clone(gh) as Arc<dyn tsf_adapters::pr_inspect::PrInspectionGitHubSource>
        );
    }
    let ui_console = Arc::new(ui_console_builder);
    let _ = ui_console.reconcile_interrupted_approvals().await;

    let startup_replayer = match (!args.skip_startup_replay, gh_client) {
        (true, Some(gh_client)) => {
            let mut replayer = GitHubWebhookReplayer::new(gh_client, processor.clone());
            if let Some(sink) = ops_sink {
                replayer = replayer.with_ops_sink(sink);
            }
            Some(Arc::new(replayer))
        }
        _ => None,
    };

    let shutdown_rx = spawn_unix_shutdown_listener();
    let bound = run_ingress_servers_with_tls(
        IngressRuntimeConfig {
            webhook_bind,
            ui_bind,
            trusted_webhook_proxies: host_cfg.ingress.trusted_webhook_proxies,
            ui_allowed_cidrs: host_cfg.ingress.ui_allowed_cidrs,
            webhook_secrets,
            processor,
            startup_replayer,
            startup_replay_lookback_minutes: DEFAULT_STARTUP_REPLAY_LOOKBACK_MINUTES,
        },
        Some(ui_console),
        Some(control_socket_path),
        tls_acceptor,
        shutdown_rx,
    )
    .await?;

    tracing::info!(
        webhook_addr = %bound.webhook_addr,
        ui_addr = %bound.ui_addr,
        tls = true,
        "tsf ingress dual listeners active (TLS terminated on :7334)"
    );

    bound
        .server_task
        .await
        .map_err(|e| IngressError::Serve(format!("server task join failed: {e}")))??;
    Ok(())
}

async fn not_found_handler() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn handle_ui_health() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "tsf-ingress",
            "listener": "ui",
        })),
    )
}

async fn enforce_ui_cidr(
    State(state): State<Arc<UiListenerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if !state.ui_allowed_cidrs.contains(peer.ip()) {
        tracing::warn!(peer_ip = %peer.ip(), "rejected :7334 request outside ui_allowed_cidrs");
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(err) =
        tsf_policy::ui::validate_anti_browser_headers(req.headers().keys().map(|k| k.as_str()))
    {
        tracing::warn!(peer_ip = %peer.ip(), error = %err, "rejected :7334 request carrying browser header");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    if req.headers().contains_key(axum::http::header::HOST) {
        let host = req
            .headers()
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok());
        if let Err(err) =
            tsf_policy::ui::validate_ui_host_header(host, &state.ui_allowed_cidrs)
        {
            tracing::warn!(peer_ip = %peer.ip(), error = %err, "rejected :7334 request failing Host check");
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

async fn handle_github_webhook(
    State(state): State<Arc<WebhookListenerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // 1. Enforce ConnectInfo peer IP check against host.toml trusted_webhook_proxies (403).
    if !is_trusted_webhook_proxy(peer.ip(), &state.trusted_webhook_proxies) {
        tracing::warn!(peer_ip = %peer.ip(), "rejected :7335 webhook from untrusted peer");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "untrusted webhook proxy" })),
        );
    }

    // 2. Verify raw-Bytes X-Hub-Signature-256 HMAC BEFORE JSON deserialization (401).
    let Some(sig_header) = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing X-Hub-Signature-256 header" })),
        );
    };

    let matched_owners = matching_webhook_secret_owners(&state.webhook_secrets, &body, sig_header);
    if matched_owners.is_empty() {
        tracing::warn!(peer_ip = %peer.ip(), "rejected :7335 webhook with invalid HMAC signature");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid webhook signature" })),
        );
    }

    // 3. Require X-GitHub-Event and X-GitHub-Delivery headers.
    let Some(event_type) = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing X-GitHub-Event header" })),
        );
    };

    let Some(delivery_guid) = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing X-GitHub-Delivery header" })),
        );
    };

    // 4. Deserialize JSON ONLY after HMAC verification passed, then enforce per-owner secret binding.
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid JSON payload: {err}") })),
            );
        }
    };

    let owner_app = if let Some(repo_owner) = payload
        .get("repository")
        .and_then(|r| r.get("owner"))
        .and_then(|o| o.get("login"))
        .and_then(|l| l.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(matched) = matched_owners
            .into_iter()
            .find(|o| o.trim().eq_ignore_ascii_case(repo_owner))
        else {
            tracing::warn!(
                peer_ip = %peer.ip(),
                repo_owner = %repo_owner,
                "rejected :7335 webhook whose HMAC secret belongs to a different GitHub App owner"
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "webhook signature owner does not match repository owner" })),
            );
        };
        matched
    } else {
        matched_owners
            .into_iter()
            .next()
            .expect("matched_owners checked non-empty above")
    };

    let received_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    // 5. Deduplicate, route against enrolled projects, and dispatch via signal_with_start.
    match state
        .processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: delivery_guid.to_string(),
            owner_app,
            event_type: event_type.to_string(),
            payload,
            received_at_ms,
        })
        .await
    {
        Ok(WebhookProcessOutcome::Dispatched { workflow_id, .. }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "dispatched",
                "workflow_id": workflow_id,
            })),
        ),
        Ok(WebhookProcessOutcome::IgnoredNoRunningWorkflow { workflow_id }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "ignored_no_running_workflow",
                "workflow_id": workflow_id,
            })),
        ),
        Ok(WebhookProcessOutcome::BaseBranchSwept {
            project_id,
            repo,
            stale_discoveries,
        }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "base_branch_swept",
                "project_id": project_id,
                "repo": repo,
                "stale_discoveries": stale_discoveries,
            })),
        ),
        Ok(WebhookProcessOutcome::Duplicate) => (
            StatusCode::OK,
            Json(json!({
                "status": "duplicate",
                "delivery_id": delivery_guid,
            })),
        ),
        Ok(WebhookProcessOutcome::AcknowledgePing) => (
            StatusCode::ACCEPTED,
            Json(json!({ "status": "ping_acknowledged" })),
        ),
        Ok(WebhookProcessOutcome::Dropped { reason }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "dropped",
                "reason": reason,
            })),
        ),
        Err(WebhookProcessError::Route(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        ),
        Err(err) => {
            tracing::error!(delivery_id = delivery_guid, error = %err, "webhook processing failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "temporal dispatch unavailable; will replay" })),
            )
        }
    }
}

/// Live `:7335` handler for `POST /webhooks/forgejo/{provider_id}` (`P4H`, ADR-0020).
///
/// Enforces trusted proxy CIDR, returns `404` for unconfigured provider IDs, verifies
/// constant-time `X-Forgejo-Signature` / `X-Gitea-Signature` HMAC-SHA256, deduplicates via
/// `RunsLedger`, and dispatches through the shared [`WebhookProcessor`] pipeline.
async fn handle_forgejo_webhook(
    State(state): State<Arc<WebhookListenerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    AxumPath(provider_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !is_trusted_webhook_proxy(peer.ip(), &state.trusted_webhook_proxies) {
        tracing::warn!(
            peer_ip = %peer.ip(),
            provider_id = %provider_id,
            "rejected untrusted :7335 Forgejo webhook connection"
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "untrusted webhook source" })),
        );
    }

    let Some(endpoint) = state
        .processor
        .forgejo_webhook_endpoint(&provider_id)
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not found" })),
        );
    };

    let received_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    match state
        .processor
        .process_verified_forgejo_http_delivery(
            &endpoint.webhook_secret,
            &headers,
            &body,
            endpoint.git_host,
            endpoint.web_base_url,
            received_at_ms,
            endpoint.tracker_bindings,
        )
        .await
    {
        Ok(WebhookProcessOutcome::Dispatched { workflow_id, .. }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "dispatched",
                "workflow_id": workflow_id,
            })),
        ),
        Ok(WebhookProcessOutcome::IgnoredNoRunningWorkflow { workflow_id }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "ignored_no_running_workflow",
                "workflow_id": workflow_id,
            })),
        ),
        Ok(WebhookProcessOutcome::BaseBranchSwept {
            project_id,
            repo,
            stale_discoveries,
        }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "base_branch_swept",
                "project_id": project_id,
                "repo": repo,
                "stale_discoveries": stale_discoveries,
            })),
        ),
        Ok(WebhookProcessOutcome::Duplicate) => (
            StatusCode::OK,
            Json(json!({
                "status": "duplicate",
                "provider_id": provider_id,
            })),
        ),
        Ok(WebhookProcessOutcome::AcknowledgePing) => (
            StatusCode::ACCEPTED,
            Json(json!({ "status": "ping_acknowledged" })),
        ),
        Ok(WebhookProcessOutcome::Dropped { reason }) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "dropped",
                "reason": reason,
            })),
        ),
        Err(WebhookProcessError::InvalidSignature) => {
            tracing::warn!(
                peer_ip = %peer.ip(),
                provider_id = %provider_id,
                "rejected :7335 Forgejo webhook with invalid HMAC signature"
            );
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid webhook signature" })),
            )
        }
        Err(
            err @ (WebhookProcessError::MissingHeader { .. }
            | WebhookProcessError::InvalidJson(_)
            | WebhookProcessError::Route(_)),
        ) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        ),
        Err(err) => {
            tracing::error!(
                provider_id = %provider_id,
                error = %err,
                "Forgejo webhook processing failed"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "temporal dispatch unavailable; will replay" })),
            )
        }
    }
}
