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
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use clap::Args;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tsf_activities::webhook::{
    FileProjectsProvider, GitHubWebhookReplayer, IncomingWebhookDelivery, TemporalTriggerClient,
    WebhookProcessError, WebhookProcessOutcome, WebhookProcessor,
};
use tsf_activities::{OpsAlertSink, WebhookReplayExecutor};
use tsf_adapters::console_auth::{ConsoleTlsIdentity, ensure_console_tls_identity};
use tsf_adapters::crypto::matching_webhook_secret_owners;
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::keychain::{FactoryKeychain, SecretStore, default_state_dir};
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::config::HostConfig;
use tsf_policy::webhook::{CidrAllowlist, IpPolicyError, is_trusted_webhook_proxy};
use tsf_workflows::COORDINATOR_WORKFLOW_ID;
use tsf_workflows::activities::ReplayMissedWebhooksInput;
use zeroize::Zeroizing;

use crate::temporal::connect_temporal_client;
use crate::ui::ingress_control::{
    IngressControlError, default_ingress_control_socket_path, spawn_ingress_control_server,
};
use crate::ui::{
    TemporalUiOrchestratorClient, TemporalUiScheduleClient, UiConsoleConfig, UiConsoleState,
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

/// Optional TLS acceptor abstraction for `:7334` HTTPS termination (Spec §3.2).
///
/// Production hosts provision an ECDSA P-256 leaf certificate and RFC 7469 SPKI SHA-256 pin via
/// [`ensure_console_tls_identity`]; callers with a configured TLS listener pass it here.
pub trait ConsoleTlsAcceptor: Send + Sync {
    fn tls_identity(&self) -> &ConsoleTlsIdentity;
}

/// Handle returned by [`run_ingress_servers`] once listeners are bound and serving.
pub struct BoundIngressServers {
    pub webhook_addr: SocketAddr,
    pub ui_addr: SocketAddr,
    pub control_socket_path: Option<PathBuf>,
    pub server_task: JoinHandle<Result<(), IngressError>>,
}

/// Build the physically isolated `:7335` webhook router serving ONLY `POST /webhooks/github`.
pub fn build_webhook_router(state: Arc<WebhookListenerState>) -> Router {
    Router::new()
        .route("/webhooks/github", post(handle_github_webhook))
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

/// Bind and serve both isolated listeners concurrently until `shutdown_rx` fires,
/// optionally launching startup missed-delivery reconciliation.
pub async fn run_ingress_servers(
    cfg: IngressRuntimeConfig,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ingress_servers_with_ui(cfg, None, shutdown_rx).await
}

/// Bind and serve both isolated listeners concurrently (`:7335` webhook + `:7334` Operator console).
pub async fn run_ingress_servers_with_ui(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressServers, IngressError> {
    run_ingress_servers_with_ui_and_control(cfg, ui_console, None, shutdown_rx).await
}

/// Bind and serve `:7335` webhook, `:7334` Operator console, and (optionally) `0600`
/// `ingress-control.sock` IPC for cross-process pairing challenges and immediate SSE revocation.
pub async fn run_ingress_servers_with_ui_and_control(
    cfg: IngressRuntimeConfig,
    ui_console: Option<Arc<UiConsoleState>>,
    control_socket_path: Option<PathBuf>,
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

        let ui_srv = axum::serve(
            ui_listener,
            ui_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = ui_rx.await;
        });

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
        processor_builder = processor_builder
            .with_dependency_resolver(resolver)
            .with_github_surface(gh_surface);
    }
    let processor = Arc::new(processor_builder);

    let tls_identity = ensure_console_tls_identity(
        &state_dir.join("tls"),
        &["127.0.0.1".to_string()],
        &["localhost".to_string()],
    )
    .ok();
    let control_socket_path = default_ingress_control_socket_path(&state_dir);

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
    .with_gh_operator(Arc::new(GhCliOperatorClient::resolve_default()))
    .with_webhook_processor(Arc::clone(&processor))
    .with_orchestrator(ui_orchestrator)
    .with_ruleset_reconciler(Arc::new(
        tsf_activities::automerge::LiveGhRulesetProtectionReconciler::default(),
    ))
    .with_app_ids_by_owner(host_cfg.github.app_ids_by_owner())
    .with_schedules(Arc::new(TemporalUiScheduleClient::new(
        temporal_client,
        state_dir,
    )));
    if let Some(tls) = &tls_identity {
        ui_console_builder = ui_console_builder.with_tls_spki_pin(tls.spki_pin_sha256.clone());
    }
    if let Some(gh) = &gh_client {
        ui_console_builder = ui_console_builder.with_pr_github(
            Arc::clone(gh) as Arc<dyn tsf_adapters::pr_inspect::PrInspectionGitHubSource>
        );
    }
    let ui_console = Arc::new(ui_console_builder);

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

    let webhook_bind = args.webhook_bind.unwrap_or(host_cfg.ingress.webhook_bind);
    let ui_bind = args.ui_bind.unwrap_or(host_cfg.ingress.ui_bind);

    let shutdown_rx = spawn_unix_shutdown_listener();
    let bound = run_ingress_servers_with_ui_and_control(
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
        shutdown_rx,
    )
    .await?;

    tracing::info!(
        webhook_addr = %bound.webhook_addr,
        ui_addr = %bound.ui_addr,
        "tsf ingress dual listeners active"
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
