//! Pure-Rust zero-Node Board-inspired **`tsf ui`** operator console (`:7334` inside `tsf ingress`)
//! and `tsf ui open [--qr]` CLI (`#43`, `#44`, Spec §1.2, §1.6, §3.1, ADR-0012).

pub mod actions;
pub mod auth;
pub mod cli;
pub mod qr;
pub mod render;
pub mod routes;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::middleware;
use axum::routing::{get, post};
use tsf_activities::webhook::{ProjectsProvider, WebhookProcessor};
use tsf_adapters::gh_operator::OperatorGitHubClient;
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;

pub use actions::{TemporalUiOrchestratorClient, UiOrchestratorClient};
pub use auth::{
    UI_CSRF_HEADER_NAME, UI_SESSION_COOKIE_NAME, UI_SESSION_TTL_SECS, UiSessionEntry,
    UiSessionStore,
};

/// Configuration inputs for [`UiConsoleState`].
pub struct UiConsoleConfig {
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub projects: Arc<dyn ProjectsProvider>,
    pub secret_store: Arc<dyn SecretStore>,
    pub ui_allowed_cidrs: CidrAllowlist,
    pub quota_reserves: QuotaReserves,
    pub poll_interval_ms: u64,
    pub default_long_poll_timeout_ms: u64,
}

/// Shared state backing the `:7334` **`tsf ui`** Board console routes.
pub struct UiConsoleState {
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub projects: Arc<dyn ProjectsProvider>,
    pub secret_store: Arc<dyn SecretStore>,
    pub ui_allowed_cidrs: CidrAllowlist,
    pub quota_reserves: QuotaReserves,
    pub sessions: UiSessionStore,
    pub poll_interval_ms: u64,
    pub default_long_poll_timeout_ms: u64,
    pub gh_operator: Option<Arc<dyn OperatorGitHubClient>>,
    pub webhook_processor: Option<Arc<WebhookProcessor>>,
    pub orchestrator: Option<Arc<dyn UiOrchestratorClient>>,
}

impl UiConsoleState {
    pub fn new(cfg: UiConsoleConfig) -> Self {
        Self {
            ledger: cfg.ledger,
            projects: cfg.projects,
            secret_store: cfg.secret_store,
            ui_allowed_cidrs: cfg.ui_allowed_cidrs,
            quota_reserves: cfg.quota_reserves,
            sessions: UiSessionStore::new(),
            poll_interval_ms: cfg.poll_interval_ms,
            default_long_poll_timeout_ms: cfg.default_long_poll_timeout_ms,
            gh_operator: None,
            webhook_processor: None,
            orchestrator: None,
        }
    }

    /// Attach the host-`gh` (`mikeacjones`) operator client for `:7334` HITL write-through actions.
    pub fn with_gh_operator(mut self, gh_operator: Arc<dyn OperatorGitHubClient>) -> Self {
        self.gh_operator = Some(gh_operator);
        self
    }

    /// Attach the shared [`WebhookProcessor`] so `:7334` write-through mutations and `:7335`
    /// inbound webhook deliveries deduplicate atomically in `webhook_deliveries`.
    pub fn with_webhook_processor(mut self, processor: Arc<WebhookProcessor>) -> Self {
        self.webhook_processor = Some(processor);
        self
    }

    /// Attach the Temporal Orchestrator client for greenfield `Inception` start and slug selection.
    pub fn with_orchestrator(mut self, orchestrator: Arc<dyn UiOrchestratorClient>) -> Self {
        self.orchestrator = Some(orchestrator);
        self
    }
}

/// Build the `:7334` Board UI router (protected by `Host`/`Origin` validation; outer CIDR
/// allowlisting and `/webhooks/*` `404` fallback are wrapped by `ingress::build_ui_router_with_console`).
pub fn build_console_router(state: Arc<UiConsoleState>) -> Router {
    Router::new()
        .route("/", get(render::handle_index_html))
        .route("/ui/app.css", get(render::handle_app_css))
        .route("/ui/app.js", get(render::handle_app_js))
        .route(
            "/ui/api/session",
            get(auth::handle_get_session).post(auth::handle_create_session),
        )
        .route("/ui/api/logout", post(auth::handle_logout))
        .route("/ui/api/snapshot", get(routes::handle_get_snapshot))
        .route("/ui/api/events", get(routes::handle_poll_events))
        .route("/ui/api/channel", get(routes::handle_get_channel_events))
        .route("/ui/api/thread", get(routes::handle_get_thread_events))
        .route("/ui/api/blackboard", get(routes::handle_get_blackboard))
        .route(
            "/ui/api/inbox",
            get(actions::handle_get_inbox).post(actions::handle_triage_inbox),
        )
        .route(
            "/ui/api/actions/clarification",
            post(actions::handle_answer_clarification),
        )
        .route(
            "/ui/api/actions/promote-intake",
            post(actions::handle_promote_intake),
        )
        .route(
            "/ui/api/actions/slash-command",
            post(actions::handle_post_slash_command),
        )
        .route(
            "/ui/api/actions/pr/review",
            post(actions::handle_submit_pr_review),
        )
        .route("/ui/api/actions/pr/merge", post(actions::handle_merge_pr))
        .route(
            "/ui/api/actions/inception/new",
            post(actions::handle_start_inception),
        )
        .route(
            "/ui/api/actions/inception/pick",
            post(actions::handle_pick_inception_slug),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enforce_ui_host_and_origin,
        ))
        .with_state(state)
}
