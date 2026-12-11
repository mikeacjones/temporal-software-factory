//! Headless `:7334` `/api/v1/*` Keychain-Bearer JSON API for the **`TSFConsole`**
//! **Operator console** and `tsf console pair [--qr]` CLI (`#56`, Spec §1.1, §1.2, §1.6, §3.1, ADR-0014).

pub mod actions;
pub mod auth;
pub mod cli;
pub mod ops_routes;
pub mod qr;
pub mod routes;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, post};
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_activities::webhook::{ProjectsProvider, WebhookProcessor};
use tsf_adapters::gh_operator::OperatorGitHubClient;
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::pr_inspect::PrInspectionGitHubSource;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;

pub use actions::{TemporalUiOrchestratorClient, UiOrchestratorClient};
pub use ops_routes::{TemporalUiScheduleClient, UiScheduleClient};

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

/// Shared state backing the headless `:7334` `/api/v1/*` Operator console routes.
pub struct UiConsoleState {
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub projects: Arc<dyn ProjectsProvider>,
    pub secret_store: Arc<dyn SecretStore>,
    pub ui_allowed_cidrs: CidrAllowlist,
    pub quota_reserves: QuotaReserves,
    pub poll_interval_ms: u64,
    pub default_long_poll_timeout_ms: u64,
    pub gh_operator: Option<Arc<dyn OperatorGitHubClient>>,
    pub webhook_processor: Option<Arc<WebhookProcessor>>,
    pub orchestrator: Option<Arc<dyn UiOrchestratorClient>>,
    pub state_dir: Option<PathBuf>,
    pub pr_github: Option<Arc<dyn PrInspectionGitHubSource>>,
    pub ruleset_reconciler: Option<Arc<dyn RulesetProtectionReconciler>>,
    pub app_ids_by_owner: BTreeMap<String, u64>,
    pub schedules: Option<Arc<dyn UiScheduleClient>>,
}

impl UiConsoleState {
    pub fn new(cfg: UiConsoleConfig) -> Self {
        Self {
            ledger: cfg.ledger,
            projects: cfg.projects,
            secret_store: cfg.secret_store,
            ui_allowed_cidrs: cfg.ui_allowed_cidrs,
            quota_reserves: cfg.quota_reserves,
            poll_interval_ms: cfg.poll_interval_ms,
            default_long_poll_timeout_ms: cfg.default_long_poll_timeout_ms,
            gh_operator: None,
            webhook_processor: None,
            orchestrator: None,
            state_dir: None,
            pr_github: None,
            ruleset_reconciler: None,
            app_ids_by_owner: BTreeMap::new(),
            schedules: None,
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

    /// Attach host `state_dir` for Run archive inspection, `BareMirrorStore` diffs/artifacts,
    /// atomic `projects.toml` mutations, and schedule Rung-1 checks.
    pub fn with_state_dir(mut self, state_dir: PathBuf) -> Self {
        self.state_dir = Some(state_dir);
        self
    }

    /// Attach the GitHub App read-only PR & artifact inspection source.
    pub fn with_pr_github(mut self, pr_github: Arc<dyn PrInspectionGitHubSource>) -> Self {
        self.pr_github = Some(pr_github);
        self
    }

    /// Attach the GitHub Ruleset reconciler used by emergency `demote-autonomy`.
    pub fn with_ruleset_reconciler(
        mut self,
        reconciler: Arc<dyn RulesetProtectionReconciler>,
    ) -> Self {
        self.ruleset_reconciler = Some(reconciler);
        self
    }

    /// Attach per-owner GitHub App integration IDs used when reconciling `tsf-default-branch`.
    pub fn with_app_ids_by_owner(mut self, app_ids_by_owner: BTreeMap<String, u64>) -> Self {
        self.app_ids_by_owner = app_ids_by_owner;
        self
    }

    /// Attach the Temporal Schedule client for listing and controlling schedules.
    pub fn with_schedules(mut self, schedules: Arc<dyn UiScheduleClient>) -> Self {
        self.schedules = Some(schedules);
        self
    }
}

async fn api_not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// Build the headless `:7334` `/api/v1/*` Operator console router (protected by anti-browser
/// `Origin` / `Sec-Fetch-*` `403` guard, `Host` allowlist validation, and constant-time
/// `Authorization: Bearer <secret>` verification; outer CIDR allowlisting, `GET /ui/health`, and
/// `404` fallback on `/`, `/ui/app.*`, `/ui/api/*`, and `/webhooks/*` are wrapped by
/// `ingress::build_ui_router_with_console`).
pub fn build_console_router(state: Arc<UiConsoleState>) -> Router {
    let api_v1 = Router::new()
        .route("/snapshot", get(routes::handle_get_snapshot))
        .route("/events", get(routes::handle_poll_events))
        .route("/channel", get(routes::handle_get_channel_events))
        .route("/thread", get(routes::handle_get_thread_events))
        .route("/blackboard", get(routes::handle_get_blackboard))
        .route(
            "/inbox",
            get(actions::handle_get_inbox).post(actions::handle_triage_inbox),
        )
        .route(
            "/actions/clarification",
            post(actions::handle_answer_clarification),
        )
        .route(
            "/actions/promote-intake",
            post(actions::handle_promote_intake),
        )
        .route(
            "/actions/slash-command",
            post(actions::handle_post_slash_command),
        )
        .route("/actions/pr/review", post(actions::handle_submit_pr_review))
        .route("/actions/pr/merge", post(actions::handle_merge_pr))
        .route(
            "/actions/inception/new",
            post(actions::handle_start_inception),
        )
        .route(
            "/actions/inception/pick",
            post(actions::handle_pick_inception_slug),
        )
        .route("/runs", get(ops_routes::handle_list_runs))
        .route("/runs/{ulid}", get(ops_routes::handle_get_run))
        .route("/runs/{ulid}/log", get(ops_routes::handle_get_run_log))
        .route(
            "/runs/{ulid}/transcript",
            get(ops_routes::handle_get_run_transcript),
        )
        .route(
            "/prs/{owner}/{repo}/{number}",
            get(ops_routes::handle_get_pr_detail),
        )
        .route(
            "/artifacts/run/{ulid}/{filename}",
            get(ops_routes::handle_get_run_artifact),
        )
        .route(
            "/artifacts/repo/{owner}/{repo}/pr/{number}/{filename}",
            get(ops_routes::handle_get_pr_artifact),
        )
        .route("/projects", get(ops_routes::handle_list_projects))
        .route(
            "/projects/{project_id}/pause",
            post(ops_routes::handle_pause_project),
        )
        .route(
            "/projects/{project_id}/resume",
            post(ops_routes::handle_resume_project),
        )
        .route(
            "/projects/{project_id}/demote-autonomy",
            post(ops_routes::handle_demote_project_autonomy),
        )
        .route("/schedules", get(ops_routes::handle_list_schedules))
        .route(
            "/schedules/{project_id}/{name}/trigger",
            post(ops_routes::handle_trigger_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/pause",
            post(ops_routes::handle_pause_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/resume",
            post(ops_routes::handle_resume_schedule),
        )
        .method_not_allowed_fallback(api_not_found)
        .fallback(api_not_found)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enforce_console_api_auth,
        ))
        .with_state(state);

    Router::new().nest("/api/v1", api_v1)
}
