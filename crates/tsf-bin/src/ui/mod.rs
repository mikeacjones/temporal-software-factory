//! Headless `:7334` `/api/v1/*` per-device Bearer JSON + SSE API and `/local/v1/*`
//! `console-local.sock` UDS helper for the **`TSFConsole`** **Operator console**
//! (Spec §1.6, §2.2–§2.4, §3.1–§3.4, §5.3, §7.3, §8.1–§8.6, ADR-0014 amended, ADR-0017).

pub mod actions;
pub mod auth;
pub mod bootstrap_ops;
pub mod ci_migration_ops;
pub mod cli;
pub mod console_routes;
pub mod console_v2_routes;
pub mod contract_fixtures;
pub mod helper_uds;
pub mod ingress_control;
pub mod onboarding_routes;
pub mod ops_routes;
pub mod qr;
pub mod routes;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, patch, post};
use temporalio_client::Client;
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_activities::webhook::{ProjectsProvider, WebhookProcessor};
use tsf_adapters::console_auth::PairingChallengeStore;
use tsf_adapters::gh_operator::OperatorGitHubClient;
use tsf_adapters::git_host::GitHost;
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::pr_inspect::PrInspectionGitHubSource;
use tsf_adapters::runner_backend::RunnerBackendRegistry;
use tsf_adapters::ticket_tracker::TicketTracker;
use tsf_policy::config::HostConfig;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::identity::{GitHostId, TicketTrackerId};
use tsf_policy::webhook::CidrAllowlist;

use crate::ctl_release::{
    ReleaseCliError, ReleaseDispatchReport, ReleaseRestageArgs, ReleaseStageArgs,
    dispatch_release_restage, dispatch_release_stage,
};
use crate::project::{
    ProjectCliError, PublishPublicReport, dispatch_publish_public_with_client,
};
use crate::schedule::{ScheduleCliError, ScheduleReconcileReport, reconcile_project_schedules};
pub use actions::{TemporalUiOrchestratorClient, UiOrchestratorClient};
pub use auth::{AuthenticatedCaller, DeviceStreamRegistry};
pub use ci_migration_ops::{
    LiveGhOnboardingCiMigrationPrOpener, OnboardingCiMigrationPrOpener,
    OpenCiMigrationPrExecutionRequest, OperatorWorkflowScopeStatus,
};
pub use console_routes::{
    ApprovalExecutionContext, ApprovalExecutionFlockGuard, ApprovalExecutionOutcome,
    ApprovalOperationExecutor, ApprovalReconciliationContext, ApprovalReconciliationOutcome,
    ConfiguredHostOnboardingDryRunCheckVerifier, DefaultApprovalOperationExecutor,
    DispatchSessionTurnRequest, HostOnboardingDryRunCheckVerifier, InteractiveTurnWorkflowClient,
    LiveGhOnboardingRepoHeadVerifier, LiveSessionTurnDispatcher, OnboardingDryRunCheckVerifier,
    OnboardingRepoHeadVerifier, SessionTurnDispatchError, SessionTurnDispatcher,
    TemporalInteractiveTurnClient, VerifiedRepoHead,
    publish_onboarding_dry_run_receipts_atomic_if_current,
    read_onboarding_dry_run_check_receipt_v2, read_onboarding_dry_run_plan_v2,
    render_projects_toml_canonical_diff, verify_onboarding_dry_run_check_receipt_v2_for_enrollment,
    verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms,
    verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms_and_workspace,
    verify_onboarding_dry_run_receipt_shared,
};
pub use onboarding_routes::{
    GrantedOnboardingCapacityLease, InspectedRepoSnapshot, LiveDisposableOnboardingDryRunExecutor,
    LiveGhOnboardingPrOpener, LiveGhOnboardingPrStatusChecker, LiveOnboardingInspector,
    LocalCapacityAdmissionGuard, OnboardingCapacityAdmitter, OnboardingCapacityError,
    OnboardingCapacityLeaseRequest, OnboardingDryRunCheckResult, OnboardingDryRunExecutionInput,
    OnboardingDryRunExecutionOutput, OnboardingDryRunExecutor, OnboardingDryRunV2Evidence,
    OnboardingInspector, OnboardingPrOpener, OnboardingPrStatusChecker, OnboardingPrStatusResult,
    OpenConfigPrExecutionRequest, OpenConfigPrPayload, OpenedConfigPrResult,
    TemporalOnboardingCapacityAdmitter, compute_wizard_onboarding_ci_migration_plan,
    compute_wizard_onboarding_ci_migration_plan_with_commit,
    compute_wizard_onboarding_ci_migration_plan_with_state,
    shared_local_capacity_admission_guard, verify_wizard_onboarding_enrollment_v2,
};
pub use ops_routes::{TemporalUiScheduleClient, UiScheduleClient};

type BoxUiFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type PlatformSummaryCacheEntry = (
    std::time::Instant,
    Vec<tsf_policy::console_contracts_v2::RunnerPlatformSummary>,
);

/// Dispatcher for pre-tag release staging/restaging and post-tag public release publication.
pub trait UiReleaseClient: Send + Sync {
    fn stage_release<'a>(
        &'a self,
        args: ReleaseStageArgs,
    ) -> BoxUiFuture<'a, Result<ReleaseDispatchReport, ReleaseCliError>>;

    fn restage_release<'a>(
        &'a self,
        args: ReleaseRestageArgs,
    ) -> BoxUiFuture<'a, Result<ReleaseDispatchReport, ReleaseCliError>>;

    fn publish_public<'a>(
        &'a self,
        project_id: String,
        tag: String,
    ) -> BoxUiFuture<'a, Result<PublishPublicReport, ProjectCliError>>;

    /// Optional underlying live Temporal client exposed so [`UiConsoleState`] can automatically
    /// attach [`TemporalOnboardingCapacityAdmitter`] without altering existing builder call sites.
    fn temporal_client(&self) -> Option<Client> {
        None
    }
}

/// Live Temporal implementation of [`UiReleaseClient`] delegating to `ctl_release` and `project`.
#[derive(Clone)]
pub struct TemporalUiReleaseClient {
    client: Client,
    state_dir: PathBuf,
}

impl TemporalUiReleaseClient {
    pub fn new(client: Client, state_dir: PathBuf) -> Self {
        Self { client, state_dir }
    }
}

impl UiReleaseClient for TemporalUiReleaseClient {
    fn stage_release<'a>(
        &'a self,
        args: ReleaseStageArgs,
    ) -> BoxUiFuture<'a, Result<ReleaseDispatchReport, ReleaseCliError>> {
        Box::pin(async move { dispatch_release_stage(&self.client, &self.state_dir, &args).await })
    }

    fn restage_release<'a>(
        &'a self,
        args: ReleaseRestageArgs,
    ) -> BoxUiFuture<'a, Result<ReleaseDispatchReport, ReleaseCliError>> {
        Box::pin(async move { dispatch_release_restage(&self.client, &self.state_dir, &args).await })
    }

    fn publish_public<'a>(
        &'a self,
        project_id: String,
        tag: String,
    ) -> BoxUiFuture<'a, Result<PublishPublicReport, ProjectCliError>> {
        Box::pin(async move {
            dispatch_publish_public_with_client(&self.client, &self.state_dir, &project_id, &tag)
                .await
        })
    }

    fn temporal_client(&self) -> Option<Client> {
        Some(self.client.clone())
    }
}

/// Summary returned by [`UiConsoleState::reconcile_interrupted_approvals`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalReconciliationReport {
    pub recovered_to_uncertain: usize,
    pub reconciled_executed: usize,
    pub reconciled_failed: usize,
    pub still_uncertain: usize,
    pub skipped_locked: usize,
    pub failed_transitions: usize,
    pub transition_errors: Vec<String>,
}

/// Dispatcher for on-demand Temporal schedule reconciliation (`POST /local/v1/schedules/reconcile`).
pub trait UiScheduleReconciler: Send + Sync {
    fn reconcile_schedules<'a>(
        &'a self,
        project_filter: Option<String>,
    ) -> BoxUiFuture<'a, Result<ScheduleReconcileReport, ScheduleCliError>>;

    /// Optional underlying live Temporal client exposed so [`UiConsoleState`] can automatically
    /// attach [`TemporalOnboardingCapacityAdmitter`] without altering existing builder call sites.
    fn temporal_client(&self) -> Option<Client> {
        None
    }
}

/// Live Temporal implementation of [`UiScheduleReconciler`] delegating to `schedule::reconcile_project_schedules`.
#[derive(Clone)]
pub struct TemporalUiScheduleReconciler {
    client: Client,
    state_dir: PathBuf,
}

impl TemporalUiScheduleReconciler {
    pub fn new(client: Client, state_dir: PathBuf) -> Self {
        Self { client, state_dir }
    }
}

impl UiScheduleReconciler for TemporalUiScheduleReconciler {
    fn reconcile_schedules<'a>(
        &'a self,
        project_filter: Option<String>,
    ) -> BoxUiFuture<'a, Result<ScheduleReconcileReport, ScheduleCliError>> {
        Box::pin(async move {
            reconcile_project_schedules(&self.client, &self.state_dir, project_filter.as_deref())
                .await
        })
    }

    fn temporal_client(&self) -> Option<Client> {
        Some(self.client.clone())
    }
}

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

/// Shared state backing `:7334` `/api/v1/*` and `console-local.sock` `/local/v1/*` Console routes.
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
    /// Dispatcher for real pre-tag release staging/restaging via Temporal.
    pub release_client: Option<Arc<dyn UiReleaseClient>>,
    /// Dispatcher for real on-demand Temporal schedule reconciliation.
    pub schedule_reconciler: Option<Arc<dyn UiScheduleReconciler>>,
    /// Explicit approval execution dispatcher keyed by `operation_id` and `manifest.operation`.
    pub approval_executor: Arc<dyn ApprovalOperationExecutor>,
    /// Live default-branch HEAD & pinned `.tsf.toml` verifier enforced fail-closed for `onboarding.enroll`.
    pub repo_head_verifier: Arc<dyn OnboardingRepoHeadVerifier>,
    /// Isolated disposable Runner `[preflight]` + `[[checks]]` receipt verifier enforced fail-closed for `onboarding.enroll`.
    pub dry_run_check_verifier: Arc<dyn OnboardingDryRunCheckVerifier>,
    /// Injectable read-only repository inspector for Step 1 (`POST /local/v1/onboarding/inspect`).
    pub onboarding_inspector: Arc<dyn OnboardingInspector>,
    /// Injectable disposable Runner executor for Step 3 (`POST /local/v1/onboarding/dry-run`).
    pub onboarding_dry_run_executor: Arc<dyn OnboardingDryRunExecutor>,
    /// Optional capacity admission authority for onboarding dry-runs (automatically wired to
    /// [`TemporalOnboardingCapacityAdmitter`] when a live Temporal client is attached; falls back
    /// to [`shared_local_capacity_admission_guard`] when Temporal is unavailable).
    pub onboarding_capacity_admitter: Option<Arc<dyn OnboardingCapacityAdmitter>>,
    /// Injectable config PR opener for Step 4 (`onboarding.open_config_pr` / `config.open_pr`).
    pub onboarding_pr_opener: Arc<dyn OnboardingPrOpener>,
    /// Injectable operator-only CI retirement PR opener (`onboarding.open_ci_migration_pr`, Phase 4G).
    pub onboarding_ci_migration_pr_opener: Arc<dyn OnboardingCiMigrationPrOpener>,
    /// Injectable PR merge-status & post-merge `HEAD` checker for Step 5 (`POST /local/v1/onboarding/pr-status`).
    pub onboarding_pr_status_checker: Arc<dyn OnboardingPrStatusChecker>,
    /// Ingress-owned in-memory 120s single-use pairing challenges (never written to disk, Spec §3.2).
    pub pairing_challenges: Arc<PairingChallengeStore>,
    /// Ingress-owned active SSE / long-poll stream registry for immediate revocation teardown.
    pub stream_registry: Arc<DeviceStreamRegistry>,
    /// Lowercase SHA-256 hex SPKI pin of `:7334`'s ECDSA P-256 TLS leaf certificate.
    pub tls_spki_pin: Option<String>,
    /// Optional `ingress-control.sock` path used by `tsf console helper` to proxy pairing/revocation RPCs.
    pub ingress_control_socket: Option<PathBuf>,
    /// Optional explicit reachable `(lan_host, port)` override for helper-generated pairing URIs.
    pub lan_host_override: Option<(String, u16)>,
    /// Optional interactive session turn dispatcher launching turns asynchronously and handling `/interrupt`.
    pub session_dispatcher: Option<Arc<dyn SessionTurnDispatcher>>,
    /// Injectable backend for Clean-Host Bootstrap (B0–B5) and the 12 typed host/release operations.
    pub bootstrap_backend: Arc<dyn bootstrap_ops::BootstrapHostOpBackend>,
    /// Optional parsed `host.toml` used by Console API v2 (`/api/v2/*`, `/local/v2/*`) to surface
    /// configured Git hosts, Ticket trackers, and Execution platforms without re-reading disk.
    pub host_config: Option<HostConfig>,
    /// Optional live [`RunnerBackendRegistry`] inspected by Console API v2 `/meta` and `/platforms`.
    pub runner_registry: Option<Arc<RunnerBackendRegistry>>,
    /// Optional configured [`GitHost`] adapters keyed by [`GitHostId`] for provider-generated `web_url`s.
    pub git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    /// Optional configured [`TicketTracker`] adapters keyed by [`TicketTrackerId`] for provider-generated `web_url`s.
    pub ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    /// Short-lived cache of inspected Console v2 [`RunnerPlatformSummary`] snapshots so
    /// `GET /api/v2/meta` negotiation never stalls on cold synchronous Tart disk hashing.
    pub platform_summary_cache: Arc<Mutex<Option<PlatformSummaryCacheEntry>>>,
    /// When `true` (set strictly on Console API v2 pinned-client handles), live enrollment,
    /// approval claim/execution, and provider-aware demotion revalidate the effective `github.com`
    /// host binding under `HostConfigFlockGuard` and stamp `execution_github_hostname = "github.com"`.
    pub enforce_github_com_binding: bool,
}

impl UiConsoleState {
    pub fn new(cfg: UiConsoleConfig) -> Self {
        // NOTE: Do NOT run un-fenced crash recovery here before `state_dir` is attached;
        // startup recovery MUST acquire per-approval OS `flock` (`approval-locks/<id>.lock`)
        // via `with_state_dir` / `reconcile_interrupted_approvals` so a concurrent process
        // actively executing an approval is never clobbered (Spec §1.6).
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
            release_client: None,
            schedule_reconciler: None,
            approval_executor: Arc::new(DefaultApprovalOperationExecutor),
            repo_head_verifier: Arc::new(LiveGhOnboardingRepoHeadVerifier::default()),
            dry_run_check_verifier: Arc::new(HostOnboardingDryRunCheckVerifier),
            onboarding_inspector: Arc::new(LiveOnboardingInspector::default()),
            onboarding_dry_run_executor: Arc::new(LiveDisposableOnboardingDryRunExecutor::default()),
            onboarding_capacity_admitter: None,
            onboarding_pr_opener: Arc::new(LiveGhOnboardingPrOpener::default()),
            onboarding_ci_migration_pr_opener: Arc::new(
                LiveGhOnboardingCiMigrationPrOpener::default(),
            ),
            onboarding_pr_status_checker: Arc::new(LiveGhOnboardingPrStatusChecker::default()),
            pairing_challenges: Arc::new(PairingChallengeStore::new()),
            stream_registry: Arc::new(DeviceStreamRegistry::new()),
            tls_spki_pin: None,
            ingress_control_socket: None,
            lan_host_override: None,
            session_dispatcher: None,
            bootstrap_backend: Arc::new(bootstrap_ops::LiveHostOpBackend),
            host_config: None,
            runner_registry: None,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
            platform_summary_cache: Arc::new(Mutex::new(None)),
            enforce_github_com_binding: false,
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
    /// atomic `projects.toml` mutations, and schedule Rung-1 checks, and immediately reconcile
    /// any interrupted `approved_executing` / `uncertain_reconciling` `projects.toml` approvals.
    pub fn with_state_dir(mut self, state_dir: PathBuf) -> Self {
        self.state_dir = Some(state_dir);
        if let Ok(guard) = self.ledger.lock()
            && let Ok(recovered) =
                guard.recover_in_flight_checkpoint_decision_claims_on_startup(auth::current_unix_ms())
            && recovered > 0
        {
            tracing::info!(
                recovered,
                "recovered in-flight feature checkpoint decision claims on startup"
            );
        }
        let report = self.reconcile_interrupted_approvals_blocking();
        if report.reconciled_executed > 0
            || report.reconciled_failed > 0
            || report.failed_transitions > 0
        {
            tracing::info!(
                executed = report.reconciled_executed,
                failed = report.reconciled_failed,
                still_uncertain = report.still_uncertain,
                failed_transitions = report.failed_transitions,
                "reconciled interrupted approvals against host state_dir on startup"
            );
        }
        self
    }

    /// Startup crash-recovery pass (Spec §1.6): for each `approved_executing` /
    /// `uncertain_reconciling` approval, first acquires its exclusive per-approval OS `flock`
    /// (`<state_dir>/approval-locks/<approval_id>.lock`, `LOCK_EX | LOCK_NB`).
    ///
    /// Approvals currently locked by another live process (`EWOULDBLOCK`) are strictly skipped
    /// (neither transitioned nor finalized). Only while holding the exclusive per-approval flock
    /// does recovery transition `approved_executing -> uncertain_reconciling`, probe durable
    /// `operation_id` evidence via `self.approval_executor.reconcile_uncertain(...)`, and finalize.
    pub async fn reconcile_interrupted_approvals(&self) -> ApprovalReconciliationReport {
        let mut report = ApprovalReconciliationReport::default();
        let now_ms = auth::current_unix_ms();

        let candidates = {
            let Ok(guard) = self.ledger.lock() else {
                return report;
            };
            let Ok(rows) = guard.list_uncertain_or_executing_approvals() else {
                return report;
            };
            rows
        };

        for candidate in candidates {
            let approval_id = candidate.manifest.approval_id.clone();
            let _flock_guard = if let Some(state_dir) = self.state_dir.as_deref() {
                match ApprovalExecutionFlockGuard::try_acquire(state_dir, &approval_id) {
                    Ok(Some(lock)) => Some(lock),
                    Ok(None) => {
                        report.skipped_locked += 1;
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(
                            approval_id = %approval_id,
                            error = %err,
                            "skipping approval recovery because per-approval flock probe failed"
                        );
                        report.skipped_locked += 1;
                        continue;
                    }
                }
            } else {
                None
            };

            let prepared = {
                let Ok(guard) = self.ledger.lock() else {
                    continue;
                };
                let Ok(Some(mut current)) = guard.get_approval(&approval_id) else {
                    continue;
                };
                if current.manifest.status
                    == tsf_policy::console_contracts::ApprovalStatus::ApprovedExecuting
                {
                    match guard.recover_interrupted_approval_by_id(&approval_id, now_ms) {
                        Ok(Some(rec)) => {
                            report.recovered_to_uncertain += 1;
                            current = rec;
                        }
                        Ok(None) => continue,
                        Err(err) => {
                            let diag = format!(
                                "approval '{approval_id}': failed to transition interrupted approval to uncertain_reconciling: {err}"
                            );
                            tracing::error!(
                                approval_id = %approval_id,
                                error = %err,
                                "failed to transition interrupted approval to uncertain_reconciling during startup recovery"
                            );
                            report.failed_transitions += 1;
                            report.still_uncertain += 1;
                            report.transition_errors.push(diag);
                            continue;
                        }
                    }
                } else if current.manifest.status
                    != tsf_policy::console_contracts::ApprovalStatus::UncertainReconciling
                {
                    continue;
                }
                let Some(op_id) = current.operation_id.clone() else {
                    continue;
                };
                let payload = guard
                    .get_proposal_canonical_payload(&current.manifest.proposal_id)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                Some((current, op_id, payload))
            };

            if let Some((rec, op_id, canonical_payload)) = prepared {
                let outcome = self
                    .approval_executor
                    .reconcile_uncertain(ApprovalReconciliationContext {
                        operation_id: &op_id,
                        manifest: &rec.manifest,
                        canonical_payload: &canonical_payload,
                        state_dir: self.state_dir.as_deref(),
                        execution_github_hostname: rec.execution_github_hostname.as_deref(),
                    })
                    .await;
                self.apply_reconciliation_outcome(
                    &rec.manifest.approval_id,
                    &op_id,
                    outcome,
                    &mut report,
                );
            }
        }
        report
    }

    /// Synchronous flock-fenced startup reconciliation pass used by [`Self::with_state_dir`] for
    /// local `projects.toml` operations without requiring an active Tokio runtime.
    pub fn reconcile_interrupted_approvals_blocking(&self) -> ApprovalReconciliationReport {
        let mut report = ApprovalReconciliationReport::default();
        let now_ms = auth::current_unix_ms();

        let candidates = {
            let Ok(guard) = self.ledger.lock() else {
                return report;
            };
            let Ok(rows) = guard.list_uncertain_or_executing_approvals() else {
                return report;
            };
            rows
        };

        for candidate in candidates {
            let approval_id = candidate.manifest.approval_id.clone();
            let _flock_guard = if let Some(state_dir) = self.state_dir.as_deref() {
                match ApprovalExecutionFlockGuard::try_acquire(state_dir, &approval_id) {
                    Ok(Some(lock)) => Some(lock),
                    Ok(None) => {
                        report.skipped_locked += 1;
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(
                            approval_id = %approval_id,
                            error = %err,
                            "skipping approval recovery because per-approval flock probe failed"
                        );
                        report.skipped_locked += 1;
                        continue;
                    }
                }
            } else {
                None
            };

            let prepared = {
                let Ok(guard) = self.ledger.lock() else {
                    continue;
                };
                let Ok(Some(mut current)) = guard.get_approval(&approval_id) else {
                    continue;
                };
                if current.manifest.status
                    == tsf_policy::console_contracts::ApprovalStatus::ApprovedExecuting
                {
                    match guard.recover_interrupted_approval_by_id(&approval_id, now_ms) {
                        Ok(Some(rec)) => {
                            report.recovered_to_uncertain += 1;
                            current = rec;
                        }
                        Ok(None) => continue,
                        Err(err) => {
                            let diag = format!(
                                "approval '{approval_id}': failed to transition interrupted approval to uncertain_reconciling: {err}"
                            );
                            tracing::error!(
                                approval_id = %approval_id,
                                error = %err,
                                "failed to transition interrupted approval to uncertain_reconciling during startup recovery"
                            );
                            report.failed_transitions += 1;
                            report.still_uncertain += 1;
                            report.transition_errors.push(diag);
                            continue;
                        }
                    }
                } else if current.manifest.status
                    != tsf_policy::console_contracts::ApprovalStatus::UncertainReconciling
                {
                    continue;
                }
                let Some(op_id) = current.operation_id.clone() else {
                    continue;
                };
                let payload = guard
                    .get_proposal_canonical_payload(&current.manifest.proposal_id)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                Some((current, op_id, payload))
            };

            if let Some((rec, op_id, canonical_payload)) = prepared {
                let outcome =
                    DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
                        &op_id,
                        &rec.manifest,
                        &canonical_payload,
                        self.state_dir.as_deref(),
                        None,
                        rec.execution_github_hostname.as_deref(),
                    );
                self.apply_reconciliation_outcome(
                    &rec.manifest.approval_id,
                    &op_id,
                    outcome,
                    &mut report,
                );
            }
        }
        report
    }

    fn apply_reconciliation_outcome(
        &self,
        approval_id: &str,
        op_id: &str,
        outcome: ApprovalReconciliationOutcome,
        report: &mut ApprovalReconciliationReport,
    ) {
        let now_ms = auth::current_unix_ms();
        match outcome {
            ApprovalReconciliationOutcome::Executed { summary } => match self.ledger.lock() {
                Ok(guard) => {
                    match guard.complete_approval_execution(
                        approval_id,
                        op_id,
                        true,
                        &summary,
                        now_ms,
                    ) {
                        Ok(_) => report.reconciled_executed += 1,
                        Err(err) => {
                            let diag = format!(
                                "approval '{approval_id}' (op '{op_id}'): failed to complete startup reconciliation as executed: {err}"
                            );
                            tracing::error!(
                                approval_id = %approval_id,
                                operation_id = %op_id,
                                error = %err,
                                "failed to transition reconciled approval to executed"
                            );
                            report.failed_transitions += 1;
                            report.still_uncertain += 1;
                            report.transition_errors.push(diag);
                        }
                    }
                }
                Err(err) => {
                    let diag = format!(
                        "approval '{approval_id}' (op '{op_id}'): runs-ledger mutex poisoned during startup reconciliation (executed): {err}"
                    );
                    tracing::error!(
                        approval_id = %approval_id,
                        operation_id = %op_id,
                        error = %err,
                        "runs-ledger mutex poisoned during startup reconciliation transition"
                    );
                    report.failed_transitions += 1;
                    report.still_uncertain += 1;
                    report.transition_errors.push(diag);
                }
            },
            ApprovalReconciliationOutcome::Failed { reason } => match self.ledger.lock() {
                Ok(guard) => {
                    match guard.complete_approval_execution(
                        approval_id,
                        op_id,
                        false,
                        &reason,
                        now_ms,
                    ) {
                        Ok(_) => report.reconciled_failed += 1,
                        Err(err) => {
                            let diag = format!(
                                "approval '{approval_id}' (op '{op_id}'): failed to complete startup reconciliation as failed: {err}"
                            );
                            tracing::error!(
                                approval_id = %approval_id,
                                operation_id = %op_id,
                                error = %err,
                                "failed to transition reconciled approval to failed"
                            );
                            report.failed_transitions += 1;
                            report.still_uncertain += 1;
                            report.transition_errors.push(diag);
                        }
                    }
                }
                Err(err) => {
                    let diag = format!(
                        "approval '{approval_id}' (op '{op_id}'): runs-ledger mutex poisoned during startup reconciliation (failed): {err}"
                    );
                    tracing::error!(
                        approval_id = %approval_id,
                        operation_id = %op_id,
                        error = %err,
                        "runs-ledger mutex poisoned during startup reconciliation transition"
                    );
                    report.failed_transitions += 1;
                    report.still_uncertain += 1;
                    report.transition_errors.push(diag);
                }
            },
            ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
                if !diagnostic.trim().is_empty()
                    && let Ok(guard) = self.ledger.lock()
                    && let Err(err) = guard.record_uncertain_reconciliation_diagnostic_at(
                        approval_id,
                        op_id,
                        &diagnostic,
                        now_ms,
                    )
                {
                    tracing::warn!(
                        approval_id = %approval_id,
                        operation_id = %op_id,
                        error = %err,
                        "failed to persist startup reconciliation diagnostic"
                    );
                }
                report.still_uncertain += 1;
            }
        }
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

    /// Attach the `:7334` TLS leaf certificate SPKI SHA-256 pin exposed in `/api/v1/meta` and pairing URIs.
    pub fn with_tls_spki_pin(mut self, spki_pin_sha256: String) -> Self {
        self.tls_spki_pin = Some(spki_pin_sha256);
        self
    }

    /// Attach the `ingress-control.sock` path so `tsf console helper` proxies pairing & revocation RPCs.
    pub fn with_ingress_control_socket(mut self, socket_path: PathBuf) -> Self {
        self.ingress_control_socket = Some(socket_path);
        self
    }

    /// Attach the Temporal release staging dispatcher (`POST /api/v1/releases/...`).
    pub fn with_release_client(mut self, release_client: Arc<dyn UiReleaseClient>) -> Self {
        if self.onboarding_capacity_admitter.is_none()
            && let Some(client) = release_client.temporal_client()
        {
            self.onboarding_capacity_admitter =
                Some(Arc::new(TemporalOnboardingCapacityAdmitter::new(client)));
        }
        self.release_client = Some(release_client);
        self
    }

    /// Attach the Temporal schedule reconciler (`POST /local/v1/schedules/reconcile`).
    pub fn with_schedule_reconciler(
        mut self,
        schedule_reconciler: Arc<dyn UiScheduleReconciler>,
    ) -> Self {
        if self.onboarding_capacity_admitter.is_none()
            && let Some(client) = schedule_reconciler.temporal_client()
        {
            self.onboarding_capacity_admitter =
                Some(Arc::new(TemporalOnboardingCapacityAdmitter::new(client)));
        }
        self.schedule_reconciler = Some(schedule_reconciler);
        self
    }

    /// Attach an explicit capacity admission authority for onboarding dry-runs (e.g.,
    /// [`TemporalOnboardingCapacityAdmitter`] or a dedicated [`LocalCapacityAdmissionGuard`]).
    pub fn with_onboarding_capacity_admitter(
        mut self,
        admitter: Arc<dyn OnboardingCapacityAdmitter>,
    ) -> Self {
        self.onboarding_capacity_admitter = Some(admitter);
        self
    }

    /// Override the approval execution dispatcher (defaults to [`DefaultApprovalOperationExecutor`]).
    pub fn with_approval_executor(
        mut self,
        approval_executor: Arc<dyn ApprovalOperationExecutor>,
    ) -> Self {
        self.approval_executor = approval_executor;
        self
    }

    /// Override the live repo HEAD & `.tsf.toml` verifier for `onboarding.enroll`
    /// (defaults to [`LiveGhOnboardingRepoHeadVerifier`]).
    pub fn with_repo_head_verifier(
        mut self,
        repo_head_verifier: Arc<dyn OnboardingRepoHeadVerifier>,
    ) -> Self {
        self.repo_head_verifier = repo_head_verifier;
        self
    }

    /// Override the disposable Runner dry-run `[preflight]`+`[[checks]]` receipt verifier for
    /// `onboarding.enroll` (defaults to [`HostOnboardingDryRunCheckVerifier`]).
    pub fn with_dry_run_check_verifier(
        mut self,
        dry_run_check_verifier: Arc<dyn OnboardingDryRunCheckVerifier>,
    ) -> Self {
        self.dry_run_check_verifier = dry_run_check_verifier;
        self
    }

    /// Override the Step 1 read-only repository inspector (defaults to [`LiveOnboardingInspector`]).
    pub fn with_onboarding_inspector(
        mut self,
        onboarding_inspector: Arc<dyn OnboardingInspector>,
    ) -> Self {
        self.onboarding_inspector = onboarding_inspector;
        self
    }

    /// Override the Step 3 disposable Runner dry-run executor
    /// (defaults to [`LiveDisposableOnboardingDryRunExecutor`]).
    pub fn with_onboarding_dry_run_executor(
        mut self,
        onboarding_dry_run_executor: Arc<dyn OnboardingDryRunExecutor>,
    ) -> Self {
        self.onboarding_dry_run_executor = onboarding_dry_run_executor;
        self
    }

    /// Override the Step 4 config PR opener (defaults to [`LiveGhOnboardingPrOpener`]).
    pub fn with_onboarding_pr_opener(
        mut self,
        onboarding_pr_opener: Arc<dyn OnboardingPrOpener>,
    ) -> Self {
        self.onboarding_pr_opener = onboarding_pr_opener;
        self
    }

    /// Override the Phase 4G operator-only CI retirement PR opener
    /// (defaults to [`LiveGhOnboardingCiMigrationPrOpener`]).
    pub fn with_onboarding_ci_migration_pr_opener(
        mut self,
        onboarding_ci_migration_pr_opener: Arc<dyn OnboardingCiMigrationPrOpener>,
    ) -> Self {
        self.onboarding_ci_migration_pr_opener = onboarding_ci_migration_pr_opener;
        self
    }

    /// Override the Step 5 PR merge-status checker (defaults to [`LiveGhOnboardingPrStatusChecker`]).
    pub fn with_onboarding_pr_status_checker(
        mut self,
        onboarding_pr_status_checker: Arc<dyn OnboardingPrStatusChecker>,
    ) -> Self {
        self.onboarding_pr_status_checker = onboarding_pr_status_checker;
        self
    }

    /// Explicitly configure reachable `(lan_host, port)` used for helper-generated pairing URIs.
    pub fn with_lan_host_override(mut self, lan_host: impl Into<String>, port: u16) -> Self {
        self.lan_host_override = Some((lan_host.into(), port));
        self
    }

    /// Attach an interactive session turn dispatcher (e.g. [`LiveSessionTurnDispatcher`]).
    pub fn with_session_dispatcher(
        mut self,
        session_dispatcher: Arc<dyn SessionTurnDispatcher>,
    ) -> Self {
        self.session_dispatcher = Some(session_dispatcher);
        self
    }

    /// Override the Clean-Host Bootstrap & 12 typed host operations backend
    /// (defaults to [`bootstrap_ops::LiveHostOpBackend`]).
    pub fn with_bootstrap_backend(
        mut self,
        bootstrap_backend: Arc<dyn bootstrap_ops::BootstrapHostOpBackend>,
    ) -> Self {
        self.bootstrap_backend = bootstrap_backend;
        self
    }

    /// Attach a parsed `host.toml` [`HostConfig`] for Console API v2 provider & platform views,
    /// asynchronously warming configured `tart_linux` and `tart_macos` VM `disk.img` SHA-256
    /// caches on daemon startup (`tsf-ingress` and `tsf console helper`, Round 7 P2-1).
    pub fn with_host_config(mut self, host_config: HostConfig) -> Self {
        RunnerBackendRegistry::warm_tart_disk_caches_for_host_config(&host_config);
        self.host_config = Some(host_config);
        self
    }

    /// Attach a [`RunnerBackendRegistry`] for Console API v2 live platform inspection,
    /// asynchronously warming any configured `tart_linux` and `tart_macos` VM `disk.img` SHA-256 caches.
    pub fn with_runner_registry(mut self, runner_registry: Arc<RunnerBackendRegistry>) -> Self {
        runner_registry.warm_tart_linux_disk_caches();
        self.runner_registry = Some(runner_registry);
        self
    }

    /// Attach a [`GitHost`] adapter for provider-generated repository/PR `web_url` resolution.
    pub fn with_git_host(mut self, host_id: GitHostId, adapter: Arc<dyn GitHost>) -> Self {
        self.git_hosts.insert(host_id, adapter);
        self
    }

    /// Attach a [`TicketTracker`] adapter for provider-generated ticket `web_url` resolution.
    pub fn with_ticket_tracker(
        mut self,
        tracker_id: TicketTrackerId,
        adapter: Arc<dyn TicketTracker>,
    ) -> Self {
        self.ticket_trackers.insert(tracker_id, adapter);
        self
    }

    /// Return a shallow [`Arc<UiConsoleState>`] sharing all live ledger/store/cache handles while
    /// pinning every GitHub CLI client (`gh_operator`, `ruleset_reconciler`, `repo_head_verifier`,
    /// `onboarding_pr_opener`, `onboarding_pr_status_checker`) strictly to `github.com`.
    pub fn with_github_com_pinned_clients(&self) -> Arc<Self> {
        Arc::new(Self {
            ledger: Arc::clone(&self.ledger),
            projects: Arc::clone(&self.projects),
            secret_store: Arc::clone(&self.secret_store),
            ui_allowed_cidrs: self.ui_allowed_cidrs.clone(),
            quota_reserves: self.quota_reserves,
            poll_interval_ms: self.poll_interval_ms,
            default_long_poll_timeout_ms: self.default_long_poll_timeout_ms,
            gh_operator: self
                .gh_operator
                .as_ref()
                .map(|gh| gh.pinned_to_hostname("github.com").unwrap_or_else(|| Arc::clone(gh))),
            webhook_processor: self.webhook_processor.clone(),
            orchestrator: self.orchestrator.clone(),
            state_dir: self.state_dir.clone(),
            pr_github: self.pr_github.clone(),
            ruleset_reconciler: self.ruleset_reconciler.as_ref().map(|r| {
                r.pinned_to_hostname("github.com")
                    .unwrap_or_else(|| Arc::clone(r))
            }),
            app_ids_by_owner: self.app_ids_by_owner.clone(),
            schedules: self.schedules.clone(),
            release_client: self.release_client.clone(),
            schedule_reconciler: self.schedule_reconciler.clone(),
            approval_executor: Arc::clone(&self.approval_executor),
            repo_head_verifier: self
                .repo_head_verifier
                .pinned_to_hostname("github.com")
                .unwrap_or_else(|| Arc::clone(&self.repo_head_verifier)),
            dry_run_check_verifier: Arc::clone(&self.dry_run_check_verifier),
            onboarding_inspector: self
                .onboarding_inspector
                .pinned_to_hostname("github.com")
                .unwrap_or_else(|| Arc::clone(&self.onboarding_inspector)),
            onboarding_dry_run_executor: self
                .onboarding_dry_run_executor
                .pinned_to_hostname("github.com")
                .unwrap_or_else(|| Arc::clone(&self.onboarding_dry_run_executor)),
            onboarding_capacity_admitter: self.onboarding_capacity_admitter.clone(),
            onboarding_pr_opener: self
                .onboarding_pr_opener
                .pinned_to_hostname("github.com")
                .unwrap_or_else(|| Arc::clone(&self.onboarding_pr_opener)),
            onboarding_ci_migration_pr_opener: self
                .onboarding_ci_migration_pr_opener
                .pinned_to_hostname("github.com")
                .unwrap_or_else(|| Arc::clone(&self.onboarding_ci_migration_pr_opener)),
            onboarding_pr_status_checker: self
                .onboarding_pr_status_checker
                .pinned_to_hostname("github.com")
                .unwrap_or_else(|| Arc::clone(&self.onboarding_pr_status_checker)),
            pairing_challenges: Arc::clone(&self.pairing_challenges),
            stream_registry: Arc::clone(&self.stream_registry),
            tls_spki_pin: self.tls_spki_pin.clone(),
            ingress_control_socket: self.ingress_control_socket.clone(),
            lan_host_override: self.lan_host_override.clone(),
            session_dispatcher: self.session_dispatcher.clone(),
            bootstrap_backend: Arc::clone(&self.bootstrap_backend),
            host_config: self.host_config.clone(),
            runner_registry: self.runner_registry.clone(),
            git_hosts: self.git_hosts.clone(),
            ticket_trackers: self.ticket_trackers.clone(),
            platform_summary_cache: Arc::clone(&self.platform_summary_cache),
            enforce_github_com_binding: true,
        })
    }
}

async fn api_not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// Build the headless `:7334` `/api/v1/*` Operator console router (protected by anti-browser
/// `Origin` / `Sec-Fetch-*` `403` guard, `Host` allowlist validation, and clean-cutover
/// per-device `Authorization: Bearer <token>` verification against `console_devices`;
/// `POST /api/v1/devices/pair` & `/pair/exchange` authenticate via 120s single-use challenges).
pub fn build_console_router(state: Arc<UiConsoleState>) -> Router {
    let pairing_exchange_routes = Router::new()
        .route("/devices/pair", post(console_routes::handle_pair_exchange))
        .route(
            "/devices/pair/exchange",
            post(console_routes::handle_pair_exchange),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enforce_console_headers_only,
        ))
        .with_state(Arc::clone(&state));

    let authed_v1 = Router::new()
        // Phase 2 operational & board routes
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
            "/projects/{project_id}",
            get(ops_routes::handle_get_project),
        )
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
        .route(
            "/projects/{project_id}/settings",
            patch(console_routes::handle_patch_project_settings),
        )
        .route(
            "/projects/{project_id}/publish-public",
            post(console_routes::handle_publish_public),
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
        .route(
            "/schedules/{project_id}/{name}/reassess",
            post(ops_routes::handle_reassess_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/retry",
            post(ops_routes::handle_retry_schedule),
        )
        .route(
            "/schedules/reconcile",
            post(console_routes::handle_reconcile_schedules),
        )
        // Phase 3 Console v3 routes (Spec §3.4)
        .route("/meta", get(console_routes::handle_get_meta))
        .route("/doctor", get(console_routes::handle_get_doctor))
        .route("/doctor/run", post(console_routes::handle_get_doctor))
        .route("/ops/status", get(console_routes::handle_get_ops_status))
        .route("/clis", get(console_routes::handle_get_clis))
        .route(
            "/clis/{harness}/probe",
            post(console_routes::handle_probe_cli),
        )
        .route("/watches", get(console_routes::handle_get_watches))
        .route("/releases", get(console_routes::handle_get_releases))
        .route(
            "/releases/{project_id}/stage",
            post(console_routes::handle_stage_release),
        )
        .route(
            "/releases/{project_id}/{version}/restage",
            post(console_routes::handle_restage_release),
        )
        .route(
            "/features",
            get(console_routes::handle_list_features).post(console_routes::handle_create_feature),
        )
        .route("/features/{id}", get(console_routes::handle_get_feature))
        .route(
            "/features/{id}/approve-stage",
            post(console_routes::handle_approve_feature_stage),
        )
        .route(
            "/features/{id}/approve-plan",
            post(console_routes::handle_approve_feature_plan),
        )
        .route(
            "/features/{id}/checkpoint/approve",
            post(console_routes::handle_approve_feature_plan),
        )
        .route(
            "/features/{id}/checkpoint/request-changes",
            post(console_routes::handle_request_feature_plan_changes),
        )
        .route(
            "/features/{id}/request-changes",
            post(console_routes::handle_request_feature_plan_changes),
        )
        .route(
            "/features/{id}/blockers/{blocker_id}/resolve",
            post(console_routes::handle_resolve_feature_blocker),
        )
        .route("/skills", get(console_routes::handle_get_skills))
        .route("/skills/{name}", get(console_routes::handle_get_skill_detail))
        .route("/devices", get(console_routes::handle_list_devices))
        .route(
            "/devices/{id}/revoke",
            post(console_routes::handle_revoke_device),
        )
        .route(
            "/sessions",
            get(console_routes::handle_list_sessions).post(console_routes::handle_create_session),
        )
        .route("/sessions/{id}", get(console_routes::handle_get_session))
        .route(
            "/sessions/{id}/stream",
            get(console_routes::handle_stream_session_events),
        )
        .route(
            "/sessions/{id}/events",
            get(console_routes::handle_get_session_events),
        )
        .route(
            "/sessions/{id}/attach",
            post(console_routes::handle_attach_session),
        )
        .route(
            "/sessions/{id}/detach",
            post(console_routes::handle_detach_session),
        )
        .route(
            "/sessions/{id}/turns",
            post(console_routes::handle_submit_turn),
        )
        .route(
            "/sessions/{id}/interrupt",
            post(console_routes::handle_interrupt_session),
        )
        .route(
            "/sessions/{id}/approvals/{approval_id}",
            post(console_routes::handle_resolve_approval),
        )
        .route(
            "/sessions/{id}/close",
            post(console_routes::handle_close_session),
        )
        .method_not_allowed_fallback(api_not_found)
        .fallback(api_not_found)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enforce_console_api_auth,
        ))
        .with_state(Arc::clone(&state));

    let api_v1 = pairing_exchange_routes.merge(authed_v1);
    let api_v2 = console_v2_routes::build_console_v2_api_router(state);
    Router::new()
        .nest("/api/v1", api_v1)
        .nest("/api/v2", api_v2)
}
