//! Single-process `tokio::task::LocalSet` multi-worker supervisor (`orchestrator`,
//! `runner-linux`, `runner-macos`), Temporal Orchestrator reconciliation,
//! `200ms x 25` `AutoUpgrade` self-promotion, and two-stage `40m` phased drain
//! (ADR-0002, ADR-0008, Spec §1.2).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use temporalio_client::schedules::{
    CreateScheduleOptions, ScheduleAction, ScheduleError, ScheduleOverlapPolicy, ScheduleSpec,
};
use temporalio_client::tonic::{Code, Request};
use temporalio_client::{
    Client, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_common::protos::temporal::api::enums::v1::IndexedValueType;
use temporalio_common::protos::temporal::api::namespace::v1::NamespaceConfig;
use temporalio_common::protos::temporal::api::operatorservice::v1::AddSearchAttributesRequest;
use temporalio_common::protos::temporal::api::workflowservice::v1::{
    SetWorkerDeploymentCurrentVersionRequest, UpdateNamespaceRequest,
};
use temporalio_common::worker::{
    VersioningBehavior, WorkerDeploymentOptions, WorkerDeploymentVersion,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use thiserror::Error;
use tokio::sync::oneshot;
use tokio::task::LocalSet;
use tsf_activities::reaper::LiveOrphanReconcileExecutor;
use tsf_activities::telemetry::{TsfActivityTracingInterceptor, TsfWorkflowTracingInterceptor};
use tsf_activities::{
    MaintenanceActivitiesImpl, OpsAlertSink, OrchestratorActivitiesImpl, RunnerActivitiesImpl,
    TrustedReleaseActivitiesImpl,
};
use tsf_adapters::telemetry::OtlpExporter;
use tsf_adapters::github::OpsFaultReport;
use tsf_adapters::harness::contracts::{
    CliVersionDriftStatus, VerifiedCliVersions, detect_cli_version,
    save_verified_cli_versions, verify_golden_contracts_from_opt_dir,
};
use tsf_adapters::reaper::ORPHAN_GRACE_WINDOW_MS;
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig, default_cache_dir};
use tsf_adapters::time::{current_unix_secs, current_utc_rfc3339};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::fault::FaultCode;
use tsf_workflows::activities::{
    PruneCachesAndArchivesInput, ReconcileOrphanResourcesInput, ReplayMissedWebhooksInput,
    RunHotBackupsInput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::release_staging::ReleaseStagingWorkflow;
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::session_turn::InteractiveTurnWorkflow;
use tsf_workflows::upgrade::UpgradeWorkflow;
use tsf_workflows::workitem::WorkItemWorkflow;
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, HOT_BACKUPS_SCHEDULE_ID, ORCHESTRATOR_TASK_QUEUE,
    PRUNE_CACHES_SCHEDULE_ID, RECONCILE_ORPHANS_SCHEDULE_ID, RUNNER_LINUX_TASK_QUEUE,
    RUNNER_MACOS_TASK_QUEUE, TRUSTED_MACOS_RELEASE_TASK_QUEUE, TSF_DEPLOYMENT_NAME,
    TSF_SEARCH_ATTRIBUTES, WEBHOOK_REPLAY_SCHEDULE_ID, WorkflowTimingConfig,
};

/// Default `factory` namespace workflow history retention (`30d`, ADR-0002).
pub const FACTORY_NAMESPACE_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Default Stage-A runner graceful shutdown window (`HOST_MAX_TIMEOUT_MINUTES`, ADR-0008).
pub const DEFAULT_RUNNER_GRACEFUL_SHUTDOWN: Duration =
    Duration::from_secs(tsf_policy::config::HOST_MAX_TIMEOUT_MINUTES as u64 * 60);

/// Default Stage-B orchestrator graceful shutdown window (`2m`, ADR-0008).
pub const DEFAULT_ORCHESTRATOR_GRACEFUL_SHUTDOWN: Duration = Duration::from_secs(2 * 60);

/// Bounded reap window after `drain_deadline_expired` flips at `t = 40m` (`45s`, ADR-0008).
pub const DEFAULT_REAP_GRACE_PERIOD: Duration = Duration::from_secs(45);

/// Self-promotion retry loop parameters (`200ms x 25 = 5s`, ADR-0008).
pub const SELF_PROMOTE_ATTEMPTS: usize = 25;
pub const SELF_PROMOTE_INTERVAL: Duration = Duration::from_millis(200);

/// Schedule catchup window (`2h = 7200s`, Spec §1.1 & ADR-0004).
pub const SCHEDULE_CATCHUP_WINDOW: Duration = Duration::from_secs(2 * 60 * 60);

/// Default daily cron expression for `sched/_factory/hot-backups` (03:00 UTC + 15m jitter).
pub const HOT_BACKUPS_CRON: &str = "0 3 * * *";
/// Default 3-minute cron expression for `sched/_factory/webhook-replay` (Spec §1.2, ADR-0004).
pub const WEBHOOK_REPLAY_CRON: &str = "*/3 * * * *";
/// Default 15-minute cron expression for `sched/_factory/reconcile-orphans` (Spec §1.2, ADR-0008).
pub const RECONCILE_ORPHANS_CRON: &str = "*/15 * * * *";
/// Default daily cron expression for `sched/_factory/prune-caches` (04:15 UTC + 15m jitter, `#33`).
pub const PRUNE_CACHES_CRON: &str = "15 4 * * *";
pub const SCHEDULE_JITTER: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Error)]
pub enum WorkerSupervisorError {
    #[error("CLI contract verification failed on startup: {0}")]
    ContractCheckFailed(String),

    #[error("failed to reconcile Temporal namespace '{namespace}': {message}")]
    NamespaceReconcile { namespace: String, message: String },

    #[error("failed to register Tsf* Search Attributes on '{namespace}': {message}")]
    SearchAttributeRegistration { namespace: String, message: String },

    #[error("failed to initialize Temporal SDK runtime/worker: {0}")]
    WorkerInit(String),

    #[error("worker deployment self-promotion failed after {attempts} attempts for '{build_id}': {message}")]
    SelfPromotionFailed {
        build_id: String,
        attempts: usize,
        message: String,
    },

    #[error("failed to start/clear drain on CapacityCoordinatorWorkflow: {0}")]
    CoordinatorInit(String),

    #[error("failed to reconcile schedule '{schedule_id}': {message}")]
    ScheduleReconcile {
        schedule_id: String,
        message: String,
    },

    #[error("worker '{queue}' exited with error: {message}")]
    WorkerRun { queue: String, message: String },
}

/// Configuration for [`run_worker_supervisor`].
pub struct WorkerSupervisorConfig {
    pub build_id: String,
    pub namespace: String,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    /// When `true` (default in production), checks CLI binary version drift on startup and runs
    /// golden contract verification against `contracts_dir` or built-in embedded fixtures.
    pub verify_cli_contracts_on_startup: bool,
    /// Optional on-disk override directory for golden contract fixtures (`None` uses compile-time
    /// embedded fixtures so startup verification never skips under `launchd` with CWD `/`).
    pub contracts_dir: Option<PathBuf>,
    pub runner_graceful_shutdown_period: Duration,
    pub orchestrator_graceful_shutdown_period: Duration,
    pub reap_grace_period: Duration,
    pub coordinator_timing: WorkflowTimingConfig,
    pub coordinator_budget: CapacityBudget,
    pub enable_runner_macos: bool,
    /// Optional dedicated `TartRunner`-backed activity set registered on `"runner-macos"` (`#34` AC 1).
    /// Falls back to `runner_activities` when `None` (e.g., in supervisor drain unit tests).
    pub macos_runner_activities: Option<RunnerActivitiesImpl>,
    /// Optional dedicated trusted host-side release staging worker on `"trusted-macos-release"`
    /// (Trust Boundary 3, ADR-0015). Enabled when `Some(...)`.
    pub trusted_release_activities: Option<TrustedReleaseActivitiesImpl>,
    pub reconcile_egress_guard_on_startup: bool,
    pub reconcile_orphans_on_startup: bool,
    pub reconcile_hot_backups_schedule: bool,
    pub reconcile_webhook_replay_schedule: bool,
    pub reconcile_orphans_schedule: bool,
    pub reconcile_prune_caches_schedule: bool,
    pub drain_deadline_expired: Arc<AtomicBool>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

impl WorkerSupervisorConfig {
    pub fn production(build_id: String, namespace: String, state_dir: PathBuf) -> Self {
        let cache_dir = default_cache_dir().unwrap_or_else(|_| state_dir.join("cache"));
        Self {
            build_id,
            namespace,
            state_dir,
            cache_dir,
            verify_cli_contracts_on_startup: true,
            contracts_dir: None,
            runner_graceful_shutdown_period: DEFAULT_RUNNER_GRACEFUL_SHUTDOWN,
            orchestrator_graceful_shutdown_period: DEFAULT_ORCHESTRATOR_GRACEFUL_SHUTDOWN,
            reap_grace_period: DEFAULT_REAP_GRACE_PERIOD,
            coordinator_timing: WorkflowTimingConfig::production(),
            coordinator_budget: CapacityBudget::default(),
            enable_runner_macos: true,
            macos_runner_activities: None,
            trusted_release_activities: None,
            reconcile_egress_guard_on_startup: true,
            reconcile_orphans_on_startup: true,
            reconcile_hot_backups_schedule: true,
            reconcile_webhook_replay_schedule: true,
            reconcile_orphans_schedule: true,
            reconcile_prune_caches_schedule: true,
            drain_deadline_expired: Arc::new(AtomicBool::new(false)),
            ops_sink: None,
        }
    }
}

/// Summary returned when [`run_worker_supervisor`] exits cleanly after phased drain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerShutdownReport {
    pub promoted_build_id: String,
    pub drain_stalled: bool,
    pub cli_contracts_reverified: bool,
}

/// Idempotently reconcile `factory` namespace workflow execution retention to `retention` (`30d`).
pub async fn reconcile_namespace_retention(
    client: &Client,
    namespace: &str,
    retention: Duration,
) -> Result<(), WorkerSupervisorError> {
    let mut svc = client.connection().workflow_service();
    let req = UpdateNamespaceRequest {
        namespace: namespace.to_string(),
        config: Some(NamespaceConfig {
            workflow_execution_retention_ttl: retention.try_into().ok(),
            ..Default::default()
        }),
        ..Default::default()
    };

    svc.update_namespace(Request::new(req))
        .await
        .map_err(|status| WorkerSupervisorError::NamespaceReconcile {
            namespace: namespace.to_string(),
            message: status.to_string(),
        })?;
    Ok(())
}

/// Idempotently register all 7 canonical `Tsf*` `Keyword` Search Attributes in `namespace` (Spec §1.6).
pub async fn register_tsf_search_attributes(
    client: &Client,
    namespace: &str,
) -> Result<(), WorkerSupervisorError> {
    let mut op_svc = client.connection().operator_service();
    let mut attrs = HashMap::with_capacity(TSF_SEARCH_ATTRIBUTES.len());
    for name in TSF_SEARCH_ATTRIBUTES {
        attrs.insert((*name).to_string(), IndexedValueType::Keyword as i32);
    }

    let res = op_svc
        .add_search_attributes(Request::new(AddSearchAttributesRequest {
            namespace: namespace.to_string(),
            search_attributes: attrs,
        }))
        .await;

    match res {
        Ok(_) => Ok(()),
        Err(status) if status.code() == Code::AlreadyExists => {
            // Fall back to per-attribute registration so newly introduced attributes
            // still register cleanly when older ones already exist.
            for name in TSF_SEARCH_ATTRIBUTES {
                let mut single = HashMap::with_capacity(1);
                single.insert((*name).to_string(), IndexedValueType::Keyword as i32);
                match op_svc
                    .add_search_attributes(Request::new(AddSearchAttributesRequest {
                        namespace: namespace.to_string(),
                        search_attributes: single,
                    }))
                    .await
                {
                    Ok(_) => {}
                    Err(s) if s.code() == Code::AlreadyExists => {}
                    Err(s) => {
                        return Err(WorkerSupervisorError::SearchAttributeRegistration {
                            namespace: namespace.to_string(),
                            message: s.to_string(),
                        });
                    }
                }
            }
            Ok(())
        }
        Err(status) => Err(WorkerSupervisorError::SearchAttributeRegistration {
            namespace: namespace.to_string(),
            message: status.to_string(),
        }),
    }
}

/// Bounded `200ms x 25` (`5s`) `SetWorkerDeploymentCurrentVersion` self-promotion loop
/// (`deployment_name = "tsf"`, `allow_no_pollers = false`) awaiting initial gRPC poller registration.
pub async fn promote_worker_deployment_version(
    client: &Client,
    namespace: &str,
    deployment_name: &str,
    build_id: &str,
    identity: &str,
) -> Result<(), WorkerSupervisorError> {
    let mut wf_svc = client.connection().workflow_service();
    let mut last_err = String::new();

    for attempt in 1..=SELF_PROMOTE_ATTEMPTS {
        #[allow(deprecated)]
        let req = SetWorkerDeploymentCurrentVersionRequest {
            namespace: namespace.to_string(),
            deployment_name: deployment_name.to_string(),
            build_id: build_id.to_string(),
            allow_no_pollers: false,
            ignore_missing_task_queues: false,
            identity: identity.to_string(),
            ..Default::default()
        };

        match wf_svc
            .set_worker_deployment_current_version(Request::new(req))
            .await
        {
            Ok(_) => {
                tracing::info!(
                    deployment = deployment_name,
                    build_id,
                    attempt,
                    "promoted worker deployment current version"
                );
                return Ok(());
            }
            Err(status) => {
                last_err = status.to_string();
                let retryable = matches!(
                    status.code(),
                    Code::NotFound
                        | Code::FailedPrecondition
                        | Code::Unavailable
                        | Code::DeadlineExceeded
                );
                if !retryable || attempt == SELF_PROMOTE_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(SELF_PROMOTE_INTERVAL).await;
            }
        }
    }

    Err(WorkerSupervisorError::SelfPromotionFailed {
        build_id: build_id.to_string(),
        attempts: SELF_PROMOTE_ATTEMPTS,
        message: last_err,
    })
}

/// Ensure `coordinator/mac-studio` is running, reconcile the live `host.toml`
/// [`CapacityBudget`] (including newly added `[[capacity_groups]]`) via `update_budget` FIRST,
/// synchronize per-project pause state from `projects.toml`, and ONLY THEN clear drain mode
/// (`set_draining(false)`) so pending requests are never admitted under an obsolete budget or for
/// a paused project.
pub async fn ensure_coordinator_started_and_clear_drain(
    client: &Client,
    timing: WorkflowTimingConfig,
    budget: CapacityBudget,
    state_dir: &Path,
) -> Result<(), WorkerSupervisorError> {
    use tsf_workflows::coordinator::SetProjectPausedRequest;

    client
        .signal_with_start_workflow(
            CapacityCoordinatorWorkflow::run,
            CoordinatorInput {
                timing,
                budget: budget.clone(),
            },
            CapacityCoordinatorWorkflow::update_budget,
            budget,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID).build(),
        )
        .await
        .map_err(|e| WorkerSupervisorError::CoordinatorInit(e.to_string()))?;

    let coord_handle =
        client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);

    if let Ok(raw) = std::fs::read_to_string(state_dir.join("projects.toml"))
        && let Ok(projects_cfg) = tsf_policy::config::ProjectsConfig::from_toml_str(&raw)
    {
        for project in &projects_cfg.projects {
            if let Err(err) = coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::set_project_paused,
                    SetProjectPausedRequest {
                        project_id: project.project_id.clone(),
                        paused: !project.enabled,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
            {
                tracing::warn!(
                    project_id = %project.project_id,
                    enabled = project.enabled,
                    error = %err,
                    "failed syncing project pause state onto coordinator/mac-studio at startup"
                );
            }
        }
    }

    coord_handle
        .signal(
            CapacityCoordinatorWorkflow::set_draining,
            false,
            WorkflowSignalOptions::default(),
        )
        .await
        .map_err(|e| WorkerSupervisorError::CoordinatorInit(e.to_string()))?;
    Ok(())
}

/// Shared idempotent helper reconciling a factory-owned Temporal Schedule
/// (`ScheduleOverlapPolicy::Skip`, `catchup_window = 2h`).
async fn ensure_factory_schedule(
    client: &Client,
    schedule_id: &str,
    input: ScheduledTriggerInput,
    cron: &str,
    jitter: Option<Duration>,
    note: &str,
) -> Result<(), WorkerSupervisorError> {
    let action = ScheduleAction::start_workflow(
        ScheduledTriggerWorkflow::run,
        input,
        ORCHESTRATOR_TASK_QUEUE,
        schedule_id,
    );

    let spec = match jitter {
        Some(j) => ScheduleSpec::builder()
            .cron_strings(vec![cron.to_string()])
            .jitter(j)
            .build(),
        None => ScheduleSpec::builder()
            .cron_strings(vec![cron.to_string()])
            .build(),
    };

    let opts = CreateScheduleOptions::builder()
        .action(action)
        .spec(spec)
        .overlap_policy(ScheduleOverlapPolicy::Skip)
        .note(note)
        .build();

    let handle = match client.create_schedule(schedule_id, opts).await {
        Ok(h) => h,
        Err(ScheduleError::Rpc(status)) if status.code() == Code::AlreadyExists => {
            client.get_schedule_handle(schedule_id)
        }
        Err(err) => {
            return Err(WorkerSupervisorError::ScheduleReconcile {
                schedule_id: schedule_id.into(),
                message: err.to_string(),
            });
        }
    };

    // Reconcile catchup_window = 2h (temporalio-client CreateScheduleOptions omits catchup_window).
    handle
        .update(
            |u| {
                u.set_catchup_window(SCHEDULE_CATCHUP_WINDOW);
                u.set_overlap_policy(ScheduleOverlapPolicy::Skip);
            },
            Default::default(),
        )
        .await
        .map_err(|err| WorkerSupervisorError::ScheduleReconcile {
            schedule_id: schedule_id.into(),
            message: err.to_string(),
        })?;

    Ok(())
}

/// Idempotently ensure the `sched/_factory/hot-backups` daily Temporal Schedule exists
/// with `ScheduleOverlapPolicy::Skip` and `catchup_window = 2h` (`7200s`).
pub async fn ensure_hot_backups_schedule(
    client: &Client,
    state_dir: &Path,
) -> Result<(), WorkerSupervisorError> {
    ensure_factory_schedule(
        client,
        HOT_BACKUPS_SCHEDULE_ID,
        ScheduledTriggerInput {
            schedule_name: "hot-backups".into(),
            project_id: "_factory".into(),
            task_kind: ScheduledTaskKind::HotBackups(RunHotBackupsInput {
                state_dir: state_dir.display().to_string(),
                date_ymd: None,
                daily_retention: None,
                weekly_retention: None,
            }),
            timing: WorkflowTimingConfig::production(),
        },
        HOT_BACKUPS_CRON,
        Some(SCHEDULE_JITTER),
        "Daily VACUUM INTO hot backup of temporal.db, runs-ledger.db, host.toml, and projects.toml",
    )
    .await
}

/// Idempotently ensure the 3-minute `sched/_factory/webhook-replay` Temporal Schedule exists
/// with `ScheduleOverlapPolicy::Skip` and `catchup_window = 2h` (`7200s`) (ADR-0004, Spec §1.2).
pub async fn ensure_webhook_replay_schedule(client: &Client) -> Result<(), WorkerSupervisorError> {
    ensure_factory_schedule(
        client,
        WEBHOOK_REPLAY_SCHEDULE_ID,
        ScheduledTriggerInput {
            schedule_name: "webhook-replay".into(),
            project_id: "_factory".into(),
            task_kind: ScheduledTaskKind::WebhookReplay(ReplayMissedWebhooksInput {
                owner_filter: None,
                lookback_minutes: 120,
            }),
            timing: WorkflowTimingConfig::production(),
        },
        WEBHOOK_REPLAY_CRON,
        None,
        "Every 3 minutes poll GET /app/hook/deliveries and replay missed GitHub webhooks idempotently",
    )
    .await
}

/// Idempotently ensure the 15-minute `sched/_factory/reconcile-orphans` Temporal Schedule exists
/// with `ScheduleOverlapPolicy::Skip` and `catchup_window = 2h` (`7200s`) (ADR-0008, Spec §1.2).
pub async fn ensure_reconcile_orphans_schedule(
    client: &Client,
) -> Result<(), WorkerSupervisorError> {
    ensure_factory_schedule(
        client,
        RECONCILE_ORPHANS_SCHEDULE_ID,
        ScheduledTriggerInput {
            schedule_name: "reconcile-orphans".into(),
            project_id: "_factory".into(),
            task_kind: ScheduledTaskKind::ReconcileOrphans(ReconcileOrphanResourcesInput {
                grace_window_secs: Some(ORPHAN_GRACE_WINDOW_MS / 1000),
            }),
            timing: WorkflowTimingConfig::production(),
        },
        RECONCILE_ORPHANS_CRON,
        None,
        "Every 15 minutes run fail-closed Temporal-fenced orphan resource reconciliation",
    )
    .await
}

/// Idempotently ensure the daily P4 `sched/_factory/prune-caches` Temporal Schedule exists
/// with `ScheduleOverlapPolicy::Skip` and `catchup_window = 2h` (`7200s`) (`#33` AC 4).
pub async fn ensure_prune_caches_schedule(
    client: &Client,
    state_dir: &Path,
) -> Result<(), WorkerSupervisorError> {
    const GIB_BYTES: u64 = 1024 * 1024 * 1024;
    let host_cfg = std::fs::read_to_string(state_dir.join("host.toml"))
        .ok()
        .and_then(|raw| tsf_policy::config::HostConfig::from_toml_str(&raw).ok());
    let runner_cache_ceiling_bytes = host_cfg
        .as_ref()
        .map(|hc| u64::from(hc.capacity.runner_cache_ceiling_gib).saturating_mul(GIB_BYTES));
    let run_archive_ceiling_bytes = host_cfg
        .as_ref()
        .map(|hc| u64::from(hc.capacity.run_archive_ceiling_gib).saturating_mul(GIB_BYTES));

    ensure_factory_schedule(
        client,
        PRUNE_CACHES_SCHEDULE_ID,
        ScheduledTriggerInput {
            schedule_name: "prune-caches".into(),
            project_id: "_factory".into(),
            task_kind: ScheduledTaskKind::PruneCachesAndArchives(PruneCachesAndArchivesInput {
                state_dir: Some(state_dir.display().to_string()),
                now_ms: None,
                runner_cache_ceiling_bytes,
                run_archive_ceiling_bytes,
            }),
            timing: WorkflowTimingConfig::production(),
        },
        PRUNE_CACHES_CRON,
        Some(SCHEDULE_JITTER),
        "Daily P4 Runner package cache (<= 40 GiB), Run archive (7d/30d <= 10 GiB), and closed-PR _tsf-artifacts/pr-<m> branch pruning",
    )
    .await
}

/// Check installed CLI binary versions against `<state_dir>/verified-cli-versions.json`
/// and run golden contract verification whenever versions drifted (Spec §1.2).
///
/// When `contracts_dir` is `None`, verifies against the compile-time embedded golden fixtures
/// so `tsf worker` launched under `launchd` with CWD `/` NEVER silently skips verification.
pub async fn verify_cli_contracts_if_drifted(
    state_dir: &Path,
    contracts_dir: Option<&Path>,
    ops_sink: Option<&Arc<dyn OpsAlertSink>>,
) -> Result<bool, WorkerSupervisorError> {
    let current_claude = detect_cli_version("claude").await.ok();
    let current_agy = detect_cli_version("agy").await.ok();
    let current_codex = detect_cli_version("codex").await.ok();

    let status = tsf_adapters::harness::contracts::check_cli_version_drift_tri(
        state_dir,
        current_claude.as_deref(),
        current_agy.as_deref(),
        current_codex.as_deref(),
    )
    .map_err(|e| WorkerSupervisorError::ContractCheckFailed(e.to_string()))?;

    match status {
        CliVersionDriftStatus::UpToDate { .. } => Ok(false),
        CliVersionDriftStatus::NotVerified | CliVersionDriftStatus::UpgradeDetected { .. } => {
            tracing::info!("CLI binary version drift detected; running golden contract check");
            let report = verify_golden_contracts_from_opt_dir(contracts_dir);
            if !report.passed() {
                let detail = format!(
                    "startup CLI contract verification failed ({} check(s) failed)",
                    report.failed_count()
                );
                if let Some(sink) = ops_sink {
                    let _ = sink
                        .report_ops_fault(OpsFaultReport {
                            fault_code: FaultCode::DoctorContractFailed,
                            summary: "tsf worker startup CLI contract verification failed".into(),
                            detail: detail.clone(),
                            occurred_at_utc: current_utc_rfc3339(),
                        })
                        .await;
                }
                return Err(WorkerSupervisorError::ContractCheckFailed(detail));
            }

            let state = VerifiedCliVersions {
                claude_version: current_claude,
                agy_version: current_agy,
                codex_version: current_codex,
                verified_at_epoch_secs: current_unix_secs(),
                golden_passed: true,
                live_verified: false,
            };
            save_verified_cli_versions(state_dir, &state)
                .map_err(|e| WorkerSupervisorError::ContractCheckFailed(e.to_string()))?;
            Ok(true)
        }
    }
}

/// Run the single-process `LocalSet` multi-worker supervisor (`orchestrator`,
/// `runner-linux`, and optional `runner-macos`) over one shared gRPC `Client`
/// until `shutdown_rx` fires, then execute the two-stage sequential drain.
pub async fn run_worker_supervisor(
    client: Client,
    cfg: WorkerSupervisorConfig,
    orch_activities: OrchestratorActivitiesImpl,
    maintenance_activities: MaintenanceActivitiesImpl,
    runner_activities: RunnerActivitiesImpl,
    ready_tx: Option<oneshot::Sender<()>>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<WorkerShutdownReport, WorkerSupervisorError> {
    run_worker_supervisor_with_telemetry(
        client,
        cfg,
        orch_activities,
        maintenance_activities,
        runner_activities,
        None,
        ready_tx,
        shutdown_rx,
    )
    .await
}

/// Run the single-process `LocalSet` multi-worker supervisor with an optional host-side
/// [`OtlpExporter`] (`TSF_OTLP_ENDPOINT` / `host.toml` `[observability].otlp_endpoint`, `#53`).
///
/// When `otlp_exporter` is `None`, zero workflow/activity tracing interceptors or background tasks
/// are registered.
#[allow(clippy::too_many_arguments)]
pub async fn run_worker_supervisor_with_telemetry(
    client: Client,
    cfg: WorkerSupervisorConfig,
    orch_activities: OrchestratorActivitiesImpl,
    maintenance_activities: MaintenanceActivitiesImpl,
    runner_activities: RunnerActivitiesImpl,
    otlp_exporter: Option<Arc<OtlpExporter>>,
    ready_tx: Option<oneshot::Sender<()>>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<WorkerShutdownReport, WorkerSupervisorError> {
    // 1. Check CLI binary version drift and verify golden contracts if needed.
    let cli_contracts_reverified = if cfg.verify_cli_contracts_on_startup {
        verify_cli_contracts_if_drifted(
            &cfg.state_dir,
            cfg.contracts_dir.as_deref(),
            cfg.ops_sink.as_ref(),
        )
        .await?
    } else {
        false
    };

    // 1b. Reconcile OrbStack `DOCKER-USER` `tsf-egress-guard` on startup (ADR-0005),
    //     preferring the first configured Docker `[[runner_platforms]]` image in `host.toml`
    //     rather than hardcoding `DEFAULT_LINUX_RUNNER_IMAGE` (`tsf-linux-runner:spike`).
    if cfg.reconcile_egress_guard_on_startup {
        let mut docker_cfg = DockerRunnerConfig::default();
        if let Ok(raw) = std::fs::read_to_string(cfg.state_dir.join("host.toml"))
            && let Ok(host_cfg) = tsf_policy::config::HostConfig::from_toml_str(&raw)
            && let Some(image) = host_cfg
                .runner_platforms
                .iter()
                .find(|p| p.adapter == tsf_policy::config::RunnerAdapterKind::Docker)
                .and_then(|p| p.image.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            docker_cfg.image = image.to_string();
        }
        let docker = DockerRunner::new(docker_cfg);
        if let Err(err) = docker.reconcile_egress_guard().await {
            tracing::warn!(
                error = %err,
                "startup DOCKER-USER tsf-egress-guard reconciliation failed; Gate-0 preflight will fail closed until reconciled"
            );
        } else {
            tracing::info!("reconciled OrbStack DOCKER-USER tsf-egress-guard on worker startup");
        }
    }

    // 2. Reconcile `factory` namespace retention (30d) and register `Tsf*` Search Attributes.
    reconcile_namespace_retention(&client, &cfg.namespace, FACTORY_NAMESPACE_RETENTION).await?;
    register_tsf_search_attributes(&client, &cfg.namespace).await?;

    // 3. Construct shared Temporal SDK runtime and all workers over the single Client connection.
    let runtime = Runtime::from_current_tokio(Default::default())
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?;

    let deployment_version = WorkerDeploymentVersion::builder()
        .deployment_name(TSF_DEPLOYMENT_NAME)
        .build_id(cfg.build_id.clone())
        .build();

    let runner_activities = runner_activities.with_optional_telemetry(otlp_exporter.clone());

    let mut orch_builder = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .deployment_options(
            WorkerDeploymentOptions::new(deployment_version.clone())
                .use_worker_versioning(true)
                .default_versioning_behavior(VersioningBehavior::AutoUpgrade)
                .build(),
        )
        .detect_nondeterministic_futures(true)
        .graceful_shutdown_period(cfg.orchestrator_graceful_shutdown_period)
        .register_workflow::<UpgradeWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_workflow::<ScheduledTriggerWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_workflow::<RunWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_workflow::<WorkItemWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_workflow::<ReleaseStagingWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_workflow::<InteractiveTurnWorkflow>()
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?
        .register_activities(orch_activities)
        .register_activities(maintenance_activities);
    if let Some(ref exporter) = otlp_exporter {
        orch_builder = orch_builder
            .workflow_interceptor(TsfWorkflowTracingInterceptor::constructor(Arc::clone(
                exporter,
            )))
            .activity_inbound_interceptor(TsfActivityTracingInterceptor::new(Arc::clone(exporter)));
    }
    let orch_opts = orch_builder.build();

    // Give the SDK's graceful_shutdown_period a tiny cushion beyond our Stage-A deadline timer
    // so `drain_deadline_expired` is guaranteed to flip `true` BEFORE `WorkerShutdown` cancels activities.
    let sdk_runner_graceful = cfg
        .runner_graceful_shutdown_period
        .saturating_add(Duration::from_millis(25));

    let mut linux_builder = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .deployment_options(
            WorkerDeploymentOptions::new(deployment_version.clone())
                .use_worker_versioning(false)
                .build(),
        )
        .max_heartbeat_throttle_interval(Duration::from_millis(500))
        .graceful_shutdown_period(sdk_runner_graceful)
        .register_activities(runner_activities.clone());
    if let Some(ref exporter) = otlp_exporter {
        linux_builder = linux_builder
            .activity_inbound_interceptor(TsfActivityTracingInterceptor::new(Arc::clone(exporter)));
    }
    let linux_opts = linux_builder.build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts)
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?;
    let mut linux_worker = Worker::new(&runtime, client.clone(), linux_opts)
        .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?;

    let orch_shutdown = orch_worker.shutdown_handle();
    let linux_shutdown = linux_worker.shutdown_handle();

    let macos_worker_pair = if cfg.enable_runner_macos {
        let macos_activities = cfg
            .macos_runner_activities
            .unwrap_or(runner_activities)
            .with_optional_telemetry(otlp_exporter.clone());
        let mut macos_builder = WorkerOptions::new(RUNNER_MACOS_TASK_QUEUE)
            .deployment_options(
                WorkerDeploymentOptions::new(deployment_version.clone())
                    .use_worker_versioning(false)
                    .build(),
            )
            .max_heartbeat_throttle_interval(Duration::from_millis(500))
            .graceful_shutdown_period(sdk_runner_graceful)
            .register_activities(macos_activities);
        if let Some(ref exporter) = otlp_exporter {
            macos_builder = macos_builder.activity_inbound_interceptor(
                TsfActivityTracingInterceptor::new(Arc::clone(exporter)),
            );
        }
        let macos_opts = macos_builder.build();
        let w = Worker::new(&runtime, client.clone(), macos_opts)
            .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?;
        let sh = w.shutdown_handle();
        Some((w, sh))
    } else {
        None
    };

    let trusted_release_worker_pair = if let Some(trusted_acts) = cfg.trusted_release_activities {
        let mut rel_builder = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
            .deployment_options(
                WorkerDeploymentOptions::new(deployment_version)
                    .use_worker_versioning(false)
                    .build(),
            )
            .max_heartbeat_throttle_interval(Duration::from_millis(500))
            .graceful_shutdown_period(sdk_runner_graceful)
            .register_activities(trusted_acts);
        if let Some(ref exporter) = otlp_exporter {
            rel_builder = rel_builder.activity_inbound_interceptor(
                TsfActivityTracingInterceptor::new(Arc::clone(exporter)),
            );
        }
        let rel_opts = rel_builder.build();
        let w = Worker::new(&runtime, client.clone(), rel_opts)
            .map_err(|e| WorkerSupervisorError::WorkerInit(e.to_string()))?;
        let sh = w.shutdown_handle();
        Some((w, sh))
    } else {
        None
    };

    let local = LocalSet::new();
    let identity = format!("tsf-worker:{}", cfg.build_id);

    local
        .run_until(async move {
            let mut orch_task = tokio::task::spawn_local(async move {
                orch_worker.run().await.map_err(|e| WorkerSupervisorError::WorkerRun {
                    queue: ORCHESTRATOR_TASK_QUEUE.into(),
                    message: e.to_string(),
                })
            });
            let mut linux_task = tokio::task::spawn_local(async move {
                linux_worker.run().await.map_err(|e| WorkerSupervisorError::WorkerRun {
                    queue: RUNNER_LINUX_TASK_QUEUE.into(),
                    message: e.to_string(),
                })
            });

            let (mut macos_task, macos_shutdown) = match macos_worker_pair {
                Some((mut w, sh)) => {
                    let handle = tokio::task::spawn_local(async move {
                        w.run().await.map_err(|e| WorkerSupervisorError::WorkerRun {
                            queue: RUNNER_MACOS_TASK_QUEUE.into(),
                            message: e.to_string(),
                        })
                    });
                    (Some(handle), Some(sh))
                }
                None => (None, None),
            };

            let (mut trusted_release_task, trusted_release_shutdown) =
                match trusted_release_worker_pair {
                    Some((mut w, sh)) => {
                        let handle = tokio::task::spawn_local(async move {
                            w.run().await.map_err(|e| WorkerSupervisorError::WorkerRun {
                                queue: TRUSTED_MACOS_RELEASE_TASK_QUEUE.into(),
                                message: e.to_string(),
                            })
                        });
                        (Some(handle), Some(sh))
                    }
                    None => (None, None),
                };

            // 4. Bounded 200ms x 25 (5s) self-promotion waiting for initial poller registration.
            if let Err(err) = promote_worker_deployment_version(
                &client,
                &cfg.namespace,
                TSF_DEPLOYMENT_NAME,
                &cfg.build_id,
                &identity,
            )
            .await
            {
                linux_shutdown();
                if let Some(sh) = &macos_shutdown {
                    sh();
                }
                if let Some(sh) = &trusted_release_shutdown {
                    sh();
                }
                orch_shutdown();
                let _ = linux_task.await;
                if let Some(t) = macos_task.take() {
                    let _ = t.await;
                }
                if let Some(t) = trusted_release_task.take() {
                    let _ = t.await;
                }
                let _ = orch_task.await;
                return Err(err);
            }

            // 5. Ensure CapacityCoordinatorWorkflow is running, sync paused projects, and clear drain mode.
            ensure_coordinator_started_and_clear_drain(
                &client,
                cfg.coordinator_timing,
                cfg.coordinator_budget,
                &cfg.state_dir,
            )
            .await?;

            // 5b. Startup fail-closed `ReconcileOrphanResources` sweep (ADR-0008).
            if cfg.reconcile_orphans_on_startup {
                let reconciler = LiveOrphanReconcileExecutor::for_host(
                    client.clone(),
                    cfg.namespace.clone(),
                    &cfg.state_dir,
                    cfg.cache_dir.clone(),
                );
                match reconciler.run_sweep_now(Some(ORPHAN_GRACE_WINDOW_MS)).await {
                    Ok(report) => {
                        tracing::info!(
                            reaped_containers = report.reaped_containers.len(),
                            reaped_tart_vms = report.reaped_tart_vms.len(),
                            deleted_staging_refs = report.deleted_staging_refs.len(),
                            reaped_active_dirs = report.reaped_active_dirs,
                            released_leases = report.released_leases.len(),
                            "startup ReconcileOrphanResources completed"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "startup ReconcileOrphanResources aborted fail-closed (15m schedule will retry)"
                        );
                    }
                }
            }

            // 6. Ensure factory maintenance schedules exist (2h catchup_window).
            if cfg.reconcile_hot_backups_schedule {
                ensure_hot_backups_schedule(&client, &cfg.state_dir).await?;
            }
            if cfg.reconcile_webhook_replay_schedule {
                ensure_webhook_replay_schedule(&client).await?;
            }
            if cfg.reconcile_orphans_schedule {
                ensure_reconcile_orphans_schedule(&client).await?;
            }
            if cfg.reconcile_prune_caches_schedule {
                ensure_prune_caches_schedule(&client, &cfg.state_dir).await?;
            }

            // 6b. Atomically reconcile enrolled Project `.tsf.toml` `[[schedules]]` (`#50` AC 2).
            match crate::schedule::reconcile_project_schedules(&client, &cfg.state_dir, None).await {
                Ok(report) => {
                    if !report.created.is_empty()
                        || !report.updated.is_empty()
                        || !report.deleted.is_empty()
                    {
                        tracing::info!(
                            created = report.created.len(),
                            updated = report.updated.len(),
                            deleted = report.deleted.len(),
                            "reconciled Project Temporal Schedules on worker startup"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "startup Project Temporal Schedule reconciliation failed"
                    );
                }
            }

            if let Some(tx) = ready_tx {
                let _ = tx.send(());
            }

            // 7. Await shutdown trigger (SIGTERM / SIGINT / test oneshot).
            let _ = shutdown_rx.await;

            // ── Stage A: Pause Leases & Drain Runner Workers (<= 40m) ───────────────
            tracing::info!("Stage-A phased drain started: signaling SetDraining(true) and draining runners");
            let coord_handle =
                client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
            if let Err(err) = coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::set_draining,
                    true,
                    WorkflowSignalOptions::default(),
                )
                .await
            {
                tracing::warn!(error = %err, "failed to signal SetDraining(true) on coordinator/mac-studio");
            }

            linux_shutdown();
            if let Some(sh) = &macos_shutdown {
                sh();
            }
            if let Some(sh) = &trusted_release_shutdown {
                sh();
            }

            let mut drain_stalled = false;
            let stage_a_join = async {
                let linux_res = (&mut linux_task).await;
                let macos_res = match macos_task.as_mut() {
                    Some(t) => Some(t.await),
                    None => None,
                };
                let trusted_res = match trusted_release_task.as_mut() {
                    Some(t) => Some(t.await),
                    None => None,
                };
                (linux_res, macos_res, trusted_res)
            };

            let deadline_sleep = tokio::time::sleep(cfg.runner_graceful_shutdown_period);
            tokio::pin!(stage_a_join);
            tokio::pin!(deadline_sleep);

            tokio::select! {
                _ = &mut stage_a_join => {
                    tracing::info!("Stage-A runner drain completed cleanly ahead of deadline");
                }
                _ = &mut deadline_sleep => {
                    drain_stalled = true;
                    cfg.drain_deadline_expired.store(true, Ordering::SeqCst);
                    tracing::error!(
                        deadline_secs = cfg.runner_graceful_shutdown_period.as_secs(),
                        "Stage-A drain deadline expired; flipping drain_deadline_expired=true and raising DrainStalled"
                    );
                    if let Some(sink) = &cfg.ops_sink {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: FaultCode::DrainStalled,
                                summary: format!(
                                    "Stage-A runner drain exceeded {:?}; reaping stalled Runner activities",
                                    cfg.runner_graceful_shutdown_period
                                ),
                                detail: format!(
                                    "build_id={} deadline={:?} reap_grace={:?}",
                                    cfg.build_id,
                                    cfg.runner_graceful_shutdown_period,
                                    cfg.reap_grace_period
                                ),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }
                    // Allow bounded reap window (`45s` in prod) for activities to observe
                    // `ctx.cancelled()` + `drain_deadline_expired == true` and classify RunnerReaped.
                    let _ = tokio::time::timeout(cfg.reap_grace_period, &mut stage_a_join).await;
                }
            }

            // Wait for in-flight finishing runs to complete `PublishRunEffects` & `release_lease`
            // on the still-ACTIVE `orchestrator` worker before starting Stage B.
            wait_for_active_leases_to_clear(
                &client,
                cfg.orchestrator_graceful_shutdown_period.min(Duration::from_secs(30)),
            )
            .await;

            // ── Stage B: Shut Down `orchestrator` Worker (<= 2m) ────────────────────
            tracing::info!("Stage-B drain started: shutting down orchestrator worker");
            orch_shutdown();
            let _ = tokio::time::timeout(
                cfg.orchestrator_graceful_shutdown_period,
                &mut orch_task,
            )
            .await;

            if let Some(exporter) = otlp_exporter {
                exporter.shutdown().await;
            }

            Ok(WorkerShutdownReport {
                promoted_build_id: cfg.build_id,
                drain_stalled,
                cli_contracts_reverified,
            })
        })
        .await
}

/// Poll `coordinator/mac-studio` until all active Runner leases have been released
/// (guaranteeing `PublishRunEffects` and `release_lease` completed on `orchestrator`).
async fn wait_for_active_leases_to_clear(client: &Client, timeout: Duration) {
    let coord_handle =
        client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        match coord_handle
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
        {
            Ok(status) if status.active_leases.is_empty() => return,
            Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(_) => return,
        }
    }
}

/// Spawn a task that listens for Unix `SIGTERM` or `SIGINT` and triggers `shutdown_tx`.
pub fn spawn_unix_shutdown_listener() -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            tokio::select! {
                _ = async {
                    if let Some(s) = sigterm.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("received SIGTERM; initiating two-stage phased drain");
                }
                _ = async {
                    if let Some(s) = sigint.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("received SIGINT; initiating two-stage phased drain");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(());
    });
    rx
}
