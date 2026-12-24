//! Live Temporal-fenced `ReconcileOrphanResources` activity executor (`DescribeWorkflowExecution`,
//! fail-closed on gRPC errors, `2m` grace window, ADR-0008).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use temporalio_client::tonic::{Code, Request};
use temporalio_client::{Client, WorkflowQueryOptions, WorkflowSignalOptions};
use temporalio_common::protos::temporal::api::common::v1::WorkflowExecution;
use temporalio_common::protos::temporal::api::enums::v1::WorkflowExecutionStatus;
use temporalio_common::protos::temporal::api::workflowservice::v1::DescribeWorkflowExecutionRequest;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::github_inception::{
    list_inception_reservations_in_state_dir, release_inception_reservation_atomic,
};
use tsf_adapters::ledger::{RunnerVmOwnershipRow, RunsLedger};
use tsf_adapters::reaper::{
    ActiveRunDirEntry, CoordinatorLeaseEntry, FenceError, InceptionReservationEntry,
    LedgerSessionTurnFence, ManagedContainer, ORPHAN_GRACE_WINDOW_MS, OnboardingLeaseFence,
    OrphanReaper, OrphanReconcileReport, OrphanResourceBackend, RunWorkflowFenceStatus,
    SessionTurnLeaseFence, StagingRefEntry, StateDirOnboardingFence, WorkflowStatusFence,
    current_boot_session_uuid, delete_bare_mirror_staging_ref, list_active_run_directories,
    list_bare_mirror_staging_refs, list_host_managed_docker_containers, list_host_tart_vms,
    process_start_time_secs, remove_host_docker_container, remove_host_tart_vm,
    send_sigkill_process_group,
};
use tsf_policy::id::RunId;
use tsf_workflows::COORDINATOR_WORKFLOW_ID;
use tsf_workflows::activities::{ReconcileOrphanResourcesInput, ReconcileOrphanResourcesOutput};
use tsf_workflows::coordinator::CapacityCoordinatorWorkflow;

/// Injectable seam for `MaintenanceActivitiesImpl::reconcile_orphan_resources`.
pub trait OrphanReconcileExecutor: Send + Sync {
    fn reconcile<'a>(
        &'a self,
        input: ReconcileOrphanResourcesInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReconcileOrphanResourcesOutput, ActivityError>> + Send + 'a>>;
}

/// Fail-closed Temporal `DescribeWorkflowExecution("run/<ulid>")` fence (ADR-0008).
pub struct TemporalWorkflowFence {
    client: Client,
    namespace: String,
}

impl TemporalWorkflowFence {
    pub fn new(client: Client, namespace: impl Into<String>) -> Self {
        Self {
            client,
            namespace: namespace.into(),
        }
    }
}

impl WorkflowStatusFence for TemporalWorkflowFence {
    fn describe_run_workflow<'a>(
        &'a self,
        workflow_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>> {
        Box::pin(async move {
            let mut svc = self.client.connection().workflow_service();
            let req = DescribeWorkflowExecutionRequest {
                namespace: self.namespace.clone(),
                execution: Some(WorkflowExecution {
                    workflow_id: workflow_id.to_string(),
                    run_id: String::new(),
                }),
            };

            match svc.describe_workflow_execution(Request::new(req)).await {
                Ok(resp) => {
                    let status_code = resp
                        .into_inner()
                        .workflow_execution_info
                        .map(|info| info.status)
                        .unwrap_or(WorkflowExecutionStatus::Unspecified as i32);
                    if status_code == WorkflowExecutionStatus::Running as i32 {
                        Ok(RunWorkflowFenceStatus::Running)
                    } else if status_code == WorkflowExecutionStatus::Unspecified as i32 {
                        // Unknown status fails closed (treat as Running rather than risking live reap).
                        Ok(RunWorkflowFenceStatus::Running)
                    } else {
                        Ok(RunWorkflowFenceStatus::Terminal)
                    }
                }
                Err(status) if status.code() == Code::NotFound => {
                    Ok(RunWorkflowFenceStatus::NotFound)
                }
                Err(status) => Err(FenceError::TemporalUnavailable(status.to_string())),
            }
        })
    }
}

/// Real host backend scanning OrbStack containers, Tart VMs, bare-mirror staging refs,
/// ephemeral `active-runs/<ulid>/` directories, and `coordinator/mac-studio` leases.
pub struct HostOrphanResourceBackend {
    docker_bin: PathBuf,
    state_dir: PathBuf,
    mirrors_dir: PathBuf,
    cache_dir: PathBuf,
    client: Client,
    coordinator_workflow_id: String,
}

impl HostOrphanResourceBackend {
    pub fn new(
        docker_bin: PathBuf,
        state_dir: &Path,
        cache_dir: PathBuf,
        client: Client,
    ) -> Self {
        Self {
            docker_bin,
            state_dir: state_dir.to_path_buf(),
            mirrors_dir: state_dir.join("mirrors"),
            cache_dir,
            client,
            coordinator_workflow_id: COORDINATOR_WORKFLOW_ID.to_string(),
        }
    }
}

impl OrphanResourceBackend for HostOrphanResourceBackend {
    fn current_boot_session_uuid(&self) -> Result<String, String> {
        current_boot_session_uuid().map_err(|e| e.to_string())
    }

    fn process_start_time_secs(&self, pid: i32) -> Result<Option<u64>, String> {
        process_start_time_secs(pid).map_err(|e| e.to_string())
    }

    fn kill_process_group(&self, pgid: i32) -> Result<(), String> {
        send_sigkill_process_group(pgid).map_err(|e| e.to_string())
    }

    fn list_managed_docker_containers<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
        Box::pin(async move { list_host_managed_docker_containers(&self.docker_bin).await })
    }

    fn remove_docker_container<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { remove_host_docker_container(&self.docker_bin, name).await })
    }

    fn list_tart_vms<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        Box::pin(async move { list_host_tart_vms().await })
    }

    fn remove_tart_vm<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { remove_host_tart_vm(name).await })
    }

    fn tart_vms_dir(&self) -> Option<PathBuf> {
        Some(tsf_adapters::tart_linux_runner::default_tart_vms_dir())
    }

    fn list_staging_refs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
        Box::pin(async move {
            list_bare_mirror_staging_refs(&self.mirrors_dir).map_err(|e| e.to_string())
        })
    }

    fn delete_staging_ref<'a>(
        &'a self,
        entry: &'a StagingRefEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { delete_bare_mirror_staging_ref(entry).map_err(|e| e.to_string()) })
    }

    fn list_active_run_dirs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
        Box::pin(async move {
            list_active_run_directories(&self.cache_dir).map_err(|e| e.to_string())
        })
    }

    fn remove_active_run_dir<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if path.exists() {
                std::fs::remove_dir_all(path).map_err(|e| e.to_string())?;
            }
            Ok(())
        })
    }

    fn list_coordinator_leases<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(
                    self.coordinator_workflow_id.clone(),
                );
            match handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
            {
                Ok(status) => Ok(status
                    .active_leases
                    .into_iter()
                    .map(|(run_id, lease)| CoordinatorLeaseEntry {
                        run_id,
                        owner_workflow_id: lease.owner_workflow_id,
                        pool: (!lease.pool.trim().is_empty()).then_some(lease.pool),
                        capacity_group: lease.capacity_group,
                    })
                    .collect()),
                Err(err) => {
                    tracing::debug!(error = %err, "coordinator status query skipped during orphan scan");
                    Ok(Vec::new())
                }
            }
        })
    }

    fn release_coordinator_lease<'a>(
        &'a self,
        run_id: RunId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(
                    self.coordinator_workflow_id.clone(),
                );
            handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    run_id,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn list_inception_reservations<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionReservationEntry>, String>> + Send + 'a>>
    {
        Box::pin(async move { list_inception_reservations_in_state_dir(&self.state_dir) })
    }

    fn remove_inception_reservation<'a>(
        &'a self,
        entry: &'a InceptionReservationEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            release_inception_reservation_atomic(
                &self.state_dir,
                &entry.inception_id,
                &entry.owner,
                &entry.slug,
            )
            .map(|_| ())
        })
    }

    fn list_persisted_vm_ownership<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<RunnerVmOwnershipRow>, String>> + Send + 'a>> {
        let ledger_path = self.state_dir.join("runs-ledger.db");
        Box::pin(async move {
            match ledger_path.try_exists() {
                Ok(false) => return Ok(Vec::new()),
                Ok(true) => {}
                Err(err) => {
                    return Err(format!(
                        "failed checking existence of runs-ledger.db at '{}': {err}",
                        ledger_path.display()
                    ));
                }
            }
            let ledger = RunsLedger::open(&ledger_path)
                .map_err(|e| format!("failed opening runs-ledger.db for VM ownership: {e}"))?;
            ledger
                .list_runner_vm_ownership()
                .map_err(|e| format!("failed listing runner_vm_ownership: {e}"))
        })
    }

    fn clear_persisted_vm_ownership<'a>(
        &'a self,
        vm_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        let ledger_path = self.state_dir.join("runs-ledger.db");
        let name = vm_name.to_string();
        Box::pin(async move {
            match ledger_path.try_exists() {
                Ok(false) => return Ok(()),
                Ok(true) => {}
                Err(err) => {
                    return Err(format!(
                        "failed checking existence of runs-ledger.db at '{}': {err}",
                        ledger_path.display()
                    ));
                }
            }
            let ledger = RunsLedger::open(&ledger_path)
                .map_err(|e| format!("failed opening runs-ledger.db for VM ownership clear: {e}"))?;
            ledger
                .clear_runner_vm_ownership(&name)
                .map(|_| ())
                .map_err(|e| format!("failed clearing runner_vm_ownership for '{name}': {e}"))
        })
    }
}

/// Path-backed [`SessionTurnLeaseFence`] reading `<state_dir>/runs-ledger.db` via
/// [`LedgerSessionTurnFence`] whenever the ledger exists on disk, failing closed if an existing
/// ledger cannot be opened or queried.
struct StateDirLedgerSessionTurnFence {
    ledger_path: PathBuf,
}

impl StateDirLedgerSessionTurnFence {
    fn new(state_dir: &Path) -> Self {
        Self {
            ledger_path: state_dir.join("runs-ledger.db"),
        }
    }
}

impl SessionTurnLeaseFence for StateDirLedgerSessionTurnFence {
    fn is_session_turn_active(
        &self,
        owner_workflow_id: &str,
        now_ms: u64,
        grace_window_ms: u64,
    ) -> Result<bool, FenceError> {
        if !self.ledger_path.exists() {
            return Ok(false);
        }
        let ledger = RunsLedger::open(&self.ledger_path).map_err(|e| {
            FenceError::TemporalUnavailable(format!(
                "failed to open {} for session turn lease fence: {e}",
                self.ledger_path.display()
            ))
        })?;
        let fence = LedgerSessionTurnFence::new(Arc::new(Mutex::new(ledger)));
        fence.is_session_turn_active(owner_workflow_id, now_ms, grace_window_ms)
    }

    fn mark_stale_session_turn_failed(
        &self,
        owner_workflow_id: &str,
        now_ms: u64,
    ) -> Result<bool, FenceError> {
        if !self.ledger_path.exists() {
            return Ok(false);
        }
        let ledger = RunsLedger::open(&self.ledger_path).map_err(|e| {
            FenceError::TemporalUnavailable(format!(
                "failed to open {} for stale session turn cleanup: {e}",
                self.ledger_path.display()
            ))
        })?;
        let fence = LedgerSessionTurnFence::new(Arc::new(Mutex::new(ledger)));
        fence.mark_stale_session_turn_failed(owner_workflow_id, now_ms)
    }
}

/// Live `ReconcileOrphanResources` executor wrapping [`OrphanReaper`].
pub struct LiveOrphanReconcileExecutor {
    fence: Arc<dyn WorkflowStatusFence>,
    backend: Arc<dyn OrphanResourceBackend>,
    session_turn_fence: Option<Arc<dyn SessionTurnLeaseFence>>,
    onboarding_fence: Option<Arc<dyn OnboardingLeaseFence>>,
}

impl LiveOrphanReconcileExecutor {
    pub fn new(
        fence: Arc<dyn WorkflowStatusFence>,
        backend: Arc<dyn OrphanResourceBackend>,
    ) -> Self {
        Self {
            fence,
            backend,
            session_turn_fence: None,
            onboarding_fence: None,
        }
    }

    pub fn with_session_turn_fence(
        mut self,
        session_turn_fence: Arc<dyn SessionTurnLeaseFence>,
    ) -> Self {
        self.session_turn_fence = Some(session_turn_fence);
        self
    }

    pub fn with_onboarding_fence(
        mut self,
        onboarding_fence: Arc<dyn OnboardingLeaseFence>,
    ) -> Self {
        self.onboarding_fence = Some(onboarding_fence);
        self
    }

    pub fn with_runs_ledger(self, ledger: Arc<Mutex<RunsLedger>>) -> Self {
        self.with_session_turn_fence(Arc::new(LedgerSessionTurnFence::new(ledger)))
    }

    pub fn for_host(
        client: Client,
        namespace: impl Into<String>,
        state_dir: &Path,
        cache_dir: PathBuf,
    ) -> Self {
        let fence = Arc::new(TemporalWorkflowFence::new(client.clone(), namespace));
        let backend = Arc::new(HostOrphanResourceBackend::new(
            tsf_adapters::host_checks::resolve_docker_bin(),
            state_dir,
            cache_dir,
            client,
        ));
        // Always wire ledger-backed session-turn fencing in production so active local/bootstrap
        // `interactive_turns` leases are never reaped when Temporal reports NotFound.
        let session_turn_fence: Arc<dyn SessionTurnLeaseFence> =
            if state_dir.join("runs-ledger.db").exists() {
                match RunsLedger::open(state_dir.join("runs-ledger.db")) {
                    Ok(ledger) => Arc::new(LedgerSessionTurnFence::new(Arc::new(Mutex::new(ledger)))),
                    Err(_) => Arc::new(StateDirLedgerSessionTurnFence::new(state_dir)),
                }
            } else {
                Arc::new(StateDirLedgerSessionTurnFence::new(state_dir))
            };
        let onboarding_fence: Arc<dyn OnboardingLeaseFence> =
            Arc::new(StateDirOnboardingFence::new(state_dir));
        Self {
            fence,
            backend,
            session_turn_fence: Some(session_turn_fence),
            onboarding_fence: Some(onboarding_fence),
        }
    }

    /// Construct the configured [`OrphanReaper`] wired with optional grace window,
    /// [`SessionTurnLeaseFence`], and [`OnboardingLeaseFence`].
    pub fn build_orphan_reaper(&self, grace_window_ms: Option<u64>) -> OrphanReaper {
        let mut reaper = OrphanReaper::new(self.fence.clone(), self.backend.clone());
        if let Some(grace) = grace_window_ms {
            reaper = reaper.with_grace_window_ms(grace);
        }
        if let Some(turn_fence) = &self.session_turn_fence {
            reaper = reaper.with_session_turn_fence(turn_fence.clone());
        }
        if let Some(onboarding_fence) = &self.onboarding_fence {
            reaper = reaper.with_onboarding_fence(onboarding_fence.clone());
        }
        reaper
    }

    pub async fn run_sweep_now(
        &self,
        grace_window_ms: Option<u64>,
    ) -> Result<OrphanReconcileReport, String> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let reaper = self.build_orphan_reaper(grace_window_ms);
        reaper.reconcile_at(now_ms).await.map_err(|e| e.to_string())
    }
}

impl OrphanReconcileExecutor for LiveOrphanReconcileExecutor {
    fn reconcile<'a>(
        &'a self,
        input: ReconcileOrphanResourcesInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReconcileOrphanResourcesOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let grace_ms = input
                .grace_window_secs
                .map(|s| s.saturating_mul(1000))
                .or(Some(ORPHAN_GRACE_WINDOW_MS));
            let report = self.run_sweep_now(grace_ms).await.map_err(|msg| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "ReconcileOrphanResources aborted (fail-closed): {msg}"
                ))))
            })?;
            Ok(ReconcileOrphanResourcesOutput {
                reaped_containers: report.reaped_containers.len() as u64,
                reaped_tart_vms: report.reaped_tart_vms.len() as u64,
                deleted_staging_refs: report.deleted_staging_refs.len() as u64,
                reaped_active_dirs: report.reaped_active_dirs,
                killed_process_groups: report.killed_process_groups.len() as u64,
                released_leases: report.released_leases.len() as u64,
                reaped_inception_reservations: report.reaped_inception_reservations.len() as u64,
                skipped_grace_window: report.skipped_grace_window,
                skipped_running: report.skipped_running,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
    use tsf_adapters::reaper::RUN_KIND_SESSION_TURN;
    use tsf_policy::console_contracts::{CallerAuthority, SessionExecutionMode, SessionProfile};

    struct AlwaysNotFoundFence;
    impl WorkflowStatusFence for AlwaysNotFoundFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>> {
            Box::pin(async { Ok(RunWorkflowFenceStatus::NotFound) })
        }
    }

    struct SingleLeaseBackend {
        lease: CoordinatorLeaseEntry,
    }
    impl OrphanResourceBackend for SingleLeaseBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("BOOT-TEST".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _: &'a StagingRefEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _: &'a Path,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
            let lease = self.lease.clone();
            Box::pin(async move { Ok(vec![lease]) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _: RunId,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn live_orphan_reconcile_executor_wires_ledger_session_turn_fence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(dir.path().join("runs-ledger.db")).expect("open ledger"),
        ));
        let (sid, tid) = {
            let guard = ledger.lock().unwrap();
            let (ses, att) = guard
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::HostOnboarding,
                    project_id: None,
                    repo: None,
                    workitem_id: None,
                    pinned_sha: None,
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::BootstrapContainer,
                    title: "Host bootstrap".into(),
                    created_by_device: "dev_local".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("reaper-wire-ses".into()),
                    now_ms: 1_765_300_000_000,
                })
                .unwrap();
            let turn = guard
                .submit_interactive_turn(&SubmitTurnParams {
                    session_id: ses.session_id.clone(),
                    caller_device_id: "dev_local".into(),
                    idempotency_key: "reaper-wire-trn".into(),
                    prompt: "Bootstrap".into(),
                    harness: "codex".into(),
                    model: None,
                    writer_revision: att.writer_revision,
                    now_ms: 1_765_300_001_000,
                })
                .unwrap();
            (ses.session_id, turn.turn_id)
        };

        let now_ms = 1_765_300_500_000_u64;
        let past_grace = now_ms - ORPHAN_GRACE_WINDOW_MS - 30_000;
        let run_id = RunId::from_parts(past_grace, 88);
        let owner_wf = format!("session-turn/{sid}/{tid}");
        let _ = RUN_KIND_SESSION_TURN;

        let exec = LiveOrphanReconcileExecutor::new(
            Arc::new(AlwaysNotFoundFence),
            Arc::new(SingleLeaseBackend {
                lease: CoordinatorLeaseEntry::new(run_id, Some(owner_wf)),
            }),
        )
        .with_session_turn_fence(Arc::new(StateDirLedgerSessionTurnFence::new(dir.path())));

        let reaper = exec.build_orphan_reaper(Some(ORPHAN_GRACE_WINDOW_MS));
        let report = reaper.reconcile_at(now_ms).await.expect("reconcile_at");
        assert_eq!(report.skipped_running, 1);
        assert!(report.released_leases.is_empty());
    }
}
