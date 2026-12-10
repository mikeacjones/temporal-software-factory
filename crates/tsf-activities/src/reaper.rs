//! Live Temporal-fenced `ReconcileOrphanResources` activity executor (`DescribeWorkflowExecution`,
//! fail-closed on gRPC errors, `2m` grace window, ADR-0008).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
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
use tsf_adapters::reaper::{
    ActiveRunDirEntry, FenceError, InceptionReservationEntry, ManagedContainer,
    ORPHAN_GRACE_WINDOW_MS, OrphanReaper, OrphanReconcileReport, OrphanResourceBackend,
    RunWorkflowFenceStatus, StagingRefEntry, WorkflowStatusFence, current_boot_session_uuid,
    delete_bare_mirror_staging_ref, list_active_run_directories, list_bare_mirror_staging_refs,
    list_host_managed_docker_containers, list_host_tart_vms, process_start_time_secs,
    remove_host_docker_container, remove_host_tart_vm, send_sigkill_process_group,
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
        Box::pin(async move {
            match list_host_managed_docker_containers(&self.docker_bin).await {
                Ok(list) => Ok(list),
                Err(err) => {
                    tracing::warn!(error = %err, "docker ps unavailable during orphan scan");
                    Ok(Vec::new())
                }
            }
        })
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
    ) -> Pin<Box<dyn Future<Output = Result<Vec<RunId>, String>> + Send + 'a>> {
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
                Ok(status) => Ok(status.active_leases.keys().copied().collect()),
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
}

/// Live `ReconcileOrphanResources` executor wrapping [`OrphanReaper`].
pub struct LiveOrphanReconcileExecutor {
    fence: Arc<dyn WorkflowStatusFence>,
    backend: Arc<dyn OrphanResourceBackend>,
}

impl LiveOrphanReconcileExecutor {
    pub fn new(
        fence: Arc<dyn WorkflowStatusFence>,
        backend: Arc<dyn OrphanResourceBackend>,
    ) -> Self {
        Self { fence, backend }
    }

    pub fn for_host(
        client: Client,
        namespace: impl Into<String>,
        state_dir: &Path,
        cache_dir: PathBuf,
    ) -> Self {
        let fence = Arc::new(TemporalWorkflowFence::new(client.clone(), namespace));
        let backend = Arc::new(HostOrphanResourceBackend::new(
            PathBuf::from("docker"),
            state_dir,
            cache_dir,
            client,
        ));
        Self { fence, backend }
    }

    pub async fn run_sweep_now(
        &self,
        grace_window_ms: Option<u64>,
    ) -> Result<OrphanReconcileReport, String> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut reaper = OrphanReaper::new(self.fence.clone(), self.backend.clone());
        if let Some(grace) = grace_window_ms {
            reaper = reaper.with_grace_window_ms(grace);
        }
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
