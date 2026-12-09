use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowStartOptions};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use tokio::sync::{Notify, oneshot};
use tsf_activities::{
    MaintenanceActivitiesImpl, OpsAlertSink, OrchestratorActivitiesImpl, RunnerActivitiesImpl,
    RunnerStepExecutor,
};
use tsf_adapters::github::OpsFaultReport;
use tsf_adapters::harness::contracts::VERIFIED_CLI_VERSIONS_FILENAME;
use tsf_bin::worker::{
    WorkerSupervisorConfig, register_tsf_search_attributes, run_worker_supervisor,
    verify_cli_contracts_if_drifted,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_workflows::activities::PublishRunEffectsInput;
use tsf_workflows::coordinator::CapacityCoordinatorWorkflow;
use tsf_workflows::run::{RunTaskKind, RunWorkflow, RunWorkflowInput};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, HOT_BACKUPS_SCHEDULE_ID, ORCHESTRATOR_TASK_QUEUE,
    RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

#[derive(Default)]
struct RecordingOpsSink {
    reports: Mutex<Vec<OpsFaultReport>>,
}

impl OpsAlertSink for RecordingOpsSink {
    fn report_ops_fault<'a>(
        &'a self,
        report: OpsFaultReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.reports.lock().unwrap().push(report);
            Ok(())
        })
    }
}

struct GatedRunnerExecutor {
    started: Arc<Notify>,
    release: Arc<Notify>,
    observed_cancelled_before_release: Arc<AtomicBool>,
}

impl RunnerStepExecutor for GatedRunnerExecutor {
    fn execute<'a>(
        &'a self,
        ctx: ActivityContext,
        input: String,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<String, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            if ctx.is_cancelled() {
                self.observed_cancelled_before_release
                    .store(true, Ordering::SeqCst);
            }
            let _ = ctx.record_heartbeat("still-running").await;
            Ok(format!("completed-cleanly:{input}"))
        })
    }
}

struct BlockingUntilCancelExecutor {
    started: Arc<Notify>,
    saw_deadline_expired: Arc<AtomicBool>,
}

impl RunnerStepExecutor for BlockingUntilCancelExecutor {
    fn execute<'a>(
        &'a self,
        ctx: ActivityContext,
        _input: String,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<String, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            self.started.notify_one();
            ctx.cancelled().await;
            // Allow supervisor's deadline handler a brief scheduling turn if racing with SDK shutdown
            for _ in 0..20 {
                if drain_deadline_expired.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let expired = drain_deadline_expired.load(Ordering::SeqCst);
            self.saw_deadline_expired.store(expired, Ordering::SeqCst);
            if expired {
                Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(
                        "DrainStalled: RunnerFault:RunnerReaped after Stage-A drain deadline",
                    )
                    .type_name(FaultCode::RunnerReaped.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                )))
            } else {
                Err(ActivityError::Cancelled { details: None })
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stage_a_drain_preserves_inflight_activity_completes_publish_and_releases_lease() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal");

    let client = env.client().clone();
    let dir = TempDir::new().unwrap();

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let observed_cancelled = Arc::new(AtomicBool::new(false));
    let published_runs: Arc<Mutex<Vec<PublishRunEffectsInput>>> =
        Arc::new(Mutex::new(Vec::new()));
    let published_runs_obs = published_runs.clone();

    let drain_flag = Arc::new(AtomicBool::new(false));
    let runner_impl = RunnerActivitiesImpl::with_drain_flag(drain_flag.clone()).with_executor(
        Arc::new(GatedRunnerExecutor {
            started: started.clone(),
            release: release.clone(),
            observed_cancelled_before_release: observed_cancelled.clone(),
        }),
    );
    let orch_impl = OrchestratorActivitiesImpl::with_observer(Arc::new(move |input| {
        published_runs_obs.lock().unwrap().push(input.clone());
    }));

    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let cfg = WorkerSupervisorConfig {
        build_id: "0.1.0+testbuild001".into(),
        namespace: "factory".into(),
        state_dir: dir.path().to_path_buf(),
        verify_cli_contracts_on_startup: true,
        contracts_dir: None,
        runner_graceful_shutdown_period: Duration::from_secs(30),
        orchestrator_graceful_shutdown_period: Duration::from_secs(15),
        reap_grace_period: Duration::from_secs(5),
        coordinator_timing: WorkflowTimingConfig::fast_test(),
        enable_runner_macos: true,
        reconcile_hot_backups_schedule: true,
        reconcile_webhook_replay_schedule: true,
        drain_deadline_expired: drain_flag,
        ops_sink: None,
    };

    let client_for_sup = client.clone();
    let driver = tokio::spawn(async move {
        // Wait for supervisor startup (SA registration, retention, self-promotion, coordinator, schedule)
        ready_rx
            .await
            .expect("supervisor must signal ready after self-promotion");

        // Search attribute registration must be idempotent on re-run
        register_tsf_search_attributes(&client, "factory")
            .await
            .expect("re-registering Tsf* search attributes must be idempotent");

        // Verify hot-backups schedule exists with catchup_window = 2h (7200s)
        let sched_desc = client
            .get_schedule_handle(HOT_BACKUPS_SCHEDULE_ID)
            .describe(Default::default())
            .await
            .expect("sched/_factory/hot-backups must exist");
        let catchup_secs = sched_desc
            .raw()
            .schedule
            .as_ref()
            .and_then(|s| s.policies.as_ref())
            .and_then(|p| p.catchup_window.as_ref())
            .map(|d| d.seconds);
        assert_eq!(
            catchup_secs,
            Some(7200),
            "hot-backups schedule catchup_window must be 2h (7200s)"
        );

        // Start a RunWorkflow targeting runner-linux and holding a coordinator lease
        let drain_run_id = RunId::from_parts(1_765_280_000_000, 1);
        let run_handle = client
            .start_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id: drain_run_id,
                    workitem_id: Some("workitem/mikeacjones/demo/issue/1".into()),
                    project_id: "demo".into(),
                    task_kind: RunTaskKind::RunnerStep {
                        task_queue: RUNNER_LINUX_TASK_QUEUE.into(),
                        payload: "long-agent-run".into(),
                    },
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, drain_run_id.workflow_id())
                    .build(),
            )
            .await
            .expect("start RunWorkflow");

        // Wait until the activity is actively running on runner-linux
        tokio::time::timeout(Duration::from_secs(10), started.notified())
            .await
            .expect("runner activity should start");

        let coord_handle =
            client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
        let pre_drain = coord_handle
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .unwrap();
        assert!(!pre_drain.draining);
        assert_eq!(pre_drain.active_leases.len(), 1);

        // Trigger Stage-A phased drain (SIGTERM equivalent)
        shutdown_tx.send(()).unwrap();

        // Give Stage-A drain a moment to signal coordinator and initiate runner shutdown
        tokio::time::sleep(Duration::from_millis(350)).await;

        let during_drain = coord_handle
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            during_drain.draining,
            "Stage-A drain must signal SetDraining(true) on coordinator/mac-studio"
        );

        // Now let the in-flight activity finish undisturbed!
        release.notify_one();

        let run_out = tokio::time::timeout(
            Duration::from_secs(15),
            run_handle.get_result(Default::default()),
        )
        .await
        .expect("RunWorkflow must finish before timeout")
        .expect("RunWorkflow must succeed");

        assert!(run_out.succeeded);
        assert!(run_out.effects_published);
        assert!(run_out.lease_released);
        assert!(!run_out.reaped_on_drain);
        assert!(
            !observed_cancelled.load(Ordering::SeqCst),
            "in-flight activity MUST NOT see ctx.is_cancelled() == true at t=0 of Stage-A drain"
        );

        let published = published_runs.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].run_id, drain_run_id);
        assert!(published[0].succeeded);
    });

    let sup_report = tokio::time::timeout(
        Duration::from_secs(20),
        run_worker_supervisor(
            client_for_sup,
            cfg,
            orch_impl,
            MaintenanceActivitiesImpl::default(),
            runner_impl,
            Some(ready_tx),
            shutdown_rx,
        ),
    )
    .await
    .expect("supervisor must finish Stage B cleanly")
    .expect("supervisor result ok");

    driver.await.expect("driver assertions passed");
    assert!(!sup_report.drain_stalled);
    assert_eq!(sup_report.promoted_build_id, "0.1.0+testbuild001");

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stage_a_drain_deadline_expiry_disambiguates_drain_stalled_and_runner_reaped() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal");

    let client = env.client().clone();
    let dir = TempDir::new().unwrap();

    let started = Arc::new(Notify::new());
    let saw_deadline_expired = Arc::new(AtomicBool::new(false));
    let ops_sink = Arc::new(RecordingOpsSink::default());
    let drain_flag = Arc::new(AtomicBool::new(false));

    let runner_impl = RunnerActivitiesImpl::with_drain_flag(drain_flag.clone()).with_executor(
        Arc::new(BlockingUntilCancelExecutor {
            started: started.clone(),
            saw_deadline_expired: saw_deadline_expired.clone(),
        }),
    );

    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let cfg = WorkerSupervisorConfig {
        build_id: "0.1.0+testbuild002".into(),
        namespace: "factory".into(),
        state_dir: dir.path().to_path_buf(),
        verify_cli_contracts_on_startup: true,
        contracts_dir: None,
        // Tight Stage-A deadline (600ms) to exercise deadline-expiry disambiguation quickly
        runner_graceful_shutdown_period: Duration::from_millis(600),
        orchestrator_graceful_shutdown_period: Duration::from_secs(10),
        reap_grace_period: Duration::from_secs(5),
        coordinator_timing: WorkflowTimingConfig::fast_test(),
        enable_runner_macos: false,
        reconcile_hot_backups_schedule: false,
        reconcile_webhook_replay_schedule: false,
        drain_deadline_expired: drain_flag.clone(),
        ops_sink: Some(ops_sink.clone()),
    };

    let client_for_sup = client.clone();
    let driver = tokio::spawn(async move {
        ready_rx.await.expect("supervisor ready");

        let stalled_run_id = RunId::from_parts(1_765_280_000_000, 2);
        let run_handle = client
            .start_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id: stalled_run_id,
                    workitem_id: Some("workitem/mikeacjones/demo/issue/2".into()),
                    project_id: "demo".into(),
                    task_kind: RunTaskKind::RunnerStep {
                        task_queue: RUNNER_LINUX_TASK_QUEUE.into(),
                        payload: "stuck-agent-run".into(),
                    },
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, stalled_run_id.workflow_id())
                    .build(),
            )
            .await
            .expect("start RunWorkflow");

        tokio::time::timeout(Duration::from_secs(10), started.notified())
            .await
            .expect("activity should start");

        // Trigger Stage-A drain; activity never voluntarily finishes so 600ms deadline expires
        shutdown_tx.send(()).unwrap();

        let run_out = tokio::time::timeout(
            Duration::from_secs(15),
            run_handle.get_result(Default::default()),
        )
        .await
        .expect("RunWorkflow must finish after reap")
        .expect("RunWorkflow completes with classified failure");

        assert!(!run_out.succeeded);
        assert!(
            run_out.reaped_on_drain,
            "RunWorkflow must disambiguate expired Stage-A shutdown as reaped_on_drain"
        );
        assert!(run_out.effects_published);
        assert!(run_out.lease_released);
        assert!(
            saw_deadline_expired.load(Ordering::SeqCst),
            "activity must observe drain_deadline_expired == true"
        );
    });

    let sup_report = tokio::time::timeout(
        Duration::from_secs(20),
        run_worker_supervisor(
            client_for_sup,
            cfg,
            OrchestratorActivitiesImpl::default(),
            MaintenanceActivitiesImpl::default(),
            runner_impl,
            Some(ready_tx),
            shutdown_rx,
        ),
    )
    .await
    .expect("supervisor exits after Stage B")
    .expect("supervisor ok");

    driver.await.expect("driver assertions passed");
    assert!(sup_report.drain_stalled);

    {
        let ops_reports = ops_sink.reports.lock().unwrap();
        assert!(
            ops_reports
                .iter()
                .any(|r| r.fault_code == FaultCode::DrainStalled),
            "DrainStalled ops alert must be filed when Stage-A deadline expires"
        );
    }

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn worker_startup_contract_verification_runs_with_builtin_fixtures_from_tmp_cwd() {
    let dir = TempDir::new().unwrap();
    let original_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir("/tmp").expect("chdir /tmp");

    let first_run = verify_cli_contracts_if_drifted(dir.path(), None, None).await;
    let second_run = verify_cli_contracts_if_drifted(dir.path(), None, None).await;

    std::env::set_current_dir(original_cwd).expect("restore cwd");

    assert!(
        first_run.expect("first startup verification must pass using built-in embedded fixtures"),
        "expected cli_contracts_reverified=true on unverified state_dir with contracts_dir=None"
    );
    assert!(
        dir.path().join(VERIFIED_CLI_VERSIONS_FILENAME).exists(),
        "verified-cli-versions.json must be persisted after built-in contract verification"
    );
    assert!(
        !second_run.expect("second startup check must succeed"),
        "subsequent startup with matching CLI versions should report UpToDate (false)"
    );
}
