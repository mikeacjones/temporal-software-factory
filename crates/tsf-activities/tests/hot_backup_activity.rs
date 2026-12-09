use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::{
    MaintenanceActivitiesImpl, OpsAlertSink, OrchestratorActivitiesImpl, RunnerActivitiesImpl,
};
use tsf_adapters::github::OpsFaultReport;
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::fault::FaultCode;
use tsf_workflows::activities::RunHotBackupsInput;
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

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

#[test]
fn all_activity_impls_bind_cleanly_to_workflow_contracts() {
    let _runner = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();
    let _orch = WorkerOptions::new("orchestrator")
        .register_activities(OrchestratorActivitiesImpl::default())
        .register_activities(MaintenanceActivitiesImpl::default())
        .build();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_hot_backups_succeeds_and_surfaces_backup_failed_ops_alert_on_error() {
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

    let sink = Arc::new(RecordingOpsSink::default());
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let worker_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(OrchestratorActivitiesImpl::default())
        .register_activities(MaintenanceActivitiesImpl::with_ops_sink(sink.clone()))
        .build();

    let mut worker = Worker::new(&runtime, client.clone(), worker_opts).unwrap();
    let shutdown = worker.shutdown_handle();

    let dir = TempDir::new().unwrap();
    let good_state = dir.path().join("good-state");
    std::fs::create_dir_all(&good_state).unwrap();
    {
        let conn = Connection::open(good_state.join("temporal.db")).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t(x INT); INSERT INTO t VALUES (1);")
            .unwrap();
        let _ = RunsLedger::open(good_state.join("runs-ledger.db")).unwrap();
        std::fs::write(good_state.join("host.toml"), "version = 1\n").unwrap();
        std::fs::write(good_state.join("projects.toml"), "version = 1\nprojects = []\n").unwrap();
    }
    let broken_state = dir.path().join("broken-state");
    std::fs::create_dir_all(&broken_state).unwrap();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let task = tokio::task::spawn_local(async move {
                worker.run().await.expect("worker exit cleanly");
            });

            // 1. Healthy scheduled backup creates dated VACUUM INTO snapshots
            let ok_handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "hot-backups".into(),
                        project_id: "_factory".into(),
                        task_kind: ScheduledTaskKind::HotBackups(RunHotBackupsInput {
                            state_dir: good_state.display().to_string(),
                            date_ymd: Some("2026-12-09".into()),
                            daily_retention: Some(14),
                            weekly_retention: Some(4),
                        }),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/_factory/hot-backups-ok",
                    )
                    .build(),
                )
                .await
                .unwrap();

            let out = ok_handle.get_result(Default::default()).await.unwrap();
            assert!(out.succeeded);
            assert!(good_state.join("backups/2026-12-09/temporal.db").exists());
            assert!(good_state.join("backups/2026-12-09/runs-ledger.db").exists());
            assert!(good_state.join("backups/2026-12-09/host.toml").exists());
            assert!(sink.reports.lock().unwrap().is_empty());

            // 2. Missing DB fails activity and files FaultCode::BackupFailed alert
            let fail_handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "hot-backups".into(),
                        project_id: "_factory".into(),
                        task_kind: ScheduledTaskKind::HotBackups(RunHotBackupsInput {
                            state_dir: broken_state.display().to_string(),
                            date_ymd: Some("2026-12-09".into()),
                            daily_retention: Some(14),
                            weekly_retention: Some(4),
                        }),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/_factory/hot-backups-fail",
                    )
                    .build(),
                )
                .await
                .unwrap();

            let err = fail_handle.get_result(Default::default()).await;
            assert!(err.is_err(), "missing DB backup workflow must fail");

            {
                let reports = sink.reports.lock().unwrap();
                assert_eq!(reports.len(), 1);
                assert_eq!(reports[0].fault_code, FaultCode::BackupFailed);
                assert!(reports[0].detail.contains("temporal.db"));
            }

            shutdown();
            task.await.unwrap();
        })
        .await;

    env.shutdown().await.unwrap();
}
