#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::id::RunId;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteCheckRunInput, ExecuteCheckRunOutput, LookupBaseCheckCacheInput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, PublishRunEffectsInput,
    PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    ReconcileOrphanResourcesInput, ReconcileOrphanResourcesOutput, ReplayMissedWebhooksInput,
    ReplayMissedWebhooksOutput, RunHotBackupsInput, RunHotBackupsOutput,
};
use tsf_workflows::coordinator::{ActiveLease, CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_issue_workflow_id,
    workitem_pr_workflow_id,
};
use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

#[derive(Default)]
struct StubActivities;

#[activities]
impl StubActivities {
    #[activity(definition = tsf_workflows::activities::RunStep)]
    async fn run_step(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: String,
    ) -> Result<String, ActivityError> {
        Ok(format!("step-ok:{input}"))
    }

    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg".into(),
            flaky_reruns_allowed: 1,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "ok".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 10,
            step_results: Vec::new(),
            archive_path: None,
            started_at_ms: 0,
            finished_at_ms: 10,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement: None,
            executed_tests: None,
            perf_guard_results: Vec::new(),
            perf_evidence: None,
            verified_companions: Vec::new(),
            check_group_name: None,
            failure_artifact_paths: Vec::new(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    async fn reap_and_classify_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: tsf_policy::triage::RunnerFailureKind::RunnerReaped,
            container_removed: true,
            detail: input.error_detail,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishRunEffects)]
    async fn publish_run_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishRunEffectsInput,
    ) -> Result<PublishRunEffectsOutput, ActivityError> {
        Ok(PublishRunEffectsOutput {
            run_id: input.run_id,
            published: true,
            summary: input.runner_outcome,
        })
    }

    #[activity(definition = tsf_workflows::activities::LookupBaseCheckCache)]
    async fn lookup_base_check_cache(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: LookupBaseCheckCacheInput,
    ) -> Result<Option<tsf_policy::triage::BaseCheckResult>, ActivityError> {
        Ok(None)
    }

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(1),
            ledger_recorded: true,
            base_cache_written: input.is_base_check,
            pinned_comment_id: Some(1),
        })
    }

    #[activity(definition = tsf_workflows::activities::PersistBrakeOutcome)]
    async fn persist_brake_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PersistBrakeOutcomeInput,
    ) -> Result<tsf_workflows::activities::PersistBrakeOutcomeOutput, ActivityError> {
        Ok(tsf_workflows::activities::PersistBrakeOutcomeOutput {
            run_id: input.effects.run_id,
            external_id: tsf_policy::trigger::deterministic_brake_external_id(
                &input.effects.project_id,
                &input.effects.workitem_id,
                &input.effects.run_id.to_string(),
            ),
            policy: tsf_policy::trigger::BrakePublicationPolicy::PullRequest,
            ledger_recorded: true,
            base_cache_written: input.effects.is_base_check,
            already_published: false,
            receipt: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishBrake)]
    async fn publish_brake(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PublishBrakeInput,
    ) -> Result<tsf_workflows::activities::PublishBrakeOutput, ActivityError> {
        Ok(tsf_workflows::activities::PublishBrakeOutput {
            run_id: input.run_id,
            external_id: input.external_id,
            status: tsf_policy::trigger::BrakePublicationStatus::Published,
            receipt: None,
            check_run_id: Some(1),
            pinned_comment_id: Some(1),
        })
    }

    #[activity(definition = tsf_workflows::activities::RecordBrakePublicationExhausted)]
    async fn record_brake_publication_exhausted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::RecordBrakePublicationExhaustedInput,
    ) -> Result<tsf_workflows::activities::RecordBrakePublicationExhaustedOutput, ActivityError> {
        Ok(tsf_workflows::activities::RecordBrakePublicationExhaustedOutput {
            run_id: input.run_id,
            external_id: input.external_id,
            status: tsf_policy::trigger::BrakePublicationStatus::Exhausted,
            inbox_event_recorded: true,
        })
    }

    #[activity(definition = tsf_workflows::activities::ReconcileOrphanResources)]
    async fn reconcile_orphan_resources(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReconcileOrphanResourcesInput,
    ) -> Result<ReconcileOrphanResourcesOutput, ActivityError> {
        Ok(ReconcileOrphanResourcesOutput::default())
    }

    #[activity(definition = tsf_workflows::activities::RunHotBackups)]
    async fn run_hot_backups(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RunHotBackupsInput,
    ) -> Result<RunHotBackupsOutput, ActivityError> {
        Ok(RunHotBackupsOutput {
            date_ymd: input.date_ymd.unwrap_or_else(|| "2026-12-09".into()),
            snapshot_dir: format!("{}/backups/2026-12-09", input.state_dir),
            temporal_db_backed_up: true,
            runs_ledger_db_backed_up: true,
            copied_configs: vec!["host.toml".into(), "projects.toml".into()],
            pruned_dirs: Vec::new(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ReplayMissedWebhooks)]
    async fn replay_missed_webhooks(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReplayMissedWebhooksInput,
    ) -> Result<ReplayMissedWebhooksOutput, ActivityError> {
        Ok(ReplayMissedWebhooksOutput {
            scanned: 0,
            replayed: 0,
            deduplicated: 0,
        })
    }

    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ResolveExecutionPlanInput,
    ) -> Result<tsf_workflows::activities::ResolveExecutionPlanOutput, ActivityError> {
        Ok(tsf_workflows::activities::ResolveExecutionPlanOutput::fallback_for_pool(
            input.fallback_pool,
            input.requested_timeout_minutes,
        ))
    }
}

#[test]
fn canonical_workitem_workflow_ids_match_spec() {
    assert_eq!(
        workitem_issue_workflow_id("mikeacjones", "temporal-sdk-zig", 42),
        "workitem/mikeacjones/temporal-sdk-zig/issue/42"
    );
    assert_eq!(
        workitem_pr_workflow_id("mikeacjones", "temporal-sdk-zig", 7),
        "workitem/mikeacjones/temporal-sdk-zig/pr/7"
    );
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coordinator_drain_ttl_scheduled_ulid_trigger_and_workitem_signal_with_start() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).expect("create SDK runtime");

    let worker_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(StubActivities)
        .build();

    let mut worker = Worker::new(&runtime, client.clone(), worker_opts).expect("create worker");
    let shutdown_worker = worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_task = tokio::task::spawn_local(async move {
                worker.run().await.expect("worker run cleanly");
            });

            // 1. CapacityCoordinatorWorkflow: SetDraining(true) with 1s TTL auto-clears, plus lease acquire/release
            let fast_timing = WorkflowTimingConfig {
                drain_lease_ttl_secs: 1,
                ..WorkflowTimingConfig::fast_test()
            };
            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: fast_timing,
                        ..CoordinatorInput::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let test_run_id = RunId::from_parts(1_765_280_000_000, 1);
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::acquire_lease,
                    ActiveLease {
                        run_id: test_run_id,
                        pool: "linux-standard".into(),
                        workitem_id: Some("workitem/mikeacjones/demo/issue/1".into()),
                        project_id: "demo".into(),
                        ram_gib: 8,
                        cli_slot: None,
                        priority: tsf_policy::capacity::LeasePriority::P3,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        owner_workflow_id: None,
                        capacity_group: None,
                        memory_mib: None,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::set_draining,
                    true,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let status = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(status.draining);
            assert_eq!(status.active_leases.len(), 1);
            assert_eq!(status.total_acquired, 1);

            // Wait for 1s drain TTL to auto-clear draining mode
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let status_after_ttl = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(
                !status_after_ttl.draining,
                "drain flag must auto-clear after TTL"
            );

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    test_run_id,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let status_after_release = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(status_after_release.active_leases.len(), 0);
            assert_eq!(status_after_release.total_released, 1);

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            coord_handle.get_result(Default::default()).await.unwrap();

            // 2. ScheduledTriggerWorkflow allocates a true ULID child `run/<ulid>` workflow
            let sched_handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "hot-backups".into(),
                        project_id: "_factory".into(),
                        task_kind: ScheduledTaskKind::HotBackups(RunHotBackupsInput {
                            state_dir: "/tmp/tsf-test".into(),
                            date_ymd: Some("2026-12-09".into()),
                            daily_retention: None,
                            weekly_retention: None,
                        }),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/_factory/hot-backups-2026-12-09T03:00:00Z",
                    )
                    .build(),
                )
                .await
                .expect("start ScheduledTriggerWorkflow");

            let sched_out = sched_handle.get_result(Default::default()).await.unwrap();
            assert!(sched_out.succeeded);
            assert!(sched_out.child_workflow_id.starts_with("run/"));
            assert_eq!(
                sched_out.run_id.to_string().len(),
                26,
                "must allocate a 26-char ULID"
            );
            assert_eq!(sched_out.child_workflow_id, sched_out.run_id.workflow_id());

            // 3. WorkItemWorkflow supports signal_with_start on canonical issue workflow ID
            let wi_id = workitem_issue_workflow_id("mikeacjones", "demo", 99);
            let wi_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: None,
                        enable_check_execution: false,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                        default_pool: tsf_policy::config::RunnerPool::LinuxStandard,
                        max_project_workitems: 2,
                        operator_login: "mikeacjones".into(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        continue_as_new_event_threshold: None,
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "deliv-1".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(99),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id).build(),
                )
                .await
                .expect("signal_with_start WorkItemWorkflow");

            let snap = wi_handle
                .query(
                    WorkItemWorkflow::snapshot,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(snap.received_signals, 1);
            assert_eq!(snap.last_delivery_id.as_deref(), Some("deliv-1"));
            assert!(!snap.closed);

            wi_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let final_snap = wi_handle.get_result(Default::default()).await.unwrap();
            assert!(final_snap.closed);

            shutdown_worker();
            worker_task.await.unwrap();
        })
        .await;

    env.shutdown().await.expect("shutdown local Temporal");
}
