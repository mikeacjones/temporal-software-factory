#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_policy::capacity::{CapacityBudget, CliSlotKind, LeasePriority};
use tsf_policy::config::RunnerPool;
use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile, SessionTurnState};
use tsf_policy::id::RunId;
use tsf_workflows::activities::{
    ExecuteInteractiveTurnInput, ExecuteInteractiveTurnOutput, MarkSessionTurnInterruptedInput,
    MarkSessionTurnInterruptedOutput,
};
use tsf_workflows::coordinator::{
    ActiveLease, CapacityCoordinatorWorkflow, CoordinatorInput, CoordinatorStatus,
};
use tsf_workflows::session_turn::{
    InteractiveTurnStatus, InteractiveTurnWorkflow, InteractiveTurnWorkflowInput,
    session_turn_workflow_id,
};
use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

#[derive(Clone, Debug)]
enum TurnBehavior {
    GateThenComplete,
    AlwaysFailRetryable,
    WaitForHeartbeatCancellation,
}

#[derive(Default)]
struct InteractiveTurnTestState {
    execute_calls: Vec<ExecuteInteractiveTurnInput>,
    interrupted_marks: Vec<MarkSessionTurnInterruptedInput>,
    observed_cancellation: bool,
    started_notify: Arc<Notify>,
    release_notify: Arc<Notify>,
}

struct InteractiveTurnTestActivities {
    state: Arc<Mutex<InteractiveTurnTestState>>,
    behavior: Arc<Mutex<TurnBehavior>>,
}

#[activities]
impl InteractiveTurnTestActivities {
    #[activity(definition = tsf_workflows::activities::ExecuteInteractiveTurn)]
    async fn execute_interactive_turn(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteInteractiveTurnInput,
    ) -> Result<ExecuteInteractiveTurnOutput, ActivityError> {
        let (started_notify, release_notify) = {
            let mut st = self.state.lock().unwrap();
            st.execute_calls.push(input.clone());
            (
                Arc::clone(&st.started_notify),
                Arc::clone(&st.release_notify),
            )
        };
        let behavior = self.behavior.lock().unwrap().clone();
        started_notify.notify_waiters();

        match behavior {
            TurnBehavior::GateThenComplete => {
                release_notify.notified().await;
                Ok(ExecuteInteractiveTurnOutput {
                    session_id: input.session_id,
                    turn_id: input.turn_id,
                    run_id: input.run_id,
                    state: SessionTurnState::Completed,
                    cli_session_ref: Some("cli-ref-1".into()),
                    continuation_sha256: Some("sha-1".into()),
                    resumed_from_summary: false,
                    fallback_reason: None,
                    committed_events: 3,
                })
            }
            TurnBehavior::AlwaysFailRetryable => Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder("transient container failure")
                    .non_retryable(false)
                    .build(),
            ))),
            TurnBehavior::WaitForHeartbeatCancellation => {
                let mut tick = tokio::time::interval(Duration::from_millis(100));
                loop {
                    tokio::select! {
                        _ = ctx.cancelled() => {
                            self.state.lock().unwrap().observed_cancellation = true;
                            return Ok(ExecuteInteractiveTurnOutput {
                                session_id: input.session_id,
                                turn_id: input.turn_id,
                                run_id: input.run_id,
                                state: SessionTurnState::Interrupted,
                                cli_session_ref: None,
                                continuation_sha256: None,
                                resumed_from_summary: false,
                                fallback_reason: None,
                                committed_events: 1,
                            });
                        }
                        _ = tick.tick() => {
                            let _ = ctx.record_heartbeat("in_flight").await;
                        }
                    }
                }
            }
        }
    }

    #[activity(definition = tsf_workflows::activities::MarkSessionTurnInterrupted)]
    async fn mark_session_turn_interrupted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: MarkSessionTurnInterruptedInput,
    ) -> Result<MarkSessionTurnInterruptedOutput, ActivityError> {
        self.state.lock().unwrap().interrupted_marks.push(input);
        Ok(MarkSessionTurnInterruptedOutput { transitioned: true })
    }
}

async fn poll_coordinator_status<F>(
    client: &temporalio_client::Client,
    timeout: Duration,
    pred: F,
) -> CoordinatorStatus
where
    F: Fn(&CoordinatorStatus) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let handle =
            client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
        if let Ok(status) = handle
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            && pred(&status)
        {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for expected CapacityCoordinatorWorkflow status"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn poll_turn_status<F>(
    client: &temporalio_client::Client,
    workflow_id: &str,
    timeout: Duration,
    pred: F,
) -> InteractiveTurnStatus
where
    F: Fn(&InteractiveTurnStatus) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let handle = client.get_workflow_handle::<InteractiveTurnWorkflow>(workflow_id);
        if let Ok(status) = handle
            .query(
                InteractiveTurnWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            && pred(&status)
        {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for expected InteractiveTurnWorkflow status on {workflow_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_interactive_turn_env<F, Fut>(
    budget: CapacityBudget,
    initial_behavior: TurnBehavior,
    test_fn: F,
) where
    F: FnOnce(
        temporalio_client::Client,
        Arc<Mutex<InteractiveTurnTestState>>,
        Arc<Mutex<TurnBehavior>>,
    ) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("interactive-turn-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal dev server");

    let client = env.client().clone();
    let state = Arc::new(Mutex::new(InteractiveTurnTestState::default()));
    let behavior = Arc::new(Mutex::new(initial_behavior));

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).expect("runtime");

            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .max_heartbeat_throttle_interval(Duration::from_millis(100))
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<InteractiveTurnWorkflow>()
                .unwrap()
                .register_activities(InteractiveTurnTestActivities {
                    state: Arc::clone(&state),
                    behavior: Arc::clone(&behavior),
                })
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let orch_shutdown = orch_worker.shutdown_handle();
            let worker_task = tokio::task::spawn_local(async move {
                let _ = orch_worker.run().await;
            });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start CapacityCoordinatorWorkflow");

            test_fn(client.clone(), state, behavior).await;

            orch_shutdown();
            let _ = worker_task.await;
        })
        .await;

    env.shutdown().await.expect("shutdown dev server");
}

#[tokio::test]
async fn interactive_turn_acquires_p3_lease_enforces_max_attempts_1_and_releases_zero_idle_capacity()
{
    run_interactive_turn_env(
        CapacityBudget::default(),
        TurnBehavior::GateThenComplete,
        |client, state, behavior| async move {
            let run_id_1 = RunId::from_parts(1_700_000_000_001, 11);
            let wf_id_1 = session_turn_workflow_id("ses-ok", "trn-1");
            let started_notify = Arc::clone(&state.lock().unwrap().started_notify);
            let release_notify = Arc::clone(&state.lock().unwrap().release_notify);

            let handle_1 = client
                .start_workflow(
                    InteractiveTurnWorkflow::run,
                    InteractiveTurnWorkflowInput {
                        session_id: "ses-ok".into(),
                        turn_id: "trn-1".into(),
                        run_id: run_id_1,
                        project_id: Some("demo-project".into()),
                        profile: SessionProfile::ProjectAssist,
                        execution_mode: SessionExecutionMode::DisposableRunner,
                        harness: "agy".into(),
                        adapter_mode: Some("stream_json".into()),
                        model: Some("gemini-4-neon-high".into()),
                        prompt: "Explain the DAG".into(),
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: CliSlotKind::Agy,
                        max_duration_secs: None,
                        coordinator_workflow_id: None,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_1.clone()).build(),
                )
                .await
                .expect("start InteractiveTurnWorkflow #1");

            tokio::time::timeout(Duration::from_secs(10), started_notify.notified())
                .await
                .expect("activity started");

            // While running, coordinator MUST hold the P3 Runner RAM + Agy CLI slot lease tagged
            // with canonical `owner_workflow_id = session-turn/ses-ok/trn-1`.
            let mid_status = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.active_leases.contains_key(&run_id_1)
            })
            .await;
            let lease = mid_status.active_leases.get(&run_id_1).unwrap();
            assert_eq!(lease.priority, LeasePriority::P3);
            assert_eq!(lease.cli_slot, Some(CliSlotKind::Agy));
            assert_eq!(lease.ram_gib, 8);
            assert_eq!(lease.owner_workflow_id.as_deref(), Some(wf_id_1.as_str()));
            assert_eq!(mid_status.used_linux_gib, 8);
            assert_eq!(mid_status.used_agy_slots, 1);

            // Allow turn to finish and verify 0 idle CLI slots + 0 idle Runner RAM immediately.
            release_notify.notify_waiters();
            let out_1 = handle_1.get_result(Default::default()).await.unwrap();
            assert_eq!(out_1.state, SessionTurnState::Completed);
            assert!(out_1.lease_acquired);
            assert!(out_1.lease_released);
            assert!(!out_1.interrupted);
            assert_eq!(out_1.committed_events, 3);

            let after_1 = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.active_leases.is_empty()
            })
            .await;
            assert_eq!(after_1.used_linux_gib, 0);
            assert_eq!(after_1.used_agy_slots, 0);
            assert_eq!(after_1.used_codex_slots, 0);
            assert!(after_1.queued_run_ids.is_empty());

            // Now run a failing turn to prove `maximum_attempts = 1` (zero retries) AND
            // unconditional lease release on failure.
            *behavior.lock().unwrap() = TurnBehavior::AlwaysFailRetryable;
            let run_id_2 = RunId::from_parts(1_700_000_000_002, 22);
            let wf_id_2 = session_turn_workflow_id("ses-ok", "trn-2");
            let handle_2 = client
                .start_workflow(
                    InteractiveTurnWorkflow::run,
                    InteractiveTurnWorkflowInput {
                        session_id: "ses-ok".into(),
                        turn_id: "trn-2".into(),
                        run_id: run_id_2,
                        project_id: Some("demo-project".into()),
                        profile: SessionProfile::ProjectAssist,
                        execution_mode: SessionExecutionMode::DisposableRunner,
                        harness: "codex".into(),
                        adapter_mode: Some("app_server".into()),
                        model: Some("gpt-6.3-astra".into()),
                        prompt: "Fail once".into(),
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: CliSlotKind::Codex,
                        max_duration_secs: Some(300),
                        coordinator_workflow_id: None,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_2).build(),
                )
                .await
                .expect("start InteractiveTurnWorkflow #2");

            let out_2 = handle_2.get_result(Default::default()).await.unwrap();
            assert_eq!(out_2.state, SessionTurnState::Failed);
            assert!(out_2.lease_acquired);
            assert!(out_2.lease_released);
            assert!(out_2.error_summary.is_some());

            // Exactly 1 attempt for trn-2 (maximum_attempts = 1 -> zero retries).
            let trn2_calls = state
                .lock()
                .unwrap()
                .execute_calls
                .iter()
                .filter(|c| c.turn_id == "trn-2")
                .count();
            assert_eq!(trn2_calls, 1, "ExecuteInteractiveTurn must use maximum_attempts = 1");

            let after_2 = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.active_leases.is_empty()
            })
            .await;
            assert_eq!(after_2.used_linux_gib, 0);
            assert_eq!(after_2.used_codex_slots, 0);
        },
    )
    .await;
}

#[tokio::test]
async fn interactive_turn_interrupt_in_flight_cancels_activity_via_heartbeat_and_releases_lease() {
    run_interactive_turn_env(
        CapacityBudget::default(),
        TurnBehavior::WaitForHeartbeatCancellation,
        |client, state, _behavior| async move {
            let run_id = RunId::from_parts(1_700_000_000_010, 33);
            let wf_id = session_turn_workflow_id("ses-inflight", "trn-cancel");
            let started_notify = Arc::clone(&state.lock().unwrap().started_notify);

            let handle = client
                .start_workflow(
                    InteractiveTurnWorkflow::run,
                    InteractiveTurnWorkflowInput {
                        session_id: "ses-inflight".into(),
                        turn_id: "trn-cancel".into(),
                        run_id,
                        project_id: Some("demo-project".into()),
                        profile: SessionProfile::PipelineAuthoring,
                        execution_mode: SessionExecutionMode::DisposableRunner,
                        harness: "codex".into(),
                        adapter_mode: Some("app_server".into()),
                        model: None,
                        prompt: "Long running turn".into(),
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: CliSlotKind::Codex,
                        max_duration_secs: None,
                        coordinator_workflow_id: None,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start InteractiveTurnWorkflow");

            tokio::time::timeout(Duration::from_secs(10), started_notify.notified())
                .await
                .expect("activity started");

            let active = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.active_leases.contains_key(&run_id)
            })
            .await;
            assert_eq!(active.used_codex_slots, 1);
            assert_eq!(active.used_linux_gib, 8);

            // Signal `interrupt_turn` while activity is in flight.
            handle
                .signal(
                    InteractiveTurnWorkflow::interrupt_turn,
                    "operator_stop".to_string(),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal interrupt_turn");

            let out = tokio::time::timeout(
                Duration::from_secs(10),
                handle.get_result(Default::default()),
            )
            .await
            .expect("workflow finished promptly after heartbeat cancellation")
            .unwrap();
            assert_eq!(out.state, SessionTurnState::Interrupted);
            assert!(out.interrupted);
            assert_eq!(out.interrupt_reason.as_deref(), Some("operator_stop"));
            assert!(out.lease_acquired);
            assert!(out.lease_released);
            assert!(
                state.lock().unwrap().observed_cancellation,
                "ExecuteInteractiveTurn must observe heartbeat-driven ctx.cancelled()"
            );

            let after = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.active_leases.is_empty()
            })
            .await;
            assert_eq!(after.used_linux_gib, 0);
            assert_eq!(after.used_codex_slots, 0);
        },
    )
    .await;
}

#[tokio::test]
async fn interactive_turn_interrupt_while_queued_cancels_waiter_and_records_interrupted() {
    let budget = CapacityBudget {
        max_concurrent_agy: 1,
        ..CapacityBudget::default()
    };
    run_interactive_turn_env(
        budget,
        TurnBehavior::GateThenComplete,
        |client, state, _behavior| async move {
            // Occupy the single `agy` CLI slot on CapacityCoordinatorWorkflow so the interactive
            // turn is forced to queue.
            let blocker_run_id = RunId::from_parts(1_700_000_000_020, 44);
            let coord_handle = client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::acquire_lease,
                    ActiveLease {
                        run_id: blocker_run_id,
                        pool: "linux-standard".into(),
                        workitem_id: Some("workitem/o/r/issue/99".into()),
                        project_id: "demo-project".into(),
                        ram_gib: 8,
                        cli_slot: Some(CliSlotKind::Agy),
                        priority: LeasePriority::P2,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        owner_workflow_id: Some(blocker_run_id.workflow_id()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("acquire blocking agy lease");

            poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.used_agy_slots == 1
            })
            .await;

            // Start InteractiveTurnWorkflow requesting the saturated `agy` slot.
            let queued_run_id = RunId::from_parts(1_700_000_000_021, 55);
            let wf_id = session_turn_workflow_id("ses-queued", "trn-queued");
            let handle = client
                .start_workflow(
                    InteractiveTurnWorkflow::run,
                    InteractiveTurnWorkflowInput {
                        session_id: "ses-queued".into(),
                        turn_id: "trn-queued".into(),
                        run_id: queued_run_id,
                        project_id: Some("demo-project".into()),
                        profile: SessionProfile::RepoOnboarding,
                        execution_mode: SessionExecutionMode::DisposableRunner,
                        harness: "agy".into(),
                        adapter_mode: Some("stream_json".into()),
                        model: None,
                        prompt: "Queued while busy".into(),
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: CliSlotKind::Agy,
                        max_duration_secs: None,
                        coordinator_workflow_id: None,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start queued InteractiveTurnWorkflow");

            poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.queued_run_ids.contains(&queued_run_id)
            })
            .await;
            let wf_status = poll_turn_status(&client, &wf_id, Duration::from_secs(5), |st| {
                st.phase == "awaiting_capacity_lease"
            })
            .await;
            assert!(!wf_status.lease_held);

            // Interrupt while queued BEFORE lease grant.
            handle
                .signal(
                    InteractiveTurnWorkflow::interrupt_turn,
                    "cancelled_in_queue".to_string(),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal interrupt_turn while queued");

            let out = tokio::time::timeout(
                Duration::from_secs(10),
                handle.get_result(Default::default()),
            )
            .await
            .expect("queued workflow exited cleanly")
            .unwrap();
            assert_eq!(out.state, SessionTurnState::Interrupted);
            assert!(out.interrupted);
            assert_eq!(out.interrupt_reason.as_deref(), Some("cancelled_in_queue"));
            assert!(!out.lease_acquired);
            assert!(out.lease_released);

            {
                let st = state.lock().unwrap();
                assert!(
                    st.execute_calls.is_empty(),
                    "ExecuteInteractiveTurn must NEVER run for a turn interrupted while queued"
                );
                assert_eq!(st.interrupted_marks.len(), 1);
                assert_eq!(st.interrupted_marks[0].session_id, "ses-queued");
                assert_eq!(st.interrupted_marks[0].turn_id, "trn-queued");
                assert_eq!(st.interrupted_marks[0].reason, "cancelled_in_queue");
            }

            // Coordinator wait queue is empty and blocker lease is untouched.
            let after_cancel = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.queued_run_ids.is_empty()
            })
            .await;
            assert_eq!(after_cancel.active_leases.len(), 1);
            assert!(after_cancel.active_leases.contains_key(&blocker_run_id));

            // Releasing the blocker leaves 0 leases and 0 queued waiters.
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    blocker_run_id,
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("release blocker lease");
            let drained = poll_coordinator_status(&client, Duration::from_secs(5), |st| {
                st.active_leases.is_empty()
            })
            .await;
            assert_eq!(drained.used_agy_slots, 0);
            assert_eq!(drained.used_linux_gib, 0);
        },
    )
    .await;
}
