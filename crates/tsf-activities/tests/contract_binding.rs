use temporalio_sdk::WorkerOptions;
use tsf_activities::{MaintenanceActivitiesImpl, OrchestratorActivitiesImpl, RunnerActivitiesImpl};

#[test]
fn runner_activities_impl_registers_against_workflow_contract() {
    let runner_opts = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();
    let orch_opts = WorkerOptions::new("orchestrator")
        .register_activities(OrchestratorActivitiesImpl::default())
        .register_activities(MaintenanceActivitiesImpl::default())
        .build();
    let _ = (runner_opts, orch_opts);
}

#[test]
fn orchestrator_activities_impl_registers_against_workflow_contract() {
    let opts = WorkerOptions::new("orchestrator")
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();
    let _ = opts;
}

#[tokio::test]
async fn orchestrator_activities_registers_reconcile_feature_frontier_and_verify_human_blocker() {
    use temporalio_sdk::testing::ActivityEnvironment;
    use tsf_policy::config::{AutonomyMode, RunnerPool};
    use tsf_policy::feature::{
        HumanOnlyBlocker, HumanOnlyBlockerKind, PlanAuthorization, VerificationRequirement,
    };
    use tsf_policy::id::RunId;
    use tsf_workflows::activities::{ReconcileFeatureFrontierInput, VerifyHumanBlockerInput};

    // Compile-time + runtime registration proof that production `OrchestratorActivitiesImpl`
    // binds BOTH Phase 3 Feature Request activities and fails closed when unconfigured (Finding #11).
    let env = ActivityEnvironment::builder()
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();

    let rec_err = env
        .run(
            OrchestratorActivitiesImpl::reconcile_feature_frontier,
            ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(1000, 1),
                workitem_id: "workitem/o/r/issue/1".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 1,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: PlanAuthorization::AwaitingOperator,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: None,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            },
        )
        .await;
    assert!(rec_err.is_err(), "unconfigured worker must fail closed");

    let req = VerificationRequirement::CredentialPresent {
        account: "test-acct".into(),
    };
    let ver_err = env
        .run(
            OrchestratorActivitiesImpl::verify_human_blocker,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/1".into(),
                project_id: "proj".into(),
                blocker: HumanOnlyBlocker {
                    blocker_id: "blk-1".into(),
                    feature_id: "feat-1".into(),
                    workitem_id: "workitem/o/r/issue/1".into(),
                    kind: HumanOnlyBlockerKind::MissingCredential,
                    summary: "missing".into(),
                    required_action: "set".into(),
                    verification: req.clone(),
                    planning_revision: 1,
                    created_at_ms: 1000,
                },
                requirement: req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await;
    assert!(ver_err.is_err(), "unconfigured worker must fail closed");
}

#[tokio::test]
async fn orchestrator_activities_binds_interactive_turn_propagates_run_id_and_handles_cancellation() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use tempfile::TempDir;
    use temporalio_sdk::testing::ActivityEnvironment;
    use tsf_adapters::ledger::RunsLedger;
    use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
    use tsf_adapters::session_runtime::{
        ExecuteTurnAttemptOutput, ExecuteTurnAttemptRequest, InteractiveSessionRuntime,
        SessionRuntimeError, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_policy::console_contracts::{
        CallerAuthority, SessionExecutionMode, SessionProfile, SessionTurnState,
    };
    use tsf_policy::id::RunId;
    use tsf_workflows::activities::{
        ExecuteInteractiveTurnInput, MarkSessionTurnFailedInput, MarkSessionTurnInterruptedInput,
    };

    // 1. Unconfigured worker fails closed on both new Spec §2.5 activities.
    let unconfigured = ActivityEnvironment::builder()
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();
    let run_id = RunId::from_parts(1_700_000_001_000, 77);
    let exec_err = unconfigured
        .run(
            OrchestratorActivitiesImpl::execute_interactive_turn,
            ExecuteInteractiveTurnInput {
                session_id: "ses_1".into(),
                turn_id: "trn_1".into(),
                run_id,
                project_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "hello".into(),
                timeout_secs: None,
                resolved_plan: None,
            },
        )
        .await;
    assert!(
        exec_err.is_err(),
        "unconfigured execute_interactive_turn must fail closed"
    );

    let mark_err = unconfigured
        .run(
            OrchestratorActivitiesImpl::mark_session_turn_interrupted,
            MarkSessionTurnInterruptedInput {
                session_id: "ses_1".into(),
                turn_id: "trn_1".into(),
                reason: "operator".into(),
            },
        )
        .await;
    assert!(
        mark_err.is_err(),
        "unconfigured mark_session_turn_interrupted must fail closed"
    );

    let fail_err = unconfigured
        .run(
            OrchestratorActivitiesImpl::mark_session_turn_failed,
            MarkSessionTurnFailedInput {
                session_id: "ses_1".into(),
                turn_id: "trn_1".into(),
                failure_bucket: "capacity_admission_failed".into(),
                fault_code: Some("lease_request_failed".into()),
                error_message: "coordinator unavailable".into(),
                resumable: true,
            },
        )
        .await;
    assert!(
        fail_err.is_err(),
        "unconfigured mark_session_turn_failed must fail closed"
    );

    // 2. Configured worker propagates exact `run_id` into `tsf-session-<run_id>` container name
    //    and canonical `session-turn/<sid>/<tid>` owning workflow ID, AND marks interrupted idempotently.
    struct CaptureExecutor {
        captured: Arc<Mutex<Vec<ExecuteTurnAttemptRequest>>>,
    }
    impl SessionTurnExecutor for CaptureExecutor {
        fn execute_attempt<'a>(
            &'a self,
            req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.captured.lock().unwrap().push(req);
            Box::pin(async {
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: vec![
                        r#"{"jsonrpc":"2.0","id":1,"result":{"thread":{"id":"thr_act_1"}}}"#.into(),
                        r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_act_1","model":"gpt-6.3-astra"}}"#.into(),
                        r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m1","type":"agentMessage","text":"hi"}}}"#.into(),
                        r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
                    ],
                    exit_code: Some(0),
                    ..Default::default()
                })
            })
        }

        fn kill_container<'a>(
            &'a self,
            _container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let (sid, tid_done) = {
        let guard = ledger.lock().unwrap();
        let (sess, _att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo".into()),
                repo: None,
                pinned_sha: None,
                workitem_id: None,
                title: "activity-test".into(),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                created_by_device: "dev-1".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("sess-1".into()),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();
        let t1 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev-1".into(),
                idempotency_key: "turn-1".into(),
                prompt: "say hi".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: sess.writer_revision,
                now_ms: 1_700_000_000_100,
            })
            .unwrap();
        (sess.session_id, t1.turn_id)
    };

    let captured = Arc::new(Mutex::new(Vec::new()));
    let runtime = Arc::new(InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(CaptureExecutor {
            captured: Arc::clone(&captured),
        }),
    ));
    let orch = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_interactive_session_runtime(runtime);
    let env = ActivityEnvironment::builder()
        .register_activities(orch)
        .build();

    let out = env
        .run(
            OrchestratorActivitiesImpl::execute_interactive_turn,
            ExecuteInteractiveTurnInput {
                session_id: sid.clone(),
                turn_id: tid_done.clone(),
                run_id,
                project_id: Some("demo".into()),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "codex".into(),
                adapter_mode: Some("app_server".into()),
                model: Some("gpt-6.3-astra".into()),
                prompt: "say hi".into(),
                timeout_secs: Some(1_800),
                resolved_plan: None,
            },
        )
        .await
        .expect("execute_interactive_turn succeeded");
    assert_eq!(out.state, SessionTurnState::Completed);
    assert_eq!(out.run_id, run_id);

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].container_name, format!("tsf-session-{run_id}"));
        assert_eq!(
            reqs[0].owner_workflow_id,
            format!("session-turn/{sid}/{tid_done}")
        );
        assert_eq!(reqs[0].timeout_secs, Some(1_800));
    }

    // Submit a second queued turn and verify `mark_session_turn_interrupted` transitions it cleanly.
    let tid2 = {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev-1".into(),
                idempotency_key: "turn-2".into(),
                prompt: "queued turn".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: sess.writer_revision,
                now_ms: 1_700_000_000_200,
            })
            .unwrap()
            .turn_id
    };
    let mark_out = env
        .run(
            OrchestratorActivitiesImpl::mark_session_turn_interrupted,
            MarkSessionTurnInterruptedInput {
                session_id: sid.clone(),
                turn_id: tid2.clone(),
                reason: "queued_cancelled".into(),
            },
        )
        .await
        .expect("mark_session_turn_interrupted succeeded");
    assert!(mark_out.transitioned);

    let turns = ledger.lock().unwrap().list_session_turns(&sid).unwrap();
    let t2_row = turns.iter().find(|t| t.turn_id == tid2).unwrap();
    assert_eq!(t2_row.state, SessionTurnState::Interrupted);

    // Submit a third queued turn and verify `mark_session_turn_failed` transitions it to Failed
    // and returns the session to Idle idempotently (#4).
    let tid3 = {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev-1".into(),
                idempotency_key: "turn-3".into(),
                prompt: "admission fail turn".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: sess.writer_revision,
                now_ms: 1_700_000_000_300,
            })
            .unwrap()
            .turn_id
    };
    let fail_out = env
        .run(
            OrchestratorActivitiesImpl::mark_session_turn_failed,
            MarkSessionTurnFailedInput {
                session_id: sid.clone(),
                turn_id: tid3.clone(),
                failure_bucket: "capacity_admission_failed".into(),
                fault_code: Some("lease_request_failed".into()),
                error_message: "coordinator unreachable".into(),
                resumable: true,
            },
        )
        .await
        .expect("mark_session_turn_failed succeeded");
    assert!(fail_out.transitioned);
    let fail_out_dup = env
        .run(
            OrchestratorActivitiesImpl::mark_session_turn_failed,
            MarkSessionTurnFailedInput {
                session_id: sid.clone(),
                turn_id: tid3.clone(),
                failure_bucket: "capacity_admission_failed".into(),
                fault_code: Some("lease_request_failed".into()),
                error_message: "coordinator unreachable".into(),
                resumable: true,
            },
        )
        .await
        .expect("idempotent second mark_session_turn_failed succeeded");
    assert!(!fail_out_dup.transitioned);

    let guard = ledger.lock().unwrap();
    let turns = guard.list_session_turns(&sid).unwrap();
    let t3_row = turns.iter().find(|t| t.turn_id == tid3).unwrap();
    assert_eq!(t3_row.state, SessionTurnState::Failed);
    assert_eq!(
        t3_row.failure_bucket.as_deref(),
        Some("capacity_admission_failed")
    );
    let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
    assert_eq!(sess.state, tsf_policy::console_contracts::SessionState::Idle);
}
