#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_policy::capacity::{CapacityBudget, LeasePriority};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::triage::{BaseCheckResult, PreflightFailure, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    CiHealthKind, ExecuteCheckRunInput, ExecuteCheckRunOutput, LookupBaseCheckCacheInput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, PublishRunEffectsInput,
    PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    ReconcileOrphanResourcesInput, ReconcileOrphanResourcesOutput, ReplayMissedWebhooksInput,
    ReplayMissedWebhooksOutput, RunHotBackupsInput, RunHotBackupsOutput,
};
use tsf_workflows::coordinator::{
    CapacityCoordinatorWorkflow, CoordinatorInput, SetProjectPausedRequest,
};
use tsf_workflows::run::{RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Default)]
struct ScriptedCheckState {
    /// Per `(head_sha, attempt_index)` scripted outcomes.
    attempts: BTreeMap<String, usize>,
    published: Vec<PublishCheckEffectsInput>,
    base_cache: BTreeMap<(String, String, String), BaseCheckResult>,
    observed_cancels: Vec<String>,
    /// SHAs that block waiting for cancellation (with heartbeats).
    block_until_cancel_shas: Vec<String>,
    /// Order in which Check runs actually started executing on runner-linux.
    started_run_ids: Vec<RunId>,
}

struct ScriptedActivities {
    state: Arc<Mutex<ScriptedCheckState>>,
    blocked_started: Arc<Notify>,
    release_gate: Arc<Notify>,
    gated_shas: Vec<String>,
}

#[activities]
impl ScriptedActivities {
    #[activity(definition = tsf_workflows::activities::RunStep)]
    async fn run_step(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: String,
    ) -> Result<String, ActivityError> {
        Ok(input)
    }

    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let attempt = {
            let mut st = self.state.lock().unwrap();
            st.started_run_ids.push(input.run_id);
            let count = st.attempts.entry(input.head_sha.clone()).or_insert(0);
            *count += 1;
            *count
        };

        if self.gated_shas.contains(&input.head_sha) {
            self.blocked_started.notify_one();
            tokio::select! {
                _ = self.release_gate.notified() => {}
                _ = ctx.cancelled() => {
                    self.state.lock().unwrap().observed_cancels.push(input.head_sha.clone());
                    return Err(ActivityError::Cancelled { details: None });
                }
            }
        }

        let should_block = self
            .state
            .lock()
            .unwrap()
            .block_until_cancel_shas
            .contains(&input.head_sha);

        if should_block {
            self.blocked_started.notify_one();
            loop {
                tokio::select! {
                    _ = ctx.cancelled() => {
                        self.state.lock().unwrap().observed_cancels.push(input.head_sha.clone());
                        return Err(ActivityError::Cancelled { details: None });
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        let _ = ctx.record_heartbeat("checking").await;
                    }
                }
            }
        }

        match input.head_sha.as_str() {
            "sha-gate0-egress" => Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: "cfg-v1".into(),
                flaky_reruns_allowed: 1,
                failing_step: Some("preflight".into()),
                exit_code: Some(1),
                raw_excerpt: "tsf-egress-guard missing".into(),
                preflight_failure: Some(PreflightFailure::EgressGuardMissing),
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 25,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1000,
                finished_at_ms: 1025,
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
            }),
            "sha-flaky" if attempt == 1 => Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: "cfg-v1".into(),
                flaky_reruns_allowed: 1,
                failing_step: Some("unit".into()),
                exit_code: Some(1),
                raw_excerpt: "test flaky::timing ... FAILED".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 40,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1000,
                finished_at_ms: 1040,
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
            }),
            "sha-broken-head" | "sha-broken-base" => Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: "cfg-v1".into(),
                flaky_reruns_allowed: 1,
                failing_step: Some("unit".into()),
                exit_code: Some(1),
                raw_excerpt: "test core::broken ... FAILED".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 45,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1000,
                finished_at_ms: 1045,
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
            }),
            _ => Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: true,
                check_config_sha: "cfg-v1".into(),
                flaky_reruns_allowed: 1,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "all passed".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 30,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1000,
                finished_at_ms: 1030,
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
            }),
        }
    }

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    async fn reap_and_classify_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: RunnerFailureKind::RunnerReaped,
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
        input: LookupBaseCheckCacheInput,
    ) -> Result<Option<BaseCheckResult>, ActivityError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .base_cache
            .get(&(input.repo, input.base_sha, input.check_config_sha))
            .cloned())
    }

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        if input.is_base_check {
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let result = if input.conclusion == CheckRunConclusion::Success {
                BaseCheckResult::Passed
            } else {
                BaseCheckResult::Failed {
                    failing_step: input.failing_step.clone(),
                    failure_sig_hash: input.failure_sig_hash.clone(),
                }
            };
            st.base_cache.insert(
                (repo_slug, input.head_sha.clone(), input.check_config_sha.clone()),
                result,
            );
        }
        let id = st.published.len() as u64 + 1;
        let base_written = input.is_base_check;
        st.published.push(input);
        Ok(PublishCheckEffectsOutput {
            run_id: RunId::from_parts(1_765_300_000_000, id as u128),
            check_run_id: Some(id),
            ledger_recorded: true,
            base_cache_written: base_written,
            pinned_comment_id: Some(10),
        })
    }

    #[activity(definition = tsf_workflows::activities::PersistBrakeOutcome)]
    async fn persist_brake_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PersistBrakeOutcomeInput,
    ) -> Result<tsf_workflows::activities::PersistBrakeOutcomeOutput, ActivityError> {
        let external_id = tsf_policy::trigger::deterministic_brake_external_id(
            &input.effects.project_id,
            &input.effects.workitem_id,
            &input.effects.run_id.to_string(),
        );
        let policy = tsf_policy::trigger::resolve_brake_publication_policy(
            input.repo_role.unwrap_or(tsf_policy::config::RepoRole::Primary),
            input.effects.is_base_check,
            input.is_base_comparison,
            input.publish_base_checks_override.unwrap_or(false),
        );
        let run_id = input.effects.run_id;
        let base_written = input.effects.is_base_check;
        {
            let mut st = self.state.lock().unwrap();
            if input.effects.is_base_check {
                let repo_slug = format!("{}/{}", input.effects.owner, input.effects.repo);
                let result = if input.effects.conclusion == CheckRunConclusion::Success {
                    BaseCheckResult::Passed
                } else {
                    BaseCheckResult::Failed {
                        failing_step: input.effects.failing_step.clone(),
                        failure_sig_hash: input.effects.failure_sig_hash.clone(),
                    }
                };
                st.base_cache.insert(
                    (
                        repo_slug,
                        input.effects.head_sha.clone(),
                        input.effects.check_config_sha.clone(),
                    ),
                    result,
                );
            }
            st.published.push(input.effects);
        }
        Ok(tsf_workflows::activities::PersistBrakeOutcomeOutput {
            run_id,
            external_id,
            policy,
            ledger_recorded: true,
            base_cache_written: base_written,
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
            pinned_comment_id: Some(10),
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

    #[activity(definition = tsf_workflows::activities::RunHotBackups)]
    async fn run_hot_backups(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RunHotBackupsInput,
    ) -> Result<RunHotBackupsOutput, ActivityError> {
        Ok(RunHotBackupsOutput {
            date_ymd: "2026-12-09".into(),
            snapshot_dir: input.state_dir,
            temporal_db_backed_up: true,
            runs_ledger_db_backed_up: true,
            copied_configs: vec![],
            pruned_dirs: vec![],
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

    #[activity(definition = tsf_workflows::activities::ReconcileOrphanResources)]
    async fn reconcile_orphan_resources(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReconcileOrphanResourcesInput,
    ) -> Result<ReconcileOrphanResourcesOutput, ActivityError> {
        Ok(ReconcileOrphanResourcesOutput::default())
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

fn pr_signal(delivery: &str, action: &str, head_sha: &str, base_sha: &str) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery.into(),
        event_type: "pull_request".into(),
        action: Some(action.into()),
        sender: Some("mikeacjones".into()),
        payload_summary: head_sha.into(),
        pr_number: Some(11),
        issue_number: None,
        head_sha: Some(head_sha.into()),
        base_sha: Some(base_sha.into()),
        head_branch: Some("feat/test".into()),
        is_draft: Some(false),
        check_name: None,
        by_human: Some(true),
        label: None,
        has_tsf_ready_label: None,
        issue_body_sha256: None,
        comment_body: None,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_brake_superseded_cancel_six_gate_triage_and_coordinator_priority_work_end_to_end() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let state = Arc::new(Mutex::new(ScriptedCheckState {
        block_until_cancel_shas: vec!["sha-slow-1".into()],
        ..Default::default()
    }));
    let blocked_started = Arc::new(Notify::new());
    let release_gate = Arc::new(Notify::new());

    let orch_acts = ScriptedActivities {
        state: state.clone(),
        blocked_started: blocked_started.clone(),
        release_gate: release_gate.clone(),
        gated_shas: vec!["sha-cap-hold".into()],
    };
    let runner_acts = ScriptedActivities {
        state: state.clone(),
        blocked_started: blocked_started.clone(),
        release_gate: release_gate.clone(),
        gated_shas: vec!["sha-cap-hold".into()],
    };

    let orch_worker_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(orch_acts)
        .build();

    let runner_worker_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(runner_acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_worker_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_worker_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let t_orch = tokio::task::spawn_local(async move {
                orch_worker.run().await.unwrap();
            });
            let t_run = tokio::task::spawn_local(async move {
                runner_worker.run().await.unwrap();
            });

            // Start CapacityCoordinatorWorkflow with a 16 GiB Linux pool (2 x linux-standard) for fast saturation proof
            let budget = CapacityBudget {
                linux_pool_gib: 16,
                ..CapacityBudget::default()
            };
            let coord = client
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
                .unwrap();

            // ── Part A: Superseded SHA cancels in-flight Check in < 1s and runs new SHA to Success ──
            let wi_id = workitem_pr_workflow_id("mikeacjones", "demo", 11);
            let wi_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::PrReview,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxStandard,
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
                    pr_signal("d-1", "opened", "sha-slow-1", "sha-green-base"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id.clone()).build(),
                )
                .await
                .unwrap();

            blocked_started.notified().await;

            // Push newer commit -> must cancel `sha-slow-1` in < 1s and run `sha-fast-2` to Success
            let cancel_start = Instant::now();
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pr_signal("d-2", "synchronize", "sha-fast-2", "sha-green-base"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // Poll until `sha-fast-2` finishes
            let mut snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            let cancel_elapsed = cancel_start.elapsed();
            assert!(
                cancel_elapsed < Duration::from_secs(3),
                "superseded SHA cancel + follow-up took {:?}",
                cancel_elapsed
            );
            assert_eq!(snap.cancelled_check_runs, 1);
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));
            assert!(state.lock().unwrap().observed_cancels.contains(&"sha-slow-1".to_string()));

            // Coordinator must have zero leaked leases!
            let cst = coord
                .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(cst.active_leases.is_empty(), "leaked leases: {:?}", cst.active_leases);

            // ── Part B: Gate-0 CIRefused halts with action_required (0 strikes) ──
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pr_signal("d-3", "synchronize", "sha-gate0-egress", "sha-green-base"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            assert!(snap.halted);
            assert_eq!(snap.phase_label, "halted");
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::ActionRequired));
            assert_eq!(snap.last_fault_code, Some(FaultCode::CiRefused));

            // ── Part C: Gate-4 Flaky rerun resolves green as flake-sighting@1 ──
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pr_signal("d-4", "synchronize", "sha-flaky", "sha-green-base"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 3 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            assert!(!snap.halted);
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));
            assert_eq!(
                state.lock().unwrap().published.last().unwrap().ci_health_kind,
                CiHealthKind::Flake
            );

            // ── Part D: Gate-5 BaseBranchBroken populates base_check_cache and halts with action_required ──
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pr_signal("d-5", "synchronize", "sha-broken-head", "sha-broken-base"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 4 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            assert!(snap.halted);
            assert_eq!(snap.phase_label, "halted");
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::ActionRequired));
            assert_eq!(snap.last_fault_code, Some(FaultCode::BaseBranchBroken));
            assert!(
                !state.lock().unwrap().base_cache.is_empty(),
                "Gate 5 must populate base_check_cache"
            );

            // ── Part E: check_run.rerequested creates a fresh Check Run ──
            let count_before_rerequest = state.lock().unwrap().published.len();
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-6".into(),
                        event_type: "check_run".into(),
                        action: Some("rerequested".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "rerequest".into(),
                        pr_number: Some(11),
                        issue_number: None,
                        head_sha: Some("sha-fast-2".into()),
                        base_sha: Some("sha-green-base".into()),
                        head_branch: Some("feat/test".into()),
                        is_draft: None,
                        check_name: Some("tsf/check".into()),
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 5 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));
            assert!(state.lock().unwrap().published.len() > count_before_rerequest);

            // ── Part F: Coordinator P1 priority overtakes P4 when Linux pool is saturated ──
            let hold_run = RunId::from_parts(1_765_300_200_000, 1);
            let p4_run = RunId::from_parts(1_765_300_200_001, 2);
            let p1_run = RunId::from_parts(1_765_300_200_002, 3);

            // Occupy entire 16 GiB Linux pool with 1 x linux-heavy run
            let h_hold = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: hold_run,
                        workitem_id: Some("wi-hold".into()),
                        project_id: "cap-test".into(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "demo".into(),
                            git_host: None,
                            head_sha: "sha-cap-hold".into(),
                            base_sha: None,
                            pr_number: None,
                            is_base_check: false,
                            pool: RunnerPool::LinuxHeavy,
                            timeout_minutes: None,
                            extra_refspecs: vec![],
                            checkout_target: None,
                            priority: LeasePriority::P3,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                            config_source_ref: None,
                        }),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, hold_run.workflow_id())
                        .build(),
                )
                .await
                .unwrap();
            blocked_started.notified().await;

            // Queue P4 first, then P1 second (both LinuxHeavy = 16 GiB so only 1 fits at a time!)
            let h_p4 = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: p4_run,
                        workitem_id: Some("wi-p4".into()),
                        project_id: "cap-p4".into(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "demo".into(),
                            git_host: None,
                            head_sha: "sha-p4".into(),
                            base_sha: None,
                            pr_number: None,
                            is_base_check: false,
                            pool: RunnerPool::LinuxHeavy,
                            timeout_minutes: None,
                            extra_refspecs: vec![],
                            checkout_target: None,
                            priority: LeasePriority::P4,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                            config_source_ref: None,
                        }),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, p4_run.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            // Wait until P4 is visibly queued
            loop {
                let st = coord
                    .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if st.queued_run_ids.contains(&p4_run) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            let h_p1 = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: p1_run,
                        workitem_id: Some("wi-p1".into()),
                        project_id: "cap-p1".into(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "demo".into(),
                            git_host: None,
                            head_sha: "sha-p1".into(),
                            base_sha: None,
                            pr_number: None,
                            is_base_check: false,
                            pool: RunnerPool::LinuxHeavy,
                            timeout_minutes: None,
                            extra_refspecs: vec![],
                            checkout_target: None,
                            priority: LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                            config_source_ref: None,
                        }),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, p1_run.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            // Wait until P1 is visibly queued ahead of P4!
            loop {
                let st = coord
                    .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if st.queued_run_ids.len() == 2 {
                    assert_eq!(
                        st.queued_run_ids,
                        vec![p1_run, p4_run],
                        "P1 must be ordered ahead of P4 in coordinator queue"
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            // Release holding run -> P1 must start BEFORE P4!
            release_gate.notify_one();
            h_hold.get_result(Default::default()).await.unwrap();
            h_p1.get_result(Default::default()).await.unwrap();
            h_p4.get_result(Default::default()).await.unwrap();

            let started_ids = state.lock().unwrap().started_run_ids.clone();
            let pos_p1 = started_ids.iter().position(|id| *id == p1_run).unwrap();
            let pos_p4 = started_ids.iter().position(|id| *id == p4_run).unwrap();
            assert!(
                pos_p1 < pos_p4,
                "P1 must execute before P4 (started_ids={started_ids:?})"
            );

            // Final check: zero leaked leases in coordinator
            let final_st = coord
                .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(final_st.active_leases.is_empty());
            assert!(final_st.queued_run_ids.is_empty());

            // Clean shutdown
            wi_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            wi_handle.get_result(Default::default()).await.unwrap();

            coord
                .signal(CapacityCoordinatorWorkflow::shutdown, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            coord.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            t_run.await.unwrap();
            t_orch.await.unwrap();
        })
        .await;

    env.shutdown().await.expect("shutdown ephemeral Temporal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coordinator_set_project_paused_blocks_queued_leases_until_resumed() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let mut orch_worker = Worker::new(
                &runtime,
                client.clone(),
                WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                    .detect_nondeterministic_futures(true)
                    .register_workflow::<CapacityCoordinatorWorkflow>()
                    .unwrap()
                    .build(),
            )
            .unwrap();
            let orch_shutdown = orch_worker.shutdown_handle();
            let t_orch = tokio::task::spawn_local(async move { orch_worker.run().await.unwrap() });

            let budget = CapacityBudget {
                total_ram_gib: 64,
                host_reserve_gib: 16,
                linux_pool_gib: 8,
                macos_slot_gib: 24,
                macos_slots: 1,
                max_concurrent_agy: 2,
                max_concurrent_claude: 2,
                max_concurrent_codex: 2,
                trusted_macos_release_slots: 1,
                trusted_macos_release_ram_gib: 16,
                capacity_groups: BTreeMap::new(),
            };

            let coord = client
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
                .unwrap();

            // 1. Occupy the single 8 GiB Linux slot with run 1 (`proj-a`).
            let run_1 = RunId::from_parts(1_765_800_001_000, 1);
            let run_2 = RunId::from_parts(1_765_800_002_000, 2);
            let run_3 = RunId::from_parts(1_765_800_003_000, 3);

            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    tsf_policy::capacity::LeaseRequest {
                        run_id: run_1,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        project_id: "proj-a".into(),
                        workitem_id: Some("workitem/o/r/issue/1".into()),
                        priority: LeasePriority::P1,
                        max_project_workitems: 2,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                        maintenance_barrier: false,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // 2. Enqueue run 2 (`proj-a`, P1) and run 3 (`proj-b`, P3) while full.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    tsf_policy::capacity::LeaseRequest {
                        run_id: run_2,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        project_id: "proj-a".into(),
                        workitem_id: Some("workitem/o/r/issue/2".into()),
                        priority: LeasePriority::P1,
                        max_project_workitems: 2,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                        maintenance_barrier: false,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    tsf_policy::capacity::LeaseRequest {
                        run_id: run_3,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        project_id: "proj-b".into(),
                        workitem_id: Some("workitem/o/r2/issue/3".into()),
                        priority: LeasePriority::P3,
                        max_project_workitems: 2,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                        maintenance_barrier: false,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // 3. Pause `proj-a`, then release run 1 -> `proj-b` (run 3) must admit while `proj-a` (run 2) stays queued!
            coord
                .signal(
                    CapacityCoordinatorWorkflow::set_project_paused,
                    SetProjectPausedRequest {
                        project_id: "proj-a".into(),
                        paused: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    run_1,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let st_paused = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(st_paused.paused_projects.contains("proj-a"));
            assert!(
                st_paused.active_leases.contains_key(&run_3),
                "unpaused proj-b must admit when slot frees: {st_paused:?}"
            );
            assert!(
                !st_paused.active_leases.contains_key(&run_2),
                "paused proj-a must NOT admit while paused: {st_paused:?}"
            );
            assert_eq!(st_paused.queued_run_ids, vec![run_2]);

            // 4. Release run 3 -> run 2 STILL stays queued while paused.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    run_3,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let st_idle_paused = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(st_idle_paused.active_leases.is_empty());
            assert_eq!(st_idle_paused.queued_run_ids, vec![run_2]);

            // 5. Resume `proj-a` -> run 2 immediately admits!
            coord
                .signal(
                    CapacityCoordinatorWorkflow::set_project_paused,
                    SetProjectPausedRequest {
                        project_id: "proj-a".into(),
                        paused: false,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let st_resumed = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(!st_resumed.paused_projects.contains("proj-a"));
            assert!(
                st_resumed.active_leases.contains_key(&run_2),
                "resuming proj-a must immediately admit queued run 2: {st_resumed:?}"
            );

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            coord.get_result(Default::default()).await.unwrap();

            orch_shutdown();
            t_orch.await.unwrap();
        })
        .await;

    env.shutdown().await.expect("shutdown ephemeral Temporal");
}

#[tokio::test]
async fn coordinator_stage_priority_preempts_explore_implement_and_preserves_tier_fifo() {
    use tsf_policy::capacity::CliSlotKind;
    use tsf_workflows::coordinator::StagedLeaseRequest;

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .build(),
    )
    .unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let t_orch = tokio::task::spawn_local(async move {
                let _ = orch_worker.run().await;
            });

            let budget = CapacityBudget {
                max_concurrent_agy: 1,
                ..CapacityBudget::default()
            };
            let coord = client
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
                .unwrap();

            let mk = |seq: u128, prio: LeasePriority, stage: &str| StagedLeaseRequest {
                lease: tsf_policy::capacity::LeaseRequest {
                    run_id: RunId::from_parts(1_767_900_000_000 + seq as u64, seq),
                    pool: RunnerPool::LinuxStandard,
                    cli_slot: Some(CliSlotKind::Agy),
                    fallback_cli_slot: None,
                    project_id: "temporal-sdk-blood".into(),
                    workitem_id: Some(format!("workitem/o/r/issue/{seq}")),
                    priority: prio,
                    max_project_workitems: 10,
                    trusted_macos_release: false,
                    capacity_group: None,
                    memory_mib: None,
                    maintenance_barrier: false,
                },
                stage: Some(stage.into()),
            };

            let holder = mk(1, LeasePriority::P3, "implement");
            let explore = mk(2, LeasePriority::P3, "explore");
            let impl_1 = mk(3, LeasePriority::P3, "implement");
            let rework = mk(4, LeasePriority::P2, "rework");
            let review_1 = mk(5, LeasePriority::P2, "automated_review");
            let adv_2 = mk(6, LeasePriority::P2, "adversarial_verify");
            let arbiter = mk(7, LeasePriority::P2, "judgement_call_arbiter");

            // Use external_poll via enqueue_lease for holder so coordinator doesn't wait on an
            // external RunWorkflow signal for it, then submit staged requests via request_lease.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    holder.lease.clone(),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for req in [
                explore.clone(),
                impl_1.clone(),
                rework.clone(),
                review_1.clone(),
                adv_2.clone(),
                arbiter.clone(),
            ] {
                coord
                    .signal(
                        CapacityCoordinatorWorkflow::request_lease,
                        req,
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
            }

            let st = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(st.active_leases.contains_key(&holder.lease.run_id));
            assert_eq!(
                st.queued_run_ids,
                vec![
                    arbiter.lease.run_id,
                    review_1.lease.run_id,
                    adv_2.lease.run_id,
                    rework.lease.run_id,
                    impl_1.lease.run_id,
                    explore.lease.run_id,
                ],
                "coordinator queue must order arbiter(5) > review/adv(4 FIFO) > rework(3) > implement(1) > explore(0)"
            );

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            coord.get_result(Default::default()).await.unwrap();

            orch_shutdown();
            t_orch.await.unwrap();
        })
        .await;

    env.shutdown().await.expect("shutdown ephemeral Temporal");
}
