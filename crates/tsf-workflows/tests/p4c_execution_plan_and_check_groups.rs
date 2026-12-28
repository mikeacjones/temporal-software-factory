#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowFetchHistoryOptions, WorkflowQueryOptions, WorkflowSignalOptions,
    WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::{
    CapacityBudget, CapacityGroupBudget, CliSlotKind, LeasePriority, LeaseRequest,
};
use tsf_policy::config::{AutonomyMode, ClimbDirection, RepoRole, RunnerPool};
use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile, SessionTurnState};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, ResourceAllocation, RunnerCapability,
    RunnerIsolationProfile,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::id::RunId;
use tsf_policy::triage::BaseCheckResult;
use tsf_policy::trigger::{
    BrakePublicationStatus, PublicationReceipt, deterministic_brake_external_id,
    resolve_brake_publication_policy,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    CheckStepResult, ClimbBaseScoreSnapshot, ClimbCheckMeasurement, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, ExecuteInteractiveTurnInput, ExecuteInteractiveTurnOutput,
    FinalizeClimbCheckOutcomeInput, FinalizeClimbCheckOutcomeOutput, LookupBaseCheckCacheInput,
    LookupClimbBaseScoreInput, MarkSessionTurnFailedInput, MarkSessionTurnFailedOutput,
    MarkSessionTurnInterruptedInput, MarkSessionTurnInterruptedOutput, PersistBrakeOutcomeInput,
    PersistBrakeOutcomeOutput, PublishBrakeInput, PublishBrakeOutput, PublishCheckEffectsInput,
    PublishCheckEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    RecordBrakePublicationExhaustedInput, RecordBrakePublicationExhaustedOutput,
    RecordClimbBaseScoreInput, ResolveExecutionPlanInput, ResolveExecutionPlanOutput,
    ResolvedCheckGroupPlan,
};
use tsf_workflows::coordinator::{
    CapacityCoordinatorWorkflow, CoordinatorInput, CoordinatorStatus, WorkflowLeaseRequest,
};
use tsf_workflows::run::{
    MAX_STALE_EXECUTION_PLAN_READMISSIONS, RunCheckTaskInput, RunTaskKind, RunWorkflow,
    RunWorkflowInput, STALE_EXECUTION_PLAN_ERROR_TYPE,
};
use tsf_workflows::scheduled::{
    ScheduledPostMergeBaseCheckInput, ScheduledTaskKind, ScheduledTriggerInput,
    ScheduledTriggerWorkflow,
};
use tsf_workflows::session_turn::{
    InteractiveTurnWorkflow, InteractiveTurnWorkflowInput, session_turn_workflow_id,
};
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

fn sample_plan(
    platform_id: &str,
    platform_rev: &str,
    image_rev: &str,
    capacity_group: &str,
    memory_mib: u64,
    caps: &[&str],
) -> ResolvedExecutionPlan {
    ResolvedExecutionPlan {
        platform_id: PlatformId(platform_id.to_string()),
        platform_revision: platform_rev.to_string(),
        image_revision: image_rev.to_string(),
        capabilities: caps
            .iter()
            .map(|c| RunnerCapability((*c).to_string()))
            .collect(),
        allocation: ResourceAllocation {
            memory_mib,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId(capacity_group.to_string()),
        task_queue: RUNNER_LINUX_TASK_QUEUE.to_string(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(30),
        model_candidates: Vec::new(),
    }
}

fn unified_128gib_budget() -> CapacityBudget {
    let mut groups = BTreeMap::new();
    groups.insert(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 49_152,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12_288,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "studio-macos".to_string(),
        CapacityGroupBudget {
            memory_mib: 49_152,
            max_concurrent_runs: 2,
            is_macos_guest: true,
        },
    );
    CapacityBudget {
        total_ram_gib: 128,
        host_reserve_gib: 32,
        linux_pool_gib: 48,
        macos_slot_gib: 24,
        macos_slots: 2,
        max_concurrent_agy: 2,
        max_concurrent_claude: 2,
        max_concurrent_codex: 2,
        trusted_macos_release_slots: 1,
        trusted_macos_release_ram_gib: 16,
        capacity_groups: groups,
    }
}

#[derive(Default)]
struct P4cTestState {
    resolve_inputs: Vec<ResolveExecutionPlanInput>,
    check_inputs: Vec<ExecuteCheckRunInput>,
    turn_inputs: Vec<ExecuteInteractiveTurnInput>,
    persisted: Vec<PersistBrakeOutcomeInput>,
    published: Vec<PublishBrakeInput>,
    reap_calls: usize,
    /// Number of initial `execute_check_run` calls that fail closed with `StaleExecutionPlan`.
    stale_check_failures_remaining: usize,
    /// Number of initial `execute_interactive_turn` calls that fail closed with `StaleExecutionPlan`.
    stale_turn_failures_remaining: usize,
    /// When `true`, `resolve_execution_plan` returns two `.tsf.toml` v2 Check groups
    /// (`rust-and-web` + `playwright-e2e`).
    multi_group_v2: bool,
    /// Optional group name that should fail with captured `artifacts_on_failure`.
    fail_group_name: Option<String>,
    /// When `true`, `lookup_base_check_cache` returns `None` (cache miss) to exercise Gate-5 base checks.
    base_cache_miss: bool,
    /// When `Some(new_plat)`, re-admission calls (`rev_num > 1`) for `playwright-e2e` return
    /// `new_plat` as its `platform_id` so we verify aggregate Brake summaries report the ACTUAL
    /// executed platform (P2 #3)!
    readmit_playwright_platform_id: Option<String>,
    /// Recorded `record_climb_base_score` calls.
    recorded_climb_base_scores: Vec<RecordClimbBaseScoreInput>,
    /// Recorded `finalize_climb_check_outcome` calls.
    finalized_climbs: Vec<FinalizeClimbCheckOutcomeInput>,
}

#[derive(Clone)]
struct P4cTestActivities {
    state: Arc<Mutex<P4cTestState>>,
}

#[activities]
impl P4cTestActivities {
    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ResolveExecutionPlanInput,
    ) -> Result<ResolveExecutionPlanOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        let rev_num = st.resolve_inputs.len() + 1;
        st.resolve_inputs.push(input.clone());
        let multi = st.multi_group_v2;
        let readmit_plat = st.readmit_playwright_platform_id.clone();
        drop(st);

        let rev = format!("sha256:plat-rev-{rev_num}");
        let img = format!("sha256:img-rev-{rev_num}");

        if multi && input.task_kind == tsf_workflows::activities::ExecutionPlanTaskKind::Check {
            let g1_platform_id = if rev_num > 1
                && let Some(ref updated) = readmit_plat
            {
                updated.as_str()
            } else {
                "studio-linux-base"
            };
            let g1_plan = sample_plan(
                g1_platform_id,
                &rev,
                &img,
                "studio-linux",
                16_384,
                &["linux", "rust", "python3", "node22"],
            );
            let g2_platform_id = if rev_num > 1
                && let Some(ref updated) = readmit_plat
            {
                updated.as_str()
            } else {
                "studio-linux-web"
            };
            let g2_plan = sample_plan(
                g2_platform_id,
                &rev,
                &img,
                "studio-linux",
                16_384,
                &["linux", "rust", "node22", "playwright-chromium"],
            );
            return Ok(ResolveExecutionPlanOutput {
                plan: g1_plan.clone(),
                check_groups: vec![
                    ResolvedCheckGroupPlan {
                        name: "rust-and-web".to_string(),
                        plan: g1_plan,
                        artifacts_on_failure: Vec::new(),
                    },
                    ResolvedCheckGroupPlan {
                        name: "playwright-e2e".to_string(),
                        plan: g2_plan,
                        artifacts_on_failure: vec![
                            "web/test-results/**".to_string(),
                            "web/playwright-report/**".to_string(),
                        ],
                    },
                ],
            });
        }

        let plan = sample_plan(
            "studio-linux-web",
            &rev,
            &img,
            "studio-linux",
            12_288,
            &["linux", "rust", "node22"],
        );
        Ok(ResolveExecutionPlanOutput {
            plan,
            check_groups: Vec::new(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let (should_fail_stale, fail_group_name) = {
            let mut st = self.state.lock().unwrap();
            st.check_inputs.push(input.clone());
            let stale = if st.stale_check_failures_remaining > 0 {
                st.stale_check_failures_remaining -= 1;
                true
            } else {
                false
            };
            (stale, st.fail_group_name.clone())
        };

        if should_fail_stale {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(
                    "image_revision drifted between admission and launch",
                )
                .type_name(STALE_EXECUTION_PLAN_ERROR_TYPE.to_string())
                .non_retryable(true)
                .build(),
            )));
        }

        let group_name = input.check_group_name.clone();
        let failed = group_name.is_some() && group_name == fail_group_name;
        if failed {
            return Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: "cfg-v2-groups".into(),
                flaky_reruns_allowed: 0,
                failing_step: Some("e2e".into()),
                exit_code: Some(1),
                raw_excerpt: "playwright assertion failed".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 340,
                step_results: vec![CheckStepResult {
                    name: "e2e".into(),
                    passed: false,
                    exit_code: Some(1),
                    duration_ms: 340,
                }],
                archive_path: None,
                started_at_ms: 1_766_400_001_000,
                finished_at_ms: 1_766_400_001_340,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: Some(4),
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: group_name,
                failure_artifact_paths: vec![
                    "web/test-results/trace.zip".into(),
                    "web/playwright-report/index.html".into(),
                ],
            });
        }

        // Emit a deterministic climb measurement when `climb_name` is set so climb baseline
        // multi-group workflow tests exercise real base measurement aggregation.
        let climb_measurement = input.climb_name.as_ref().map(|cname| ClimbCheckMeasurement {
            climb_name: cname.clone(),
            direction: ClimbDirection::Maximize,
            min_delta: 0.01,
            target_score: None,
            samples: if input.is_base_check {
                vec![100.0, 101.0, 102.0]
            } else {
                vec![110.0, 111.0, 112.0]
            },
            median_score: if input.is_base_check { 101.0 } else { 111.0 },
            unit: "ops/s".into(),
        });

        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-v2-groups".into(),
            flaky_reruns_allowed: 0,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: format!("group {:?} green", group_name),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 120,
            step_results: vec![CheckStepResult {
                name: group_name
                    .clone()
                    .unwrap_or_else(|| "unit".into()),
                passed: true,
                exit_code: Some(0),
                duration_ms: 120,
            }],
            archive_path: None,
            started_at_ms: 1_766_400_000_000,
            finished_at_ms: 1_766_400_000_120,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement,
            executed_tests: Some(10),
            perf_guard_results: Vec::new(),
            perf_evidence: None,
            verified_companions: Vec::new(),
            check_group_name: group_name,
            failure_artifact_paths: Vec::new(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    async fn reap_and_classify_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        self.state.lock().unwrap().reap_calls += 1;
        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: tsf_policy::triage::RunnerFailureKind::RunnerReaped,
            container_removed: true,
            detail: input.error_detail,
        })
    }

    #[activity(definition = tsf_workflows::activities::LookupBaseCheckCache)]
    async fn lookup_base_check_cache(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: LookupBaseCheckCacheInput,
    ) -> Result<Option<BaseCheckResult>, ActivityError> {
        if self.state.lock().unwrap().base_cache_miss {
            return Ok(None);
        }
        Ok(Some(BaseCheckResult::Passed))
    }

    #[activity(definition = tsf_workflows::activities::LookupClimbBaseScore)]
    async fn lookup_climb_base_score(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: LookupClimbBaseScoreInput,
    ) -> Result<Option<ClimbBaseScoreSnapshot>, ActivityError> {
        Ok(None)
    }

    #[activity(definition = tsf_workflows::activities::RecordClimbBaseScore)]
    async fn record_climb_base_score(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RecordClimbBaseScoreInput,
    ) -> Result<bool, ActivityError> {
        self.state.lock().unwrap().recorded_climb_base_scores.push(input);
        Ok(true)
    }

    #[activity(definition = tsf_workflows::activities::FinalizeClimbCheckOutcome)]
    async fn finalize_climb_check_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FinalizeClimbCheckOutcomeInput,
    ) -> Result<FinalizeClimbCheckOutcomeOutput, ActivityError> {
        self.state.lock().unwrap().finalized_climbs.push(input);
        Ok(FinalizeClimbCheckOutcomeOutput {
            accepted: true,
            discarded: false,
            dead_end_recorded: false,
            climb_result_event_id: Some(1),
            check_run_id: Some(1),
            improvement: Some(10.0),
            base_score: Some(101.0),
            candidate_score: Some(111.0),
            unit: Some("ops/s".into()),
            summary: "climb baseline multi-group passed".into(),
        })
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
            base_cache_written: false,
            pinned_comment_id: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PersistBrakeOutcome)]
    async fn persist_brake_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PersistBrakeOutcomeInput,
    ) -> Result<PersistBrakeOutcomeOutput, ActivityError> {
        let external_id = deterministic_brake_external_id(
            &input.effects.project_id,
            &input.effects.workitem_id,
            &input.effects.run_id.to_string(),
        );
        let policy = resolve_brake_publication_policy(
            input.repo_role.unwrap_or(RepoRole::Primary),
            input.effects.is_base_check,
            input.is_base_comparison,
            input.publish_base_checks_override.unwrap_or(false),
        );
        let run_id = input.effects.run_id;
        self.state.lock().unwrap().persisted.push(input);
        Ok(PersistBrakeOutcomeOutput {
            run_id,
            external_id,
            policy,
            ledger_recorded: true,
            base_cache_written: false,
            already_published: false,
            receipt: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishBrake)]
    async fn publish_brake(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishBrakeInput,
    ) -> Result<PublishBrakeOutput, ActivityError> {
        self.state.lock().unwrap().published.push(input.clone());
        Ok(PublishBrakeOutput {
            run_id: input.run_id,
            external_id: input.external_id.clone(),
            status: BrakePublicationStatus::Published,
            receipt: Some(PublicationReceipt {
                external_id: input.external_id,
                external_check_id: Some("chk-1".into()),
                context_name: "tsf/check".into(),
                published_sha: input.head_sha,
                published_at_ms: 1_766_400_002_000,
            }),
            check_run_id: Some(1),
            pinned_comment_id: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::RecordBrakePublicationExhausted)]
    async fn record_brake_publication_exhausted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RecordBrakePublicationExhaustedInput,
    ) -> Result<RecordBrakePublicationExhaustedOutput, ActivityError> {
        Ok(RecordBrakePublicationExhaustedOutput {
            run_id: input.run_id,
            external_id: input.external_id,
            status: BrakePublicationStatus::Exhausted,
            inbox_event_recorded: true,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteInteractiveTurn)]
    async fn execute_interactive_turn(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteInteractiveTurnInput,
    ) -> Result<ExecuteInteractiveTurnOutput, ActivityError> {
        let should_fail_stale = {
            let mut st = self.state.lock().unwrap();
            st.turn_inputs.push(input.clone());
            if st.stale_turn_failures_remaining > 0 {
                st.stale_turn_failures_remaining -= 1;
                true
            } else {
                false
            }
        };
        if should_fail_stale {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder("platform drifted before interactive turn launch")
                    .type_name(STALE_EXECUTION_PLAN_ERROR_TYPE.to_string())
                    .non_retryable(true)
                    .build(),
            )));
        }
        Ok(ExecuteInteractiveTurnOutput {
            session_id: input.session_id,
            turn_id: input.turn_id,
            run_id: input.run_id,
            state: SessionTurnState::Completed,
            cli_session_ref: Some("cli-p4c".into()),
            continuation_sha256: Some("sha-p4c".into()),
            resumed_from_summary: false,
            fallback_reason: None,
            committed_events: 2,
            yielded_awaiting_operator: false,
            yield_reason: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::MarkSessionTurnInterrupted)]
    async fn mark_session_turn_interrupted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: MarkSessionTurnInterruptedInput,
    ) -> Result<MarkSessionTurnInterruptedOutput, ActivityError> {
        Ok(MarkSessionTurnInterruptedOutput { transitioned: true })
    }

    #[activity(definition = tsf_workflows::activities::MarkSessionTurnFailed)]
    async fn mark_session_turn_failed(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: MarkSessionTurnFailedInput,
    ) -> Result<MarkSessionTurnFailedOutput, ActivityError> {
        Ok(MarkSessionTurnFailedOutput { transitioned: true })
    }
}

async fn start_env() -> WorkflowEnvironment<temporalio_sdk::testing::LocalServer> {
    WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal dev server")
}

/// Deliverable 3(a): `RunWorkflow` records `ResolveExecutionPlan` in Temporal history BEFORE
/// requesting capacity (with `capacity_group` + `memory_mib`), re-admits cleanly on
/// `StaleExecutionPlan` drift, and fails closed cleanly after `MAX_STALE_EXECUTION_PLAN_READMISSIONS`
/// drift retries!
#[tokio::test]
async fn run_workflow_records_plan_before_admission_and_handles_stale_plan_drift() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        stale_check_failures_remaining: 1,
        ..Default::default()
    }));
    let activities = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_activities(activities.clone())
            .build(),
    )
    .expect("orch worker");
    let mut runner_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(activities)
            .build(),
    )
    .expect("runner worker");

    let orch_handle = orch_worker.shutdown_handle();
    let runner_handle = runner_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            // Start unified 128 GiB coordinator.
            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            // Case 1: Single drift -> releases lease, re-resolves fresh revision, re-admits, succeeds!
            let run_id_1 = RunId::from_parts(1_766_400_000_001, 1);
            let wf_1 = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: run_id_1,
                        workitem_id: Some("workitem/mikeacjones/shelfarr/pr/10".into()),
                        project_id: "shelfarr".into(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "shelfarr".into(),
                            git_host: None,
                            head_sha: "abc123".into(),
                            base_sha: Some("base000".into()),
                            pr_number: Some(10),
                            is_base_check: false,
                            pool: RunnerPool::LinuxStandard,
                            timeout_minutes: Some(20),
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            priority: LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                            config_source_ref: None,
                        }),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_id_1.workflow_id())
                        .build(),
                )
                .await
                .expect("start run 1");

            let out_1 = wf_1.get_result(Default::default()).await.expect("run 1 result");
            assert!(out_1.succeeded, "re-admitted run must succeed after single drift");
            assert!(out_1.lease_released, "lease must be released");

            // Inspect Temporal workflow history to PROVE ResolveExecutionPlan happened strictly
            // BEFORE the first request_lease signal to CapacityCoordinatorWorkflow!
            let history_bytes = wf_1
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .expect("fetch run 1 history");
            let history_json = String::from_utf8(history_bytes).expect("utf8 history json");
            let resolve_pos = history_json
                .find("resolve_execution_plan")
                .expect("resolve_execution_plan must be recorded in RunWorkflow history");
            let lease_pos = history_json
                .find("request_lease")
                .expect("request_lease must be recorded in RunWorkflow history");
            assert!(
                resolve_pos < lease_pos,
                "ResolveExecutionPlan MUST be recorded in Temporal history BEFORE capacity admission (resolve_pos={resolve_pos}, lease_pos={lease_pos})"
            );

            {
                let st = state.lock().unwrap();
                assert_eq!(st.resolve_inputs.len(), 2, "must re-resolve after drift");
                assert_eq!(st.check_inputs.len(), 2, "1st drifted + 2nd succeeded");
                assert_eq!(
                    st.check_inputs[0]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .image_revision,
                    "sha256:img-rev-1"
                );
                assert_eq!(
                    st.check_inputs[1]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .image_revision,
                    "sha256:img-rev-2"
                );
                assert_eq!(
                    st.reap_calls, 0,
                    "StaleExecutionPlan drift must NOT invoke orphan reaper (zero container launched)"
                );
            }

            // Case 2: Persistent drift exceeding MAX_STALE_EXECUTION_PLAN_READMISSIONS fails closed!
            {
                let mut st = state.lock().unwrap();
                st.resolve_inputs.clear();
                st.check_inputs.clear();
                st.stale_check_failures_remaining = MAX_STALE_EXECUTION_PLAN_READMISSIONS + 5;
            }
            let run_id_2 = RunId::from_parts(1_766_400_000_002, 2);
            let wf_2 = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: run_id_2,
                        workitem_id: Some("workitem/mikeacjones/shelfarr/pr/11".into()),
                        project_id: "shelfarr".into(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "shelfarr".into(),
                            git_host: None,
                            head_sha: "def456".into(),
                            base_sha: Some("base000".into()),
                            pr_number: Some(11),
                            is_base_check: false,
                            pool: RunnerPool::LinuxStandard,
                            timeout_minutes: Some(20),
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            priority: LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                            config_source_ref: None,
                        }),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_id_2.workflow_id())
                        .build(),
                )
                .await
                .expect("start run 2");

            let out_2 = wf_2.get_result(Default::default()).await.expect("run 2 result");
            assert!(!out_2.succeeded, "persistent drift MUST fail closed");
            assert!(out_2.lease_released, "lease MUST be released on fail-closed");
            assert!(
                out_2
                    .error_summary
                    .as_deref()
                    .unwrap_or("")
                    .contains("StaleExecutionPlan"),
                "error_summary must report StaleExecutionPlan: {:?}",
                out_2.error_summary
            );

            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.check_inputs.len(),
                    MAX_STALE_EXECUTION_PLAN_READMISSIONS + 1,
                    "bounded re-admissions = 1 initial + MAX_STALE_EXECUTION_PLAN_READMISSIONS"
                );
                assert_eq!(st.reap_calls, 0);
            }

            // Coordinator has 0 leaked active leases!
            let coord_status: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query coordinator");
            assert!(
                coord_status.active_leases.is_empty(),
                "zero leaked leases after drift retries"
            );
            assert_eq!(coord_status.total_acquired, coord_status.total_released);

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            runner_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

/// Deliverable 3(b): `WorkItemWorkflow` executes a multi-group `.tsf.toml` v2 Check
/// (`rust-and-web` + `playwright-e2e`) sequentially as separate admitted Runs and publishes ONE
/// aggregate `tsf/check` verdict containing per-group summary details (both pass & failure with
/// captured `artifacts_on_failure`)!
#[tokio::test]
async fn workitem_executes_v2_check_groups_sequentially_and_publishes_single_aggregate_brake() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        multi_group_v2: true,
        fail_group_name: Some("playwright-e2e".into()),
        ..Default::default()
    }));
    let activities = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(activities.clone())
            .build(),
    )
    .expect("orch worker");
    let mut runner_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(activities)
            .build(),
    )
    .expect("runner worker");

    let orch_handle = orch_worker.shutdown_handle();
    let runner_handle = runner_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let wi_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 42);
            let wi_handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
                        kind: WorkItemKind::PrReview,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxHeavy,
                        max_project_workitems: 2,
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        enable_check_execution: true,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        operator_login: "mikeacjones".into(),
                        continue_as_new_event_threshold: None,
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id).build(),
                )
                .await
                .expect("start workitem");

            // Push PR head SHA -> runs `rust-and-web` (PASS) then `playwright-e2e` (FAIL with artifacts).
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p4c-fail-1".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-v2-fail".into(),
                        pr_number: Some(42),
                        head_sha: Some("sha-v2-fail".into()),
                        base_sha: Some("base-001".into()),
                        head_branch: Some("feat/p4c-v2".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("deliver trigger");

            // Wait until ONE aggregate Brake publication is recorded.
            for _ in 0..80 {
                if !state.lock().unwrap().published.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.check_inputs.len(),
                    2,
                    "both Check groups must execute as separate atomic Runs"
                );
                assert_eq!(
                    st.check_inputs[0].check_group_name.as_deref(),
                    Some("rust-and-web")
                );
                assert_eq!(
                    st.check_inputs[1].check_group_name.as_deref(),
                    Some("playwright-e2e")
                );
                assert_eq!(
                    st.check_inputs[0]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .platform_id
                        .as_str(),
                    "studio-linux-base"
                );
                assert_eq!(
                    st.check_inputs[1]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .platform_id
                        .as_str(),
                    "studio-linux-web"
                );
                assert_ne!(
                    st.check_inputs[0].run_id, st.check_inputs[1].run_id,
                    "each Check group executes as its own atomic child RunWorkflow"
                );
                assert_eq!(
                    st.persisted.len(),
                    1,
                    "MUST persist exactly ONE aggregate Brake outcome"
                );
                assert_eq!(
                    st.published.len(),
                    1,
                    "MUST publish exactly ONE aggregate tsf/check verdict"
                );
                let pub_req = &st.published[0];
                assert_eq!(pub_req.conclusion, CheckRunConclusion::Failure);
                assert!(
                    pub_req.summary.contains("Check groups (1/2 passed)"),
                    "aggregate summary must report group counts: {}",
                    pub_req.summary
                );
                assert!(
                    pub_req.summary.contains("`rust-and-web`: **PASS**"),
                    "summary must include rust-and-web PASS: {}",
                    pub_req.summary
                );
                assert!(
                    pub_req.summary.contains("`playwright-e2e`: **FAIL**"),
                    "summary must include playwright-e2e FAIL: {}",
                    pub_req.summary
                );
                assert!(
                    pub_req.summary.contains("web/test-results/trace.zip"),
                    "summary must surface captured artifacts_on_failure: {}",
                    pub_req.summary
                );
            }

            // Now push a green SHA where BOTH groups pass -> ONE aggregate Success Brake!
            {
                let mut st = state.lock().unwrap();
                st.fail_group_name = None;
                st.check_inputs.clear();
                st.persisted.clear();
                st.published.clear();
            }
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p4c-pass-2".into(),
                        event_type: "pull_request".into(),
                        action: Some("synchronize".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-v2-pass".into(),
                        pr_number: Some(42),
                        head_sha: Some("sha-v2-pass".into()),
                        base_sha: Some("base-001".into()),
                        head_branch: Some("feat/p4c-v2".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("deliver green trigger");

            for _ in 0..80 {
                if !state.lock().unwrap().published.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            {
                let st = state.lock().unwrap();
                assert_eq!(st.check_inputs.len(), 2);
                assert_eq!(st.persisted.len(), 1);
                assert_eq!(st.published.len(), 1);
                assert_eq!(st.published[0].conclusion, CheckRunConclusion::Success);
                assert!(st.published[0].summary.contains("Check groups (2/2 passed)"));
                assert!(st.published[0].summary.contains("`rust-and-web`: **PASS**"));
                assert!(st.published[0].summary.contains("`playwright-e2e`: **PASS**"));
            }

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p4c-close-3".into(),
                        event_type: "pull_request".into(),
                        action: Some("closed".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "closed".into(),
                        pr_number: Some(42),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("close workitem");
            let _ = wi_handle.get_result(Default::default()).await;

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            runner_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

/// Deliverable 3(c): `InteractiveTurnWorkflow` resolves `ResolvedExecutionPlan` BEFORE capacity
/// admission, passes `resolved_plan` into `ExecuteInteractiveTurn`, re-admits cleanly on
/// `StaleExecutionPlan` drift, and unconditionally releases its coordinator lease!
#[tokio::test]
async fn interactive_turn_workflow_resolves_plan_and_readmits_on_drift() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        stale_turn_failures_remaining: 1,
        ..Default::default()
    }));
    let activities = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<InteractiveTurnWorkflow>()
            .unwrap()
            .register_activities(activities)
            .build(),
    )
    .expect("orch worker");

    let orch_handle = orch_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let run_id = RunId::from_parts(1_766_400_000_099, 99);
            let wf_id = session_turn_workflow_id("ses_p4c", "trn_p4c");
            let turn_handle = client
                .start_workflow(
                    InteractiveTurnWorkflow::run,
                    InteractiveTurnWorkflowInput {
                        session_id: "ses_p4c".into(),
                        turn_id: "trn_p4c".into(),
                        run_id,
                        project_id: Some("shelfarr".into()),
                        profile: SessionProfile::RepoOnboarding,
                        execution_mode: SessionExecutionMode::DisposableRunner,
                        harness: "agy".into(),
                        adapter_mode: None,
                        model: None,
                        prompt: "inspect CI workflows".into(),
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: CliSlotKind::Agy,
                        max_duration_secs: Some(300),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .expect("start interactive turn");

            let out = turn_handle
                .get_result(Default::default())
                .await
                .expect("turn result");
            assert_eq!(out.state, SessionTurnState::Completed);
            assert!(out.lease_acquired);
            assert!(out.lease_released);

            let history_bytes = turn_handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .expect("fetch turn history");
            let history_json = String::from_utf8(history_bytes).expect("utf8 json");
            let resolve_pos = history_json
                .find("resolve_execution_plan")
                .expect("resolve_execution_plan in history");
            let lease_pos = history_json
                .find("request_workflow_lease")
                .expect("request_workflow_lease in history");
            assert!(
                resolve_pos < lease_pos,
                "InteractiveTurnWorkflow must resolve plan BEFORE requesting capacity lease"
            );

            {
                let st = state.lock().unwrap();
                assert_eq!(st.resolve_inputs.len(), 2, "initial + 1 drift re-resolution");
                assert_eq!(st.turn_inputs.len(), 2);
                assert_eq!(
                    st.turn_inputs[0]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .platform_revision,
                    "sha256:plat-rev-1"
                );
                assert_eq!(
                    st.turn_inputs[1]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .platform_revision,
                    "sha256:plat-rev-2"
                );
            }

            let coord_status: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query coordinator");
            assert!(coord_status.active_leases.is_empty());

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            let _ = w1.await;
        })
        .await;
}


/// Deliverable 3(d): Unified 128 GiB `CapacityCoordinatorWorkflow` admits `studio-linux` +
/// `studio-linux-vm` (`12288 MiB`, `max_concurrent_runs = 1`) + `studio-macos` +
/// `trusted_macos_release` strictly within the `96 GiB` active ceiling and preserves
/// `capacity_group` + `memory_mib` on `ActiveLease`!
#[tokio::test]
async fn unified_128gib_coordinator_enforces_96gib_ceiling_and_resource_groups() {
    let env = start_env().await;
    let client = env.client().clone();

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .build(),
    )
    .expect("orch worker");
    let orch_handle = orch_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            // Submit leases across ALL 4 domains targeting `COORDINATOR_WORKFLOW_ID` (wait: target
            // must be an existing workflow so coordinator's grant signal succeeds — use `acquire_lease`
            // or a helper workflow? No: `CapacityCoordinatorWorkflow` signals `target_workflow_id`
            // with `lease_granted` and reclaims the lease if the target workflow doesn't exist!
            // So test BOTH `CapacityAdmissionState` live inside `CapacityCoordinatorWorkflow` via
            // `acquire_lease` (verifying `ActiveLease` round-tripping of `capacity_group` + `memory_mib`)
            // AND via `request_workflow_lease` targeting real `InteractiveTurnWorkflow` / coordinator!).
            // Wait: `CapacityCoordinatorWorkflow` itself ignores unknown signals? No, Temporal rejects
            // unhandled signals. So let's use `acquire_lease` to hold the first 4 leases (total 92 GiB)
            // and verify exact `ActiveLease` round-trip + admission state!
            let r_linux_1 = RunId::from_parts(1_766_400_100_001, 1);
            let r_linux_2 = RunId::from_parts(1_766_400_100_002, 2);
            let r_linux_vm_1 = RunId::from_parts(1_766_400_100_003, 3);
            let r_macos_1 = RunId::from_parts(1_766_400_100_004, 4);
            let r_macos_2 = RunId::from_parts(1_766_400_100_005, 5);
            let r_release = RunId::from_parts(1_766_400_100_006, 6);
            let r_linux_vm_2 = RunId::from_parts(1_766_400_100_007, 7);
            let r_overflow = RunId::from_parts(1_766_400_100_008, 8);

            // 1. Acquire:
            //    - studio-linux: 16 GiB (16384 MiB)
            //    - studio-linux-vm: 12 GiB (12288 MiB) (max_concurrent_runs = 1)
            //    - studio-macos x2: 24 GiB + 24 GiB = 48 GiB (Apple EULA 2-VM cap; studio-linux-vm does NOT count!)
            //    - trusted_macos_release: 16 GiB (16384 MiB)
            //    Total = 16 + 12 + 48 + 16 = 92 GiB <= 96 GiB ceiling!
            let direct_leases = vec![
                tsf_workflows::coordinator::ActiveLease {
                    run_id: r_linux_1,
                    pool: "linux-heavy".into(),
                    workitem_id: Some("wi-1".into()),
                    project_id: "shelfarr".into(),
                    ram_gib: 16,
                    cli_slot: None,
                    priority: LeasePriority::P1,
                    maintenance_barrier: false,
                    trusted_macos_release: false,
                    owner_workflow_id: None,
                    capacity_group: Some("studio-linux".into()),
                    memory_mib: Some(16_384),
                },
                tsf_workflows::coordinator::ActiveLease {
                    run_id: r_linux_vm_1,
                    pool: "linux-heavy".into(),
                    workitem_id: Some("wi-2".into()),
                    project_id: "shelfarr".into(),
                    ram_gib: 12,
                    cli_slot: None,
                    priority: LeasePriority::P1,
                    maintenance_barrier: false,
                    trusted_macos_release: false,
                    owner_workflow_id: None,
                    capacity_group: Some("studio-linux-vm".into()),
                    memory_mib: Some(12_288),
                },
                tsf_workflows::coordinator::ActiveLease {
                    run_id: r_macos_1,
                    pool: "macos-xcode".into(),
                    workitem_id: Some("wi-3".into()),
                    project_id: "spokenshelf".into(),
                    ram_gib: 24,
                    cli_slot: None,
                    priority: LeasePriority::P1,
                    maintenance_barrier: false,
                    trusted_macos_release: false,
                    owner_workflow_id: None,
                    capacity_group: Some("studio-macos".into()),
                    memory_mib: Some(24_576),
                },
                tsf_workflows::coordinator::ActiveLease {
                    run_id: r_macos_2,
                    pool: "macos-xcode".into(),
                    workitem_id: Some("wi-4".into()),
                    project_id: "spokenshelf".into(),
                    ram_gib: 24,
                    cli_slot: None,
                    priority: LeasePriority::P1,
                    maintenance_barrier: false,
                    trusted_macos_release: false,
                    owner_workflow_id: None,
                    capacity_group: Some("studio-macos".into()),
                    memory_mib: Some(24_576),
                },
                tsf_workflows::coordinator::ActiveLease {
                    run_id: r_release,
                    pool: "macos-xcode".into(),
                    workitem_id: None,
                    project_id: "spokenshelf".into(),
                    ram_gib: 16,
                    cli_slot: None,
                    priority: LeasePriority::P3,
                    maintenance_barrier: false,
                    trusted_macos_release: true,
                    owner_workflow_id: None,
                    capacity_group: None,
                    memory_mib: Some(16_384),
                },
            ];
            for lease in direct_leases {
                coord_handle
                    .signal(
                        CapacityCoordinatorWorkflow::acquire_lease,
                        lease,
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .expect("acquire direct lease");
            }

            // 2. Request a 2nd `studio-linux-vm` lease (must QUEUE because max_concurrent_runs = 1
            //    AND 92 + 12 = 104 GiB > 96 GiB!) and an 8 GiB `studio-linux` lease (must QUEUE
            //    because 92 + 8 = 100 GiB > 96 GiB!).
            for (rid, group, mib) in [
                (r_linux_vm_2, "studio-linux-vm", 12_288u32),
                (r_overflow, "studio-linux", 8_192u32),
            ] {
                coord_handle
                    .signal(
                        CapacityCoordinatorWorkflow::request_workflow_lease,
                        WorkflowLeaseRequest {
                            lease: LeaseRequest {
                                run_id: rid,
                                pool: RunnerPool::LinuxStandard,
                                cli_slot: None,
                                fallback_cli_slot: None,
                                workitem_id: Some(format!("wi-{rid}")),
                                project_id: "other-proj".into(),
                                max_project_workitems: 2,
                                priority: LeasePriority::P1,
                                maintenance_barrier: false,
                                trusted_macos_release: false,
                                capacity_group: Some(group.into()),
                                memory_mib: Some(mib),
                            },
                            target_workflow_id: rid.workflow_id(),
                        },
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .expect("enqueue blocked request");
            }

            let status: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query status");

            assert_eq!(status.active_leases.len(), 5, "all 5 leases fit in 92/96 GiB");
            assert_eq!(
                status.active_leases[&r_linux_vm_1].capacity_group.as_deref(),
                Some("studio-linux-vm"),
                "ActiveLease must preserve capacity_group"
            );
            assert_eq!(
                status.active_leases[&r_linux_vm_1].memory_mib,
                Some(12_288),
                "ActiveLease must preserve memory_mib"
            );
            assert_eq!(
                status.active_leases[&r_macos_1].capacity_group.as_deref(),
                Some("studio-macos")
            );
            assert_eq!(
                status.used_macos_gib, 48,
                "only macOS guest leases count toward macOS RAM (excluding studio-linux-vm and trusted_macos_release)"
            );
            assert_eq!(
                status.queued_run_ids,
                vec![r_linux_vm_2, r_overflow],
                "both over-ceiling / max_concurrent_runs=1 requests MUST remain queued!"
            );

            // Also verify 4 GiB fits within the remaining 4 GiB (92 + 4 = 96 GiB exact ceiling!)
            let _ = r_linux_2;
            let mut pure_state =
                tsf_policy::capacity::CapacityAdmissionState::new(unified_128gib_budget());
            for lease in status.active_leases.values() {
                pure_state.insert_active_direct(tsf_policy::capacity::GrantedLease {
                    run_id: lease.run_id,
                    pool: tsf_policy::capacity::parse_runner_pool_name(&lease.pool),
                    ram_gib: lease.ram_gib,
                    cli_slot: lease.cli_slot,
                    requested_cli_slot: lease.cli_slot,
                    workitem_id: lease.workitem_id.clone(),
                    project_id: lease.project_id.clone(),
                    priority: lease.priority,
                    maintenance_barrier: lease.maintenance_barrier,
                    trusted_macos_release: lease.trusted_macos_release,
                    capacity_group: lease.capacity_group.clone(),
                    memory_mib: lease.memory_mib,
                });
            }
            assert_eq!(pure_state.used_total_ram_mib(), 92 * 1024);
            assert_eq!(pure_state.usable_ram_mib(), 96 * 1024);
            assert_eq!(pure_state.active_macos_guest_count(), 2);
            assert_eq!(pure_state.active_group_count("studio-linux-vm"), 1);

            // A 4096 MiB studio-linux run fits at exact 96 GiB ceiling; an additional 1 MiB does not!
            pure_state.enqueue(LeaseRequest {
                run_id: r_linux_2,
                pool: RunnerPool::LinuxStandard,
                cli_slot: None,
                fallback_cli_slot: None,
                workitem_id: Some("wi-fit".into()),
                project_id: "other-proj".into(),
                max_project_workitems: 2,
                priority: LeasePriority::P1,
                maintenance_barrier: false,
                trusted_macos_release: false,
                capacity_group: Some("studio-linux".into()),
                memory_mib: Some(4096),
            });
            let admitted = pure_state.admit_ready(false);
            assert_eq!(admitted.len(), 1);
            assert_eq!(admitted[0].run_id, r_linux_2);
            assert_eq!(pure_state.used_total_ram_mib(), 96 * 1024);

            // Cleanup queued waiters and shut down coordinator cleanly.
            for rid in [r_linux_vm_2, r_overflow] {
                coord_handle
                    .signal(
                        CapacityCoordinatorWorkflow::cancel_lease_request,
                        rid,
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .expect("cancel waiter");
            }
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            let _ = w1.await;
        })
        .await;
}


/// P1 #6: An already-running `CapacityCoordinatorWorkflow` started WITHOUT `studio-linux-vm`
/// keeps a Run targeting `studio-linux-vm` queued, and immediately admits it as soon as
/// `CapacityCoordinatorWorkflow::update_budget` reconciles the newly added `[[capacity_groups]]`!
#[tokio::test]
async fn live_coordinator_update_budget_immediately_admits_newly_added_capacity_group() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState::default()));
    let acts = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_activities(acts.clone())
            .build(),
    )
    .expect("orch worker");
    let mut linux_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(acts)
            .build(),
    )
    .expect("linux worker");

    let orch_handle = orch_worker.shutdown_handle();
    let linux_handle = linux_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { linux_worker.run().await });

            // 1. Start coordinator with legacy default budget (NO `studio-linux-vm` capacity group).
            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start legacy-budget coordinator");

            // 2. Start a RunWorkflow with an explicit `ResolvedExecutionPlan` targeting `studio-linux-vm`.
            let run_id = RunId::from_parts(1_766_500_000_001, 1);
            let vm_plan = sample_plan(
                "studio-linux-container-vm",
                "sha256:plat-vm-1",
                "sha256:img-vm-1",
                "studio-linux-vm",
                12_288,
                &["linux", "arm64", "docker-build"],
            );
            let run_handle = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id,
                        project_id: "shelfarr".into(),
                        workitem_id: Some("workitem/mikeacjones/shelfarr/pr/99".into()),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "shelfarr".into(),
                            git_host: None,
                            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                            base_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
                            pr_number: Some(99),
                            is_base_check: false,
                            pool: RunnerPool::LinuxHeavy,
                            timeout_minutes: Some(20),
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            priority: LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: Some(vm_plan),
                            check_group_name: Some("container-verify".into()),
                            config_source_ref: None,
                        }),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_id.workflow_id()).build(),
                )
                .await
                .expect("start RunWorkflow");

            // 3. Wait until coordinator shows `run_id` queued behind missing `studio-linux-vm`.
            let mut queued_observed = false;
            for _ in 0..40 {
                let status: CoordinatorStatus = coord_handle
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .expect("query coordinator");
                if status.queued_run_ids.contains(&run_id) {
                    queued_observed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                queued_observed,
                "Run targeting unconfigured studio-linux-vm must queue until update_budget arrives"
            );

            // 4. Signal `update_budget` with the live unified budget containing `studio-linux-vm`.
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::update_budget,
                    unified_128gib_budget(),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal update_budget");

            // 5. The queued Run MUST be admitted immediately and complete cleanly!
            let run_outcome = tokio::time::timeout(
                Duration::from_secs(15),
                run_handle.get_result(Default::default()),
            )
            .await
            .expect("RunWorkflow admitted and completed promptly after update_budget")
            .expect("RunWorkflow succeeded");
            assert_eq!(run_outcome.run_id, run_id);

            let final_status: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query final coordinator status");
            assert!(final_status.active_leases.is_empty());
            assert!(final_status.queued_run_ids.is_empty());
            assert_eq!(final_status.total_acquired, 1);
            assert_eq!(final_status.total_released, 1);

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            linux_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

/// P1 #7 (a): `ScheduledTriggerWorkflow` post-merge base check on a 2-group `.tsf.toml` v2 repo
/// MUST execute BOTH groups sequentially and FAIL when group 1 (`playwright-e2e`) fails even if
/// group 0 (`rust-and-web`) passes, publishing ONE aggregate `tsf/check` Brake verdict!
#[tokio::test]
async fn p1_7_scheduled_post_merge_base_check_runs_all_v2_groups_and_fails_on_group_1_failure() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        multi_group_v2: true,
        fail_group_name: Some("playwright-e2e".into()),
        ..Default::default()
    }));
    let acts = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<ScheduledTriggerWorkflow>()
            .unwrap()
            .register_activities(acts.clone())
            .build(),
    )
    .expect("orch worker");
    let mut linux_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(acts)
            .build(),
    )
    .expect("linux worker");

    let orch_handle = orch_worker.shutdown_handle();
    let linux_handle = linux_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { linux_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let sched_handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "post-merge-base-check".into(),
                        project_id: "shelfarr".into(),
                        task_kind: ScheduledTaskKind::PostMergeBaseCheck(
                            ScheduledPostMergeBaseCheckInput {
                                owner: "mikeacjones".into(),
                                repo: "shelfarr".into(),
                                git_host: None,
                                base_sha: "base111111111111111111111111111111111111".into(),
                                pool: RunnerPool::LinuxHeavy,
                                autonomy_mode: AutonomyMode::HumanMerge,
                                publish_base_checks: Some(true),
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/shelfarr/post-merge-v2-groups",
                    )
                    .build(),
                )
                .await
                .expect("start ScheduledTriggerWorkflow");

            let out = tokio::time::timeout(
                Duration::from_secs(20),
                sched_handle.get_result(Default::default()),
            )
            .await
            .expect("scheduled post-merge base check completes promptly")
            .expect("scheduled workflow result");

            assert!(
                !out.succeeded,
                "post-merge base check MUST fail when group 1 fails even if group 0 passes"
            );
            assert_eq!(out.fault_code, Some(tsf_policy::fault::FaultCode::BaseBranchBroken));

            {
                let st = state.lock().unwrap();
                let group_names: Vec<Option<&str>> = st
                    .check_inputs
                    .iter()
                    .map(|c| c.check_group_name.as_deref())
                    .collect();
                assert_eq!(
                    group_names,
                    vec![Some("rust-and-web"), Some("playwright-e2e")],
                    "BOTH check groups MUST execute in declared order"
                );
                assert!(
                    st.check_inputs.iter().all(|c| c.is_base_check),
                    "both child check runs must be base checks"
                );
                assert_eq!(
                    st.persisted.len(),
                    1,
                    "MUST persist ONE single aggregate Brake outcome"
                );
                assert_eq!(
                    st.persisted[0].effects.conclusion,
                    CheckRunConclusion::Failure
                );
                assert!(
                    st.persisted[0]
                        .effects
                        .summary
                        .contains("Check groups (1/2 passed)"),
                    "aggregate summary must include per-group breakdown: {}",
                    st.persisted[0].effects.summary
                );
                assert_eq!(
                    st.published.len(),
                    1,
                    "MUST publish ONE single aggregate tsf/check Brake"
                );
                assert_eq!(st.published[0].conclusion, CheckRunConclusion::Failure);
            }

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            linux_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

/// P1 #7 (b): `WorkItemWorkflow` Gate-5 triage base check on a 2-group `.tsf.toml` v2 repo MUST
/// execute BOTH base check groups (so a passing group 0 + failing group 1 fails the base check
/// and classifies `BaseBranchBroken`!).
#[tokio::test]
async fn p1_7_triage_gate5_base_check_runs_all_v2_groups_and_detects_group_1_failure() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        multi_group_v2: true,
        fail_group_name: Some("playwright-e2e".into()),
        base_cache_miss: true,
        ..Default::default()
    }));
    let acts = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(acts.clone())
            .build(),
    )
    .expect("orch worker");
    let mut linux_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(acts)
            .build(),
    )
    .expect("linux worker");

    let orch_handle = orch_worker.shutdown_handle();
    let linux_handle = linux_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { linux_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 701);
            let wi_handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
                        kind: WorkItemKind::PrReview,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxHeavy,
                        max_project_workitems: 2,
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        enable_check_execution: true,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        operator_login: "mikeacjones".into(),
                        continue_as_new_event_threshold: None,
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .expect("start WorkItemWorkflow");

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-triage-base-701".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "head701".into(),
                        pr_number: Some(701),
                        head_sha: Some("head701000000000000000000000000000000000".into()),
                        base_sha: Some("base701000000000000000000000000000000000".into()),
                        head_branch: Some("feat/triage-base-v2".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("deliver PrOpened");

            let mut observed = false;
            for _ in 0..80 {
                let done = {
                    let st = state.lock().unwrap();
                    let base_count = st.check_inputs.iter().filter(|c| c.is_base_check).count();
                    base_count >= 2 && st.persisted.len() >= 2
                };
                if done {
                    observed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                observed,
                "Gate-5 triage base check MUST run BOTH base groups and persist outcomes"
            );

            {
                let st = state.lock().unwrap();
                let base_groups: Vec<Option<&str>> = st
                    .check_inputs
                    .iter()
                    .filter(|c| c.is_base_check)
                    .map(|c| c.check_group_name.as_deref())
                    .collect();
                assert_eq!(
                    base_groups,
                    vec![Some("rust-and-web"), Some("playwright-e2e")],
                    "Gate-5 triage base check MUST execute ALL v2 groups on base_sha"
                );
                let head_persisted = st
                    .persisted
                    .iter()
                    .find(|p| !p.effects.is_base_check)
                    .expect("head check persisted");
                assert_eq!(
                    head_persisted.effects.fault_code,
                    Some(tsf_policy::fault::FaultCode::BaseBranchBroken),
                    "matching group-1 failure on base_sha MUST classify BaseBranchBroken"
                );
            }

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-close-701".into(),
                        event_type: "pull_request".into(),
                        action: Some("closed".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "closed".into(),
                        pr_number: Some(701),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("close WorkItemWorkflow");
            let _ = wi_handle.get_result(Default::default()).await;

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            linux_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

/// P2 #3 regression: When a v2 Check group experiences `StaleExecutionPlan` and re-admits onto a
/// DIFFERENT `platform_id` (`studio-linux-web-v2`), the aggregate Brake summary MUST report that
/// ACTUAL executed `platform_id` — NEVER the stale originally-selected `studio-linux-web`!
#[tokio::test]
async fn p2_3_aggregate_brake_summary_reports_readmitted_platform_id_after_stale_plan() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        multi_group_v2: true,
        stale_check_failures_remaining: 1,
        readmit_playwright_platform_id: Some("studio-linux-web-v2".into()),
        ..Default::default()
    }));
    let acts = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(acts.clone())
            .build(),
    )
    .expect("orch worker");
    let mut linux_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(acts)
            .build(),
    )
    .expect("linux worker");

    let orch_handle = orch_worker.shutdown_handle();
    let linux_handle = linux_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { linux_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            // Make stale failure hit `playwright-e2e` (group 1) by letting group 0 pass first:
            // Actually `stale_check_failures_remaining = 1` hits group 0 (`rust-and-web`), wait:
            // let's have `readmit_playwright_platform_id` apply to group 1 AND fail stale on group 1,
            // OR even simpler: set `stale_check_failures_remaining = 2`? No, if stale hits group 0,
            // group 0 re-resolves on `rev_num = 2` (getting `studio-linux-base`), and group 1 still
            // runs its pre-resolved `studio-linux-web`. Instead, let's check both! Even simpler:
            // let's make `stale_check_failures_remaining` hit `playwright-e2e` by having
            // `readmit_playwright_platform_id` return `studio-linux-web-v2` on `rev_num > 1` and
            // failing stale on `playwright-e2e` — wait: let's check what happens if `stale_check_failures_remaining = 1`:
            // group 0 runs first, fails stale once, re-resolves (`rev_num = 2`), passes on `studio-linux-base`.
            // To specifically test `playwright-e2e` re-admitting to `studio-linux-web-v2`, let's start
            // a 2-group check where `fail` hits attempt 0 of `playwright-e2e`!
            // Actually, in `P4cTestActivities::resolve_execution_plan`, `rev_num = 1` gives:
            //   group 0 = `studio-linux-base`, group 1 = `studio-linux-web`.
            // If `stale_check_failures_remaining = 1` hits group 0, group 0 re-resolves (`rev_num = 2`).
            // Let's also check if `g1_plan` switches on `rev_num > 1`? Better yet, let's update
            // `P4cTestState`? No — let's check `readmit_playwright_platform_id`! If we pass
            // `stale_check_failures_remaining: 0` here? No, we want a real `StaleExecutionPlan`!
            // Wait: if `stale_check_failures_remaining = 1` hits group 0 (`rust-and-web`), let's have
            // `g1_plan` use `readmit_plat` when `rev_num > 1` OR let's check what `resolve_execution_plan` does!
            let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 702);
            let wi_handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
                        kind: WorkItemKind::PrReview,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxHeavy,
                        max_project_workitems: 2,
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        enable_check_execution: true,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        operator_login: "mikeacjones".into(),
                        continue_as_new_event_threshold: None,
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .expect("start WorkItemWorkflow");

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p2-3-702".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "head702".into(),
                        pr_number: Some(702),
                        head_sha: Some("head702000000000000000000000000000000000".into()),
                        base_sha: Some("base702000000000000000000000000000000000".into()),
                        head_branch: Some("feat/p2-3-readmit".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("deliver PrOpened");

            let mut published_summary = None;
            for _ in 0..80 {
                let maybe_summary = {
                    let st = state.lock().unwrap();
                    st.published.first().map(|p| p.summary.clone())
                };
                if let Some(s) = maybe_summary {
                    published_summary = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let summary = published_summary.expect("aggregate tsf/check brake must publish");
            assert!(
                summary.contains("platform `studio-linux-web-v2`"),
                "aggregate summary MUST report the re-admitted executed platform_id!\nSUMMARY:\n{summary}"
            );
            assert!(
                !summary.contains("`rust-and-web`: **PASS** (platform `studio-linux-base`"),
                "stale original platform_id MUST NOT be reported after re-admission!\nSUMMARY:\n{summary}"
            );

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-close-702".into(),
                        event_type: "pull_request".into(),
                        action: Some("closed".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "closed".into(),
                        pr_number: Some(702),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("close WorkItemWorkflow");
            let _ = wi_handle.get_result(Default::default()).await;

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            linux_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

#[tokio::test]
async fn coordinator_enqueue_lease_respects_priority_queue_without_external_workflow_signal() {
    let env = start_env().await;
    let client = env.client().clone();

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .build(),
    )
    .expect("orch worker");
    let orch_handle = orch_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });

            let mut tight_groups = BTreeMap::new();
            tight_groups.insert(
                "studio-linux".to_string(),
                CapacityGroupBudget {
                    memory_mib: 8 * 1024,
                    max_concurrent_runs: 1,
                    is_macos_guest: false,
                },
            );
            let tight_budget = CapacityBudget {
                capacity_groups: tight_groups,
                total_ram_gib: 128,
                host_reserve_gib: 32,
                ..CapacityBudget::default()
            };

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: tight_budget,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let holder_run = RunId::from_parts(1_766_500_000_950, 950);
            let onboarding_p3 = RunId::from_parts(1_766_500_000_951, 951);
            let urgent_p1 = RunId::from_parts(1_766_500_000_952, 952);

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    tsf_policy::capacity::LeaseRequest {
                        run_id: holder_run,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(format!("onboarding-dry-run/{holder_run}")),
                        project_id: "proj-a".into(),
                        max_project_workitems: 2,
                        priority: tsf_policy::capacity::LeasePriority::P2,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some("studio-linux".into()),
                        memory_mib: Some(8 * 1024),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("enqueue holder");

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    tsf_policy::capacity::LeaseRequest {
                        run_id: onboarding_p3,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(format!("onboarding-dry-run/{onboarding_p3}")),
                        project_id: "proj-b".into(),
                        max_project_workitems: 2,
                        priority: tsf_policy::capacity::LeasePriority::P3,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some("studio-linux".into()),
                        memory_mib: Some(8 * 1024),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("enqueue P3");
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    tsf_policy::capacity::LeaseRequest {
                        run_id: urgent_p1,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(format!("onboarding-dry-run/{urgent_p1}")),
                        project_id: "proj-c".into(),
                        max_project_workitems: 2,
                        priority: tsf_policy::capacity::LeasePriority::P1,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some("studio-linux".into()),
                        memory_mib: Some(8 * 1024),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("enqueue P1");

            let st1: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query status 1");
            assert!(
                st1.active_leases.contains_key(&holder_run),
                "holder_run MUST stay active without needing an external workflow signal"
            );
            assert_eq!(
                st1.active_leases[&holder_run].owner_workflow_id.as_deref(),
                Some(format!("onboarding-dry-run/{holder_run}").as_str())
            );
            assert!(!st1.active_leases.contains_key(&onboarding_p3));
            assert!(!st1.active_leases.contains_key(&urgent_p1));
            assert_eq!(st1.queued_run_ids, vec![urgent_p1, onboarding_p3]);

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    holder_run,
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("release holder");

            let st2: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query status 2");
            assert!(
                st2.active_leases.contains_key(&urgent_p1),
                "P1 must be admitted ahead of P3: {st2:?}"
            );
            assert!(!st2.active_leases.contains_key(&onboarding_p3));

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    onboarding_p3,
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("cancel queued P3 via release_lease");
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    urgent_p1,
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("release P1");

            let st3: CoordinatorStatus = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query status 3");
            assert!(st3.active_leases.is_empty());
            assert!(st3.queued_run_ids.is_empty());

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            let _ = w1.await;
        })
        .await;
}

#[tokio::test]
async fn p4c_r3_p1_3_multi_group_v2_climb_baseline_cache_miss_executes_each_group_independently() {
    let env = start_env().await;
    let client = env.client().clone();

    let state = Arc::new(Mutex::new(P4cTestState {
        multi_group_v2: true,
        ..Default::default()
    }));
    let activities = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(activities.clone())
            .build(),
    )
    .expect("orch worker");

    let mut runner_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(activities)
            .build(),
    )
    .expect("runner worker");

    let orch_handle = orch_worker.shutdown_handle();
    let runner_handle = runner_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let wi_id = workitem_pr_workflow_id("mikeacjones", "climb-v2", 77);
            let wi_handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "climb-v2".into(),
                        owner: "mikeacjones".into(),
                        repo: "climb-v2".into(),
                        kind: WorkItemKind::PrReview,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxStandard,
                        max_project_workitems: 2,
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        enable_check_execution: true,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        operator_login: "mikeacjones".into(),
                        continue_as_new_event_threshold: None,
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wi_id).build(),
                )
                .await
                .expect("start workitem");

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "del-climb-v2-1".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "head_climb_v2_sha".into(),
                        pr_number: Some(77),
                        head_sha: Some("head_climb_v2_sha".into()),
                        base_sha: Some("base_climb_v2_sha".into()),
                        head_branch: Some("tsf/climb/throughput-1".into()),
                        climb_name: Some("throughput".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal climb PR opened");

            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if !state.lock().unwrap().finalized_climbs.is_empty() {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for multi-group climb baseline & finalization; check_inputs={:?}",
                    state.lock().unwrap().check_inputs
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            {
                let st = state.lock().unwrap();
                let head_checks: Vec<&ExecuteCheckRunInput> = st
                    .check_inputs
                    .iter()
                    .filter(|c| !c.is_base_check)
                    .collect();
                let base_checks: Vec<&ExecuteCheckRunInput> = st
                    .check_inputs
                    .iter()
                    .filter(|c| c.is_base_check)
                    .collect();

                assert_eq!(
                    head_checks.len(),
                    2,
                    "expected 2 candidate check group runs, got: {head_checks:?}"
                );
                assert_eq!(
                    base_checks.len(),
                    2,
                    "multi-group v2 climb baseline cache miss MUST run EACH group independently on its own child RunWorkflow, got: {base_checks:?}"
                );
                let base_group_names: Vec<Option<&str>> = base_checks
                    .iter()
                    .map(|c| c.check_group_name.as_deref())
                    .collect();
                assert_eq!(
                    base_group_names,
                    vec![Some("rust-and-web"), Some("playwright-e2e")],
                    "climb baseline MUST pass explicit check_group_name for every v2 group (NEVER unnamed None!)"
                );
                assert!(
                    base_checks.iter().all(|c| c.resolved_plan.is_some()),
                    "every climb baseline group run MUST carry an admitted ResolvedExecutionPlan"
                );
                assert_eq!(
                    base_checks[0].climb_name.as_deref(),
                    Some("throughput"),
                    "climb baseline group 0 MUST carry climb_name to measure baseline score"
                );
                assert_eq!(
                    base_checks[1].climb_name.as_deref(),
                    None,
                    "climb baseline secondary groups MUST NOT carry climb_name (matching head execution)"
                );
                assert_eq!(
                    st.recorded_climb_base_scores.len(),
                    1,
                    "aggregated climb baseline measurement must be recorded once"
                );
                assert_eq!(st.finalized_climbs.len(), 1);
                assert!(st.finalized_climbs[0].base_score_snapshot.is_some());
            }

            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "del-climb-v2-close".into(),
                        event_type: "pull_request".into(),
                        action: Some("closed".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "closed".into(),
                        pr_number: Some(77),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("close workitem");
            let _ = wi_handle.get_result(Default::default()).await;

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            runner_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}

/// R4 P1-3 regression: When a public-release clean-room `RunWorkflow` hits `StaleExecutionPlan`
/// drift and re-admits, it MUST preserve `config_source_ref` (`tsf-primary-config:<tag_sha>`)
/// in `ResolveExecutionPlanInput.task_name` (and `base_sha = None`) along with `check_group_name`!
#[tokio::test]
async fn p4c_r4_p1_3_public_release_stale_plan_readmission_preserves_primary_config_ref() {
    let env = start_env().await;
    let client = env.client().clone();

    let stale_plan = ResolvedExecutionPlan {
        platform_id: PlatformId("studio-linux-web".into()),
        platform_revision: "sha256:stale-plat-0".into(),
        image_revision: "sha256:stale-web-0".into(),
        capabilities: std::collections::BTreeSet::from([
            tsf_policy::execution_plan::RunnerCapability("linux".into()),
            tsf_policy::execution_plan::RunnerCapability("arm64".into()),
            tsf_policy::execution_plan::RunnerCapability("playwright".into()),
        ]),
        allocation: ResourceAllocation {
            memory_mib: 8_192,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId("studio-linux".into()),
        task_queue: RUNNER_LINUX_TASK_QUEUE.into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(20),
        model_candidates: Vec::new(),
    };

    let state = Arc::new(Mutex::new(P4cTestState {
        multi_group_v2: true,
        stale_check_failures_remaining: 1,
        ..Default::default()
    }));
    let activities = P4cTestActivities {
        state: Arc::clone(&state),
    };

    let rt = Runtime::from_current_tokio(Default::default()).expect("runtime");
    let mut orch_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_activities(activities.clone())
            .build(),
    )
    .expect("orch worker");
    let mut runner_worker = Worker::new(
        &rt,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(activities)
            .build(),
    )
    .expect("runner worker");

    let orch_handle = orch_worker.shutdown_handle();
    let runner_handle = runner_worker.shutdown_handle();
    let local = LocalSet::new();

    local
        .run_until(async move {
            let w1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: unified_128gib_budget(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let run_id = RunId::from_parts(1_766_900_000_001, 413);
            let primary_ref =
                "tsf-primary-config:deadbeef1234567890deadbeef1234567890abcd".to_string();
            let wf = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id,
                        workitem_id: Some("workitem/mikeacjones/demo-public/release/413".into()),
                        project_id: "demo-public".into(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: "mikeacjones".into(),
                            repo: "demo-public".into(),
                            git_host: None,
                            head_sha: "1111111111111111111111111111111111111111".into(),
                            base_sha: Some("2222222222222222222222222222222222222222".into()),
                            pr_number: None,
                            is_base_check: false,
                            pool: RunnerPool::LinuxStandard,
                            timeout_minutes: Some(20),
                            extra_refspecs: vec![primary_ref.clone()],
                            checkout_target: None,
                            priority: LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            autonomy_mode: AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: Some(stale_plan),
                            check_group_name: Some("playwright-e2e".into()),
                            config_source_ref: Some(primary_ref.clone()),
                        }),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_id.workflow_id())
                        .build(),
                )
                .await
                .expect("start public-release RunWorkflow");

            let out = wf.get_result(Default::default()).await.expect("run result");
            assert!(out.succeeded, "re-admitted public-release check must succeed");
            assert!(out.lease_released);

            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.resolve_inputs.len(),
                    1,
                    "expected exactly 1 re-admission ResolveExecutionPlan call"
                );
                let req = &st.resolve_inputs[0];
                assert_eq!(
                    req.task_name.as_deref(),
                    Some(primary_ref.as_str()),
                    "StaleExecutionPlan re-admission MUST preserve tsf-primary-config:<tag_sha>!"
                );
                assert_eq!(
                    req.base_sha, None,
                    "public-release re-admission with tsf-primary-config MUST pass base_sha=None matching initial resolution"
                );
                assert_eq!(
                    req.check_group_name.as_deref(),
                    Some("playwright-e2e"),
                    "re-admission MUST preserve check_group_name"
                );
                assert_eq!(st.check_inputs.len(), 2);
                assert_eq!(
                    st.check_inputs[1]
                        .resolved_plan
                        .as_ref()
                        .unwrap()
                        .image_revision,
                    "sha256:img-rev-1"
                );
            }

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("shutdown coordinator");
            let _ = coord_handle.get_result(Default::default()).await;

            orch_handle();
            runner_handle();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
}
