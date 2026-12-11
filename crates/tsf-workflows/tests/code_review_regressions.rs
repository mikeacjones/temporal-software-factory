#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

//! `WorkflowEnvironment::start_local` regression tests for:
//! - Per-CLI concurrency caps (`max_concurrent_agy` / `max_concurrent_claude`) in `RunWorkflow`
//! - Explicit handling of `request_lease` signal failure (zero indefinite hang)
//! - Epoch reset (`epoch_id++`, `rework_attempts_in_epoch = 0`, `seen_signatures_in_epoch.clear()`)
//!   on `/tsf retry`, `/tsf rework`, and re-applied `tsf:ready`
//! - 8h human-review stall timer (`stall_deadline_secs`) and proactive `Continue-As-New` state preservation.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_policy::capacity::{CapacityBudget, CliSlotKind, LeasePriority};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, ReviewVerdictProposal, RunProposal,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchWorkItemContextInput,
    FetchWorkItemContextOutput, ImplementEffectKind, LookupBaseCheckCacheInput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, PublishImplementEffectsInput,
    PublishImplementEffectsOutput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
    PublishRunEffectsInput, PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    ReconcileOrphanResourcesInput, ReconcileOrphanResourcesOutput, ReplayMissedWebhooksInput,
    ReplayMissedWebhooksOutput, RunHotBackupsInput, RunHotBackupsOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

#[derive(Default)]
struct ConcurrencyTracker {
    active_agy: usize,
    max_active_agy: usize,
    active_claude: usize,
    max_active_claude: usize,
    seen_granted_slots: Vec<Option<CliSlotKind>>,
}

#[derive(Clone)]
struct GatedAgentActivities {
    tracker: Arc<Mutex<ConcurrencyTracker>>,
    first_agy_started: Arc<Notify>,
    release_first_agy: Arc<Notify>,
    claude_started: Arc<Notify>,
}

#[activities]
#[allow(dead_code)]
impl GatedAgentActivities {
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
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg".into(),
            flaky_reruns_allowed: 0,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "ok".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 5,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 1,
            finished_at_ms: 6,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let is_first_agy = {
            let mut t = self.tracker.lock().unwrap();
            t.seen_granted_slots.push(input.granted_cli_slot);
            match input.granted_cli_slot {
                Some(CliSlotKind::Agy) => {
                    t.active_agy += 1;
                    t.max_active_agy = t.max_active_agy.max(t.active_agy);
                    t.seen_granted_slots
                        .iter()
                        .filter(|s| **s == Some(CliSlotKind::Agy))
                        .count()
                        == 1
                }
                Some(CliSlotKind::Claude) => {
                    t.active_claude += 1;
                    t.max_active_claude = t.max_active_claude.max(t.active_claude);
                    false
                }
                None => false,
            }
        };

        if is_first_agy {
            self.first_agy_started.notify_one();
            self.release_first_agy.notified().await;
        } else if input.granted_cli_slot == Some(CliSlotKind::Claude) {
            self.claude_started.notify_one();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        {
            let mut t = self.tracker.lock().unwrap();
            match input.granted_cli_slot {
                Some(CliSlotKind::Agy) => t.active_agy -= 1,
                Some(CliSlotKind::Claude) => t.active_claude -= 1,
                None => {}
            }
        }

        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(match input.granted_cli_slot {
                Some(CliSlotKind::Claude) => HarnessKind::Claude,
                _ => HarnessKind::Agy,
            }),
            model: Some("test-model".into()),
            proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "feat: gated run".into(),
                summary_md: "ok".into(),
                evidence_md: "ok".into(),
                merge_danger_md: "low".into(),
                change_kind: ChangeKind::NewFeature,
                review_replies: vec![],
            })),
            failure_bucket: None,
            fault_code: None,
            error_detail: None,
            quota_exhausted_reset_ms: None,
            runner_failure: None,
            disk_floor_refused: None,
            bundle_path: None,
            proposal_path: None,
            transcript_path: None,
            hooks_path: None,
            manifest_path: None,
            staged_artifact_ids: vec![],
            discoveries_recorded: 0,
            num_turns: 1,
            usage: UsageStats::default(),
            duration_ms: 10,
            started_at_ms: 1,
            finished_at_ms: 11,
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
        _input: LookupBaseCheckCacheInput,
    ) -> Result<Option<BaseCheckResult>, ActivityError> {
        Ok(Some(BaseCheckResult::Passed))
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

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: "title".into(),
            issue_body_sha256: compute_issue_body_sha256("body"),
            open_blockers: 0,
            base_branch: input.base_branch,
            base_sha: "base111".into(),
            branch_name: "tsf/issue-1-title".into(),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "body".into(),
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        Ok(PublishImplementEffectsOutput {
            run_id: input.run_id,
            published_pr: false,
            pr_number: None,
            pr_url: None,
            head_sha: None,
            base_sha: None,
            branch_name: None,
            pinned_comment_id: None,
            fault_code: None,
            fault_detail: None,
            observed_remote_head_sha: None,
            published_repos: Vec::new(),
            force_human_merge: false,
        })
    }

    #[activity(definition = tsf_workflows::activities::RunHotBackups)]
    async fn run_hot_backups(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: RunHotBackupsInput,
    ) -> Result<RunHotBackupsOutput, ActivityError> {
        unreachable!()
    }

    #[activity(definition = tsf_workflows::activities::ReplayMissedWebhooks)]
    async fn replay_missed_webhooks(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReplayMissedWebhooksInput,
    ) -> Result<ReplayMissedWebhooksOutput, ActivityError> {
        unreachable!()
    }

    #[activity(definition = tsf_workflows::activities::ReconcileOrphanResources)]
    async fn reconcile_orphan_resources(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReconcileOrphanResourcesInput,
    ) -> Result<ReconcileOrphanResourcesOutput, ActivityError> {
        unreachable!()
    }
}

fn make_agent_run_input(
    run_id: RunId,
    workitem_id: &str,
    tier: RoutingTier,
    coord_id: &str,
) -> RunWorkflowInput {
    RunWorkflowInput {
        run_id,
        workitem_id: Some(workitem_id.into()),
        project_id: "demo".into(),
        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            role: AgentTaskRole::Implement,
            tier,
            base_sha: "base111".into(),
            head_sha: None,
            system_prompt: "sys".into(),
            prompt: "prompt".into(),
            context_markdown: None,
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: None,
            extra_refspecs: vec![],
            immutable_globs: vec![],
            max_screenshots: None,
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: None, // must automatically derive from tier!
            broker_context: Default::default(),
            priority: LeasePriority::P3,
            max_project_workitems: 5,
            verification_contract: None,
            contract_sha256: None,
            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
        }),
        coordinator_workflow_id: Some(coord_id.into()),
        timing: WorkflowTimingConfig::fast_test(),
    }
}

#[tokio::test]
async fn per_cli_concurrency_cap_gates_concurrent_agent_runs_and_missing_coordinator_fails_fast() {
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

    let tracker = Arc::new(Mutex::new(ConcurrencyTracker::default()));
    let first_agy_started = Arc::new(Notify::new());
    let release_first_agy = Arc::new(Notify::new());
    let claude_started = Arc::new(Notify::new());

    let activities = GatedAgentActivities {
        tracker: tracker.clone(),
        first_agy_started: first_agy_started.clone(),
        release_first_agy: release_first_agy.clone(),
        claude_started: claude_started.clone(),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(activities.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(activities)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            // Cap agy to 1 concurrent slot and claude to 1 concurrent slot.
            let budget = CapacityBudget {
                max_concurrent_agy: 1,
                max_concurrent_claude: 1,
                ..CapacityBudget::default()
            };
            let coord_handle = client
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

            // 1. Start Agy Run #1 (blocks inside ExecuteAgentRun until released)
            let run_agy_1 = RunId::from_parts(1_765_500_000_000, 1);
            let h_agy_1 = client
                .start_workflow(
                    RunWorkflow::run,
                    make_agent_run_input(
                        run_agy_1,
                        "workitem/mikeacjones/demo/issue/1",
                        RoutingTier::Standard,
                        COORDINATOR_WORKFLOW_ID,
                    ),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_agy_1.workflow_id())
                        .build(),
                )
                .await
                .unwrap();
            first_agy_started.notified().await;

            // 2. Start Agy Run #2 -> MUST queue behind max_concurrent_agy == 1!
            let run_agy_2 = RunId::from_parts(1_765_500_000_100, 2);
            let h_agy_2 = client
                .start_workflow(
                    RunWorkflow::run,
                    make_agent_run_input(
                        run_agy_2,
                        "workitem/mikeacjones/demo/issue/2",
                        RoutingTier::Standard,
                        COORDINATOR_WORKFLOW_ID,
                    ),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_agy_2.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            // Wait briefly for Run #2's request_lease to reach coordinator
            let mut queued_observed = false;
            for _ in 0..30 {
                let status = coord_handle
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if status.used_agy_slots == 1 && status.queued_run_ids.contains(&run_agy_2) {
                    queued_observed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                queued_observed,
                "expected run_agy_2 to be queued while max_concurrent_agy=1 slot is held"
            );

            // 3. Start Claude Run (CrossFamilyBrake coded_by Gemini -> Claude slot) -> MUST NOT be blocked by Agy cap!
            let run_claude = RunId::from_parts(1_765_500_000_200, 3);
            let h_claude = client
                .start_workflow(
                    RunWorkflow::run,
                    make_agent_run_input(
                        run_claude,
                        "workitem/mikeacjones/demo/issue/3",
                        RoutingTier::CrossFamilyBrake {
                            coded_by: ModelFamily::Gemini,
                            heavy_origin: false,
                        },
                        COORDINATOR_WORKFLOW_ID,
                    ),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_claude.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            let claude_out = tokio::time::timeout(Duration::from_secs(10), h_claude.get_result(Default::default()))
                .await
                .expect("claude run should not block behind agy cap")
                .unwrap();
            assert!(claude_out.succeeded);

            // 4. Release Agy Run #1 -> Agy Run #2 is now admitted and completes; max_active_agy == 1!
            release_first_agy.notify_one();
            let agy1_out = h_agy_1.get_result(Default::default()).await.unwrap();
            let agy2_out = h_agy_2.get_result(Default::default()).await.unwrap();
            assert!(agy1_out.succeeded && agy1_out.lease_released);
            assert!(agy2_out.succeeded && agy2_out.lease_released);

            {
                let t = tracker.lock().unwrap();
                assert_eq!(t.max_active_agy, 1, "max_concurrent_agy=1 must never be exceeded");
                assert_eq!(t.max_active_claude, 1);
            }

            // 5. Missing coordinator workflow -> request_lease signal fails -> returns StartFailed cleanly (ZERO hang)!
            let run_missing_coord = RunId::from_parts(1_765_500_000_300, 4);
            let h_missing = client
                .start_workflow(
                    RunWorkflow::run,
                    make_agent_run_input(
                        run_missing_coord,
                        "workitem/mikeacjones/demo/issue/4",
                        RoutingTier::Standard,
                        "coordinator/nonexistent-workflow",
                    ),
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        run_missing_coord.workflow_id(),
                    )
                    .build(),
                )
                .await
                .unwrap();
            let missing_out = tokio::time::timeout(
                Duration::from_secs(10),
                h_missing.get_result(Default::default()),
            )
            .await
            .expect("missing coordinator must fail fast instead of hanging")
            .unwrap();
            assert!(!missing_out.succeeded);
            assert!(!missing_out.lease_released);
            assert_eq!(
                missing_out
                    .agent_outcome
                    .as_ref()
                    .and_then(|o| o.fault_code),
                Some(FaultCode::StartFailed)
            );

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord_handle.get_result(Default::default()).await;

            orch_shutdown();
            runner_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[derive(Default)]
struct LifecycleTestState {
    fail_checks: bool,
    stall_reminders: usize,
    implement_runs: usize,
}

#[derive(Clone)]
struct LifecycleActivities {
    state: Arc<Mutex<LifecycleTestState>>,
}

#[activities]
#[allow(dead_code)]
impl LifecycleActivities {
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
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let should_fail = self.state.lock().unwrap().fail_checks && !input.is_base_check;
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: !should_fail,
            check_config_sha: "cfg-1".into(),
            flaky_reruns_allowed: 0,
            failing_step: should_fail.then(|| "cargo-test".into()),
            exit_code: Some(if should_fail { 101 } else { 0 }),
            raw_excerpt: if should_fail {
                "error[E0308]: mismatched types in src/lib.rs".into()
            } else {
                "ok".into()
            },
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 5,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 1,
            finished_at_ms: 6,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        if input.role == AgentTaskRole::AutomatedReview {
            return Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
                proposal: Some(RunProposal::ReviewVerdict(ReviewVerdictProposal {
                    blocking: vec![],
                    judgement_calls: vec![],
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 10,
                started_at_ms: 1,
                finished_at_ms: 11,
            });
        }
        self.state.lock().unwrap().implement_runs += 1;
        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "feat: implement".into(),
                summary_md: "ok".into(),
                evidence_md: "ok".into(),
                merge_danger_md: "low".into(),
                change_kind: ChangeKind::NewFeature,
                review_replies: vec![],
            })),
            failure_bucket: None,
            fault_code: None,
            error_detail: None,
            quota_exhausted_reset_ms: None,
            runner_failure: None,
            disk_floor_refused: None,
            bundle_path: None,
            proposal_path: None,
            transcript_path: None,
            hooks_path: None,
            manifest_path: None,
            staged_artifact_ids: vec![],
            discoveries_recorded: 0,
            num_turns: 1,
            usage: UsageStats::default(),
            duration_ms: 10,
            started_at_ms: 1,
            finished_at_ms: 11,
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
        _input: LookupBaseCheckCacheInput,
    ) -> Result<Option<BaseCheckResult>, ActivityError> {
        Ok(Some(BaseCheckResult::Passed))
    }

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(10),
            ledger_recorded: true,
            base_cache_written: false,
            pinned_comment_id: Some(99),
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: "Test ticket".into(),
            issue_body_sha256: compute_issue_body_sha256("spec body"),
            open_blockers: 0,
            base_branch: input.base_branch,
            base_sha: "base111111111111111111111111111111111111".into(),
            branch_name: format!("tsf/issue-{}-test-ticket", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "# Spec".into(),
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        match &input.effect {
            ImplementEffectKind::CodeChange {
                base_sha,
                branch_name,
                ..
            } => Ok(PublishImplementEffectsOutput {
                run_id: input.run_id,
                published_pr: true,
                pr_number: Some(42),
                pr_url: Some("https://github.com/mikeacjones/demo/pull/42".into()),
                head_sha: Some("head111111111111111111111111111111111111".into()),
                base_sha: Some(base_sha.clone()),
                branch_name: Some(branch_name.clone()),
                pinned_comment_id: Some(77),
                fault_code: None,
                fault_detail: None,
                observed_remote_head_sha: None,
                published_repos: Vec::new(),
                force_human_merge: false,
            }),
            ImplementEffectKind::StallReminder { .. } => {
                self.state.lock().unwrap().stall_reminders += 1;
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: false,
                    pr_number: None,
                    pr_url: None,
                    head_sha: None,
                    base_sha: None,
                    branch_name: None,
                    pinned_comment_id: Some(77),
                    fault_code: None,
                    fault_detail: None,
                    observed_remote_head_sha: None,
                    published_repos: Vec::new(),
                    force_human_merge: false,
                })
            }
            _ => Ok(PublishImplementEffectsOutput {
                run_id: input.run_id,
                published_pr: false,
                pr_number: None,
                pr_url: None,
                head_sha: None,
                base_sha: None,
                branch_name: None,
                pinned_comment_id: Some(77),
                fault_code: None,
                fault_detail: None,
                observed_remote_head_sha: None,
                published_repos: Vec::new(),
                force_human_merge: false,
            }),
        }
    }

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: "PR_node_42".into(),
            pr_title: "feat: implement".into(),
            pr_state: "open".into(),
            pr_is_draft: true,
            has_tsf_review_label: false,
            head_branch: "tsf/issue-82-test-ticket".into(),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| "head111111111111111111111111111111111111".into()),
            base_branch: "main".into(),
            base_sha: input
                .base_sha_hint
                .unwrap_or_else(|| "base111111111111111111111111111111111111".into()),
            changed_paths: vec!["src/lib.rs".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Cold Automated Review".into(),
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishReviewEffects)]
    async fn publish_review_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishReviewEffectsInput,
    ) -> Result<PublishReviewEffectsOutput, ActivityError> {
        Ok(PublishReviewEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(20),
            conclusion: Some(CheckRunConclusion::Success),
            review_id: None,
            undrafted: true,
            review_requested: true,
            pinned_comment_id: Some(77),
        })
    }

    #[activity(definition = tsf_workflows::activities::RunHotBackups)]
    async fn run_hot_backups(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: RunHotBackupsInput,
    ) -> Result<RunHotBackupsOutput, ActivityError> {
        unreachable!()
    }

    #[activity(definition = tsf_workflows::activities::ReplayMissedWebhooks)]
    async fn replay_missed_webhooks(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReplayMissedWebhooksInput,
    ) -> Result<ReplayMissedWebhooksOutput, ActivityError> {
        unreachable!()
    }

    #[activity(definition = tsf_workflows::activities::ReconcileOrphanResources)]
    async fn reconcile_orphan_resources(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReconcileOrphanResourcesInput,
    ) -> Result<ReconcileOrphanResourcesOutput, ActivityError> {
        unreachable!()
    }
}

fn trigger_signal(
    delivery_id: &str,
    event_type: &str,
    action: &str,
    issue_number: u64,
) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery_id.into(),
        event_type: event_type.into(),
        action: Some(action.into()),
        sender: Some("mikeacjones".into()),
        payload_summary: String::new(),
        pr_number: None,
        issue_number: Some(issue_number),
        head_sha: None,
        base_sha: None,
        head_branch: None,
        is_draft: None,
        check_name: None,
        by_human: Some(true),
        label: None,
        has_tsf_ready_label: None,
        issue_body_sha256: None,
        comment_body: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn workitem_epoch_resets_stall_timer_and_proactive_continue_as_new() {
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

    let state = Arc::new(Mutex::new(LifecycleTestState {
        fail_checks: true,
        stall_reminders: 0,
        implement_runs: 0,
    }));
    let activities = LifecycleActivities {
        state: state.clone(),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(activities.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(activities)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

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
                .unwrap();

            // ── Part A: Epoch reset on `/tsf retry`, `/tsf rework`, and re-applied `tsf:ready` ──
            let wf_a = workitem_issue_workflow_id("mikeacjones", "demo", 81);
            let mut ready_sig = trigger_signal("d-ready-1", "issues", "labeled", 81);
            ready_sig.label = Some("tsf:ready".into());
            ready_sig.has_tsf_ready_label = Some(true);

            let handle_a = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_a.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: true,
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
                    ready_sig,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_a.clone()).build(),
                )
                .await
                .unwrap();

            // Wait for Implement -> Check #1 (fails, records signature in epoch 1)
            for _ in 0..40 {
                let snap = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_check_runs >= 1 {
                    assert_eq!(snap.epoch_id, 1);
                    assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Failure));
                    assert!(!snap.halted);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Re-run Check on same SHA -> Gate 3 sees duplicate signature in epoch 1 -> HALTS!
            let mut rereq = trigger_signal("d-rereq", "check_run", "rerequested", 81);
            rereq.head_sha = Some("head111111111111111111111111111111111111".into());
            handle_a
                .signal(WorkItemWorkflow::on_trigger, rereq, WorkflowSignalOptions::default())
                .await
                .unwrap();
            for _ in 0..40 {
                let snap = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::DuplicateFailureSignature) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let halted_snap = handle_a
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(halted_snap.halted);
            assert_eq!(
                halted_snap.last_fault_code,
                Some(FaultCode::DuplicateFailureSignature)
            );
            assert_eq!(halted_snap.epoch_id, 1);

            // Send `/tsf retry` -> MUST increment epoch_id to 2, clear seen_signatures_in_epoch,
            // so the re-run does NOT Gate-3 halt as DuplicateFailureSignature!
            let mut retry_sig = trigger_signal("d-retry", "issue_comment", "created", 81);
            retry_sig.comment_body = Some("/tsf retry".into());
            handle_a
                .signal(WorkItemWorkflow::on_trigger, retry_sig, WorkflowSignalOptions::default())
                .await
                .unwrap();
            for _ in 0..40 {
                let snap = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 2 && snap.completed_check_runs >= 3 {
                    assert!(
                        !snap.halted,
                        "after /tsf retry epoch reset, seen_signatures_in_epoch must be cleared (no Gate-3 halt)"
                    );
                    assert_eq!(snap.rework_attempts_in_epoch, 0);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Flip checks to green; send `/tsf rework` -> increments epoch_id to 3!
            state.lock().unwrap().fail_checks = false;
            let mut rework_sig = trigger_signal("d-rework", "issue_comment", "created", 81);
            rework_sig.comment_body = Some("/tsf rework please fix".into());
            handle_a
                .signal(WorkItemWorkflow::on_trigger, rework_sig, WorkflowSignalOptions::default())
                .await
                .unwrap();
            for _ in 0..40 {
                let snap = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 3
                    && snap.last_check_conclusion == Some(CheckRunConclusion::Success)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Re-apply `tsf:ready` -> MUST increment epoch_id to 4!
            let mut reapply_ready = trigger_signal("d-ready-2", "issues", "labeled", 81);
            reapply_ready.label = Some("tsf:ready".into());
            reapply_ready.has_tsf_ready_label = Some(true);
            handle_a
                .signal(
                    WorkItemWorkflow::on_trigger,
                    reapply_ready,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let mut saw_epoch_4 = false;
            for _ in 0..40 {
                let snap = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 4 && snap.completed_implement_runs >= 3 {
                    saw_epoch_4 = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(saw_epoch_4, "re-applied tsf:ready must increment epoch_id to 4");
            handle_a
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_a.get_result(Default::default()).await.unwrap();

            // ── Part B: 8h stall timer (scaled to 1s) & proactive Continue-As-New ──
            state.lock().unwrap().stall_reminders = 0;
            let wf_b = workitem_issue_workflow_id("mikeacjones", "demo", 82);
            let mut ready_b = trigger_signal("d-b-ready", "issues", "labeled", 82);
            ready_b.label = Some("tsf:ready".into());
            ready_b.has_tsf_ready_label = Some(true);

            let _initial_handle_b = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_b.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig::fast_test(), // stall_deadline_secs = 1
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: true,
                        enable_rework_execution: false,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxStandard,
                        max_project_workitems: 2,
                        operator_login: "mikeacjones".into(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        // Low threshold so proactive Continue-As-New fires deterministically!
                        continue_as_new_event_threshold: Some(12),
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkItemWorkflow::on_trigger,
                    ready_b,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_b.clone()).build(),
                )
                .await
                .unwrap();

            // Use an unpinned workflow handle (no fixed run_id) so queries/signals follow Continue-As-New!
            let handle_b = client.get_workflow_handle::<WorkItemWorkflow>(wf_b.clone());

            // Wait for Implement -> Check pass -> proactive Continue-As-New + 1s stall timer firing!
            let mut saw_stall_and_can = false;
            let mut last_snap = None;
            for _ in 0..80 {
                if let Ok(snap) = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                {
                    if snap.stall_reminders_sent >= 1 && snap.continue_as_new_count >= 1 {
                        assert_eq!(snap.completed_implement_runs, 1);
                        assert_eq!(snap.completed_check_runs, 1);
                        assert_eq!(snap.pr_number, Some(42));
                        saw_stall_and_can = true;
                        break;
                    }
                    last_snap = Some(snap);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                saw_stall_and_can,
                "expected both 8h (1s scaled) stall reminder AND proactive Continue-As-New preserving state; last_snap={last_snap:?}"
            );
            assert!(state.lock().unwrap().stall_reminders >= 1);

            // Close the continued-as-new workflow cleanly!
            handle_b
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let final_b = handle_b.get_result(Default::default()).await.unwrap();
            assert!(final_b.closed);
            assert!(final_b.continue_as_new_count >= 1);
            assert!(final_b.stall_reminders_sent >= 1);

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord_handle.get_result(Default::default()).await;

            orch_shutdown();
            runner_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
