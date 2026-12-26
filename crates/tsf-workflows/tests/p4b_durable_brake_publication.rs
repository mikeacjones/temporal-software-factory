#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowFetchHistoryOptions, WorkflowHistory, WorkflowQueryOptions,
    WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::workflow_replayer::{WorkflowReplayer, WorkflowReplayerOptions};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, RepoRole, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::triage::BaseCheckResult;
use tsf_policy::trigger::{
    BrakePublicationPolicy, BrakePublicationStatus, CheckoutTarget, PublicationReceipt,
    deterministic_brake_external_id, resolve_brake_publication_policy,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteCheckRunInput, ExecuteCheckRunOutput, LookupBaseCheckCacheInput,
    PersistBrakeOutcomeInput, PersistBrakeOutcomeOutput, PublishBrakeInput, PublishBrakeOutput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    RecordBrakePublicationExhaustedInput, RecordBrakePublicationExhaustedOutput,
    VerifiedCompanionRepo,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledPostMergeBaseCheckInput, ScheduledTaskKind, ScheduledTriggerInput,
    ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Default)]
struct BrakePubTestState {
    resolve_plan_inputs: Vec<tsf_workflows::activities::ResolveExecutionPlanInput>,
    runner_inputs: Vec<ExecuteCheckRunInput>,
    agent_inputs: Vec<tsf_workflows::activities::ExecuteAgentRunInput>,
    fetch_review_inputs: Vec<tsf_workflows::activities::FetchReviewContextInput>,
    publish_review_inputs: Vec<tsf_workflows::activities::PublishReviewEffectsInput>,
    adv_stage1_inputs: Vec<tsf_workflows::activities::ExecuteAdversarialStage1Input>,
    fetch_adv_stage2_inputs: Vec<tsf_workflows::activities::FetchAdversarialStage2ContextInput>,
    publish_adv_inputs: Vec<tsf_workflows::activities::PublishAdversarialEffectsInput>,
    persisted_inputs: Vec<PersistBrakeOutcomeInput>,
    publish_brake_inputs: Vec<PublishBrakeInput>,
    exhausted_inputs: Vec<RecordBrakePublicationExhaustedInput>,
    legacy_publish_calls: usize,
    /// Number of initial `publish_brake` attempts that should fail transiently.
    fail_publish_attempts: usize,
    /// When true, `persist_brake_outcome` fails with a non-retryable persistence error (`#129` P1 #6).
    fail_persist: bool,
    /// Number of initial `record_brake_publication_exhausted` attempts that should fail transiently (`#129` P2 #3).
    fail_exhausted_attempts: usize,
    exhausted_attempts_seen: usize,
    /// When true, default `execute_check_run` returns `adversarial_enabled = true`.
    adversarial_enabled_on_check: bool,
    /// When true, `execute_adversarial_stage1_run` returns `stage2_required = true`.
    stage2_required_on_stage1: bool,
    /// Optional scripted sequence of `ExecuteCheckRunOutput` results popped per runner execution.
    scripted_check_outputs: VecDeque<ExecuteCheckRunOutput>,
    /// Optional scripted sequence of `ExecuteAgentRunOutput` results popped per agent execution.
    scripted_agent_outputs: VecDeque<tsf_workflows::activities::ExecuteAgentRunOutput>,
}

#[derive(Clone)]
struct ScriptedBrakePubActivities {
    state: Arc<Mutex<BrakePubTestState>>,
}

#[activities]
impl ScriptedBrakePubActivities {
    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.runner_inputs.push(input.clone());
        if let Some(mut scripted) = st.scripted_check_outputs.pop_front() {
            scripted.run_id = input.run_id;
            return Ok(scripted);
        }
        let adversarial_enabled = st.adversarial_enabled_on_check;
        drop(st);
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-p4b-v1".into(),
            flaky_reruns_allowed: 0,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "all checks green".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 42,
            step_results: Vec::new(),
            archive_path: None,
            started_at_ms: 1_766_300_000_000,
            finished_at_ms: 1_766_300_000_042,
            adversarial_enabled,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement: None,
            executed_tests: Some(12),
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

    #[activity(definition = tsf_workflows::activities::LookupBaseCheckCache)]
    async fn lookup_base_check_cache(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: LookupBaseCheckCacheInput,
    ) -> Result<Option<BaseCheckResult>, ActivityError> {
        Ok(None)
    }

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        self.state.lock().unwrap().legacy_publish_calls += 1;
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(1),
            ledger_recorded: true,
            base_cache_written: input.is_base_check,
            pinned_comment_id: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PersistBrakeOutcome)]
    async fn persist_brake_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PersistBrakeOutcomeInput,
    ) -> Result<PersistBrakeOutcomeOutput, ActivityError> {
        if self.state.lock().unwrap().fail_persist {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable("simulated RunsLedger persistence failure"),
            )));
        }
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
        let is_base = input.effects.is_base_check;
        self.state.lock().unwrap().persisted_inputs.push(input);
        Ok(PersistBrakeOutcomeOutput {
            run_id,
            external_id,
            policy,
            ledger_recorded: true,
            base_cache_written: is_base,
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
        let attempt_num = {
            let mut st = self.state.lock().unwrap();
            st.publish_brake_inputs.push(input.clone());
            st.publish_brake_inputs.len()
        };
        let fail_budget = self.state.lock().unwrap().fail_publish_attempts;
        if attempt_num <= fail_budget {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!(
                    "simulated GitHub 503 outage on publish_brake attempt {attempt_num}"
                ))
                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                .next_retry_delay(Duration::from_millis(50))
                .build(),
            )));
        }

        let receipt = PublicationReceipt {
            external_id: input.external_id.clone(),
            external_check_id: Some("4242".into()),
            published_sha: input.head_sha.clone(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_300_000_100,
        };
        Ok(PublishBrakeOutput {
            run_id: input.run_id,
            external_id: input.external_id,
            status: BrakePublicationStatus::Published,
            receipt: Some(receipt),
            check_run_id: Some(4242),
            pinned_comment_id: Some(99),
        })
    }

    #[activity(definition = tsf_workflows::activities::RecordBrakePublicationExhausted)]
    async fn record_brake_publication_exhausted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RecordBrakePublicationExhaustedInput,
    ) -> Result<RecordBrakePublicationExhaustedOutput, ActivityError> {
        let (attempt_num, fail_budget) = {
            let mut st = self.state.lock().unwrap();
            st.exhausted_attempts_seen += 1;
            (st.exhausted_attempts_seen, st.fail_exhausted_attempts)
        };
        if attempt_num <= fail_budget {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!(
                    "simulated Attention Inbox write failure on attempt {attempt_num}"
                ))
                .type_name("LedgerWriteError".to_string())
                .next_retry_delay(Duration::from_millis(50))
                .build(),
            )));
        }
        let run_id = input.run_id;
        let external_id = input.external_id.clone();
        self.state.lock().unwrap().exhausted_inputs.push(input);
        Ok(RecordBrakePublicationExhaustedOutput {
            run_id,
            external_id,
            status: BrakePublicationStatus::Exhausted,
            inbox_event_recorded: true,
        })
    }

    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ResolveExecutionPlanInput,
    ) -> Result<tsf_workflows::activities::ResolveExecutionPlanOutput, ActivityError> {
        self.state.lock().unwrap().resolve_plan_inputs.push(input.clone());
        Ok(tsf_workflows::activities::ResolveExecutionPlanOutput::fallback_for_pool(
            input.fallback_pool,
            input.requested_timeout_minutes,
        ))
    }

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::FetchReviewContextInput,
    ) -> Result<tsf_workflows::activities::FetchReviewContextOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .fetch_review_inputs
            .push(input.clone());
        Ok(tsf_workflows::activities::FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: format!("pr-{}", input.pr_number),
            pr_title: format!("PR #{}", input.pr_number),
            pr_state: "open".into(),
            pr_is_draft: true,
            head_branch: "tsf/issue-920".into(),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| "sha-rev-default".into()),
            base_branch: "main".into(),
            base_sha: input
                .base_sha_hint
                .unwrap_or_else(|| "sha-base-default".into()),
            has_tsf_review_label: false,
            has_tsf_toml_diff: false,
            changed_paths: vec!["src/lib.rs".into()],
            prompt_packet_md: "Review diff".into(),
            broker_context: tsf_workflows::activities::BrokerContextSnapshot::default(),
            verification_contract: None,
            contract_sha256: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ExecuteAgentRunInput,
    ) -> Result<tsf_workflows::activities::ExecuteAgentRunOutput, ActivityError> {
        let scripted = {
            let mut st = self.state.lock().unwrap();
            st.agent_inputs.push(input.clone());
            st.scripted_agent_outputs.pop_front()
        };
        if let Some(mut out) = scripted {
            out.run_id = input.run_id;
            return Ok(out);
        }
        let proposal = if input.role == tsf_policy::mcp::AgentTaskRole::AdversarialVerify {
            tsf_policy::mcp::RunProposal::AdversarialProbeResult(
                tsf_policy::mcp::AdversarialProbeProposal {
                    outcome: tsf_policy::mcp::AdversarialProbeOutcome::Survived,
                    test_diff: None,
                    failing_step: None,
                    failure_excerpt: None,
                },
            )
        } else {
            tsf_policy::mcp::RunProposal::ReviewVerdict(tsf_policy::mcp::ReviewVerdictProposal {
                blocking: Vec::new(),
                judgement_calls: Vec::new(),
            })
        };
        Ok(tsf_workflows::activities::ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(tsf_policy::harness::HarnessKind::Codex),
            model: Some("gpt-6.3-astra".into()),
            observed_model_family: Some(tsf_policy::harness::ModelFamily::OpenAi),
            proposal: Some(proposal),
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
            staged_artifact_ids: Vec::new(),
            discoveries_recorded: 0,
            duration_ms: 25,
            started_at_ms: 1_766_300_000_000,
            finished_at_ms: 1_766_300_000_025,
            usage: tsf_policy::harness::UsageStats::default(),
            num_turns: 1,
            rebind_cli_slot: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAdversarialStage1Run)]
    async fn execute_adversarial_stage1_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ExecuteAdversarialStage1Input,
    ) -> Result<tsf_workflows::activities::ExecuteAdversarialStage1Output, ActivityError> {
        let stage2_required = {
            let mut st = self.state.lock().unwrap();
            st.adv_stage1_inputs.push(input.clone());
            st.stage2_required_on_stage1
        };
        Ok(tsf_workflows::activities::ExecuteAdversarialStage1Output {
            run_id: input.run_id,
            passed: true,
            evaluated_change_kind: tsf_policy::mcp::ChangeKind::Bugfix,
            untested_exempt: false,
            base_executed_tests: Some(10),
            head_executed_tests: Some(12),
            red_on_base_exit_code: Some(1),
            red_on_base_classification: None,
            deleted_assertions: Vec::new(),
            newly_added_skips: Vec::new(),
            transplanted_test_paths: Vec::new(),
            expect_fail_on_base_results: Vec::new(),
            summary: "stage1 green".into(),
            failure_reasons: Vec::new(),
            raw_excerpt: String::new(),
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            archive_path: None,
            duration_ms: 15,
            started_at_ms: 1_766_300_000_000,
            finished_at_ms: 1_766_300_000_015,
            stage2_required,
            stage2_ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchAdversarialStage2Context)]
    async fn fetch_adversarial_stage2_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::FetchAdversarialStage2ContextInput,
    ) -> Result<tsf_workflows::activities::FetchAdversarialStage2ContextOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .fetch_adv_stage2_inputs
            .push(input.clone());
        Ok(
            tsf_workflows::activities::FetchAdversarialStage2ContextOutput {
                pr_number: input.pr_number,
                pr_title: format!("PR #{}", input.pr_number),
                pr_state: "open".into(),
                pr_is_draft: true,
                head_branch: "tsf/issue-923".into(),
                head_sha: input
                    .head_sha_hint
                    .unwrap_or_else(|| "sha-adv-default".into()),
                base_branch: "main".into(),
                base_sha: input
                    .base_sha_hint
                    .unwrap_or_else(|| "sha-base-default".into()),
                changed_paths: vec!["src/lib.rs".into()],
                ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
                matched_ui_paths: Vec::new(),
                system_prompt: "Cold probe".into(),
                prompt_packet_md: "Probe diff".into(),
                broker_context: tsf_workflows::activities::BrokerContextSnapshot::default(),
                contract_sha256: None,
                verification_contract: None,
            },
        )
    }

    #[activity(definition = tsf_workflows::activities::PublishAdversarialEffects)]
    async fn publish_adversarial_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PublishAdversarialEffectsInput,
    ) -> Result<tsf_workflows::activities::PublishAdversarialEffectsOutput, ActivityError> {
        let run_id = input.run_id;
        self.state.lock().unwrap().publish_adv_inputs.push(input);
        Ok(tsf_workflows::activities::PublishAdversarialEffectsOutput {
            run_id,
            check_run_id: Some(888),
            ledger_recorded: true,
            event_recorded: true,
            pinned_comment_id: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishReviewEffects)]
    async fn publish_review_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PublishReviewEffectsInput,
    ) -> Result<tsf_workflows::activities::PublishReviewEffectsOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .publish_review_inputs
            .push(input.clone());
        Ok(tsf_workflows::activities::PublishReviewEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(777),
            review_id: Some(888),
            conclusion: Some(CheckRunConclusion::Success),
            undrafted: true,
            review_requested: true,
            merge_conflict: false,
            pinned_comment_id: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::InspectExternalCi)]
    async fn inspect_external_ci(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: tsf_workflows::activities::InspectExternalCiInput,
    ) -> Result<tsf_workflows::activities::InspectExternalCiOutput, ActivityError> {
        Ok(tsf_workflows::activities::InspectExternalCiOutput::no_external_checks())
    }
}

#[tokio::test]
async fn transient_publish_brake_outage_retries_only_publish_brake_never_runner() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState {
        fail_publish_attempts: 1, // attempt 1 fails transiently, attempt 2 succeeds
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 19);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-p4b-transient-1".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-p4b-transient".into(),
                        pr_number: Some(19),
                        head_sha: Some("sha-p4b-transient".into()),
                        base_sha: Some("sha-p4b-base".into()),
                        head_branch: Some("feat/p4b-transient".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            let snap = loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(
        st.runner_inputs.len(),
        1,
        "Runner execute_check_run MUST execute exactly once despite publish_brake retry!"
    );
    // Verify provider-agnostic CheckoutTarget::PullRequestHead was passed with zero refs/pull/ refspecs.
    assert!(
        st.runner_inputs[0].extra_refspecs.is_empty(),
        "workflows must not emit provider refspecs in extra_refspecs"
    );
    match &st.runner_inputs[0].checkout_target {
        Some(CheckoutTarget::PullRequestHead {
            pull_request,
            expected_sha,
        }) => {
            assert_eq!(pull_request.pull_request_id, "19");
            assert_eq!(pull_request.repository.repository, "mikeacjones/shelfarr");
            assert_eq!(expected_sha.as_deref(), Some("sha-p4b-transient"));
        }
        other => panic!("expected CheckoutTarget::PullRequestHead, got: {other:?}"),
    }

    assert_eq!(st.legacy_publish_calls, 0);
    assert_eq!(
        st.persisted_inputs.len(),
        1,
        "persist_brake_outcome must run once before publish_brake"
    );
    assert_eq!(
        st.publish_brake_inputs.len(),
        2,
        "publish_brake must fail attempt 1 and succeed on attempt 2"
    );
    assert_eq!(
        st.publish_brake_inputs[0].external_id,
        st.publish_brake_inputs[1].external_id,
        "retry attempts must carry the identical deterministic external_id"
    );
    assert!(
        st.publish_brake_inputs[0]
            .external_id
            .starts_with("tsf/shelfarr/workitem/mikeacjones/shelfarr/pr/19/")
    );
    assert!(
        st.exhausted_inputs.is_empty(),
        "no exhaustion alert should fire when retry succeeds"
    );
}

#[tokio::test]
async fn exhausted_publish_brake_preserves_local_result_and_triggers_exhaustion_record() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState {
        fail_publish_attempts: 99, // exhaust all bounded retries
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 20);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-p4b-exhaust-1".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-p4b-exhaust".into(),
                        pr_number: Some(20),
                        head_sha: Some("sha-p4b-exhaust".into()),
                        base_sha: Some("sha-p4b-base".into()),
                        head_branch: Some("feat/p4b-exhaust".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            let snap = loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(
                snap.last_check_conclusion,
                Some(CheckRunConclusion::Success),
                "completed local Brake verdict must be preserved when publication exhausts retries"
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.runner_inputs.len(), 1, "Runner must execute exactly once");
    assert_eq!(st.persisted_inputs.len(), 1);
    assert_eq!(
        st.publish_brake_inputs.len(),
        4,
        "publish_brake should exhaust its 4-attempt bounded fast_test retry policy"
    );
    assert_eq!(
        st.exhausted_inputs.len(),
        1,
        "record_brake_publication_exhausted must fire once on retry exhaustion"
    );
    assert_eq!(st.exhausted_inputs[0].policy, BrakePublicationPolicy::PullRequest);
    assert_eq!(st.exhausted_inputs[0].conclusion, CheckRunConclusion::Success);
    assert_eq!(
        st.exhausted_inputs[0].external_id,
        st.publish_brake_inputs[0].external_id
    );
}

#[tokio::test]
async fn post_merge_base_check_workflow_honors_publish_base_checks_setting() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState::default()));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            // 1. publish_base_checks = true -> publishes via BrakePublicationPolicy::BaseBranch!
            let h_pub = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "post-merge-base-check-aaaa1111".into(),
                        project_id: "shelfarr".into(),
                        task_kind: ScheduledTaskKind::PostMergeBaseCheck(
                            ScheduledPostMergeBaseCheckInput {
                                owner: "mikeacjones".into(),
                                repo: "shelfarr".into(),
                                git_host: None,
                                base_sha: "aaaa111122223333444455556666777788889999".into(),
                                pool: RunnerPool::LinuxStandard,
                                autonomy_mode: AutonomyMode::HumanMerge,
                                publish_base_checks: Some(true),
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/shelfarr/post-merge-base-check-aaaa1111",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out_pub = h_pub.get_result(Default::default()).await.unwrap();
            assert!(out_pub.succeeded);

            // 2. publish_base_checks = false -> stays LedgerOnly, zero publish_brake calls!
            let h_ledger = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "post-merge-base-check-bbbb2222".into(),
                        project_id: "legacy-app".into(),
                        task_kind: ScheduledTaskKind::PostMergeBaseCheck(
                            ScheduledPostMergeBaseCheckInput {
                                owner: "mikeacjones".into(),
                                repo: "legacy-app".into(),
                                git_host: None,
                                base_sha: "bbbb222233334444555566667777888899990000".into(),
                                pool: RunnerPool::LinuxStandard,
                                autonomy_mode: AutonomyMode::HumanMerge,
                                publish_base_checks: Some(false),
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/legacy-app/post-merge-base-check-bbbb2222",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out_ledger = h_ledger.get_result(Default::default()).await.unwrap();
            assert!(out_ledger.succeeded);

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.persisted_inputs.len(), 2);
    assert_eq!(
        st.publish_brake_inputs.len(),
        1,
        "only the project with publish_base_checks=true should invoke publish_brake"
    );
    assert_eq!(st.publish_brake_inputs[0].project_id, "shelfarr");
    assert_eq!(
        st.publish_brake_inputs[0].policy,
        BrakePublicationPolicy::BaseBranch
    );
    assert_eq!(
        st.publish_brake_inputs[0].head_sha,
        "aaaa111122223333444455556666777788889999"
    );
}

#[tokio::test]
async fn scheduled_post_merge_base_check_propagates_persistence_failure_never_reports_false_success()
{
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

    let state = Arc::new(Mutex::new(BrakePubTestState {
        fail_persist: true,
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "post-merge-base-check-persist-fail".into(),
                        project_id: "shelfarr".into(),
                        task_kind: ScheduledTaskKind::PostMergeBaseCheck(
                            ScheduledPostMergeBaseCheckInput {
                                owner: "mikeacjones".into(),
                                repo: "shelfarr".into(),
                                git_host: None,
                                base_sha: "cccc111122223333444455556666777788889999".into(),
                                pool: RunnerPool::LinuxStandard,
                                autonomy_mode: AutonomyMode::HumanMerge,
                                publish_base_checks: Some(true),
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/shelfarr/post-merge-base-check-persist-fail",
                    )
                    .build(),
                )
                .await
                .unwrap();

            let res = handle.get_result(Default::default()).await;
            assert!(
                res.is_err(),
                "ScheduledTriggerWorkflow MUST fail when persist_brake_outcome fails (P1 #6), got: {res:?}"
            );

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.publish_brake_inputs.len(), 0);
}

#[tokio::test]
async fn exhausted_brake_alert_retries_transient_inbox_failure_with_bounded_policy() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState {
        fail_publish_attempts: 99,  // exhaust publish_brake
        fail_exhausted_attempts: 1, // attempt 1 of record_brake_publication_exhausted fails, attempt 2 succeeds
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 29);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-p2-3-retry-alert".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-alert-retry".into(),
                        pr_number: Some(29),
                        head_sha: Some("sha-alert-retry".into()),
                        base_sha: Some("sha-alert-base".into()),
                        head_branch: Some("feat/alert-retry".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 && s.phase_label == "idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.runner_inputs.len(), 1);
    assert_eq!(st.exhausted_attempts_seen, 2, "record_brake_publication_exhausted must retry transiently");
    assert_eq!(st.exhausted_inputs.len(), 1);
}

#[tokio::test]
async fn r2_p1_2_flaky_rerun_preserves_empty_verified_companions_without_publishing_failed_attempt_sha() {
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

    // Attempt 1 fails with a companion SHA `A`; Gate-4 flaky rerun attempt 2 passes with
    // EMPTY `verified_companions`. Persisted/published companions MUST be empty (ZERO publication against `A`)!
    let mut scripted = VecDeque::new();
    scripted.push_back(ExecuteCheckRunOutput {
        run_id: tsf_policy::id::RunId::from_parts(1_766_900_000_000, 1),
        passed: false,
        check_config_sha: "cfg-r2-p1-2".into(),
        flaky_reruns_allowed: 1,
        failing_step: Some("unit".into()),
        exit_code: Some(1),
        raw_excerpt: "transient flake on attempt 1".into(),
        preflight_failure: None,
        runner_failure: None,
        disk_floor_refused: None,
        duration_ms: 40,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms: 1_766_900_000_000,
        finished_at_ms: 1_766_900_000_040,
        adversarial_enabled: false,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: Some(10),
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: vec![VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "shelfarr-companion".into(),
            head_sha: "failed_attempt_companion_sha_A".into(),
            git_host: None,
        }],
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    });
    scripted.push_back(ExecuteCheckRunOutput {
        run_id: tsf_policy::id::RunId::from_parts(1_766_900_001_000, 2),
        passed: true,
        check_config_sha: "cfg-r2-p1-2".into(),
        flaky_reruns_allowed: 1,
        failing_step: None,
        exit_code: Some(0),
        raw_excerpt: "flaky rerun passed with zero modified companions".into(),
        preflight_failure: None,
        runner_failure: None,
        disk_floor_refused: None,
        duration_ms: 35,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms: 1_766_900_001_000,
        finished_at_ms: 1_766_900_001_035,
        adversarial_enabled: false,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: Some(10),
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: Vec::new(),
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    });

    let state = Arc::new(Mutex::new(BrakePubTestState {
        scripted_check_outputs: scripted,
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 33);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-r2-p1-2-flake".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-flake-empty-comp".into(),
                        pr_number: Some(33),
                        head_sha: Some("sha-flake-empty-comp".into()),
                        base_sha: Some("sha-flake-base".into()),
                        head_branch: Some("feat/flake-empty-comp".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            let snap = loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(
        st.runner_inputs.len(),
        2,
        "expected initial failed check + Gate-4 flaky rerun"
    );
    assert_eq!(st.persisted_inputs.len(), 1);
    assert!(
        st.persisted_inputs[0].effects.verified_companions.is_empty(),
        "R2 P1 #2: passing rerun with empty verified_companions MUST NOT inherit failed attempt companion SHA! got: {:?}",
        st.persisted_inputs[0].effects.verified_companions
    );
    assert_eq!(st.publish_brake_inputs.len(), 1);
    assert!(
        st.publish_brake_inputs[0].verified_companions.is_empty(),
        "R2 P1 #2: published verified_companions MUST be empty (zero publication against failed_attempt_companion_sha_A)! got: {:?}",
        st.publish_brake_inputs[0].verified_companions
    );
}

#[tokio::test]
async fn p4h_r18_same_slug_companions_preserve_git_host_through_queue_and_failure_triage() {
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

    // Scripted Runner outputs:
    // 1. Companion #1 (`github:org/lib`, PR #11): PASS
    // 2. Companion #2 (`forgejo_local:org/lib`, PR #22): FAIL (survives Gate-4 0 flaky reruns)
    // 3. Companion #2 Gate-5 base comparison (`forgejo_local:org/lib` at base_sha): PASS
    //    -> Companion #2 reaches WakeRework / Failure publication!
    let make_out = |passed: bool, failing_step: Option<&str>, excerpt: &str| ExecuteCheckRunOutput {
        run_id: tsf_policy::id::RunId::from_parts(1_766_300_000_000, 1),
        passed,
        check_config_sha: "cfg-r18-companions".into(),
        flaky_reruns_allowed: 0,
        failing_step: failing_step.map(str::to_string),
        exit_code: Some(if passed { 0 } else { 1 }),
        raw_excerpt: excerpt.into(),
        preflight_failure: None,
        runner_failure: None,
        disk_floor_refused: None,
        duration_ms: 15,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms: 1_766_300_000_000,
        finished_at_ms: 1_766_300_000_015,
        adversarial_enabled: false,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: Some(4),
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: Vec::new(),
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    };

    let state = Arc::new(Mutex::new(BrakePubTestState {
        scripted_check_outputs: VecDeque::from(vec![
            make_out(true, None, "github companion green"),
            make_out(false, Some("cargo test"), "assertion failed in forgejo companion"),
            make_out(true, None, "forgejo companion base green"),
        ]),
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = "workitem/org/app/issue/918".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "multi-host-demo".into(),
                        owner: "org".into(),
                        repo: "app".into(),
                        kind: WorkItemKind::Delivery,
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
                    WorkItemSignal {
                        delivery_id: "d-r18-comp-github".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "github companion PR".into(),
                        pr_number: Some(11),
                        issue_number: Some(918),
                        head_sha: Some("sha-gh-lib-111".into()),
                        base_sha: Some("sha-gh-base-000".into()),
                        head_branch: Some("tsf/issue-918".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("github".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // Immediately queue the second same-slug companion on `forgejo_local` while #1 is queued/running!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r18-comp-forgejo".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "forgejo companion PR".into(),
                        pr_number: Some(22),
                        issue_number: Some(918),
                        head_sha: Some("sha-fj-lib-222".into()),
                        base_sha: Some("sha-fj-base-000".into()),
                        head_branch: Some("tsf/issue-918".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let snap = loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(snap.completed_check_runs, 2);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    // 3 Runner executions: github:org/lib PASS, forgejo_local:org/lib FAIL, forgejo_local:org/lib Gate-5 base PASS.
    assert_eq!(
        st.runner_inputs.len(),
        3,
        "both same-slug companions must execute without clobbering each other + Gate-5 base check"
    );
    assert_eq!(st.runner_inputs[0].owner, "org");
    assert_eq!(st.runner_inputs[0].repo, "lib");
    assert_eq!(st.runner_inputs[0].git_host.as_deref(), Some("github"));

    assert_eq!(st.runner_inputs[1].owner, "org");
    assert_eq!(st.runner_inputs[1].repo, "lib");
    assert_eq!(
        st.runner_inputs[1].git_host.as_deref(),
        Some("forgejo_local")
    );

    assert_eq!(st.runner_inputs[2].owner, "org");
    assert_eq!(st.runner_inputs[2].repo, "lib");
    assert_eq!(
        st.runner_inputs[2].git_host.as_deref(),
        Some("forgejo_local")
    );
    assert!(st.runner_inputs[2].is_base_check);

    // 3 persisted Brake outcomes:
    //   [0] github:org/lib PR #11 PASS
    //   [1] forgejo_local:org/lib Gate-5 base comparison (LedgerOnly) — MUST carry forgejo_local + org/lib!
    //   [2] forgejo_local:org/lib PR #22 FAILURE — MUST carry forgejo_local + org/lib (NOT primary org/app)!
    assert_eq!(st.persisted_inputs.len(), 3);
    assert_eq!(st.persisted_inputs[0].effects.owner, "org");
    assert_eq!(st.persisted_inputs[0].effects.repo, "lib");
    assert_eq!(
        st.persisted_inputs[0].effects.git_host.as_deref(),
        Some("github")
    );
    assert_eq!(
        st.persisted_inputs[0].effects.conclusion,
        CheckRunConclusion::Success
    );

    assert_eq!(st.persisted_inputs[1].effects.owner, "org");
    assert_eq!(st.persisted_inputs[1].effects.repo, "lib");
    assert_eq!(
        st.persisted_inputs[1].effects.git_host.as_deref(),
        Some("forgejo_local")
    );
    assert!(st.persisted_inputs[1].is_base_comparison);

    assert_eq!(st.persisted_inputs[2].effects.owner, "org");
    assert_eq!(st.persisted_inputs[2].effects.repo, "lib");
    assert_eq!(
        st.persisted_inputs[2].effects.git_host.as_deref(),
        Some("forgejo_local")
    );
    assert_eq!(
        st.persisted_inputs[2].effects.conclusion,
        CheckRunConclusion::Failure
    );
    assert_eq!(st.persisted_inputs[2].effects.pr_number, Some(22));

    // 2 external Brake publications (PR #11 github PASS + PR #22 forgejo_local FAILURE):
    assert_eq!(st.publish_brake_inputs.len(), 2);
    assert_eq!(st.publish_brake_inputs[0].owner, "org");
    assert_eq!(st.publish_brake_inputs[0].repo, "lib");
    assert_eq!(
        st.publish_brake_inputs[0].git_host.as_deref(),
        Some("github")
    );
    assert_eq!(st.publish_brake_inputs[0].pr_number, Some(11));
    assert_eq!(
        st.publish_brake_inputs[0].conclusion,
        CheckRunConclusion::Success
    );

    assert_eq!(st.publish_brake_inputs[1].owner, "org");
    assert_eq!(st.publish_brake_inputs[1].repo, "lib");
    assert_eq!(
        st.publish_brake_inputs[1].git_host.as_deref(),
        Some("forgejo_local")
    );
    assert_eq!(st.publish_brake_inputs[1].pr_number, Some(22));
    assert_eq!(
        st.publish_brake_inputs[1].conclusion,
        CheckRunConclusion::Failure
    );
}

#[tokio::test]
async fn p4h_r18_scheduled_post_merge_base_check_propagates_git_host() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState::default()));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let h = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "post-merge-base-check-forgejo".into(),
                        project_id: "forgejo-proj".into(),
                        task_kind: ScheduledTaskKind::PostMergeBaseCheck(
                            ScheduledPostMergeBaseCheckInput {
                                owner: "org".into(),
                                repo: "lib".into(),
                                git_host: Some("forgejo_local".into()),
                                base_sha: "dddd111122223333444455556666777788889999".into(),
                                pool: RunnerPool::LinuxStandard,
                                autonomy_mode: AutonomyMode::HumanMerge,
                                publish_base_checks: Some(true),
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/forgejo-proj/post-merge-base-check-forgejo",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out = h.get_result(Default::default()).await.unwrap();
            assert!(out.succeeded);

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.resolve_plan_inputs.len(), 1);
    assert_eq!(
        st.resolve_plan_inputs[0].git_host.as_deref(),
        Some("forgejo_local")
    );
    assert_eq!(st.runner_inputs.len(), 1);
    assert_eq!(
        st.runner_inputs[0].git_host.as_deref(),
        Some("forgejo_local")
    );
    assert_eq!(st.persisted_inputs.len(), 1);
    assert_eq!(
        st.persisted_inputs[0].effects.git_host.as_deref(),
        Some("forgejo_local")
    );
    assert_eq!(st.publish_brake_inputs.len(), 1);
    assert_eq!(
        st.publish_brake_inputs[0].git_host.as_deref(),
        Some("forgejo_local")
    );
}

#[tokio::test]
async fn p4h_r20_companion_review_skip_review_and_replayer_preserve_git_host() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState::default()));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    let (live_history_json, pre_patch_history_json) = local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // 1. Live companion Check -> AutomatedReview child RunWorkflow -> `/tsf skip-review`
            //    on `forgejo_local:org/lib` PR #22 (P1-3 + P1-4)!
            let wf_id = "workitem/org/app/issue/920".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "multi-host-review".into(),
                        owner: "org".into(),
                        repo: "app".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-r20-comp-fj-open".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "forgejo companion PR".into(),
                        pr_number: Some(22),
                        issue_number: Some(920),
                        head_sha: Some("sha-fj-rev-222".into()),
                        base_sha: Some("sha-fj-base-000".into()),
                        head_branch: Some("tsf/issue-920".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // Wait for Check + AutomatedReview child RunWorkflow to complete.
            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 && s.completed_review_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Now send `/tsf skip-review` on the same Forgejo companion PR #22!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r20-comp-fj-skip".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "/tsf skip-review".into(),
                        pr_number: Some(22),
                        issue_number: Some(920),
                        comment_body: Some("/tsf skip-review already audited".into()),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            loop {
                let count = state.lock().unwrap().publish_review_inputs.len();
                if count >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            let live_hist = handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .unwrap();

            // 2. Capture a workflow whose carried_state already holds a legacy unqualified
            //    companion review key `"org/lib:11:sha-legacy-reviewed"` (P1-2 replay check).
            let legacy_wf_id = "workitem/org/app/issue/921".to_string();
            let mut carried = tsf_workflows::workitem::WorkItemCarryOverState::default();
            carried
                .reviewed_keys
                .insert("org/lib:11:sha-legacy-reviewed".into());
            let legacy_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: legacy_wf_id.clone(),
                        project_id: "multi-host-review".into(),
                        owner: "org".into(),
                        repo: "app".into(),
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
                        carried_state: Some(carried),
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r20-legacy-comp-check".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "legacy companion PR".into(),
                        pr_number: Some(11),
                        issue_number: Some(921),
                        head_sha: Some("sha-legacy-reviewed".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-921".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: None,
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, legacy_wf_id.clone())
                        .build(),
                )
                .await
                .unwrap();

            loop {
                let s = legacy_handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            legacy_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = legacy_handle.get_result(Default::default()).await.unwrap();
            let legacy_hist = legacy_handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .unwrap();

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
            (live_hist, legacy_hist)
        })
        .await;

    env.shutdown().await.unwrap();

    // Verify P1-3: Automated Review child RunWorkflow propagated `forgejo_local` end-to-end!
    {
        let st = state.lock().unwrap();
        // Legacy PR #11 skipped Review because `"org/lib:11:sha-legacy-reviewed"` was already in `reviewed_keys`!
        assert_eq!(
            st.fetch_review_inputs.len(),
            1,
            "only forgejo_local PR #22 should fetch review context (legacy already-reviewed PR #11 skipped)"
        );
        assert_eq!(
            st.fetch_review_inputs[0].git_host.as_deref(),
            Some("forgejo_local")
        );
        assert_eq!(st.agent_inputs.len(), 1);
        assert_eq!(st.agent_inputs[0].git_host.as_deref(), Some("forgejo_local"));
        match st.agent_inputs[0].checkout_target.as_ref() {
            Some(CheckoutTarget::PullRequestHead { pull_request, .. }) => {
                assert_eq!(
                    pull_request.repository.git_host.as_str(),
                    "forgejo_local",
                    "AutomatedReview checkout_target MUST carry forgejo_local git_host"
                );
            }
            other => panic!("expected PullRequestHead checkout_target, got {other:?}"),
        }
        assert!(
            st.resolve_plan_inputs.iter().any(|p| {
                p.task_kind == tsf_workflows::activities::ExecutionPlanTaskKind::Agent
                    && p.git_host.as_deref() == Some("forgejo_local")
            }),
            "Agent ResolveExecutionPlanInput MUST carry git_host = Some(\"forgejo_local\")"
        );
        // Verify P1-4: BOTH Verdict and SkipReviewNeutral publications carried `forgejo_local`!
        assert_eq!(st.publish_review_inputs.len(), 2);
        assert_eq!(
            st.publish_review_inputs[0].git_host.as_deref(),
            Some("forgejo_local")
        );
        assert_eq!(
            st.publish_review_inputs[1].git_host.as_deref(),
            Some("forgejo_local")
        );
    }

    // Verify deterministic Temporal replay via WorkflowReplayer on BOTH captured histories!
    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");
    replayer
        .replay_workflow(WorkflowHistory::from_json(&live_history_json).expect("parse live history"))
        .await
        .expect("companion Review + SkipReview history MUST replay cleanly without [TMPRL1100]");
    replayer
        .replay_workflow(
            WorkflowHistory::from_json(&pre_patch_history_json).expect("parse legacy history"),
        )
        .await
        .expect("legacy already-reviewed companion history MUST replay cleanly without [TMPRL1100]");
}

#[tokio::test]
async fn p4h_r21_two_passing_same_slug_companions_both_receive_downstream_review() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState::default()));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    let hist_json = local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = "workitem/org/app/issue/922".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "multi-host-dual-review".into(),
                        owner: "org".into(),
                        repo: "app".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-r21-dual-gh".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "github companion PR".into(),
                        pr_number: Some(11),
                        issue_number: Some(922),
                        head_sha: Some("sha-dual-gh-111".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-922".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("github".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // Queue second same-slug companion on `forgejo_local` immediately so BOTH Checks
            // pass before Review runs (P1-5: neither pending Review may overwrite the other!).
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r21-dual-fj".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "forgejo companion PR".into(),
                        pr_number: Some(22),
                        issue_number: Some(922),
                        head_sha: Some("sha-dual-fj-222".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-922".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 && s.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            let hist = handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .unwrap();

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
            hist
        })
        .await;

    env.shutdown().await.unwrap();

    {
        let st = state.lock().unwrap();
        assert_eq!(st.publish_review_inputs.len(), 2, "BOTH same-slug companions MUST receive downstream AutomatedReview verdicts");
        let hosts: Vec<Option<&str>> = st
            .publish_review_inputs
            .iter()
            .map(|r| r.git_host.as_deref())
            .collect();
        assert!(hosts.contains(&Some("github")), "missing github review verdict: {hosts:?}");
        assert!(
            hosts.contains(&Some("forgejo_local")),
            "missing forgejo_local review verdict: {hosts:?}"
        );
    }

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");
    replayer
        .replay_workflow(WorkflowHistory::from_json(&hist_json).expect("parse dual review history"))
        .await
        .expect("dual companion Review history MUST replay deterministically");
}

#[tokio::test]
async fn p4h_r22_two_companions_requiring_stage2_both_complete_stage2_and_review() {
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

    let state = Arc::new(Mutex::new(BrakePubTestState {
        adversarial_enabled_on_check: true,
        stage2_required_on_stage1: true,
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    let hist_json = local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = "workitem/org/app/issue/923".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "multi-host-dual-stage2".into(),
                        owner: "org".into(),
                        repo: "app".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-r22-s2-gh".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "github companion PR".into(),
                        pr_number: Some(11),
                        issue_number: Some(923),
                        head_sha: Some("sha-s2-gh-111".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-923".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("github".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r22-s2-fj".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "forgejo companion PR".into(),
                        pr_number: Some(22),
                        issue_number: Some(923),
                        head_sha: Some("sha-s2-fj-222".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-923".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 && s.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            let hist = handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .unwrap();

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
            hist
        })
        .await;

    env.shutdown().await.unwrap();

    {
        let st = state.lock().unwrap();
        assert_eq!(st.adv_stage1_inputs.len(), 2, "BOTH companions MUST run Stage 1");
        assert_eq!(
            st.fetch_adv_stage2_inputs.len(),
            2,
            "P1-2: BOTH companions MUST run Stage 2 cold probe without overwriting each other"
        );
        let s2_hosts: Vec<Option<&str>> = st
            .fetch_adv_stage2_inputs
            .iter()
            .map(|r| r.git_host.as_deref())
            .collect();
        assert!(s2_hosts.contains(&Some("github")), "missing github Stage 2: {s2_hosts:?}");
        assert!(
            s2_hosts.contains(&Some("forgejo_local")),
            "missing forgejo_local Stage 2: {s2_hosts:?}"
        );
        assert_eq!(
            st.publish_review_inputs.len(),
            2,
            "BOTH companions MUST complete downstream AutomatedReview after Stage 2"
        );
        let rev_hosts: Vec<Option<&str>> = st
            .publish_review_inputs
            .iter()
            .map(|r| r.git_host.as_deref())
            .collect();
        assert!(rev_hosts.contains(&Some("github")));
        assert!(rev_hosts.contains(&Some("forgejo_local")));
    }

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");
    replayer
        .replay_workflow(WorkflowHistory::from_json(&hist_json).expect("parse dual stage2 history"))
        .await
        .expect("dual companion Stage-2 history MUST replay deterministically");
}

#[tokio::test]
async fn p4h_r22_quota_paused_companion_review_suspends_queue_and_completes_both_after_reset() {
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

    // First Review hits QuotaExhausted with a short reset time in the past/near-future so
    // the workflow enters the quota timer instead of immediately draining Companion B.
    let mut scripted_agent_outputs = VecDeque::new();
    scripted_agent_outputs.push_back(tsf_workflows::activities::ExecuteAgentRunOutput {
        run_id: tsf_policy::id::RunId::from_parts(1_766_300_000_001, 1),
        succeeded: false,
        harness: Some(tsf_policy::harness::HarnessKind::Codex),
        model: Some("gpt-6.3-astra".into()),
        observed_model_family: Some(tsf_policy::harness::ModelFamily::OpenAi),
        proposal: None,
        failure_bucket: Some(tsf_policy::fault::FailureBucket::TransientInfra),
        fault_code: Some(FaultCode::QuotaExhausted),
        error_detail: Some("simulated quota exhausted".into()),
        quota_exhausted_reset_ms: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 250,
        ),
        runner_failure: None,
        disk_floor_refused: None,
        bundle_path: None,
        proposal_path: None,
        transcript_path: None,
        hooks_path: None,
        manifest_path: None,
        staged_artifact_ids: Vec::new(),
        discoveries_recorded: 0,
        duration_ms: 15,
        started_at_ms: 1_766_300_000_000,
        finished_at_ms: 1_766_300_000_015,
        usage: tsf_policy::harness::UsageStats::default(),
        num_turns: 1,
        rebind_cli_slot: None,
    });

    let state = Arc::new(Mutex::new(BrakePubTestState {
        scripted_agent_outputs,
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    let hist_json = local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = "workitem/org/app/issue/924".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "multi-host-quota-review".into(),
                        owner: "org".into(),
                        repo: "app".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-r22-q-gh".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "github companion PR".into(),
                        pr_number: Some(11),
                        issue_number: Some(924),
                        head_sha: Some("sha-q-gh-111".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-924".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("github".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r22-q-fj".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "forgejo companion PR".into(),
                        pr_number: Some(22),
                        issue_number: Some(924),
                        head_sha: Some("sha-q-fj-222".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-924".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 && s.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            let hist = handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .unwrap();

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
            hist
        })
        .await;

    env.shutdown().await.unwrap();

    {
        let st = state.lock().unwrap();
        // Order: 1st agent run (github -> QuotaExhausted), then after quota reset:
        // 2nd agent run (github resumed -> Clean), 3rd agent run (forgejo_local -> Clean).
        assert_eq!(st.agent_inputs.len(), 3);
        assert_eq!(st.agent_inputs[0].git_host.as_deref(), Some("github"));
        assert_eq!(
            st.agent_inputs[1].git_host.as_deref(),
            Some("github"),
            "P2-2: quota-paused Review MUST resume before draining queued companion Reviews"
        );
        assert_eq!(st.agent_inputs[2].git_host.as_deref(), Some("forgejo_local"));
    }

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");
    replayer
        .replay_workflow(WorkflowHistory::from_json(&hist_json).expect("parse quota review history"))
        .await
        .expect("quota-paused multi-companion Review history MUST replay deterministically");
}

#[tokio::test]
async fn p4h_r23_mixed_primary_review_and_companion_stage2_quota_pause_preserves_both() {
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

    // Check 1 (primary `org/app`): passes with `adversarial_enabled=false` -> queues primary `pending_review`.
    // Check 2 (companion `forgejo_local:org/lib`): passes with `adversarial_enabled=true` -> queues companion Stage 1
    //   -> Stage 1 passes with `stage2_required=true` -> runs Stage 2 BEFORE primary Review!
    // Agent Run 1 (companion Stage 2): hits `QuotaExhausted` with 250ms reset while primary `pending_review` is pending!
    // After quota reset: companion Stage 2 resumes & passes -> queues companion Review -> BOTH primary Review AND companion Review complete!
    let make_check = |adv: bool| ExecuteCheckRunOutput {
        run_id: tsf_policy::id::RunId::from_parts(1_766_300_000_001, 1),
        passed: true,
        check_config_sha: "cfg-p4b-v1".into(),
        flaky_reruns_allowed: 0,
        failing_step: None,
        exit_code: Some(0),
        raw_excerpt: "all checks green".into(),
        preflight_failure: None,
        runner_failure: None,
        disk_floor_refused: None,
        duration_ms: 20,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms: 1_766_300_000_000,
        finished_at_ms: 1_766_300_000_020,
        adversarial_enabled: adv,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: Some(12),
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: Vec::new(),
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    };
    let mut scripted_check_outputs = VecDeque::new();
    scripted_check_outputs.push_back(make_check(false));
    scripted_check_outputs.push_back(make_check(true));

    let mut scripted_agent_outputs = VecDeque::new();
    scripted_agent_outputs.push_back(tsf_workflows::activities::ExecuteAgentRunOutput {
        run_id: tsf_policy::id::RunId::from_parts(1_766_300_000_002, 1),
        succeeded: false,
        harness: Some(tsf_policy::harness::HarnessKind::Codex),
        model: Some("gpt-6.3-astra".into()),
        observed_model_family: Some(tsf_policy::harness::ModelFamily::OpenAi),
        proposal: None,
        failure_bucket: Some(tsf_policy::fault::FailureBucket::TransientInfra),
        fault_code: Some(FaultCode::QuotaExhausted),
        error_detail: Some("simulated Stage-2 quota exhausted".into()),
        quota_exhausted_reset_ms: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 250,
        ),
        runner_failure: None,
        disk_floor_refused: None,
        bundle_path: None,
        proposal_path: None,
        transcript_path: None,
        hooks_path: None,
        manifest_path: None,
        staged_artifact_ids: Vec::new(),
        discoveries_recorded: 0,
        duration_ms: 15,
        started_at_ms: 1_766_300_000_000,
        finished_at_ms: 1_766_300_000_015,
        usage: tsf_policy::harness::UsageStats::default(),
        num_turns: 1,
        rebind_cli_slot: None,
    });

    let state = Arc::new(Mutex::new(BrakePubTestState {
        stage2_required_on_stage1: true,
        scripted_check_outputs,
        scripted_agent_outputs,
        ..Default::default()
    }));
    let acts = ScriptedBrakePubActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    let hist_json = local
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = "workitem/org/app/issue/925".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "mixed-primary-comp-quota".into(),
                        owner: "org".into(),
                        repo: "app".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-r23-mixed-primary".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "primary PR".into(),
                        pr_number: Some(10),
                        issue_number: Some(925),
                        head_sha: Some("sha-primary-10".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-925".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-r23-mixed-comp".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "forgejo companion PR".into(),
                        pr_number: Some(22),
                        issue_number: Some(925),
                        head_sha: Some("sha-comp-22".into()),
                        base_sha: Some("sha-base".into()),
                        head_branch: Some("tsf/issue-925".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("org".into()),
                        source_repo: Some("lib".into()),
                        source_git_host: Some("forgejo_local".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 && s.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            let hist = handle
                .fetch_history(WorkflowFetchHistoryOptions::default())
                .to_json()
                .await
                .unwrap();

            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
            hist
        })
        .await;

    env.shutdown().await.unwrap();

    {
        let st = state.lock().unwrap();
        // Order:
        // 1. Companion Stage 2 (forgejo_local:org/lib) -> QuotaExhausted (suspends primary Review!)
        // 2. Companion Stage 2 resumed after quota timer -> Survived
        // 3. Primary Review (org/app) -> Clean
        // 4. Companion Review (forgejo_local:org/lib) -> Clean
        assert_eq!(st.agent_inputs.len(), 4);
        assert_eq!(
            st.agent_inputs[0].role,
            tsf_policy::mcp::AgentTaskRole::AdversarialVerify
        );
        assert_eq!(
            st.agent_inputs[1].role,
            tsf_policy::mcp::AgentTaskRole::AdversarialVerify,
            "P2-2: primary Review MUST remain suspended while companion Stage 2 is quota-paused"
        );
        assert_eq!(st.publish_review_inputs.len(), 2);
        let reviewed_repos: Vec<(&str, Option<&str>)> = st
            .publish_review_inputs
            .iter()
            .map(|r| (r.repo.as_str(), r.git_host.as_deref()))
            .collect();
        assert!(
            reviewed_repos.contains(&("app", None)),
            "missing primary Review: {reviewed_repos:?}"
        );
        assert!(
            reviewed_repos.contains(&("lib", Some("forgejo_local"))),
            "missing companion Review: {reviewed_repos:?}"
        );
    }

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");
    replayer
        .replay_workflow(WorkflowHistory::from_json(&hist_json).expect("parse mixed quota history"))
        .await
        .expect("mixed primary+companion quota pause history MUST replay deterministically");
}
