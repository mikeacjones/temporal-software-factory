#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

//! `WorkflowEnvironment::start_local` integration tests for Track 1 Upstream Release Watchers
//! and the workflow-admission `tsf:intake` boundary (Spec §2.5, ADR-0016):
//! 1. Zero-token skip on `PollUpstreamWatchOutcome::NoChange` (0 child `RunWorkflow`, 0 LLM calls)
//! 2. Full `Poll` -> `FetchContext` -> child `RunWorkflow(UpstreamAssess)` -> `Persist` -> `Publish`
//! 3. `PublishPending` crash recovery jumping directly to `Publish` with 0 LLM calls
//! 4. Workflow-admission `tsf:intake` boundary (`explore_auto_ready == false` NEVER auto-routes
//!    into `Wayfinder` or `Decompose` via bot label/trigger or `Explore` sizing verdicts, and
//!    parked upstream-watch / `needs-human` intake issues NEVER trigger automatic `Explore`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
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
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{
    AutonomyMode, CheckTier, RunnerPool, ScheduledTicketPolicy, UpstreamWatchConfig,
    UpstreamWatchSource, VersionBumpKind, WatchBootstrapMode,
};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::explore::{ExploreDispositionInput, evaluate_explore_disposition};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ExploreOutcome, ExploreProposal, RunProposal,
    UpstreamAssessmentAction, UpstreamAssessmentProposal,
};
use tsf_policy::upstream_watch::render_upstream_watch_marker;
use tsf_policy::wayfinder::WayfinderTicketMode;
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAgentRunInput, ExecuteAgentRunOutput, ExploreEffectKind,
    FetchExploreContextInput, FetchExploreContextOutput, FetchUpstreamAssessContextInput,
    FetchUpstreamAssessContextOutput, PersistUpstreamAssessmentInput,
    PersistUpstreamAssessmentOutput, PollUpstreamWatchInput, PollUpstreamWatchOutcome,
    PollUpstreamWatchOutput, PublishExploreEffectsInput, PublishExploreEffectsOutput,
    PublishRunEffectsInput, PublishRunEffectsOutput, PublishUpstreamAssessmentInput,
    PublishUpstreamAssessmentOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
    ScheduledUpstreamWatchInput,
};
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Default)]
struct ScriptedUpstreamState {
    poll_script: VecDeque<PollUpstreamWatchOutput>,
    poll_calls: Vec<PollUpstreamWatchInput>,
    fetch_calls: Vec<FetchUpstreamAssessContextInput>,
    agent_calls: Vec<ExecuteAgentRunInput>,
    persist_calls: Vec<PersistUpstreamAssessmentInput>,
    publish_calls: Vec<PublishUpstreamAssessmentInput>,
    explore_fetch_calls: Vec<FetchExploreContextInput>,
    explore_publish_calls: Vec<PublishExploreEffectsInput>,
    explore_issue_body: String,
    explore_outcome_script: VecDeque<ExploreOutcome>,
    call_order: Vec<String>,
}

#[derive(Clone)]
struct ScriptedUpstreamActivities {
    state: Arc<Mutex<ScriptedUpstreamState>>,
}

#[activities]
impl ScriptedUpstreamActivities {
    #[activity(definition = tsf_workflows::activities::PollUpstreamWatch)]
    async fn poll_upstream_watch(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PollUpstreamWatchInput,
    ) -> Result<PollUpstreamWatchOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.call_order.push("poll".into());
        st.poll_calls.push(input);
        Ok(st
            .poll_script
            .pop_front()
            .unwrap_or(PollUpstreamWatchOutput {
                outcome: PollUpstreamWatchOutcome::NoChange {
                    reason: "no new release".into(),
                },
                skipped: true,
                rate_limited_until_ms: None,
            }))
    }

    #[activity(definition = tsf_workflows::activities::FetchUpstreamAssessContext)]
    async fn fetch_upstream_assess_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchUpstreamAssessContextInput,
    ) -> Result<FetchUpstreamAssessContextOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.call_order.push("fetch_context".into());
        st.fetch_calls.push(input);
        Ok(FetchUpstreamAssessContextOutput {
            skip_reason: None,
            base_branch: "main".into(),
            base_sha: "abc123def456".into(),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 20,
            max_project_workitems: 2,
            effective_ticket_policy: Some(ScheduledTicketPolicy::Intake),
            explore_auto_ready: false,
            system_prompt: "Assess upstream release read-only.".into(),
            prompt_packet_md: "<untrusted_upstream_release>\nv2.39.0\n</untrusted_upstream_release>"
                .into(),
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.call_order.push(format!("agent:{}", input.role.as_str()));
        st.agent_calls.push(input.clone());

        let proposal = match input.role {
            AgentTaskRole::UpstreamAssess => {
                RunProposal::UpstreamAssessment(UpstreamAssessmentProposal {
                    action: UpstreamAssessmentAction::SinglePr,
                    summary: "Update decoder for v2.39.0".into(),
                    title: Some("Update API decoder for v2.39.0".into()),
                    rationale: None,
                    evidence: vec!["ShelfCore/API.swift".into()],
                    affected_paths: vec!["ShelfCore/API.swift".into()],
                    migration_scope: Vec::new(),
                    open_decisions: Vec::new(),
                    reason: None,
                    contract: Some(VerificationContract {
                        expected_change_kind: ChangeKind::Chore,
                        verifications: vec![ContractCheck {
                            name: "unit".into(),
                            cmd: "swift test".into(),
                            tier: CheckTier::Host,
                            expect_fail_on_base: false,
                        }],
                        must_touch_globs: vec!["ShelfCore/**".into()],
                        must_not_modify_globs: vec![".tsf.toml".into()],
                        behavioral_criteria: vec![
                            "Positive: handles new v2.39.0 field.".into(),
                            "Negative: stays compatible with v2.38.".into(),
                        ],
                    }),
                })
            }
            AgentTaskRole::Explore => {
                let outcome = st
                    .explore_outcome_script
                    .pop_front()
                    .unwrap_or(ExploreOutcome::NeedsWayfinderSpec);
                RunProposal::ExploreProposal(ExploreProposal {
                    outcome,
                    close_reason: None,
                    findings_md: "Requires architectural planning or decomposition.".into(),
                    repro_cmd: None,
                    contract: None,
                })
            }
            other => panic!("unexpected agent role in test: {other:?}"),
        };

        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Codex),
            model: Some("gpt-5.4".into()),
            observed_model_family: None,
            rebind_cli_slot: None,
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
            num_turns: 1,
            usage: UsageStats::default(),
            duration_ms: 100,
            started_at_ms: 1000,
            finished_at_ms: 1100,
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

    #[activity(definition = tsf_workflows::activities::PersistUpstreamAssessment)]
    async fn persist_upstream_assessment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PersistUpstreamAssessmentInput,
    ) -> Result<PersistUpstreamAssessmentOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.call_order.push("persist".into());
        st.persist_calls.push(input.clone());
        Ok(PersistUpstreamAssessmentOutput {
            assessment_id: input.assessment_id,
            persisted: true,
            retryable: false,
            fault_code: None,
            summary: "persisted verdict_json".into(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishUpstreamAssessment)]
    async fn publish_upstream_assessment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishUpstreamAssessmentInput,
    ) -> Result<PublishUpstreamAssessmentOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.call_order.push("publish".into());
        st.publish_calls.push(input.clone());
        Ok(PublishUpstreamAssessmentOutput {
            assessment_id: input.assessment_id,
            outcome: "created".into(),
            created_issue_number: Some(42),
            supplemented_issue_number: None,
            suppressed: false,
            summary: "Created issue #42".into(),
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchExploreContext)]
    async fn fetch_explore_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchExploreContextInput,
    ) -> Result<FetchExploreContextOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.explore_fetch_calls.push(input.clone());
        let body = st.explore_issue_body.clone();
        let sha = compute_issue_body_sha256(&body);
        Ok(FetchExploreContextOutput {
            issue_number: input.issue_number,
            issue_title: "Intake ticket".into(),
            issue_body_sha256: sha,
            has_tsf_intake_label: true,
            has_tsf_ready_label: false,
            has_tsf_explore_label: false,
            has_untrusted_public_content: false,
            base_branch: "main".into(),
            base_sha: "base123".into(),
            system_prompt: "Explore read-only".into(),
            prompt_packet_md: body,
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: BrokerContextSnapshot::default(),
            existing_contract_sha256: None,
            existing_verification_contract: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishExploreEffects)]
    async fn publish_explore_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishExploreEffectsInput,
    ) -> Result<PublishExploreEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.explore_publish_calls.push(input.clone());
        let (routed_wf, routed_dec, needs_human) = match &input.effect {
            ExploreEffectKind::Proposal {
                proposal,
                mode,
                explore_auto_ready,
                has_tsf_intake_label,
                has_tsf_ready_label,
                ..
            } => {
                let plan = evaluate_explore_disposition(&ExploreDispositionInput {
                    mode: *mode,
                    explore_auto_ready: *explore_auto_ready,
                    has_tsf_intake_label: *has_tsf_intake_label,
                    has_tsf_ready_label: *has_tsf_ready_label,
                    proposal,
                });
                (
                    plan.route_to_wayfinder,
                    plan.route_to_decompose,
                    plan.apply_needs_human,
                )
            }
            _ => (false, false, true),
        };
        Ok(PublishExploreEffectsOutput {
            run_id: input.run_id,
            comment_id: Some(1),
            pinned_comment_id: Some(2),
            stamped_contract: None,
            stamped_contract_sha256: None,
            promoted_to_ready: false,
            proceed_to_implement: false,
            routed_to_wayfinder: routed_wf,
            routed_to_decompose: routed_dec,
            applied_needs_human: needs_human,
            ledger_recorded: true,
            event_id: Some(1),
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

fn sample_trigger_input(schedule_name: &str) -> ScheduledTriggerInput {
    ScheduledTriggerInput {
        schedule_name: schedule_name.into(),
        project_id: "abs-ios".into(),
        task_kind: ScheduledTaskKind::UpstreamWatch(ScheduledUpstreamWatchInput {
            owner: "mikeacjones".into(),
            repo: "audiobookshelf-ios".into(),
            prompt_file: ".tsf/watches/abs.md".into(),
            pool: RunnerPool::LinuxStandard,
            ticket_policy: Some(ScheduledTicketPolicy::Intake),
            watch: UpstreamWatchConfig {
                bootstrap_mode: WatchBootstrapMode::RecordLatest,
                source: UpstreamWatchSource::GithubReleases {
                    repo: "advplyr/audiobookshelf".into(),
                    tag_prefix: Some("v".into()),
                    include_prereleases: false,
                    min_bump: VersionBumpKind::Patch,
                },
            },
            manual_trigger: false,
            force_reassess: false,
            target_version: None,
            retry_only: false,
        }),
        timing: WorkflowTimingConfig::fast_test(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_watch_zero_token_skip_full_assess_and_publish_resume() {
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

    let state = Arc::new(Mutex::new(ScriptedUpstreamState {
        poll_script: VecDeque::from([
            // Run 1: No new release -> zero-token skip!
            PollUpstreamWatchOutput {
                outcome: PollUpstreamWatchOutcome::NoChange {
                    reason: "304 Not Modified".into(),
                },
                skipped: true,
                rate_limited_until_ms: None,
            },
            // Run 2: New release -> full AssessPending -> child RunWorkflow -> Persist -> Publish
            PollUpstreamWatchOutput {
                outcome: PollUpstreamWatchOutcome::AssessPending {
                    assessment_id: "ua-new-1".into(),
                    observed_version: "2.39.0".into(),
                },
                skipped: false,
                rate_limited_until_ms: None,
            },
            // Run 3: Unpublished assessed row -> PublishPending -> direct Publish (0 LLM calls!)
            PollUpstreamWatchOutput {
                outcome: PollUpstreamWatchOutcome::PublishPending {
                    assessment_id: "ua-resume-2".into(),
                    observed_version: "2.40.0".into(),
                },
                skipped: false,
                rate_limited_until_ms: None,
            },
        ]),
        ..Default::default()
    }));
    let activities = ScriptedUpstreamActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_activities(activities.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(activities)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    LocalSet::new()
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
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

            // 1. Zero-token skip on NoChange
            let out1: ScheduledTriggerOutput = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    sample_trigger_input("abs-server"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched/abs/watch-1").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(out1.skipped);
            assert!(out1.succeeded);
            assert!(out1.created_issue_numbers.is_empty());
            {
                let st = state.lock().unwrap();
                assert_eq!(st.call_order, vec!["poll"]);
                assert!(st.agent_calls.is_empty());
            }

            // 2. Full AssessPending -> FetchContext -> child RunWorkflow(UpstreamAssess) -> Persist -> Publish
            state.lock().unwrap().call_order.clear();
            let out2: ScheduledTriggerOutput = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    sample_trigger_input("abs-server"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched/abs/watch-2").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(!out2.skipped);
            assert!(out2.succeeded);
            assert_eq!(out2.created_issue_numbers, vec![42]);
            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.call_order,
                    vec![
                        "poll",
                        "fetch_context",
                        "agent:upstream_assess",
                        "persist",
                        "publish",
                    ]
                );
                assert_eq!(st.agent_calls.len(), 1);
                assert_eq!(st.agent_calls[0].role, AgentTaskRole::UpstreamAssess);
            }

            // 3. PublishPending crash recovery -> skips FetchContext, Agent, Persist; calls Publish directly!
            state.lock().unwrap().call_order.clear();
            let out3: ScheduledTriggerOutput = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    sample_trigger_input("abs-server"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched/abs/watch-3").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(!out3.skipped);
            assert!(out3.succeeded);
            assert_eq!(out3.created_issue_numbers, vec![42]);
            {
                let st = state.lock().unwrap();
                assert_eq!(st.call_order, vec!["poll", "publish"]);
                assert_eq!(st.agent_calls.len(), 1, "must NOT re-run LLM on PublishPending");
            }

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intake_admission_boundary_blocks_auto_routing_when_explore_auto_ready_false() {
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

    let state = Arc::new(Mutex::new(ScriptedUpstreamState {
        explore_issue_body: "General intake feature request needing design.".into(),
        explore_outcome_script: VecDeque::from([
            ExploreOutcome::NeedsWayfinderSpec,
            ExploreOutcome::NeedsDecompose,
        ]),
        ..Default::default()
    }));
    let activities = ScriptedUpstreamActivities {
        state: Arc::clone(&state),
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
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    LocalSet::new()
        .run_until(async {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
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

            let make_wi_input = |issue_num: u64| WorkItemWorkflowInput {
                workitem_id: workitem_issue_workflow_id("mikeacjones", "demo", issue_num),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                kind: WorkItemKind::Delivery,
                timing: WorkflowTimingConfig::fast_test(),
                coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                enable_check_execution: false,
                enable_implement_execution: true,
                enable_rework_execution: false,
                autonomy_mode: AutonomyMode::HumanMerge,
                default_pool: RunnerPool::LinuxStandard,
                max_project_workitems: 2,
                operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                continue_as_new_event_threshold: None,
                carried_state: None,
                inception: None,
                enable_explore_execution: true,
                explore_auto_ready: false,
            };

            // Case 1: Bot-opened `tsf:intake` issue carrying `wayfinder:map` / `tsf:decompose`
            // and upstream-watch marker -> MUST NOT auto-trigger Wayfinder, Decompose, or Explore!
            let wf1_id = workitem_issue_workflow_id("mikeacjones", "demo", 901);
            let h_wf1 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    make_wi_input(901),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-901".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        payload_summary: "tsf:intake needs-human tsf-upstream-watch".into(),
                        issue_number: Some(901),
                        by_human: Some(false),
                        has_tsf_intake_label: Some(true),
                        has_tsf_decompose_label: Some(true),
                        wayfinder_mode: Some(WayfinderTicketMode::Map),
                        issue_body_sha256: Some("sha-901".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf1_id).build(),
                )
                .await
                .unwrap();

            tokio::time::sleep(Duration::from_millis(300)).await;
            let snap1: WorkItemWorkflowSnapshot = h_wf1
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap1.completed_wayfinder_runs, 0);
            assert_eq!(snap1.completed_decompose_runs, 0);
            assert_eq!(snap1.completed_explore_runs, 0);
            h_wf1
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_wf1.get_result(Default::default()).await.unwrap();

            // Case 2: General `tsf:intake` ticket with `explore_auto_ready == false` where Explore
            // returns `NeedsWayfinderSpec` -> MUST park (`parked_intake_needs_human`), NOT launch Wayfinder!
            let wf2_id = workitem_issue_workflow_id("mikeacjones", "demo", 902);
            let h_wf2 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    make_wi_input(902),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-902".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "tsf:intake".into(),
                        issue_number: Some(902),
                        by_human: Some(true),
                        label: Some("tsf:intake".into()),
                        has_tsf_intake_label: Some(true),
                        issue_body_sha256: Some("sha-902".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf2_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_wf2
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_explore_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let snap2: WorkItemWorkflowSnapshot = h_wf2
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap2.completed_explore_runs, 1);
            assert_eq!(
                snap2.completed_wayfinder_runs, 0,
                "explore_auto_ready=false must NOT auto-route tsf:intake into Wayfinder"
            );
            assert_eq!(snap2.completed_decompose_runs, 0);
            assert_eq!(snap2.phase_label, "parked_intake_needs_human");
            h_wf2
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_wf2.get_result(Default::default()).await.unwrap();

            // Case 3: Upstream-watch stamped `tsf:intake` ticket reaching Explore(IntakeTriage)
            // -> short-circuits with 0 LLM tokens!
            state.lock().unwrap().explore_issue_body = format!(
                "{}\nUpstream watch summary",
                render_upstream_watch_marker("ua-parked-903")
            );
            let agents_before = state.lock().unwrap().agent_calls.len();
            let wf3_id = workitem_issue_workflow_id("mikeacjones", "demo", 903);
            let h_wf3 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    make_wi_input(903),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-903".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "tsf:intake".into(),
                        issue_number: Some(903),
                        by_human: Some(true),
                        label: Some("tsf:intake".into()),
                        has_tsf_intake_label: Some(true),
                        issue_body_sha256: Some("sha-903".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf3_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_wf3
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "parked_upstream_watch_intake" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap3: WorkItemWorkflowSnapshot = h_wf3
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap3.phase_label, "parked_upstream_watch_intake");
            assert_eq!(
                state.lock().unwrap().agent_calls.len(),
                agents_before,
                "parked upstream-watch intake ticket must consume 0 Explore LLM calls"
            );
            h_wf3
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_wf3.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
