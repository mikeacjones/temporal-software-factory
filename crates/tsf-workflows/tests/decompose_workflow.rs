#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, CheckTier, RunnerPool};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::decompose::ReconciledDecomposeNodeSummary;
use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats};
use tsf_policy::mcp::{AgentTaskRole, ChangeKind, ChildSpec, CodeChangeProposal, DecomposePlanProposal, RunProposal};
use tsf_policy::triage::RunnerFailureKind;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextSnapshot,
    DecomposeEffectKind, ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, FetchDecomposeContextInput, FetchDecomposeContextOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchWorkItemContextInput,
    FetchWorkItemContextOutput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput, PublishImplementEffectsInput,
    PublishImplementEffectsOutput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
    PublishRunEffectsInput, PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

fn sample_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["Positive: verified".into()],
    }
}

#[derive(Default)]
struct DecomposeWorkflowTestState {
    agent_inputs: Vec<ExecuteAgentRunInput>,
    decompose_published: Vec<PublishDecomposeEffectsInput>,
    approve_calls: Vec<ApproveDecomposePlanInput>,
    in_flight_implement: usize,
    max_observed_in_flight_implement: usize,
    started_implement_workitems: Vec<String>,
}

struct DecomposeTestActivities {
    state: Arc<Mutex<DecomposeWorkflowTestState>>,
    two_in_flight_notify: Arc<Notify>,
    release_implement_gate: Arc<Notify>,
    gate_implement_runs: bool,
}

#[activities]
impl DecomposeTestActivities {
    #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
    async fn fetch_decompose_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchDecomposeContextInput,
    ) -> Result<FetchDecomposeContextOutput, ActivityError> {
        Ok(FetchDecomposeContextOutput {
            parent_issue_number: input.parent_issue_number,
            parent_issue_title: "Spec ticket #49".into(),
            issue_body_sha256: "parent-sha-49".into(),
            base_branch: input.base_branch,
            base_sha: "base-sha-000".into(),
            prompt_packet_md: "# Decompose Spec Ticket #49".into(),
            existing_sub_issues_count: 0,
            included_discoveries: 1,
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
    async fn publish_decompose_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishDecomposeEffectsInput,
    ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        let nodes = match &input.effect {
            DecomposeEffectKind::Plan { plan, autonomy_mode, .. } => {
                let lbl = match autonomy_mode {
                    AutonomyMode::HumanMerge => "tsf:intake",
                    AutonomyMode::AutonomousSquash => "tsf:ready",
                };
                plan.children
                    .iter()
                    .enumerate()
                    .map(|(i, c)| ReconciledDecomposeNodeSummary {
                        node_slug: c.id.clone(),
                        issue_number: 101 + i as u64,
                        issue_database_id: 900_101 + i as u64,
                        title: c.title.clone(),
                        created: true,
                        blocked_by_issue_numbers: Vec::new(),
                        initial_label: lbl.into(),
                        contract_sha256: "contract-sha".into(),
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let run_id = input.run_id;
        st.decompose_published.push(input);
        Ok(PublishDecomposeEffectsOutput {
            run_id,
            reconciled_nodes: nodes,
            frontier_started: Vec::new(),
            pinned_comment_id: Some(5001),
            fault_code: None,
            fault_detail: None,
            live_dag_sha256: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ApproveDecomposePlan)]
    async fn approve_decompose_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApproveDecomposePlanInput,
    ) -> Result<ApproveDecomposePlanOutput, ActivityError> {
        let parent_issue_number = input.parent_issue_number;
        self.state.lock().unwrap().approve_calls.push(input);
        Ok(ApproveDecomposePlanOutput {
            parent_issue_number,
            promoted_issue_numbers: vec![101, 102, 103],
            started_frontier_issue_numbers: vec![101, 102],
            blocked_issue_numbers: vec![103],
            pinned_comment_id: Some(5002),
            failure_code: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        let contract = sample_contract(&format!("cargo test slice_{}", input.issue_number));
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: format!("Child #{}", input.issue_number),
            issue_body_sha256: format!("sha-{}", input.issue_number),
            open_blockers: 0,
            base_branch: "main".into(),
            base_sha: "base-0".into(),
            branch_name: format!("tsf/issue-{}", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "# Child Spec".into(),
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: BrokerContextSnapshot::default(),
            contract_sha256: Some("c-sha".into()),
            verification_contract: Some(contract),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        {
            let mut st = self.state.lock().unwrap();
            st.agent_inputs.push(input.clone());
            if input.role == AgentTaskRole::Implement {
                st.in_flight_implement += 1;
                if st.in_flight_implement > st.max_observed_in_flight_implement {
                    st.max_observed_in_flight_implement = st.in_flight_implement;
                }
                if let Some(wi) = &input.workitem_id {
                    st.started_implement_workitems.push(wi.clone());
                }
                if st.in_flight_implement == 2 {
                    self.two_in_flight_notify.notify_waiters();
                }
            }
        }

        if input.role == AgentTaskRole::Implement && self.gate_implement_runs {
            self.release_implement_gate.notified().await;
        }

        if input.role == AgentTaskRole::Implement {
            let mut st = self.state.lock().unwrap();
            st.in_flight_implement = st.in_flight_implement.saturating_sub(1);
        }

        let proposal = match input.role {
            AgentTaskRole::Decompose => RunProposal::DecomposePlan(DecomposePlanProposal {
                rationale_md: Some("3-node vertical slice DAG".into()),
                children: vec![
                    ChildSpec {
                        id: "slice-1".into(),
                        title: "Slice 1".into(),
                        body_md: "Spec 1".into(),
                        depends_on: vec![],
                        external_blocked_by: Vec::new(),
                        contract: Some(sample_contract("cargo test slice_1")),
                    },
                    ChildSpec {
                        id: "slice-2".into(),
                        title: "Slice 2".into(),
                        body_md: "Spec 2".into(),
                        depends_on: vec![],
                        external_blocked_by: Vec::new(),
                        contract: Some(sample_contract("cargo test slice_2")),
                    },
                    ChildSpec {
                        id: "slice-3".into(),
                        title: "Slice 3".into(),
                        body_md: "Spec 3".into(),
                        depends_on: vec!["slice-1".into(), "slice-2".into()],
                        external_blocked_by: Vec::new(),
                        contract: Some(sample_contract("cargo test slice_3")),
                    },
                ],
            }),
            AgentTaskRole::Implement => RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "feat: implement child".into(),
                summary_md: "summary".into(),
                evidence_md: "evidence".into(),
                merge_danger_md: "low".into(),
                change_kind: ChangeKind::NewFeature,
                review_replies: vec![],
            }),
            _ => RunProposal::ReviewVerdict(tsf_policy::mcp::ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            }),
        };

        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-carbon-high".into()),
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
            staged_artifact_ids: vec![],
            discoveries_recorded: 0,
            num_turns: 2,
            usage: UsageStats::default(),
            duration_ms: 50,
            started_at_ms: 1000,
            finished_at_ms: 1050,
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
            published_pr: true,
            pr_number: Some(200 + input.issue_number),
            pr_url: Some(format!("https://github.com/o/r/pull/{}", 200 + input.issue_number)),
            head_sha: Some(format!("head-{}", input.issue_number)),
            base_sha: Some("base-0".into()),
            branch_name: Some(format!("tsf/issue-{}", input.issue_number)),
            pinned_comment_id: Some(1),
            fault_code: None,
            fault_detail: None,
            observed_remote_head_sha: None,
            published_repos: vec![],
            force_human_merge: false,
        })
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
            duration_ms: 10,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 0,
            finished_at_ms: 10,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: vec![],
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
            base_cache_written: false,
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

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: format!("PR_{}", input.pr_number),
            pr_title: "PR".into(),
            pr_state: "open".into(),
            pr_is_draft: true,
            has_tsf_review_label: false,
            head_branch: "tsf/branch".into(),
            head_sha: input.head_sha_hint.unwrap_or_else(|| "head".into()),
            base_branch: "main".into(),
            base_sha: "base-0".into(),
            changed_paths: vec!["src/lib.rs".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Cold Review".into(),
            broker_context: BrokerContextSnapshot::default(),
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
            check_run_id: Some(2),
            conclusion: Some(tsf_policy::fault::CheckRunConclusion::Success),
            review_id: Some(3),
            undrafted: true,
            review_requested: true,
            merge_conflict: false,
            pinned_comment_id: Some(1),
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchOpenReviewThreads)]
    async fn fetch_open_review_threads(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: tsf_workflows::activities::FetchOpenReviewThreadsInput,
    ) -> Result<tsf_workflows::activities::FetchOpenReviewThreadsOutput, ActivityError> {
        Ok(Default::default())
    }

    #[activity(definition = tsf_workflows::activities::ApplyJudgementCallDispositions)]
    async fn apply_judgement_call_dispositions(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: tsf_workflows::activities::ApplyJudgementCallDispositionsInput,
    ) -> Result<tsf_workflows::activities::ApplyJudgementCallDispositionsOutput, ActivityError> {
        Ok(Default::default())
    }

    #[activity(definition = tsf_workflows::activities::InspectExternalCi)]
    async fn inspect_external_ci(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: tsf_workflows::activities::InspectExternalCiInput,
    ) -> Result<tsf_workflows::activities::InspectExternalCiOutput, ActivityError> {
        Ok(tsf_workflows::activities::InspectExternalCiOutput::no_external_checks())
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

async fn wait_for_snapshot<F>(
    client: &temporalio_client::Client,
    workflow_id: &str,
    pred: F,
) -> WorkItemWorkflowSnapshot
where
    F: Fn(&WorkItemWorkflowSnapshot) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let handle = client.get_workflow_handle::<WorkItemWorkflow>(workflow_id.to_string());
        if let Ok(snap) = handle
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
            && pred(&snap)
        {
            return snap;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for snapshot condition on {workflow_id}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workitem_workflow_runs_heavy_decompose_and_operator_approve_plan() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("decompose-wf-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let client = env.client().clone();

    let state = Arc::new(Mutex::new(DecomposeWorkflowTestState::default()));
    let acts = DecomposeTestActivities {
        state: Arc::clone(&state),
        two_in_flight_notify: Arc::new(Notify::new()),
        release_implement_gate: Arc::new(Notify::new()),
        gate_implement_runs: false,
    };

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_activities(DecomposeTestActivities {
                    state: Arc::clone(&acts.state),
                    two_in_flight_notify: Arc::clone(&acts.two_in_flight_notify),
                    release_implement_gate: Arc::clone(&acts.release_implement_gate),
                    gate_implement_runs: false,
                })
                .build();
            let linux_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(acts)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut linux_worker = Worker::new(&runtime, client.clone(), linux_opts).unwrap();
            let orch_sh = orch_worker.shutdown_handle();
            let linux_sh = linux_worker.shutdown_handle();
            let orch_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let linux_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            // Start CapacityCoordinatorWorkflow (`max_concurrent_agy = 4` so per-Project cap 2 is the bottleneck).
            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget {
                            max_concurrent_agy: 4,
                            max_concurrent_claude: 4,
                            ..CapacityBudget::default()
                        },
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let parent_wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 49);
            let parent_input = WorkItemWorkflowInput {
                workitem_id: parent_wf_id.clone(),
                project_id: "demo-proj".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                kind: WorkItemKind::Delivery,
                timing: WorkflowTimingConfig {
                    stall_deadline_secs: 0,
                    ..WorkflowTimingConfig::default()
                },
                coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                enable_check_execution: true,
                enable_implement_execution: true,
                enable_rework_execution: true,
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
            };

            // 1. Trigger `tsf:decompose` label on parent #49.
            client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "deliv-decompose-1".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        label: Some("tsf:decompose".into()),
                        has_tsf_decompose_label: Some(true),
                        issue_number: Some(49),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, parent_wf_id.clone())
                        .build(),
                )
                .await
                .unwrap();

            let snap = wait_for_snapshot(&client, &parent_wf_id, |s| {
                s.completed_decompose_runs == 1
            })
            .await;
            assert_eq!(snap.phase_label, "awaiting_plan_approval");
            assert_eq!(snap.decomposed_child_issues, vec![101, 102, 103]);

            {
                let guard = state.lock().unwrap();
                assert_eq!(guard.agent_inputs.len(), 1);
                assert_eq!(guard.agent_inputs[0].role, AgentTaskRole::Decompose);
                assert_eq!(guard.agent_inputs[0].tier, RoutingTier::Heavy);
                for skill in ["codebase-design", "domain-modeling"] {
                    assert!(
                        guard.agent_inputs[0].system_prompt.contains(skill),
                        "Decompose system_prompt missing skill '{skill}': {}",
                        guard.agent_inputs[0].system_prompt
                    );
                }
            }

            // 2. Unauthorized `/tsf approve-plan` from non-operator is ignored; operator `/tsf approve-plan` executes!
            let handle = client.get_workflow_handle::<WorkItemWorkflow>(parent_wf_id.clone());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "deliv-unauth-approve".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mallory".into()),
                        issue_number: Some(49),
                        comment_body: Some("/tsf approve-plan".into()),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "deliv-operator-approve".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(49),
                        comment_body: Some("/tsf approve-plan".into()),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let approved_snap = wait_for_snapshot(&client, &parent_wf_id, |s| {
                s.phase_label == "decompose_plan_approved"
            })
            .await;
            assert_eq!(approved_snap.phase_label, "decompose_plan_approved");
            assert_eq!(state.lock().unwrap().approve_calls.len(), 1);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            let coord_h = client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
            coord_h
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            orch_sh();
            linux_sh();
            let _ = (orch_task.await, linux_task.await);
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frontier_execution_enforces_max_concurrent_workitems_2_on_coordinator_and_ignores_bot_ready_echo()
{
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("frontier-cap-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let client = env.client().clone();

    let state = Arc::new(Mutex::new(DecomposeWorkflowTestState::default()));
    let two_in_flight = Arc::new(Notify::new());
    let release_gate = Arc::new(Notify::new());

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_activities(DecomposeTestActivities {
                    state: Arc::clone(&state),
                    two_in_flight_notify: Arc::clone(&two_in_flight),
                    release_implement_gate: Arc::clone(&release_gate),
                    gate_implement_runs: true,
                })
                .build();
            let linux_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(DecomposeTestActivities {
                    state: Arc::clone(&state),
                    two_in_flight_notify: Arc::clone(&two_in_flight),
                    release_implement_gate: Arc::clone(&release_gate),
                    gate_implement_runs: true,
                })
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut linux_worker = Worker::new(&runtime, client.clone(), linux_opts).unwrap();
            let orch_sh = orch_worker.shutdown_handle();
            let linux_sh = linux_worker.shutdown_handle();
            let orch_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let linux_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            // Plenty of machine RAM & CLI slots (`4` agy slots), so ONLY `max_project_workitems = 2` limits concurrency!
            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget {
                            max_concurrent_agy: 4,
                            max_concurrent_claude: 4,
                            ..CapacityBudget::default()
                        },
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // Dispatch 3 unblocked frontier Work items (`#101`, `#102`, `#103`) on `"demo-proj"` (`max_project_workitems = 2`).
            for child_num in [101u64, 102, 103] {
                let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", child_num);
                client
                    .signal_with_start_workflow(
                        WorkItemWorkflow::run,
                        WorkItemWorkflowInput {
                            workitem_id: wf_id.clone(),
                            project_id: "demo-proj".into(),
                            owner: "mikeacjones".into(),
                            repo: "demo".into(),
                            kind: WorkItemKind::Delivery,
                            timing: WorkflowTimingConfig {
                                stall_deadline_secs: 0,
                                ..WorkflowTimingConfig::default()
                            },
                            coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                            enable_check_execution: true,
                            enable_implement_execution: true,
                            enable_rework_execution: true,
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
                            delivery_id: format!("approve-kickoff-{child_num}"),
                            event_type: "issues".into(),
                            action: Some("labeled".into()),
                            sender: Some("tsf-factory[bot]".into()),
                            label: Some("tsf:ready".into()),
                            has_tsf_ready_label: Some(true),
                            issue_number: Some(child_num),
                            by_human: Some(false),
                            ..Default::default()
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                    )
                    .await
                    .unwrap();
            }

            // Wait until 2 Implement runs are executing concurrently, then verify the 3rd is queued on the coordinator!
            tokio::time::timeout(Duration::from_secs(10), two_in_flight.notified())
                .await
                .expect("2 frontier work items should start");
            tokio::time::sleep(Duration::from_millis(150)).await;
            {
                let guard = state.lock().unwrap();
                assert_eq!(guard.in_flight_implement, 2);
                assert_eq!(guard.max_observed_in_flight_implement, 2);
                assert_eq!(guard.started_implement_workitems.len(), 2);
            }

            // Release the gate repeatedly so all 3 frontier items complete while max concurrency never exceeds 2.
            for _ in 0..6 {
                release_gate.notify_waiters();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            for child_num in [101u64, 102, 103] {
                let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", child_num);
                let _ = wait_for_snapshot(&client, &wf_id, |s| s.completed_implement_runs == 1)
                    .await;
            }

            {
                let guard = state.lock().unwrap();
                assert_eq!(
                    guard.max_observed_in_flight_implement, 2,
                    "CapacityCoordinatorWorkflow must cap concurrent Work items per Project at 2"
                );
                assert_eq!(guard.started_implement_workitems.len(), 3);
            }

            // Delayed GitHub bot `issues.labeled` (`tsf:ready`, `by_human: Some(false)`) echo on `#101`
            // MUST NOT reset epoch or trigger a duplicate Implement Run!
            let wf_101 = workitem_issue_workflow_id("mikeacjones", "demo", 101);
            let h_101 = client.get_workflow_handle::<WorkItemWorkflow>(wf_101.clone());
            h_101
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "delayed-bot-echo-101".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_number: Some(101),
                        by_human: Some(false),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let snap_101 = wait_for_snapshot(&client, &wf_101, |s| {
                s.last_delivery_id.as_deref() == Some("delayed-bot-echo-101")
            })
            .await;
            assert_eq!(snap_101.epoch_id, 1, "bot ready echo must not increment epoch_id");
            assert_eq!(snap_101.completed_implement_runs, 1);

            for child_num in [101u64, 102, 103] {
                let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", child_num);
                let h = client.get_workflow_handle::<WorkItemWorkflow>(wf_id);
                h.signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                    .await
                    .unwrap();
                let _ = h.get_result(Default::default()).await.unwrap();
            }

            let coord_h = client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
            coord_h
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            orch_sh();
            linux_sh();
            let _ = (orch_task.await, linux_task.await);
        })
        .await;

    env.shutdown().await.unwrap();
}
