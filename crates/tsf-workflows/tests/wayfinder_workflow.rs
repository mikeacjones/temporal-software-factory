#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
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
use tsf_policy::harness::{HarnessKind, RoutingTier};
use tsf_policy::implement::clarification_marker;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ChildSpec, DecomposePlanProposal, RunProposal, WayfinderAction,
    WayfinderTurnProposal,
};
use tsf_policy::wayfinder::{
    ReconciledWayfinderChildSummary, WAYFINDER_GRILLING_LABEL, WAYFINDER_MAP_LABEL,
    WAYFINDER_RESEARCH_LABEL, WayfinderChildKind, WayfinderTicketMode,
    infer_wayfinder_mode_from_prompt,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    BrokerContextSnapshot, DecomposeEffectKind, ExecuteAgentRunInput, ExecuteAgentRunOutput,
    FetchDecomposeContextInput, FetchDecomposeContextOutput, FetchWayfinderContextInput,
    FetchWayfinderContextOutput, PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
    PublishImplementEffectsInput, PublishImplementEffectsOutput, PublishRunEffectsInput,
    PublishRunEffectsOutput, PublishWayfinderEffectsInput, PublishWayfinderEffectsOutput,
    WayfinderEffectKind,
};
use tsf_workflows::coordinator::{
    CapacityCoordinatorWorkflow, CoordinatorInput, CoordinatorStatus,
};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

fn sample_contract() -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: "cargo test".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["Positive: passes".into()],
    }
}

#[derive(Default)]
struct WayfinderWorkflowTestState {
    map_turn_count: usize,
    current_body_sha: String,
    agent_inputs: Vec<ExecuteAgentRunInput>,
    wayfinder_published: Vec<PublishWayfinderEffectsInput>,
    implement_published: Vec<PublishImplementEffectsInput>,
    decompose_published: Vec<PublishDecomposeEffectsInput>,
    in_flight_research: usize,
    max_observed_in_flight_research: usize,
}

struct WayfinderTestActivities {
    state: Arc<Mutex<WayfinderWorkflowTestState>>,
    two_research_in_flight: Arc<Notify>,
    release_research_gate: Arc<Notify>,
    gate_research_runs: bool,
}

#[activities]
impl WayfinderTestActivities {
    #[activity(definition = tsf_workflows::activities::FetchWayfinderContext)]
    async fn fetch_wayfinder_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWayfinderContextInput,
    ) -> Result<FetchWayfinderContextOutput, ActivityError> {
        let sha = {
            let mut st = self.state.lock().unwrap();
            if st.current_body_sha.is_empty() {
                st.current_body_sha = "map-sha-round-1".into();
            }
            st.current_body_sha.clone()
        };
        let mode = input.mode_hint.unwrap_or(WayfinderTicketMode::Map);
        Ok(FetchWayfinderContextOutput {
            issue_number: input.issue_number,
            issue_title: format!("Wayfinder #{}", input.issue_number),
            mode,
            parent_issue_number: (mode != WayfinderTicketMode::Map).then_some(1),
            issue_body_sha256: sha,
            base_branch: input.base_branch,
            base_sha: "base-sha-wf".into(),
            prompt_packet_md: format!("# Wayfinder #{}", input.issue_number),
            existing_sub_issues_count: 0,
            included_discoveries: 1,
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishWayfinderEffects)]
    async fn publish_wayfinder_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishWayfinderEffectsInput,
    ) -> Result<PublishWayfinderEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        let run_id = input.run_id;
        let mut out = PublishWayfinderEffectsOutput {
            run_id,
            committed_branch: None,
            committed_head_sha: None,
            docs_pr_number: None,
            reconciled_children: Vec::new(),
            started_child_issues: Vec::new(),
            ticket_closed: false,
            ready_for_decompose: false,
            updated_issue_body_sha256: None,
            pinned_comment_id: Some(7001),
            fault_code: None,
            fault_detail: None,
        };
        if let WayfinderEffectKind::Turn { mode, turn, .. } = &input.effect {
            out.reconciled_children = turn
                .new_tickets
                .iter()
                .enumerate()
                .map(|(idx, c)| ReconciledWayfinderChildSummary {
                    node_slug: c.id.clone(),
                    kind: turn
                        .child_modes
                        .get(&c.id)
                        .copied()
                        .unwrap_or(WayfinderChildKind::Research),
                    issue_number: 20 + idx as u64,
                    issue_database_id: 900_020 + idx as u64,
                    title: c.title.clone(),
                    created: true,
                    blocked_by_issue_numbers: Vec::new(),
                    initial_label: "wayfinder:research".into(),
                    contract_sha256: None,
                })
                .collect();
            if turn.action == WayfinderAction::ResolveTicket {
                match mode {
                    WayfinderTicketMode::Map => {
                        if turn.map_ready_for_decompose {
                            out.ready_for_decompose = true;
                            st.current_body_sha = "map-sha-destination-ready".into();
                            out.updated_issue_body_sha256 = Some(st.current_body_sha.clone());
                        }
                    }
                    WayfinderTicketMode::Grilling => {
                        out.ticket_closed = true;
                    }
                    WayfinderTicketMode::Research => {
                        out.ticket_closed = true;
                        out.committed_branch = Some(format!(
                            "research/issue-{}-findings",
                            input.issue_number
                        ));
                        out.committed_head_sha = Some("signed-research-sha".into());
                    }
                }
            }
        }
        st.wayfinder_published.push(input);
        Ok(out)
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        let run_id = input.run_id;
        self.state.lock().unwrap().implement_published.push(input);
        Ok(PublishImplementEffectsOutput {
            run_id,
            published_pr: false,
            pr_number: None,
            pr_url: None,
            head_sha: None,
            base_sha: None,
            branch_name: None,
            pinned_comment_id: Some(7002),
            fault_code: None,
            fault_detail: None,
            observed_remote_head_sha: None,
            published_repos: Vec::new(),
            force_human_merge: false,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
    async fn fetch_decompose_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchDecomposeContextInput,
    ) -> Result<FetchDecomposeContextOutput, ActivityError> {
        let sha = self.state.lock().unwrap().current_body_sha.clone();
        Ok(FetchDecomposeContextOutput {
            parent_issue_number: input.parent_issue_number,
            parent_issue_title: "Completed Wayfinder Destination Spec".into(),
            issue_body_sha256: sha,
            base_branch: input.base_branch,
            base_sha: "base-sha-wf".into(),
            prompt_packet_md: "# Destination Spec".into(),
            existing_sub_issues_count: 0,
            included_discoveries: 0,
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
    async fn publish_decompose_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishDecomposeEffectsInput,
    ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
        let run_id = input.run_id;
        let nodes = match &input.effect {
            DecomposeEffectKind::Plan { plan, .. } => plan
                .children
                .iter()
                .enumerate()
                .map(|(i, c)| ReconciledDecomposeNodeSummary {
                    node_slug: c.id.clone(),
                    issue_number: 201 + i as u64,
                    issue_database_id: 900_201 + i as u64,
                    title: c.title.clone(),
                    created: true,
                    blocked_by_issue_numbers: Vec::new(),
                    initial_label: "tsf:intake".into(),
                    contract_sha256: "c-sha".into(),
                })
                .collect(),
            _ => Vec::new(),
        };
        self.state.lock().unwrap().decompose_published.push(input);
        Ok(PublishDecomposeEffectsOutput {
            run_id,
            reconciled_nodes: nodes,
            frontier_started: Vec::new(),
            pinned_comment_id: Some(7003),
            fault_code: None,
            fault_detail: None,
            live_dag_sha256: None,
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

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let inferred_mode = infer_wayfinder_mode_from_prompt(&input.system_prompt);
        let is_research = inferred_mode == Some(WayfinderTicketMode::Research);
        let is_grilling = inferred_mode == Some(WayfinderTicketMode::Grilling);

        let map_turn_num = {
            let mut st = self.state.lock().unwrap();
            st.agent_inputs.push(input.clone());
            if is_research {
                st.in_flight_research += 1;
                if st.in_flight_research > st.max_observed_in_flight_research {
                    st.max_observed_in_flight_research = st.in_flight_research;
                }
                if st.in_flight_research == 2 {
                    self.two_research_in_flight.notify_waiters();
                }
            } else if input.role == AgentTaskRole::Wayfinder && !is_grilling {
                st.map_turn_count += 1;
            }
            st.map_turn_count
        };

        if is_research && self.gate_research_runs {
            self.release_research_gate.notified().await;
        }
        if is_research {
            let mut st = self.state.lock().unwrap();
            st.in_flight_research = st.in_flight_research.saturating_sub(1);
        }

        let proposal = match input.role {
            AgentTaskRole::Wayfinder if is_research => {
                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                    action: WayfinderAction::ResolveTicket,
                    markdown_body: "Primary-source findings with citations.".into(),
                    new_tickets: Vec::new(),
                    child_modes: BTreeMap::new(),
                    map_ready_for_decompose: false,
                })
            }
            AgentTaskRole::Wayfinder if is_grilling => {
                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                    action: WayfinderAction::ResolveTicket,
                    markdown_body: "Locked ADR-0001 decision.".into(),
                    new_tickets: Vec::new(),
                    child_modes: BTreeMap::new(),
                    map_ready_for_decompose: false,
                })
            }
            AgentTaskRole::Wayfinder => {
                if map_turn_num == 1 {
                    RunProposal::WayfinderTurn(WayfinderTurnProposal {
                        action: WayfinderAction::AskRound,
                        markdown_body:
                            "1. Single-node SQLite WAL or multi-node?\n2. Target retention?"
                                .into(),
                        new_tickets: vec![ChildSpec {
                            id: "research-wal".into(),
                            title: "Research: SQLite WAL fsync".into(),
                            body_md: "Cite SQLite WAL docs.".into(),
                            depends_on: vec![],
                            external_blocked_by: Vec::new(),
                            contract: None,
                        }],
                        child_modes: BTreeMap::from([(
                            "research-wal".into(),
                            WayfinderChildKind::Research,
                        )]),
                        map_ready_for_decompose: false,
                    })
                } else {
                    RunProposal::WayfinderTurn(WayfinderTurnProposal {
                        action: WayfinderAction::ResolveTicket,
                        markdown_body: "## Destination Specification\n\nSelf-contained spec ready for decompose."
                            .into(),
                        new_tickets: Vec::new(),
                        child_modes: BTreeMap::new(),
                        map_ready_for_decompose: true,
                    })
                }
            }
            AgentTaskRole::Decompose => RunProposal::DecomposePlan(DecomposePlanProposal {
                rationale_md: Some("Decomposed finished Wayfinder map".into()),
                children: vec![ChildSpec {
                    id: "slice-1".into(),
                    title: "Deliver slice 1".into(),
                    body_md: "Vertical slice 1".into(),
                    depends_on: vec![],
                    external_blocked_by: Vec::new(),
                    contract: Some(sample_contract()),
                }],
            }),
            other => panic!("unexpected role in test: {other:?}"),
        };

        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Claude),
            model: Some("claude-opus-4-6".into()),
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
            num_turns: 2,
            usage: Default::default(),
            duration_ms: 150,
            started_at_ms: 1_000,
            finished_at_ms: 1_150,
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
            .query(
                WorkItemWorkflow::snapshot,
                (),
                WorkflowQueryOptions::default(),
            )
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

fn make_workitem_input(issue_number: u64) -> WorkItemWorkflowInput {
    WorkItemWorkflowInput {
        workitem_id: workitem_issue_workflow_id("mikeacjones", "greenfield-demo", issue_number),
        project_id: "greenfield-demo".into(),
        owner: "mikeacjones".into(),
        repo: "greenfield-demo".into(),
        kind: WorkItemKind::Delivery,
        timing: WorkflowTimingConfig::default(),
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
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wayfinder_runs_heavy_stateless_turns_holding_zero_leases_guards_prompt_rev_and_hands_off_to_decompose()
{
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("tsf-wayfinder-wf-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let client = env.client().clone();
    let state = Arc::new(Mutex::new(WayfinderWorkflowTestState::default()));
    let two_notify = Arc::new(Notify::new());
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
                .register_activities(WayfinderTestActivities {
                    state: Arc::clone(&state),
                    two_research_in_flight: Arc::clone(&two_notify),
                    release_research_gate: Arc::clone(&release_gate),
                    gate_research_runs: false,
                })
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(WayfinderTestActivities {
                    state: Arc::clone(&state),
                    two_research_in_flight: Arc::clone(&two_notify),
                    release_research_gate: Arc::clone(&release_gate),
                    gate_research_runs: false,
                })
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_sd = orch_worker.shutdown_handle();
            let runner_sd = runner_worker.shutdown_handle();

            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_input = make_workitem_input(1);
            let wf_id = wf_input.workitem_id.clone();

            // 1. Round 1 triggered by `wayfinder:map` issue #1 creation (Inception completion).
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "inception-kickoff-1".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        issue_number: Some(1),
                        by_human: Some(false),
                        label: Some(WAYFINDER_MAP_LABEL.into()),
                        wayfinder_mode: Some(WayfinderTicketMode::Map),
                        issue_body_sha256: Some("map-sha-round-1".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // Duplicate GitHub `issues.opened` webhook echo for Issue #1 MUST NOT run a 2nd turn!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "gh-webhook-echo-1".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        issue_number: Some(1),
                        by_human: Some(false),
                        label: Some(WAYFINDER_MAP_LABEL.into()),
                        wayfinder_mode: Some(WayfinderTicketMode::Map),
                        issue_body_sha256: Some("map-sha-round-1".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let snap1 = wait_for_snapshot(&client, &wf_id, |s| {
                s.phase_label == "awaiting_wayfinder_reply" && s.completed_wayfinder_runs == 1
            })
            .await;
            assert_eq!(snap1.prompt_rev, 1);
            assert_eq!(snap1.issue_body_sha256.as_deref(), Some("map-sha-round-1"));
            assert_eq!(snap1.wayfinder_spawned_issues, vec![20]);

            // Verify 0 Runner RAM / 0 CLI concurrency slots are held on CapacityCoordinatorWorkflow while waiting!
            let coord_status: CoordinatorStatus = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(
                coord_status.active_leases.is_empty(),
                "0 leases may be held while waiting on operator reply: {coord_status:?}"
            );
            assert_eq!(coord_status.used_linux_gib, 0);
            assert_eq!(coord_status.used_macos_gib, 0);
            assert_eq!(coord_status.used_agy_slots, 0);
            assert_eq!(coord_status.used_claude_slots, 0);

            {
                let st = state.lock().unwrap();
                assert_eq!(st.agent_inputs.len(), 1);
                assert_eq!(st.agent_inputs[0].role, AgentTaskRole::Wayfinder);
                assert_eq!(st.agent_inputs[0].tier, RoutingTier::Heavy);
            }

            // 2. Stale reply carrying wrong `(prompt_rev, issue_body_sha256)` is rejected with 0 Wayfinder Runs!
            let stale_comment = format!(
                "{}\n\nStale reply from old tab",
                clarification_marker(0, "outdated-sha")
            );
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "stale-reply".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(1),
                        by_human: Some(true),
                        wayfinder_mode: Some(WayfinderTicketMode::Map),
                        issue_body_sha256: Some("map-sha-round-1".into()),
                        comment_body: Some(stale_comment),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let _ = wait_for_snapshot(&client, &wf_id, |s| s.received_signals >= 3).await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert_eq!(
                state.lock().unwrap().map_turn_count,
                1,
                "stale prompt_rev reply must not trigger a Wayfinder Run"
            );
            assert!(
                !state.lock().unwrap().implement_published.is_empty(),
                "stale reply must publish ClarificationReplyRejected notice"
            );

            // 3. Valid operator reply matching `(prompt_rev=1, issue_body_sha256="map-sha-round-1")` triggers Round 2!
            let valid_reply = format!(
                "{}\n\n1. Single-node SQLite WAL.\n2. 30-day retention.",
                clarification_marker(1, "map-sha-round-1")
            );
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "valid-reply-2".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(1),
                        by_human: Some(true),
                        wayfinder_mode: Some(WayfinderTicketMode::Map),
                        issue_body_sha256: Some("map-sha-round-1".into()),
                        comment_body: Some(valid_reply),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let snap2 = wait_for_snapshot(&client, &wf_id, |s| {
                s.phase_label == "wayfinder_destination_ready" && s.completed_wayfinder_runs == 2
            })
            .await;
            assert!(snap2.wayfinder_ready_for_decompose);
            assert_eq!(
                snap2.issue_body_sha256.as_deref(),
                Some("map-sha-destination-ready")
            );

            // 4. AC 4: Applying `/tsf decompose` on the completed Wayfinder map seamlessly runs `Decompose`!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "slash-decompose-1".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(1),
                        by_human: Some(true),
                        wayfinder_mode: Some(WayfinderTicketMode::Map),
                        issue_body_sha256: Some("map-sha-destination-ready".into()),
                        comment_body: Some("/tsf decompose".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let snap3 = wait_for_snapshot(&client, &wf_id, |s| s.completed_decompose_runs == 1).await;
            assert_eq!(snap3.decomposed_child_issues, vec![201]);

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

    let _ = env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parallel_afk_wayfinder_research_runs_concurrently_and_terminates_immediately_on_resolution() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("tsf-wayfinder-parallel-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let client = env.client().clone();
    let state = Arc::new(Mutex::new(WayfinderWorkflowTestState::default()));
    let two_notify = Arc::new(Notify::new());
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
                .register_activities(WayfinderTestActivities {
                    state: Arc::clone(&state),
                    two_research_in_flight: Arc::clone(&two_notify),
                    release_research_gate: Arc::clone(&release_gate),
                    gate_research_runs: true,
                })
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(WayfinderTestActivities {
                    state: Arc::clone(&state),
                    two_research_in_flight: Arc::clone(&two_notify),
                    release_research_gate: Arc::clone(&release_gate),
                    gate_research_runs: true,
                })
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_sd = orch_worker.shutdown_handle();
            let runner_sd = runner_worker.shutdown_handle();

            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // Launch 2 AFK `wayfinder:research` workflows concurrently (#20 and #21).
            let r1_input = make_workitem_input(20);
            let r2_input = make_workitem_input(21);
            let r1 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    r1_input.clone(),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "research-20".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        issue_number: Some(20),
                        by_human: Some(false),
                        label: Some(WAYFINDER_RESEARCH_LABEL.into()),
                        wayfinder_mode: Some(WayfinderTicketMode::Research),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, r1_input.workitem_id)
                        .build(),
                )
                .await
                .unwrap();
            let r2 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    r2_input.clone(),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "research-21".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        issue_number: Some(21),
                        by_human: Some(false),
                        label: Some(WAYFINDER_RESEARCH_LABEL.into()),
                        wayfinder_mode: Some(WayfinderTicketMode::Research),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, r2_input.workitem_id)
                        .build(),
                )
                .await
                .unwrap();

            // Prove both AFK research Runs execute concurrently in parallel!
            tokio::time::timeout(Duration::from_secs(10), two_notify.notified())
                .await
                .expect("both AFK wayfinder:research Runs must execute concurrently in parallel");
            assert_eq!(state.lock().unwrap().max_observed_in_flight_research, 2);

            release_gate.notify_waiters();

            // Both workflows terminate immediately (`get_result` completes without any close signal!).
            let out1 = r1.get_result(Default::default()).await.unwrap();
            let out2 = r2.get_result(Default::default()).await.unwrap();
            assert!(out1.closed);
            assert!(out2.closed);
            assert_eq!(
                out1.wayfinder_research_branch.as_deref(),
                Some("research/issue-20-findings")
            );
            assert_eq!(
                out2.wayfinder_research_branch.as_deref(),
                Some("research/issue-21-findings")
            );

            // Also verify a resolved `wayfinder:grilling` workflow terminates immediately on resolution!
            let g_input = make_workitem_input(22);
            let g = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    g_input.clone(),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "grilling-22".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(22),
                        by_human: Some(true),
                        label: Some(WAYFINDER_GRILLING_LABEL.into()),
                        wayfinder_mode: Some(WayfinderTicketMode::Grilling),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, g_input.workitem_id)
                        .build(),
                )
                .await
                .unwrap();
            let g_out = g.get_result(Default::default()).await.unwrap();
            assert!(g_out.closed);
            assert_eq!(g_out.completed_wayfinder_runs, 1);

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

    let _ = env.shutdown().await;
}
