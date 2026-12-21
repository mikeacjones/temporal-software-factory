#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::RunnerPool;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::inception::{
    InceptionOwner, InceptionVisibility, workitem_inception_workflow_id,
};
use tsf_policy::mcp::{AgentTaskRole, InceptionSlugsProposal, RunProposal, SlugOption};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ProvisionRepositoryInput,
    ProvisionRepositoryOutput, PublishRunEffectsInput, PublishRunEffectsOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    InceptionWorkflowSpec, PickInceptionSlugSignal, WorkItemWorkflow, WorkItemWorkflowInput,
    WorkItemWorkflowSnapshot,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Default)]
struct InceptionTestState {
    stage1_calls: AtomicUsize,
    provision_calls: AtomicUsize,
    fail_first_provision: Mutex<bool>,
    last_provision_input: Mutex<Option<ProvisionRepositoryInput>>,
}

#[derive(Clone)]
pub struct ScriptedInceptionActivities {
    state: Arc<InceptionTestState>,
}

#[activities]
impl ScriptedInceptionActivities {
    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    pub async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        assert_eq!(input.role, AgentTaskRole::Inception);
        assert_eq!(
            input.pool,
            RunnerPool::LinuxStandard,
            "Stage 1 slug discovery must stay fast on linux-standard regardless of target repo pool"
        );
        self.state.stage1_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            observed_model_family: None,
            rebind_cli_slot: None,
            proposal: Some(RunProposal::InceptionSlugs(InceptionSlugsProposal {
                candidates: vec![
                    SlugOption {
                        slug: "temporal-chronicle".into(),
                        rationale: "Highlights durable event-sourced chronicles.".into(),
                    },
                    SlugOption {
                        slug: "chronicle-forge".into(),
                        rationale: "Concise two-word CLI repository slug.".into(),
                    },
                    SlugOption {
                        slug: "durable-ledger-cli".into(),
                        rationale: "Describes CLI and durable ledger model.".into(),
                    },
                ],
                summary_md: "Three verified collision-free greenfield candidates.".into(),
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
            staged_artifact_ids: Vec::new(),
            discoveries_recorded: 0,
            num_turns: 1,
            usage: UsageStats::default(),
            duration_ms: 250,
            started_at_ms: 1_765_500_000_000,
            finished_at_ms: 1_765_500_000_250,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishRunEffects)]
    pub async fn publish_run_effects(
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

    #[activity(definition = tsf_workflows::activities::ProvisionRepository)]
    pub async fn provision_repository(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ProvisionRepositoryInput,
    ) -> Result<ProvisionRepositoryOutput, ActivityError> {
        self.state.provision_calls.fetch_add(1, Ordering::SeqCst);
        {
            let mut fail_first = self.state.fail_first_provision.lock().unwrap();
            if *fail_first {
                *fail_first = false;
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder("transient GitHub 503 during ruleset creation")
                        .type_name("NetworkBlip".to_string())
                        .build(),
                )));
            }
        }
        *self.state.last_provision_input.lock().unwrap() = Some(input.clone());
        let repo_url = format!("https://github.com/{}/{}", input.owner, input.slug);
        Ok(ProvisionRepositoryOutput {
            project_id: input.slug.clone(),
            owner: input.owner,
            slug: input.slug,
            repo_url: repo_url.clone(),
            seed_commit_sha: "abcdef0123456789abcdef0123456789abcdef01".into(),
            mirror_path: "/tmp/mirrors/demo.git".into(),
            wayfinder_issue_number: 1,
            wayfinder_issue_url: format!("{repo_url}/issues/1"),
            repo_created: true,
            seed_pushed: true,
            issue_created: true,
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

fn build_inception_workflow_input(
    inception_id: &str,
    auto_accept_first: bool,
    pool: RunnerPool,
) -> WorkItemWorkflowInput {
    let wf_id = workitem_inception_workflow_id(inception_id);
    WorkItemWorkflowInput {
        workitem_id: wf_id,
        project_id: "_inception".into(),
        owner: "mikeacjones".into(),
        repo: "_inception".into(),
        kind: WorkItemKind::Inception,
        timing: WorkflowTimingConfig::fast_test(),
        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
        enable_check_execution: false,
        enable_implement_execution: false,
        enable_rework_execution: false,
        autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
        default_pool: pool,
        max_project_workitems: 2,
        operator_login: "mikeacjones".into(),
        base_branch: "main".into(),
        branch_prefix: "tsf/".into(),
        continue_as_new_event_threshold: None,
        carried_state: None,
        inception: Some(InceptionWorkflowSpec {
            inception_id: inception_id.into(),
            idea: "Build a local-first durable event chronicle CLI in Rust.".into(),
            owner: InceptionOwner::Mikeacjones,
            visibility: InceptionVisibility::Private,
            auto_accept_first,
            pool,
        }),
        enable_explore_execution: false,
        explore_auto_ready: false,
    }
}

#[tokio::test]
async fn workitem_inception_pauses_at_zero_runner_cost_for_human_pick_retries_provision_without_rerunning_stage1_and_supports_auto_yes()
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

    let state = Arc::new(InceptionTestState {
        stage1_calls: AtomicUsize::new(0),
        provision_calls: AtomicUsize::new(0),
        fail_first_provision: Mutex::new(true),
        last_provision_input: Mutex::new(None),
    });
    let activities = ScriptedInceptionActivities {
        state: Arc::clone(&state),
    };

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(activities.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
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

            // 1. Interactive inception (`auto_accept_first = false`): pauses after Stage 1 at zero Runner cost!
            let inc_id_1 = "01JFG8K3N4P5Q6R7S8T9V0W001";
            let wf_id_1 = workitem_inception_workflow_id(inc_id_1);
            let handle_1 = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    build_inception_workflow_input(inc_id_1, false, RunnerPool::LinuxStandard),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_1).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_1
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_slug_choice" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let parked_snap: WorkItemWorkflowSnapshot = handle_1
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(parked_snap.kind, WorkItemKind::Inception);
            assert_eq!(parked_snap.phase_label, "awaiting_slug_choice");
            let inc_snap = parked_snap.inception.expect("inception snapshot");
            assert_eq!(inc_snap.candidates.len(), 3);
            assert_eq!(state.provision_calls.load(Ordering::SeqCst), 0);

            // Verify ZERO active Runner or CLI leases on CapacityCoordinatorWorkflow while parked!
            let coord_status = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(
                coord_status.active_leases.is_empty(),
                "must hold ZERO Runner/CLI leases while paused for operator slug choice: {:?}",
                coord_status.active_leases
            );
            assert!(coord_status.queued_run_ids.is_empty());
            assert_eq!(coord_status.used_linux_gib, 0);
            assert_eq!(coord_status.used_agy_slots, 0);
            assert_eq!(coord_status.used_claude_slots, 0);

            // Send operator selection `2` -> `"chronicle-forge"`; Stage 2 retries transient 503
            // WITHOUT re-running Stage 1!
            handle_1
                .signal(
                    WorkItemWorkflow::pick_inception_slug,
                    PickInceptionSlugSignal { choice: "2".into() },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let final_snap_1: WorkItemWorkflowSnapshot =
                handle_1.get_result(Default::default()).await.unwrap();
            assert_eq!(final_snap_1.phase_label, "completed");
            assert!(final_snap_1.closed);
            let prov_1 = final_snap_1
                .inception
                .expect("inception state")
                .provisioned
                .expect("provisioned output");
            assert_eq!(prov_1.slug, "chronicle-forge");
            assert_eq!(prov_1.wayfinder_issue_number, 1);
            assert_eq!(
                state.stage1_calls.load(Ordering::SeqCst),
                1,
                "Stage 1 must run strictly once even when ProvisionRepository retries"
            );
            assert_eq!(
                state.provision_calls.load(Ordering::SeqCst),
                2,
                "ProvisionRepository must retry transient 503 once and succeed"
            );

            assert_eq!(
                state
                    .last_provision_input
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .pool,
                RunnerPool::LinuxStandard
            );

            // 2. Non-interactive `--yes` (`auto_accept_first = true`) with `macos-xcode`:
            //    Stage 1 still executes on `linux-standard`, while Stage 2 forwards `pool = macos-xcode`!
            let inc_id_2 = "01JFG8K3N4P5Q6R7S8T9V0W002";
            let wf_id_2 = workitem_inception_workflow_id(inc_id_2);
            let handle_2 = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    build_inception_workflow_input(inc_id_2, true, RunnerPool::MacosXcode),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_2).build(),
                )
                .await
                .unwrap();
            let final_snap_2: WorkItemWorkflowSnapshot =
                handle_2.get_result(Default::default()).await.unwrap();
            assert_eq!(final_snap_2.phase_label, "completed");
            let prov_2 = final_snap_2
                .inception
                .expect("inception state 2")
                .provisioned
                .expect("provisioned output 2");
            assert_eq!(prov_2.slug, "temporal-chronicle");
            assert_eq!(
                state
                    .last_provision_input
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .pool,
                RunnerPool::MacosXcode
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
}
