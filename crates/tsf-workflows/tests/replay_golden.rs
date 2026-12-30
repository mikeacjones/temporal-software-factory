use std::path::PathBuf;
use std::time::Duration;

use temporalio_client::WorkflowHistory;
use temporalio_macros::{workflow, workflow_methods};
use temporalio_sdk::workflow_replayer::{WorkflowReplayer, WorkflowReplayerOptions};
use temporalio_workflow::{ActivityOptions, SyncWorkflowContext, WorkflowContext, WorkflowResult};
use tsf_workflows::activities::RunnerActivities;
use tsf_workflows::upgrade::UpgradeWorkflow;

fn golden_upgrade_history_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/histories/upgrade-workflow-v1-to-v2-patched.json")
}

/// Negative-test workflow registered under the same `"UpgradeWorkflow"` wire name
/// that introduces an unpatched command change (replacing `run_step` with a timer
/// and omitting `ctx.patched("v2-extra-step")`).
#[workflow]
#[derive(Default)]
struct UnpatchedUpgradeWorkflow {
    proceeded: bool,
}

#[workflow_methods]
impl UnpatchedUpgradeWorkflow {
    #[run(name = "UpgradeWorkflow")]
    async fn run(ctx: &mut WorkflowContext<Self>, input: String) -> WorkflowResult<String> {
        let r1 = ctx
            .execute_activity(
                RunnerActivities::run_step,
                format!("{input}:step-1"),
                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(15))
                    .task_queue("runner-linux")
                    .build(),
            )
            .await?;

        ctx.wait_condition(|s| s.proceeded).await?;

        // Deliberate unpatched command sequence change: schedules a timer where the
        // golden history recorded a `core_patch` marker + `run_step` activity.
        ctx.timer(Duration::from_secs(5)).await;
        Ok(format!("unpatched:{r1}"))
    }

    #[signal]
    fn proceed(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.proceeded = true;
    }
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn golden_patched_upgrade_history_replays_cleanly() {
    let bytes = std::fs::read(golden_upgrade_history_path())
        .expect("golden upgrade-workflow-v1-to-v2-patched.json must exist");
    let history = WorkflowHistory::from_json(&bytes).expect("valid snake_case WorkflowHistory");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<UpgradeWorkflow>()
        .expect("register UpgradeWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer
        .replay_workflow(history)
        .await
        .expect("golden patched history must replay without nondeterminism");
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn unpatched_branch_change_fails_replay_with_tmprl1100() {
    let bytes = std::fs::read(golden_upgrade_history_path())
        .expect("golden upgrade-workflow-v1-to-v2-patched.json must exist");
    let history = WorkflowHistory::from_json(&bytes).expect("valid snake_case WorkflowHistory");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<UnpatchedUpgradeWorkflow>()
        .expect("register UnpatchedUpgradeWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    let err = replayer
        .replay_workflow(history)
        .await
        .expect_err("unpatched command edit must fail replay");
    let msg = err.to_string();
    assert!(
        msg.contains("[TMPRL1100]"),
        "expected [TMPRL1100] nondeterminism error, got: {msg}"
    );
}

fn golden_workitem_v1_history_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/histories/workitem-workflow-main-v1-unpatched.json")
}

#[allow(dead_code)]
mod main_v1_workitem_fixture {
    use std::sync::Arc;
    use std::time::Duration;

    use temporalio_client::{
        ClientOptions, WorkflowFetchHistoryOptions, WorkflowHistory, WorkflowSignalOptions,
        WorkflowStartOptions,
    };
    use temporalio_macros::{activities, workflow, workflow_methods};
    use temporalio_sdk::activities::{ActivityContext, ActivityError};
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use temporalio_workflow::{
        ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions, SyncWorkflowContext,
        WorkflowCancellationToken, WorkflowContext, WorkflowResult,
    };
    use tokio::task::LocalSet;
    use tsf_policy::capacity::{CapacityBudget, LeasePriority};
    use tsf_policy::config::{AutonomyMode, RunnerPool};
    use tsf_policy::fault::CheckRunConclusion;
    use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats, preferred_cli_slot};
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::{AgentTaskRole, ChangeKind, CodeChangeProposal, RunProposal};
    use tsf_policy::triage::BaseCheckResult;
    use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
    use tsf_workflows::activities::{
        CiHealthKind, ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput,
        ExecuteCheckRunOutput, FetchWorkItemContextInput, FetchWorkItemContextOutput,
        ImplementEffectKind, LookupBaseCheckCacheInput, OrchestratorActivities,
        PublishCheckEffectsInput, PublishCheckEffectsOutput, PublishImplementEffectsInput,
        PublishImplementEffectsOutput, PublishRunEffectsInput, PublishRunEffectsOutput,
    };
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
    use tsf_workflows::run::{
        RunAgentTaskInput, RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput,
    };
    use tsf_workflows::workitem::{
        WorkItemSignal, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    };
    use tsf_workflows::{
        COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
        WorkflowTimingConfig,
    };

    /// Exact pre-M5 (`main`) command sequence for `WorkItemWorkflow`:
    /// `FetchWorkitemContext` -> child `RunWorkflow(Implement)` -> `PublishImplementEffects` ->
    /// child `RunWorkflow(Check)` -> `PublishCheckEffects(Success)` -> **unpatched** immediate
    /// `ctx.timer(stall_deadline_ms)` -> `PublishImplementEffects(StallReminder)` -> `close`.
    #[workflow]
    #[derive(Default)]
    pub struct MainV1WorkItemWorkflow {
        mailbox: Vec<WorkItemSignal>,
        closed: bool,
    }

    #[allow(clippy::disallowed_types)]
    fn wf_time_ms(ctx: &WorkflowContext<MainV1WorkItemWorkflow>) -> u64 {
        ctx.workflow_time()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn alloc_run_id(ctx: &mut WorkflowContext<MainV1WorkItemWorkflow>) -> RunId {
        let now_ms = wf_time_ms(ctx);
        let hi = u128::from(ctx.random::<u64>());
        let lo = u128::from(ctx.random::<u64>());
        let r80 = ((hi << 16) | (lo & 0xFFFF)) & ((1u128 << 80) - 1);
        RunId::from_parts(now_ms, r80)
    }

    #[workflow_methods]
    impl MainV1WorkItemWorkflow {
        #[run(name = "WorkItemWorkflow")]
        pub async fn run(
            ctx: &mut WorkflowContext<Self>,
            input: WorkItemWorkflowInput,
        ) -> WorkflowResult<WorkItemWorkflowSnapshot> {
            ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed)
                .await?;
            let sigs = ctx.state_mut(|s| std::mem::take(&mut s.mailbox));
            let issue_number = sigs.first().and_then(|s| s.issue_number).unwrap_or(1);

            // 1. FetchWorkitemContext
            let context = ctx
                .execute_activity(
                    OrchestratorActivities::fetch_workitem_context,
                    FetchWorkItemContextInput {
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number,
                        base_branch: input.base_branch.clone(),
                        branch_prefix: input.branch_prefix.clone(),
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            // 2. Child RunWorkflow (Implement)
            let impl_run_id = alloc_run_id(ctx);
            let impl_started = ctx
                .start_child_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: impl_run_id,
                        workitem_id: Some(input.workitem_id.clone()),
                        project_id: input.project_id.clone(),
                        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            git_host: None,
                            role: AgentTaskRole::Implement,
                            tier: RoutingTier::Standard,
                            base_sha: context.base_sha.clone(),
                            head_sha: context.existing_head_sha.clone(),
                            system_prompt: format!(
                                "You are executing the Implement Task for {}/{} issue #{}. Follow AGENTS.md, run project checks locally, commit clean git changes, and call submit_proposal(CodeChange) or submit_proposal(NeedsClarification).",
                                input.owner, input.repo, context.issue_number
                            ),
                            prompt: context.prompt_packet_md.clone(),
                            context_markdown: Some(context.prompt_packet_md.clone()),
                            pool: input.default_pool,
                            timeout_minutes: None,
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            immutable_globs: Vec::new(),
                            max_screenshots: None,
                            agy_in_flight: 0,
                            claude_in_flight: 0,
                            cli_slot: Some(preferred_cli_slot(RoutingTier::Standard)),
                            broker_context: Box::new(context.broker_context.clone()),
                            priority: LeasePriority::P3,
                            max_project_workitems: input.max_project_workitems,
                            verification_contract: None,
                            contract_sha256: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            resolved_plan: None,
                        }),
                        coordinator_workflow_id: input.coordinator_workflow_id.clone(),
                        timing: input.timing,
                    },
                    ChildWorkflowOptions::builder()
                        .workflow_id(impl_run_id.workflow_id())
                        .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                        .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                        .cancellation_token(WorkflowCancellationToken::new())
                        .build(),
                )
                .await?;
            let impl_res = impl_started.result().await.unwrap();
            let agent_out = impl_res.agent_outcome.unwrap();
            let RunProposal::CodeChange(cc) = agent_out.proposal.unwrap() else {
                unreachable!()
            };

            // 3. PublishImplementEffects (CodeChange)
            let pub_out = ctx
                .execute_activity(
                    OrchestratorActivities::publish_implement_effects,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number,
                        epoch_id: 1,
                        pool: input.default_pool,
                        task_role: Some(AgentTaskRole::Implement),
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ImplementEffectKind::CodeChange {
                            proposal: Box::new(cc),
                            base_branch: context.base_branch,
                            base_sha: context.base_sha.clone(),
                            branch_name: context.branch_name,
                            expected_remote_tip: None,
                            bundle_path: None,
                            proposal_path: None,
                            staged_artifact_ids: Vec::new(),
                            immutable_globs: Vec::new(),
                            task_role: Some(AgentTaskRole::Implement),
                            pr_number_hint: None,
                            allow_force_with_lease_rebase: false,
                            verification_contract: None,
                            contract_sha256: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                        },
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(90))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;
            let pr_num = pub_out.pr_number.unwrap();
            let head_sha = pub_out.head_sha.unwrap();

            // 4. Child RunWorkflow (Check) + PublishCheckEffects (Success)
            let check_run_id = alloc_run_id(ctx);
            let check_started = ctx
                .start_child_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: check_run_id,
                        workitem_id: Some(input.workitem_id.clone()),
                        project_id: input.project_id.clone(),
                        task_kind: RunTaskKind::Check(RunCheckTaskInput {
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            git_host: None,
                            head_sha: head_sha.clone(),
                            base_sha: Some(context.base_sha.clone()),
                            pr_number: Some(pr_num),
                            is_base_check: false,
                            pool: input.default_pool,
                            timeout_minutes: None,
                            extra_refspecs: vec![format!(
                                "+refs/pull/{pr_num}/head:refs/pull/{pr_num}/head"
                            )],
                            checkout_target: None,
                            priority: LeasePriority::P1,
                            max_project_workitems: input.max_project_workitems,
                            verification_contract: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                            config_source_ref: None,
                        }),
                        coordinator_workflow_id: input.coordinator_workflow_id.clone(),
                        timing: input.timing,
                    },
                    ChildWorkflowOptions::builder()
                        .workflow_id(check_run_id.workflow_id())
                        .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                        .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                        .cancellation_token(WorkflowCancellationToken::new())
                        .build(),
                )
                .await?;
            let check_out = check_started.result().await.unwrap().check_outcome.unwrap();
            let _ = ctx
                .execute_activity(
                    OrchestratorActivities::publish_check_effects,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        git_host: None,
                        pr_number: Some(pr_num),
                        issue_number: Some(issue_number),
                        head_sha: head_sha.clone(),
                        base_sha: Some(context.base_sha.clone()),
                        epoch_id: 1,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha,
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion: CheckRunConclusion::Success,
                        ci_health_kind: CiHealthKind::Pass,
                        fault_code: None,
                        failing_step: None,
                        failure_sig_hash: None,
                        title: "tsf/check passed".into(),
                        summary: format!(
                            "All 0 check step(s) passed on `{}`.",
                            &head_sha[..head_sha.len().min(12)]
                        ),
                        excerpt: check_out.raw_excerpt,
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` passed on `{}` (0 step(s)).",
                            &head_sha[..head_sha.len().min(12)]
                        )),
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                        step_results: Vec::new(),
                        verified_companions: Vec::new(),
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            // 5. UNPATCHED `main` v1 post-Check command: immediate `ctx.timer` (NO `core_patch`, NO AutomatedReview!)
            ctx.timer(Duration::from_secs(input.timing.stall_deadline_secs))
                .await;

            // 6. StallReminder -> wait for close
            let stall_run_id = alloc_run_id(ctx);
            let _ = ctx
                .execute_activity(
                    OrchestratorActivities::publish_implement_effects,
                    PublishImplementEffectsInput {
                        run_id: stall_run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number,
                        epoch_id: 1,
                        pool: input.default_pool,
                        task_role: None,
                        harness: None,
                        model: None,
                        duration_ms: 0,
                        started_at_ms: 0,
                        finished_at_ms: 0,
                        usage: UsageStats::default(),
                        effect: ImplementEffectKind::StallReminder {
                            pr_number: Some(pr_num),
                            head_sha: Some(head_sha.clone()),
                            operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                            stall_secs: input.timing.stall_deadline_secs,
                        },
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(90))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            ctx.wait_condition(|s| s.closed).await?;

            Ok(WorkItemWorkflowSnapshot {
                workitem_id: input.workitem_id,
                kind: WorkItemKind::Delivery,
                received_signals: 1,
                last_delivery_id: Some("d-main-v1".into()),
                closed: true,
                active_head_sha: Some(head_sha),
                last_check_conclusion: Some(CheckRunConclusion::Success),
                last_fault_code: None,
                completed_check_runs: 1,
                cancelled_check_runs: 0,
                halted: false,
                epoch_id: 1,
                rework_attempts_in_epoch: 0,
                phase_label: "completed".into(),
                pr_number: Some(pr_num),
                branch_name: Some("tsf/issue-7-main-v1".into()),
                open_blockers: 0,
                prompt_rev: 0,
                issue_body_sha256: None,
                completed_implement_runs: 1,
                awaiting_clarification: false,
                quota_resume_at_ms: None,
                stall_deadline_ms: None,
                stall_reminders_sent: 1,
                continue_as_new_count: 0,
                last_review_conclusion: None,
                last_review_blocking_count: 0,
                completed_review_runs: 0,
                cancelled_review_runs: 0,
                paused: false,
                project_paused: false,
                completed_rework_runs: 0,
                cancelled_rework_runs: 0,
                inception: None,
                contract_sha256: None,
                force_human_merge: false,
                last_adversarial_conclusion: None,
                completed_adversarial_runs: 0,
                cancelled_adversarial_runs: 0,
                completed_explore_runs: 0,
                cancelled_explore_runs: 0,
                completed_decompose_runs: 0,
                decomposed_child_issues: Vec::new(),
                merged_commit_sha: None,
                active_climb_name: None,
                wayfinder_mode: None,
                completed_wayfinder_runs: 0,
                wayfinder_spawned_issues: Vec::new(),
                wayfinder_research_branch: None,
                wayfinder_ready_for_decompose: false,
                wayfinder_auto_decompose: false,
                simplify_passes_this_epoch: 0,
                completed_simplify_runs: 0,
                arbiter_reworks_in_epoch: 0,
                polish_rework_attempts_in_epoch: 0,
            })
        }

        #[signal(name = "on_trigger")]
        pub fn on_trigger(&mut self, _ctx: &mut SyncWorkflowContext<Self>, sig: WorkItemSignal) {
            self.mailbox.push(sig);
        }

        #[signal(name = "close")]
        pub fn close(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
            self.closed = true;
        }
    }

    #[derive(Clone, Default)]
    struct MinimalV1Activities;

    #[activities]
    impl MinimalV1Activities {
        #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
        async fn fetch_workitem_context(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: FetchWorkItemContextInput,
        ) -> Result<FetchWorkItemContextOutput, ActivityError> {
            Ok(FetchWorkItemContextOutput {
                issue_number: input.issue_number,
                issue_title: "Main v1 ticket".into(),
                issue_body_sha256: "sha256-v1".into(),
                open_blockers: 0,
                base_branch: "main".into(),
                base_sha: "base111111111111".into(),
                branch_name: "tsf/issue-7-main-v1".into(),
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

        #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
        async fn execute_agent_run(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: ExecuteAgentRunInput,
        ) -> Result<ExecuteAgentRunOutput, ActivityError> {
            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: "feat: v1".into(),
                    summary_md: "ok".into(),
                    evidence_md: "ok".into(),
                    merge_danger_md: "low".into(),
                    change_kind: ChangeKind::NewFeature,
                    review_replies: Vec::new(),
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
                duration_ms: 10,
                started_at_ms: 1,
                finished_at_ms: 11,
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

        #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
        async fn publish_implement_effects(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: PublishImplementEffectsInput,
        ) -> Result<PublishImplementEffectsOutput, ActivityError> {
            Ok(PublishImplementEffectsOutput {
                run_id: input.run_id,
                published_pr: true,
                pr_number: Some(42),
                pr_url: Some("https://github.com/mikeacjones/demo/pull/42".into()),
                head_sha: Some("head111111111111".into()),
                base_sha: Some("base111111111111".into()),
                branch_name: Some("tsf/issue-7-main-v1".into()),
                pinned_comment_id: Some(77),
                fault_code: None,
                fault_detail: None,
                observed_remote_head_sha: None,
                published_repos: Vec::new(),
                force_human_merge: false,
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

        #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
        async fn execute_check_run(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: ExecuteCheckRunInput,
        ) -> Result<ExecuteCheckRunOutput, ActivityError> {
            Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: true,
                check_config_sha: "cfg-1".into(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "ok".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 5,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1,
                finished_at_ms: 6,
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
                check_run_id: Some(10),
                ledger_recorded: true,
                base_cache_written: false,
                pinned_comment_id: Some(77),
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

    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    pub async fn load_or_capture_main_v1_history() -> temporalio_client::WorkflowHistory {
        let path = super::golden_workitem_v1_history_path();
        if path.exists() {
            let bytes = std::fs::read(&path).expect("read golden workitem v1 history");
            return temporalio_client::WorkflowHistory::from_json(&bytes)
                .expect("parse golden workitem v1 history");
        }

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

        let acts = MinimalV1Activities;
        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<MainV1WorkItemWorkflow>()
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
        let json_bytes = local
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

                let wf_id = "workitem/mikeacjones/demo/issue/7";
                let handle = client
                    .signal_with_start_workflow(
                        MainV1WorkItemWorkflow::run,
                        WorkItemWorkflowInput {
                            workitem_id: wf_id.into(),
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
                            continue_as_new_event_threshold: None,
                            carried_state: None,
                            inception: None,
                            enable_explore_execution: false,
                            explore_auto_ready: false,
                        },
                        MainV1WorkItemWorkflow::on_trigger,
                        WorkItemSignal {
                            delivery_id: "d-main-v1".into(),
                            event_type: "issues".into(),
                            action: Some("labeled".into()),
                            sender: Some("mikeacjones".into()),
                            payload_summary: "tsf:ready".into(),
                            issue_number: Some(7),
                            by_human: Some(true),
                            label: Some("tsf:ready".into()),
                            has_tsf_ready_label: Some(true),
                            ..Default::default()
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                    )
                    .await
                    .unwrap();

                // Let the 1s stall timer fire and publish StallReminder, then close!
                tokio::time::sleep(Duration::from_millis(1800)).await;
                handle
                    .signal(
                        MainV1WorkItemWorkflow::close,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
                let _ = handle.get_result(Default::default()).await.unwrap();
                let hist_json = handle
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
                hist_json
            })
            .await;

        env.shutdown().await.unwrap();
        let _ = std::fs::write(&path, &json_bytes);
        WorkflowHistory::from_json(&json_bytes).expect("parse captured main v1 WorkflowHistory")
    }
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn main_v1_unpatched_workitem_history_replays_cleanly_under_m5_m6_auto_upgrade() {
    let history = main_v1_workitem_fixture::load_or_capture_main_v1_history().await;

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<tsf_workflows::workitem::WorkItemWorkflow>()
        .expect("register production WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer.replay_workflow(history).await.expect(
        "Standards S1: unpatched main WorkItemWorkflow history MUST replay without [TMPRL1100]!",
    );
}

#[allow(dead_code)]
mod compat_20406fa_feature_fixture {
    use std::sync::Arc;
    use std::time::Duration;

    use temporalio_client::{
        ClientOptions, WorkflowFetchHistoryOptions, WorkflowQueryOptions, WorkflowSignalOptions,
        WorkflowStartOptions,
    };
    use temporalio_macros::{activities, workflow, workflow_methods};
    use temporalio_sdk::activities::{ActivityContext, ActivityError};
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use temporalio_workflow::{
        ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions, SyncWorkflowContext,
        WorkflowCancellationToken, WorkflowContext, WorkflowContextView, WorkflowResult,
    };
    use tokio::task::LocalSet;
    use tsf_policy::capacity::{CapacityBudget, LeasePriority};
    use tsf_policy::config::{AutonomyMode, RunnerPool};
    use tsf_policy::decompose::ReconciledDecomposeNodeSummary;
    use tsf_policy::feature::{
        CheckpointTicketNode, DecisionVerdict, DecisionVerdictProposal, FeatureInvolvement,
        FeaturePlanningLimits, FeatureRequest, PlanAuthorization, compute_feature_plan_sha256,
    };
    use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::{
        AgentTaskRole, ChildSpec, DecomposePlanProposal, RunProposal, WayfinderAction,
        WayfinderTurnProposal,
    };
    use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
    use tsf_workflows::activities::{
        ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextSnapshot,
        DecomposeEffectKind, ExecuteAgentRunInput, ExecuteAgentRunOutput,
        FetchDecomposeContextInput, FetchDecomposeContextOutput, OrchestratorActivities,
        PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
    };
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
    use tsf_workflows::run::{
        CODEX_ASTRA_HIGH_ROUTING_PATCH, RunAgentTaskInput, RunTaskKind, RunWorkflow,
        RunWorkflowInput,
    };
    use tsf_workflows::workitem::{
        ApproveFeaturePlanSignal, FEATURE_INVOLVEMENT_PATCH, StartFeaturePlanningSignal,
        WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    };
    use tsf_workflows::{
        COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
        WorkflowTimingConfig,
    };

    /// Exact `20406fa` command sequence for Feature Request planning on `WorkItemWorkflow`:
    /// - Emits `feature-involvement-v1` and `codex-astra-high-routing-v2` ONLY.
    /// - Emits NONE of the post-`20406fa` patches (`feature-autonomous-approve-v2`,
    ///   `feature-ledger-sync-v1`, `feature-parent-issue-provision-v1`,
    ///   `feature-cap-override-advance-v1`).
    /// - In `Autonomous` mode: schedules `PublishDecomposeEffects(AwaitingOperator)` followed
    ///   directly by `ApproveDecomposePlan(PolicyAuthorized)` (NO `RecordApprovedPlanSnapshot`).
    /// - In `Checkpoint` mode with `parent_issue_number == 0`: falls directly through to
    ///   `FetchDecomposeContext(0)`, skips `RecordPendingCheckpoint`, and approves explicit
    ///   non-empty `approved_child_issue_numbers` before scheduling `ApproveDecomposePlan`.
    #[workflow]
    #[derive(Default)]
    pub struct Compat20406faFeatureWorkflow {
        start: Option<StartFeaturePlanningSignal>,
        approval: Option<ApproveFeaturePlanSignal>,
        stage: String,
        closed: bool,
    }

    #[allow(clippy::disallowed_types)]
    fn wf_time_ms(ctx: &WorkflowContext<Compat20406faFeatureWorkflow>) -> u64 {
        ctx.workflow_time()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn alloc_run_id(ctx: &mut WorkflowContext<Compat20406faFeatureWorkflow>) -> RunId {
        let now_ms = wf_time_ms(ctx);
        let hi = u128::from(ctx.random::<u64>());
        let lo = u128::from(ctx.random::<u64>());
        let r80 = ((hi << 16) | (lo & 0xFFFF)) & ((1u128 << 80) - 1);
        RunId::from_parts(now_ms, r80)
    }

    async fn run_child_agent(
        ctx: &mut WorkflowContext<Compat20406faFeatureWorkflow>,
        input: &WorkItemWorkflowInput,
        role: AgentTaskRole,
        tier: RoutingTier,
        base_sha: &str,
    ) -> WorkflowResult<ExecuteAgentRunOutput> {
        let _ = ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH);
        let run_id = alloc_run_id(ctx);
        let started = ctx
            .start_child_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id,
                    workitem_id: Some(input.workitem_id.clone()),
                    project_id: input.project_id.clone(),
                    task_kind: RunTaskKind::Agent(RunAgentTaskInput {
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        git_host: None,
                        role,
                        tier,
                        base_sha: base_sha.to_string(),
                        head_sha: None,
                        system_prompt: "20406fa compat".into(),
                        prompt: "20406fa compat".into(),
                        context_markdown: Some("ctx".into()),
                        pool: input.default_pool,
                        timeout_minutes: None,
                        extra_refspecs: vec![],
                        checkout_target: None,
                        immutable_globs: vec![],
                        max_screenshots: None,
                        agy_in_flight: 0,
                        claude_in_flight: 0,
                        cli_slot: Some(tsf_policy::harness::preferred_cli_slot_for_policy(
                            tier,
                            tsf_policy::harness::RoutingPolicyVersion::NeonAstraHighV2,
                        )),
                        broker_context: Box::new(BrokerContextSnapshot::default()),
                        priority: LeasePriority::P3,
                        max_project_workitems: input.max_project_workitems,
                        verification_contract: None,
                        contract_sha256: None,
                        autonomy_mode: input.autonomy_mode,
                        resolved_plan: None,
                    }),
                    coordinator_workflow_id: input.coordinator_workflow_id.clone(),
                    timing: input.timing,
                },
                ChildWorkflowOptions::builder()
                    .workflow_id(run_id.workflow_id())
                    .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                    .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                    .cancellation_token(WorkflowCancellationToken::new())
                    .build(),
            )
            .await?;
        let res = started.result().await.unwrap();
        Ok(res.agent_outcome.unwrap())
    }

    fn empty_closed_snapshot(
        workitem_id: String,
        kind: WorkItemKind,
        completed_decompose_runs: u32,
        decomposed_child_issues: Vec<u64>,
    ) -> WorkItemWorkflowSnapshot {
        WorkItemWorkflowSnapshot {
            workitem_id,
            kind,
            received_signals: 2,
            last_delivery_id: None,
            closed: true,
            active_head_sha: None,
            last_check_conclusion: None,
            last_fault_code: None,
            completed_check_runs: 0,
            cancelled_check_runs: 0,
            halted: false,
            epoch_id: 1,
            rework_attempts_in_epoch: 0,
            phase_label: "closed".into(),
            pr_number: None,
            branch_name: None,
            open_blockers: 0,
            prompt_rev: 0,
            issue_body_sha256: None,
            completed_implement_runs: 0,
            awaiting_clarification: false,
            quota_resume_at_ms: None,
            stall_deadline_ms: None,
            stall_reminders_sent: 0,
            continue_as_new_count: 0,
            last_review_conclusion: None,
            last_review_blocking_count: 0,
            completed_review_runs: 0,
            cancelled_review_runs: 0,
            paused: false,
            project_paused: false,
            completed_rework_runs: 0,
            cancelled_rework_runs: 0,
            inception: None,
            contract_sha256: None,
            force_human_merge: false,
            last_adversarial_conclusion: None,
            completed_adversarial_runs: 0,
            cancelled_adversarial_runs: 0,
            completed_explore_runs: 0,
            cancelled_explore_runs: 0,
            completed_decompose_runs: completed_decompose_runs as u64,
            decomposed_child_issues,
            merged_commit_sha: None,
            active_climb_name: None,
            wayfinder_mode: None,
            completed_wayfinder_runs: 0,
            wayfinder_spawned_issues: Vec::new(),
            wayfinder_research_branch: None,
            wayfinder_ready_for_decompose: false,
            wayfinder_auto_decompose: false,
            simplify_passes_this_epoch: 0,
            completed_simplify_runs: 0,
            arbiter_reworks_in_epoch: 0,
            polish_rework_attempts_in_epoch: 0,
        }
    }

    #[workflow_methods]
    impl Compat20406faFeatureWorkflow {
        #[run(name = "WorkItemWorkflow")]
        pub async fn run(
            ctx: &mut WorkflowContext<Self>,
            input: WorkItemWorkflowInput,
        ) -> WorkflowResult<WorkItemWorkflowSnapshot> {
            ctx.wait_condition(|s| s.start.is_some() || s.closed)
                .await?;
            let Some(start) = ctx.state(|s| s.start.clone()) else {
                return Ok(empty_closed_snapshot(
                    input.workitem_id,
                    input.kind,
                    0,
                    vec![],
                ));
            };
            let _ = ctx.patched(FEATURE_INVOLVEMENT_PATCH);
            let parent_issue_number = start.feature_request.parent_issue_number;
            let involvement = start.feature_request.involvement;

            // 1. FetchDecomposeContext (20406fa passes parent_issue_number directly, even when 0!)
            let fetched = ctx
                .execute_activity(
                    OrchestratorActivities::fetch_decompose_context,
                    FetchDecomposeContextInput {
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        base_branch: input.base_branch.clone(),
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            // 2. Wayfinder -> DecisionArbitration (1 round Proposer + Challenger Accept) -> SpecAuthoring -> Decompose
            let _wf_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Wayfinder,
                RoutingTier::Heavy,
                &fetched.base_sha,
            )
            .await?;
            let _prop_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Wayfinder,
                RoutingTier::DecisionProposer,
                &fetched.base_sha,
            )
            .await?;
            let _chal_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::DecisionArbiter,
                RoutingTier::CrossFamilyBrake {
                    coded_by: ModelFamily::Gemini,
                    heavy_origin: true,
                },
                &fetched.base_sha,
            )
            .await?;
            let spec_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Wayfinder,
                RoutingTier::Heavy,
                &fetched.base_sha,
            )
            .await?;
            let spec_summary_md = match spec_out.proposal {
                Some(RunProposal::WayfinderTurn(m)) => m.markdown_body,
                _ => "spec".into(),
            };
            let dec_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Decompose,
                RoutingTier::Heavy,
                &fetched.base_sha,
            )
            .await?;
            let RunProposal::DecomposePlan(plan) = dec_out.proposal.unwrap() else {
                unreachable!()
            };

            // 3. PublishDecomposeEffects(AwaitingOperator) — exact 20406fa call!
            let pub_out = ctx
                .execute_activity(
                    OrchestratorActivities::publish_decompose_effects,
                    PublishDecomposeEffectsInput {
                        run_id: dec_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        epoch_id: 1,
                        pool: input.default_pool,
                        harness: dec_out.harness,
                        model: dec_out.model,
                        duration_ms: dec_out.duration_ms,
                        started_at_ms: dec_out.started_at_ms,
                        finished_at_ms: dec_out.finished_at_ms,
                        usage: dec_out.usage,
                        effect: DecomposeEffectKind::Plan {
                            plan,
                            autonomy_mode: input.autonomy_mode,
                            max_project_workitems: input.max_project_workitems,
                            default_pool: input.default_pool,
                            base_branch: input.base_branch.clone(),
                            branch_prefix: input.branch_prefix.clone(),
                            operator_login: input.operator_login.clone(),
                            prompt_rev: 0,
                            issue_body_sha256: String::new(),
                            plan_authorization: Some(PlanAuthorization::AwaitingOperator),
                        },
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(90))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            let ticket_dag: Vec<CheckpointTicketNode> = pub_out
                .reconciled_nodes
                .iter()
                .map(|n| CheckpointTicketNode {
                    node_slug: n.node_slug.clone(),
                    issue_number: n.issue_number,
                    title: n.title.clone(),
                    blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
                    contract_sha256: n.contract_sha256.clone(),
                })
                .collect();
            let child_nums: Vec<u64> = ticket_dag.iter().map(|n| n.issue_number).collect();
            let plan_sha = compute_feature_plan_sha256(1, &spec_summary_md, &ticket_dag);

            match involvement {
                FeatureInvolvement::Autonomous => {
                    // 4a. 20406fa Autonomous: directly schedule `ApproveDecomposePlan` (NO v2 patch, NO ledger sync!)
                    let approve_run_id = alloc_run_id(ctx);
                    let _ = ctx
                        .execute_activity(
                            OrchestratorActivities::approve_decompose_plan,
                            ApproveDecomposePlanInput {
                                run_id: approve_run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: input.owner.clone(),
                                repo: input.repo.clone(),
                                parent_issue_number,
                                autonomy_mode: input.autonomy_mode,
                                max_project_workitems: input.max_project_workitems,
                                default_pool: input.default_pool,
                                base_branch: input.base_branch.clone(),
                                branch_prefix: input.branch_prefix.clone(),
                                operator_login: input.operator_login.clone(),
                                plan_authorization: Some(PlanAuthorization::PolicyAuthorized {
                                    planning_revision: 1,
                                    plan_sha256: plan_sha,
                                    approved_child_issue_numbers: child_nums.clone(),
                                }),
                                max_parallel_tickets: Some(input.max_project_workitems),
                                already_dispatched_issue_numbers: vec![],
                                parked_branch_issue_numbers: vec![],
                                verified_merged_issue_numbers: vec![],
                            },
                            ActivityOptions::with_start_to_close_timeout(Duration::from_secs(90))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                        )
                        .await?;
                    ctx.state_mut(|s| s.stage = "frontier_active".into());
                }
                FeatureInvolvement::Checkpoint | FeatureInvolvement::HandsOn => {
                    // 4b. 20406fa Checkpoint: NO RecordPendingCheckpoint; wait for explicit non-empty approval!
                    ctx.state_mut(|s| s.stage = "awaiting_approval".into());
                    ctx.wait_condition(|s| s.approval.is_some() || s.closed)
                        .await?;
                    if let Some(approval) = ctx.state(|s| s.approval.clone())
                        && !approval.approved_child_issue_numbers.is_empty()
                    {
                        let approved_children = approval.approved_child_issue_numbers;
                        let approve_run_id = alloc_run_id(ctx);
                        let _ = ctx
                            .execute_activity(
                                OrchestratorActivities::approve_decompose_plan,
                                ApproveDecomposePlanInput {
                                    run_id: approve_run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: input.owner.clone(),
                                    repo: input.repo.clone(),
                                    parent_issue_number,
                                    autonomy_mode: input.autonomy_mode,
                                    max_project_workitems: input.max_project_workitems,
                                    default_pool: input.default_pool,
                                    base_branch: input.base_branch.clone(),
                                    branch_prefix: input.branch_prefix.clone(),
                                    operator_login: approval
                                        .operator_login
                                        .unwrap_or_else(|| input.operator_login.clone()),
                                    plan_authorization: Some(PlanAuthorization::OperatorApproved {
                                        planning_revision: 1,
                                        plan_sha256: plan_sha,
                                        approved_child_issue_numbers: approved_children,
                                    }),
                                    max_parallel_tickets: Some(input.max_project_workitems),
                                    already_dispatched_issue_numbers: vec![],
                                    parked_branch_issue_numbers: vec![],
                                    verified_merged_issue_numbers: vec![],
                                },
                                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(
                                    90,
                                ))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                            )
                            .await?;
                        ctx.state_mut(|s| s.stage = "frontier_active".into());
                    }
                }
            }

            ctx.wait_condition(|s| s.closed).await?;
            Ok(empty_closed_snapshot(
                input.workitem_id,
                input.kind,
                1,
                child_nums,
            ))
        }

        #[signal(name = "start_feature_planning")]
        pub fn start_feature_planning(
            &mut self,
            _ctx: &mut SyncWorkflowContext<Self>,
            sig: StartFeaturePlanningSignal,
        ) {
            self.start = Some(sig);
        }

        #[signal(name = "approve_feature_plan")]
        pub fn approve_feature_plan(
            &mut self,
            _ctx: &mut SyncWorkflowContext<Self>,
            sig: ApproveFeaturePlanSignal,
        ) {
            self.approval = Some(sig);
        }

        #[signal(name = "close")]
        pub fn close(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
            self.closed = true;
        }

        #[query(name = "compat_stage")]
        pub fn compat_stage(&self, _ctx: &WorkflowContextView) -> String {
            self.stage.clone()
        }
    }

    #[derive(Clone, Default)]
    struct CompatFeatureActivities;

    #[activities]
    impl CompatFeatureActivities {
        #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
        async fn fetch_decompose_context(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: FetchDecomposeContextInput,
        ) -> Result<FetchDecomposeContextOutput, ActivityError> {
            Ok(FetchDecomposeContextOutput {
                parent_issue_number: input.parent_issue_number,
                parent_issue_title: "Parent feature".into(),
                issue_body_sha256: "sha-parent".into(),
                base_branch: input.base_branch,
                base_sha: "base-sha-20406fa".into(),
                prompt_packet_md: "context".into(),
                included_discoveries: 0,
                existing_sub_issues_count: 0,
                broker_context: BrokerContextSnapshot::default(),
            })
        }

        #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
        async fn execute_agent_run(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: ExecuteAgentRunInput,
        ) -> Result<ExecuteAgentRunOutput, ActivityError> {
            let (harness, model, family, proposal) = match input.role {
                AgentTaskRole::Wayfinder => (
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ModelFamily::Gemini,
                    RunProposal::WayfinderTurn(WayfinderTurnProposal {
                        action: WayfinderAction::ResolveTicket,
                        markdown_body: "Compat 20406fa spec summary".into(),
                        new_tickets: vec![],
                        child_modes: std::collections::BTreeMap::new(),
                        map_ready_for_decompose: true,
                    }),
                ),
                AgentTaskRole::DecisionArbiter => (
                    HarnessKind::Codex,
                    "gpt-6.3-astra",
                    ModelFamily::OpenAi,
                    RunProposal::DecisionVerdict(DecisionVerdictProposal {
                        summary: "Accepted cleanly".into(),
                        evidence: vec!["ADR-0019".into()],
                        verdict: DecisionVerdict::Accept,
                    }),
                ),
                _ => (
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ModelFamily::Gemini,
                    RunProposal::DecomposePlan(DecomposePlanProposal {
                        rationale_md: Some("Compat 20406fa DAG".into()),
                        children: vec![ChildSpec {
                            id: "c1".into(),
                            title: "Child 1".into(),
                            body_md: "Body 1".into(),
                            depends_on: vec![],
                            external_blocked_by: Vec::new(),
                            contract: None,
                        }],
                    }),
                ),
            };
            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(harness),
                model: Some(model.into()),
                observed_model_family: Some(family),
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
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 10,
                started_at_ms: 100,
                finished_at_ms: 110,
            })
        }

        #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
        async fn publish_decompose_effects(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: PublishDecomposeEffectsInput,
        ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
            Ok(PublishDecomposeEffectsOutput {
                run_id: input.run_id,
                reconciled_nodes: vec![ReconciledDecomposeNodeSummary {
                    node_slug: "c1".into(),
                    issue_number: 101,
                    issue_database_id: 900_101,
                    title: "Child 1".into(),
                    created: true,
                    blocked_by_issue_numbers: vec![],
                    initial_label: "tsf:proposed".into(),
                    contract_sha256: "contract-sha-101".into(),
                }],
                frontier_started: vec![],
                pinned_comment_id: None,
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
            Ok(ApproveDecomposePlanOutput {
                parent_issue_number: input.parent_issue_number,
                promoted_issue_numbers: vec![101],
                started_frontier_issue_numbers: vec![101],
                blocked_issue_numbers: vec![],
                pinned_comment_id: None,
                failure_code: None,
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

    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    pub async fn capture_20406fa_histories() -> (Vec<u8>, Vec<u8>) {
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

        let acts = CompatFeatureActivities;
        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<Compat20406faFeatureWorkflow>()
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
        let (auto_bytes, cp_bytes) = local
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

                let mk_input = |wf_id: &str| WorkItemWorkflowInput {
                    workitem_id: wf_id.into(),
                    project_id: "demo".into(),
                    owner: "mikeacjones".into(),
                    repo: "demo".into(),
                    kind: WorkItemKind::Planning,
                    timing: WorkflowTimingConfig::fast_test(),
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    enable_check_execution: false,
                    enable_implement_execution: false,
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
                    enable_explore_execution: false,
                    explore_auto_ready: false,
                };

                // 1. Autonomous `20406fa` history
                let auto_wf_id = "workitem/mikeacjones/demo/issue/50";
                let auto_h = client
                    .signal_with_start_workflow(
                        Compat20406faFeatureWorkflow::run,
                        mk_input(auto_wf_id),
                        Compat20406faFeatureWorkflow::start_feature_planning,
                        StartFeaturePlanningSignal {
                            feature_request: FeatureRequest {
                                feature_id: "feat-auto-20406fa".into(),
                                project_id: "demo".into(),
                                repo: "mikeacjones/demo".into(),
                                parent_issue_number: 50,
                                involvement: FeatureInvolvement::Autonomous,
                                request_body_sha256: "sha-auto".into(),
                                planning_revision: 1,
                                policy_revision: "v1".into(),
                                limits: FeaturePlanningLimits::default(),
                            },
                            request_prompt: "Autonomous 20406fa".into(),
                            decision_topics: vec![],
                            max_parallel_tickets: None,
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, auto_wf_id).build(),
                    )
                    .await
                    .unwrap();
                loop {
                    let st = auto_h
                        .query(
                            Compat20406faFeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "frontier_active" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                auto_h
                    .signal(
                        Compat20406faFeatureWorkflow::close,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
                let _ = auto_h.get_result(Default::default()).await.unwrap();
                let auto_json = auto_h
                    .fetch_history(WorkflowFetchHistoryOptions::default())
                    .to_json()
                    .await
                    .unwrap();

                // 2. Checkpoint `parent_issue_number == 0` + valid non-empty `ApproveFeaturePlanSignal` `20406fa` history
                let cp_wf_id = "workitem/feature/demo/zero-20406fa";
                let cp_h = client
                    .signal_with_start_workflow(
                        Compat20406faFeatureWorkflow::run,
                        mk_input(cp_wf_id),
                        Compat20406faFeatureWorkflow::start_feature_planning,
                        StartFeaturePlanningSignal {
                            feature_request: FeatureRequest {
                                feature_id: "feat-cp-zero-20406fa".into(),
                                project_id: "demo".into(),
                                repo: "mikeacjones/demo".into(),
                                parent_issue_number: 0,
                                involvement: FeatureInvolvement::Checkpoint,
                                request_body_sha256: "sha-cp".into(),
                                planning_revision: 1,
                                policy_revision: "v1".into(),
                                limits: FeaturePlanningLimits::default(),
                            },
                            request_prompt: "Checkpoint zero parent 20406fa".into(),
                            decision_topics: vec![],
                            max_parallel_tickets: None,
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, cp_wf_id).build(),
                    )
                    .await
                    .unwrap();
                loop {
                    let st = cp_h
                        .query(
                            Compat20406faFeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "awaiting_approval" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let expected_plan_sha = compute_feature_plan_sha256(
                    1,
                    "Compat 20406fa spec summary",
                    &[CheckpointTicketNode {
                        node_slug: "c1".into(),
                        issue_number: 101,
                        title: "Child 1".into(),
                        blocked_by_issue_numbers: vec![],
                        contract_sha256: "contract-sha-101".into(),
                    }],
                );
                cp_h.signal(
                    Compat20406faFeatureWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: 1,
                        plan_sha256: expected_plan_sha,
                        approved_child_issue_numbers: vec![101],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
                loop {
                    let st = cp_h
                        .query(
                            Compat20406faFeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "frontier_active" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                cp_h.signal(
                    Compat20406faFeatureWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
                let _ = cp_h.get_result(Default::default()).await.unwrap();
                let cp_json = cp_h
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
                (auto_json, cp_json)
            })
            .await;

        env.shutdown().await.unwrap();
        (auto_bytes, cp_bytes)
    }
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn feature_planning_20406fa_histories_replay_deterministically_under_current_workitem_workflow() {
    let (auto_bytes, cp_bytes) =
        compat_20406fa_feature_fixture::capture_20406fa_histories().await;
    let auto_history =
        WorkflowHistory::from_json(&auto_bytes).expect("parse 20406fa autonomous history");
    let cp_zero_empty_history =
        WorkflowHistory::from_json(&cp_bytes).expect("parse 20406fa checkpoint-zero history");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<tsf_workflows::workitem::WorkItemWorkflow>()
        .expect("register production WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer.replay_workflow(auto_history).await.expect(
        "Finding #1: 20406fa Autonomous two-step history MUST replay cleanly without [TMPRL1100]!",
    );
    replayer.replay_workflow(cp_zero_empty_history).await.expect(
        "Finding #3: 20406fa parent_issue_number==0 Checkpoint history MUST replay cleanly without [TMPRL1100]!",
    );
}

#[allow(dead_code)]
mod compat_d3fef61_feature_fixture {
    use std::sync::Arc;
    use std::time::Duration;

    use temporalio_client::{
        ClientOptions, WorkflowFetchHistoryOptions, WorkflowQueryOptions, WorkflowSignalOptions,
        WorkflowStartOptions,
    };
    use temporalio_macros::{activities, workflow, workflow_methods};
    use temporalio_sdk::activities::{ActivityContext, ActivityError};
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use temporalio_workflow::{
        ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions, SyncWorkflowContext,
        WorkflowCancellationToken, WorkflowContext, WorkflowContextView, WorkflowResult,
    };
    use tokio::task::LocalSet;
    use tsf_policy::capacity::{CapacityBudget, LeasePriority};
    use tsf_policy::config::{AutonomyMode, RunnerPool};
    use tsf_policy::decompose::ReconciledDecomposeNodeSummary;
    use tsf_policy::feature::{
        CheckpointReviewPackage, CheckpointTicketNode, DecisionVerdict, DecisionVerdictProposal,
        FeatureInvolvement, FeaturePlanningLimits, FeatureRequest, HumanOnlyBlockerKind,
        PlanAuthorization, build_cap_exceeded_blocker, compute_feature_plan_sha256,
    };
    use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::{
        AgentTaskRole, ChildSpec, DecomposePlanProposal, RunProposal, WayfinderAction,
        WayfinderTurnProposal,
    };
    use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
    use tsf_workflows::activities::{
        ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextSnapshot,
        DecomposeEffectKind, ExecuteAgentRunInput, ExecuteAgentRunOutput,
        FetchDecomposeContextInput, FetchDecomposeContextOutput, OrchestratorActivities,
        PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput, SyncFeatureLedgerStateInput,
        SyncFeatureLedgerStateOutput, VerifyHumanBlockerInput, VerifyHumanBlockerOutput,
    };
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
    use tsf_workflows::run::{
        CODEX_ASTRA_HIGH_ROUTING_PATCH, RunAgentTaskInput, RunTaskKind, RunWorkflow,
        RunWorkflowInput,
    };
    use tsf_workflows::workitem::{
        ApproveFeaturePlanSignal, FEATURE_AUTONOMOUS_APPROVE_V2_PATCH, FEATURE_INVOLVEMENT_PATCH,
        FEATURE_LEDGER_SYNC_PATCH, ResolveHumanBlockerSignal, StartFeaturePlanningSignal,
        WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    };
    use tsf_workflows::{
        COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
        WorkflowTimingConfig,
    };

    /// Exact `d3fef61` command sequences for Feature Request planning on `WorkItemWorkflow`:
    /// 1. `Autonomous`: emits `FEATURE_AUTONOMOUS_APPROVE_V2_PATCH` BEFORE `PublishDecomposeEffects`,
    ///    followed by `FEATURE_LEDGER_SYNC_PATCH` + `SyncFeatureLedgerState(RecordApprovedPlanSnapshot)`,
    ///    then `ApproveDecomposePlan(PolicyAuthorized)`.
    /// 2. `Checkpoint` empty-approval rejection: emits `RecordPendingCheckpoint`, rejects empty
    ///    `ApproveFeaturePlanSignal` fail-closed WITHOUT any extra patch marker or `ApproveDecomposePlan`,
    ///    then accepts a subsequent explicit non-empty `ApproveFeaturePlanSignal`.
    /// 3. Pre-patch resolved cap blocker (`max_planning_turns == 1`): parks on `PlanningTurnCapExceeded`
    ///    (syncing `RecordHumanOnlyBlocker`), resolves via `VerifyHumanBlocker` + `MarkBlockerResolved`
    ///    WITHOUT `FEATURE_CAP_OVERRIDE_ADVANCE_PATCH`, and immediately re-parks on `PlanningTurnCapExceeded`!
    #[workflow]
    #[derive(Default)]
    pub struct CompatD3fef61FeatureWorkflow {
        start: Option<StartFeaturePlanningSignal>,
        approvals: Vec<ApproveFeaturePlanSignal>,
        resolutions: Vec<ResolveHumanBlockerSignal>,
        stage: String,
        closed: bool,
    }

    #[allow(clippy::disallowed_types)]
    fn wf_time_ms(ctx: &WorkflowContext<CompatD3fef61FeatureWorkflow>) -> u64 {
        ctx.workflow_time()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn alloc_run_id(ctx: &mut WorkflowContext<CompatD3fef61FeatureWorkflow>) -> RunId {
        let now_ms = wf_time_ms(ctx);
        let hi = u128::from(ctx.random::<u64>());
        let lo = u128::from(ctx.random::<u64>());
        let r80 = ((hi << 16) | (lo & 0xFFFF)) & ((1u128 << 80) - 1);
        RunId::from_parts(now_ms, r80)
    }

    async fn run_child_agent(
        ctx: &mut WorkflowContext<CompatD3fef61FeatureWorkflow>,
        input: &WorkItemWorkflowInput,
        role: AgentTaskRole,
        tier: RoutingTier,
        base_sha: &str,
    ) -> WorkflowResult<ExecuteAgentRunOutput> {
        let _ = ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH);
        let run_id = alloc_run_id(ctx);
        let started = ctx
            .start_child_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id,
                    workitem_id: Some(input.workitem_id.clone()),
                    project_id: input.project_id.clone(),
                    task_kind: RunTaskKind::Agent(RunAgentTaskInput {
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        git_host: None,
                        role,
                        tier,
                        base_sha: base_sha.to_string(),
                        head_sha: None,
                        system_prompt: "d3fef61 compat".into(),
                        prompt: "d3fef61 compat".into(),
                        context_markdown: Some("ctx".into()),
                        pool: input.default_pool,
                        timeout_minutes: None,
                        extra_refspecs: vec![],
                        checkout_target: None,
                        immutable_globs: vec![],
                        max_screenshots: None,
                        agy_in_flight: 0,
                        claude_in_flight: 0,
                        cli_slot: Some(tsf_policy::harness::preferred_cli_slot_for_policy(
                            tier,
                            tsf_policy::harness::RoutingPolicyVersion::NeonAstraHighV2,
                        )),
                        broker_context: Box::new(BrokerContextSnapshot::default()),
                        priority: LeasePriority::P3,
                        max_project_workitems: input.max_project_workitems,
                        verification_contract: None,
                        contract_sha256: None,
                        autonomy_mode: input.autonomy_mode,
                        resolved_plan: None,
                    }),
                    coordinator_workflow_id: input.coordinator_workflow_id.clone(),
                    timing: input.timing,
                },
                ChildWorkflowOptions::builder()
                    .workflow_id(run_id.workflow_id())
                    .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                    .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                    .cancellation_token(WorkflowCancellationToken::new())
                    .build(),
            )
            .await?;
        let res = started.result().await.unwrap();
        Ok(res.agent_outcome.unwrap())
    }

    fn empty_closed_snapshot(
        workitem_id: String,
        kind: WorkItemKind,
        completed_decompose_runs: u32,
        decomposed_child_issues: Vec<u64>,
    ) -> WorkItemWorkflowSnapshot {
        WorkItemWorkflowSnapshot {
            workitem_id,
            kind,
            received_signals: 2,
            last_delivery_id: None,
            closed: true,
            active_head_sha: None,
            last_check_conclusion: None,
            last_fault_code: None,
            completed_check_runs: 0,
            cancelled_check_runs: 0,
            halted: false,
            epoch_id: 1,
            rework_attempts_in_epoch: 0,
            phase_label: "closed".into(),
            pr_number: None,
            branch_name: None,
            open_blockers: 0,
            prompt_rev: 0,
            issue_body_sha256: None,
            completed_implement_runs: 0,
            awaiting_clarification: false,
            quota_resume_at_ms: None,
            stall_deadline_ms: None,
            stall_reminders_sent: 0,
            continue_as_new_count: 0,
            last_review_conclusion: None,
            last_review_blocking_count: 0,
            completed_review_runs: 0,
            cancelled_review_runs: 0,
            paused: false,
            project_paused: false,
            completed_rework_runs: 0,
            cancelled_rework_runs: 0,
            inception: None,
            contract_sha256: None,
            force_human_merge: false,
            last_adversarial_conclusion: None,
            completed_adversarial_runs: 0,
            cancelled_adversarial_runs: 0,
            completed_explore_runs: 0,
            cancelled_explore_runs: 0,
            completed_decompose_runs: completed_decompose_runs as u64,
            decomposed_child_issues,
            merged_commit_sha: None,
            active_climb_name: None,
            wayfinder_mode: None,
            completed_wayfinder_runs: 0,
            wayfinder_spawned_issues: Vec::new(),
            wayfinder_research_branch: None,
            wayfinder_ready_for_decompose: false,
            wayfinder_auto_decompose: false,
            simplify_passes_this_epoch: 0,
            completed_simplify_runs: 0,
            arbiter_reworks_in_epoch: 0,
            polish_rework_attempts_in_epoch: 0,
        }
    }

    #[workflow_methods]
    impl CompatD3fef61FeatureWorkflow {
        #[run(name = "WorkItemWorkflow")]
        pub async fn run(
            ctx: &mut WorkflowContext<Self>,
            input: WorkItemWorkflowInput,
        ) -> WorkflowResult<WorkItemWorkflowSnapshot> {
            ctx.wait_condition(|s| s.start.is_some() || s.closed)
                .await?;
            let Some(start) = ctx.state(|s| s.start.clone()) else {
                return Ok(empty_closed_snapshot(
                    input.workitem_id,
                    input.kind,
                    0,
                    vec![],
                ));
            };
            let _ = ctx.patched(FEATURE_INVOLVEMENT_PATCH);
            let parent_issue_number = start.feature_request.parent_issue_number;
            let involvement = start.feature_request.involvement;
            let max_turns = start.feature_request.limits.max_planning_turns;

            // 1. FetchDecomposeContext
            let fetched = ctx
                .execute_activity(
                    OrchestratorActivities::fetch_decompose_context,
                    FetchDecomposeContextInput {
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        base_branch: input.base_branch.clone(),
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            // 2. Wayfinder (consumes turn 1)
            let _wf_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Wayfinder,
                RoutingTier::Heavy,
                &fetched.base_sha,
            )
            .await?;

            // Pre-patch cap-exceeded branch (`max_planning_turns == 1`): parks on
            // `PlanningTurnCapExceeded`, resolves WITHOUT advancing `max_planning_turns`, and
            // re-parks on `PlanningTurnCapExceeded` (exact pre-`feature-cap-override-advance-v1` sequence).
            if max_turns == 1 {
                let now_ms = wf_time_ms(ctx) as i64;
                let blk_run_1 = alloc_run_id(ctx);
                let blk1 = build_cap_exceeded_blocker(
                    format!("blk-turn-cap-{blk_run_1}"),
                    start.feature_request.feature_id.clone(),
                    input.workitem_id.clone(),
                    HumanOnlyBlockerKind::PlanningTurnCapExceeded,
                    "Turn cap".into(),
                    "Confirm".into(),
                    1,
                    now_ms,
                );
                let _ = ctx.patched(FEATURE_LEDGER_SYNC_PATCH);
                let _ = ctx
                    .execute_activity(
                        OrchestratorActivities::sync_feature_ledger_state,
                        SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                            feature_id: start.feature_request.feature_id.clone(),
                            workitem_id: input.workitem_id.clone(),
                            planning_revision: 1,
                            blocker: blk1.clone(),
                        },
                        ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                            .task_queue(ORCHESTRATOR_TASK_QUEUE)
                            .build(),
                    )
                    .await?;
                ctx.state_mut(|s| s.stage = format!("parked:{}", blk1.blocker_id));
                ctx.wait_condition(|s| !s.resolutions.is_empty() || s.closed)
                    .await?;
                if let Some(res_sig) = ctx.state_mut(|s| {
                    (!s.resolutions.is_empty()).then(|| s.resolutions.remove(0))
                }) {
                    let _ = ctx
                        .execute_activity(
                            OrchestratorActivities::verify_human_blocker,
                            VerifyHumanBlockerInput {
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                requirement: blk1.verification.clone(),
                                blocker: blk1.clone(),
                                resolution_note: res_sig.resolution_note.clone(),
                                resolved_by_principal: res_sig.resolved_by_principal.clone(),
                                operator_confirmation_passed: res_sig.verification_passed,
                            },
                            ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                        )
                        .await?;
                    let _ = ctx
                        .execute_activity(
                            OrchestratorActivities::sync_feature_ledger_state,
                            SyncFeatureLedgerStateInput::MarkBlockerResolved {
                                feature_id: start.feature_request.feature_id.clone(),
                                blocker_id: blk1.blocker_id.clone(),
                                resolved_by_principal: res_sig.resolved_by_principal,
                                resolution_note: res_sig.resolution_note,
                            },
                            ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                        )
                        .await?;

                    // Pre-patch behavior: `max_planning_turns` was NOT advanced, so resuming
                    // immediately hits `max_planning_turns == 1` again and re-parks!
                    let now_ms2 = wf_time_ms(ctx) as i64;
                    let blk_run_2 = alloc_run_id(ctx);
                    let blk2 = build_cap_exceeded_blocker(
                        format!("blk-turn-cap-{blk_run_2}"),
                        start.feature_request.feature_id.clone(),
                        input.workitem_id.clone(),
                        HumanOnlyBlockerKind::PlanningTurnCapExceeded,
                        "Turn cap again".into(),
                        "Confirm".into(),
                        1,
                        now_ms2,
                    );
                    let _ = ctx
                        .execute_activity(
                            OrchestratorActivities::sync_feature_ledger_state,
                            SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                                feature_id: start.feature_request.feature_id.clone(),
                                workitem_id: input.workitem_id.clone(),
                                planning_revision: 1,
                                blocker: blk2.clone(),
                            },
                            ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                        )
                        .await?;
                    ctx.state_mut(|s| s.stage = "reparked".into());
                }
                ctx.wait_condition(|s| s.closed).await?;
                return Ok(empty_closed_snapshot(
                    input.workitem_id,
                    input.kind,
                    0,
                    vec![],
                ));
            }

            // 3. DecisionArbitration -> SpecAuthoring -> Decompose
            let _prop_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Wayfinder,
                RoutingTier::DecisionProposer,
                &fetched.base_sha,
            )
            .await?;
            let _chal_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::DecisionArbiter,
                RoutingTier::CrossFamilyBrake {
                    coded_by: ModelFamily::Gemini,
                    heavy_origin: true,
                },
                &fetched.base_sha,
            )
            .await?;
            let spec_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Wayfinder,
                RoutingTier::Heavy,
                &fetched.base_sha,
            )
            .await?;
            let spec_summary_md = match spec_out.proposal {
                Some(RunProposal::WayfinderTurn(m)) => m.markdown_body,
                _ => "spec".into(),
            };
            let dec_out = run_child_agent(
                ctx,
                &input,
                AgentTaskRole::Decompose,
                RoutingTier::Heavy,
                &fetched.base_sha,
            )
            .await?;
            let RunProposal::DecomposePlan(plan) = dec_out.proposal.unwrap() else {
                unreachable!()
            };

            // EXACT `d3fef61` position: evaluate `FEATURE_AUTONOMOUS_APPROVE_V2_PATCH` BEFORE
            // `PublishDecomposeEffects` strictly inside `Autonomous`!
            let autonomous_v2 = involvement == FeatureInvolvement::Autonomous
                && ctx.patched(FEATURE_AUTONOMOUS_APPROVE_V2_PATCH);

            let pub_out = ctx
                .execute_activity(
                    OrchestratorActivities::publish_decompose_effects,
                    PublishDecomposeEffectsInput {
                        run_id: dec_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        epoch_id: 1,
                        pool: input.default_pool,
                        harness: dec_out.harness,
                        model: dec_out.model,
                        duration_ms: dec_out.duration_ms,
                        started_at_ms: dec_out.started_at_ms,
                        finished_at_ms: dec_out.finished_at_ms,
                        usage: dec_out.usage,
                        effect: DecomposeEffectKind::Plan {
                            plan,
                            autonomy_mode: input.autonomy_mode,
                            max_project_workitems: input.max_project_workitems,
                            default_pool: input.default_pool,
                            base_branch: input.base_branch.clone(),
                            branch_prefix: input.branch_prefix.clone(),
                            operator_login: input.operator_login.clone(),
                            prompt_rev: 0,
                            issue_body_sha256: String::new(),
                            plan_authorization: Some(PlanAuthorization::AwaitingOperator),
                        },
                    },
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(90))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build(),
                )
                .await?;

            let ticket_dag: Vec<CheckpointTicketNode> = pub_out
                .reconciled_nodes
                .iter()
                .map(|n| CheckpointTicketNode {
                    node_slug: n.node_slug.clone(),
                    issue_number: n.issue_number,
                    title: n.title.clone(),
                    blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
                    contract_sha256: n.contract_sha256.clone(),
                })
                .collect();
            let child_nums: Vec<u64> = ticket_dag.iter().map(|n| n.issue_number).collect();
            let plan_sha = compute_feature_plan_sha256(1, &spec_summary_md, &ticket_dag);

            match involvement {
                FeatureInvolvement::Autonomous => {
                    if autonomous_v2 && ctx.patched(FEATURE_LEDGER_SYNC_PATCH) {
                        let _ = ctx
                            .execute_activity(
                                OrchestratorActivities::sync_feature_ledger_state,
                                SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                                    feature_id: start.feature_request.feature_id.clone(),
                                    workitem_id: input.workitem_id.clone(),
                                    owner: input.owner.clone(),
                                    repo: input.repo.clone(),
                                    parent_issue_number,
                                    planning_revision: 1,
                                    plan_sha256: plan_sha.clone(),
                                    spec_summary_md,
                                    ticket_dag,
                                    plan_authorization_state: Some("policy_authorized".into()),
                                },
                                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(
                                    60,
                                ))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                            )
                            .await?;
                    }
                    let approve_run_id = alloc_run_id(ctx);
                    let _ = ctx
                        .execute_activity(
                            OrchestratorActivities::approve_decompose_plan,
                            ApproveDecomposePlanInput {
                                run_id: approve_run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: input.owner.clone(),
                                repo: input.repo.clone(),
                                parent_issue_number,
                                autonomy_mode: input.autonomy_mode,
                                max_project_workitems: input.max_project_workitems,
                                default_pool: input.default_pool,
                                base_branch: input.base_branch.clone(),
                                branch_prefix: input.branch_prefix.clone(),
                                operator_login: input.operator_login.clone(),
                                plan_authorization: Some(PlanAuthorization::PolicyAuthorized {
                                    planning_revision: 1,
                                    plan_sha256: plan_sha,
                                    approved_child_issue_numbers: child_nums.clone(),
                                }),
                                max_parallel_tickets: Some(input.max_project_workitems),
                                already_dispatched_issue_numbers: vec![],
                                parked_branch_issue_numbers: vec![],
                                verified_merged_issue_numbers: vec![],
                            },
                            ActivityOptions::with_start_to_close_timeout(Duration::from_secs(90))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                        )
                        .await?;
                    ctx.state_mut(|s| s.stage = "frontier_active".into());
                }
                FeatureInvolvement::Checkpoint | FeatureInvolvement::HandsOn => {
                    if ctx.patched(FEATURE_LEDGER_SYNC_PATCH) {
                        let pkg = CheckpointReviewPackage {
                            feature_id: start.feature_request.feature_id.clone(),
                            planning_revision: 1,
                            plan_sha256: plan_sha.clone(),
                            spec_summary_md,
                            wayfinder_decisions: vec![],
                            arbiter_summaries: vec![],
                            ticket_dag,
                            verification_contracts: vec![],
                            setup_prerequisites: vec![],
                            assumptions_and_risks: vec![],
                            limits: start.feature_request.limits.clone(),
                            plan_authorization: PlanAuthorization::AwaitingOperator,
                            pending_impasse_blockers: vec![],
                        };
                        let _ = ctx
                            .execute_activity(
                                OrchestratorActivities::sync_feature_ledger_state,
                                SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                                    feature_id: start.feature_request.feature_id.clone(),
                                    planning_revision: 1,
                                    package: Box::new(pkg),
                                    owner: None,
                                    repo: None,
                                    parent_issue_number: 0,
                                    capture_parent_dag_snapshot: false,
                                },
                                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(
                                    60,
                                ))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                            )
                            .await?;
                    }
                    ctx.state_mut(|s| s.stage = "awaiting_approval".into());
                    loop {
                        ctx.wait_condition(|s| !s.approvals.is_empty() || s.closed)
                            .await?;
                        if ctx.state(|s| s.closed) {
                            break;
                        }
                        let approval = ctx.state_mut(|s| s.approvals.remove(0));
                        // Exact `d3fef61` behavior: reject empty approval fail-closed WITHOUT
                        // emitting any extra patch marker or scheduling `ApproveDecomposePlan`!
                        if approval.approved_child_issue_numbers.is_empty() {
                            ctx.state_mut(|s| s.stage = "rejected_empty".into());
                            continue;
                        }
                        let approve_run_id = alloc_run_id(ctx);
                        let _ = ctx
                            .execute_activity(
                                OrchestratorActivities::approve_decompose_plan,
                                ApproveDecomposePlanInput {
                                    run_id: approve_run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: input.owner.clone(),
                                    repo: input.repo.clone(),
                                    parent_issue_number,
                                    autonomy_mode: input.autonomy_mode,
                                    max_project_workitems: input.max_project_workitems,
                                    default_pool: input.default_pool,
                                    base_branch: input.base_branch.clone(),
                                    branch_prefix: input.branch_prefix.clone(),
                                    operator_login: approval
                                        .operator_login
                                        .unwrap_or_else(|| input.operator_login.clone()),
                                    plan_authorization: Some(PlanAuthorization::OperatorApproved {
                                        planning_revision: 1,
                                        plan_sha256: plan_sha.clone(),
                                        approved_child_issue_numbers: approval
                                            .approved_child_issue_numbers,
                                    }),
                                    max_parallel_tickets: Some(input.max_project_workitems),
                                    already_dispatched_issue_numbers: vec![],
                                    parked_branch_issue_numbers: vec![],
                                    verified_merged_issue_numbers: vec![],
                                },
                                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(
                                    90,
                                ))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .build(),
                            )
                            .await?;
                        ctx.state_mut(|s| s.stage = "frontier_active".into());
                        break;
                    }
                }
            }

            ctx.wait_condition(|s| s.closed).await?;
            Ok(empty_closed_snapshot(
                input.workitem_id,
                input.kind,
                1,
                child_nums,
            ))
        }

        #[signal(name = "start_feature_planning")]
        pub fn start_feature_planning(
            &mut self,
            _ctx: &mut SyncWorkflowContext<Self>,
            sig: StartFeaturePlanningSignal,
        ) {
            self.start = Some(sig);
        }

        #[signal(name = "approve_feature_plan")]
        pub fn approve_feature_plan(
            &mut self,
            _ctx: &mut SyncWorkflowContext<Self>,
            sig: ApproveFeaturePlanSignal,
        ) {
            self.approvals.push(sig);
        }

        #[signal(name = "resolve_human_blocker")]
        pub fn resolve_human_blocker(
            &mut self,
            _ctx: &mut SyncWorkflowContext<Self>,
            sig: ResolveHumanBlockerSignal,
        ) {
            self.resolutions.push(sig);
        }

        #[signal(name = "close")]
        pub fn close(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
            self.closed = true;
        }

        #[query(name = "compat_stage")]
        pub fn compat_stage(&self, _ctx: &WorkflowContextView) -> String {
            self.stage.clone()
        }
    }

    #[derive(Clone, Default)]
    struct CompatD3fef61Activities;

    #[activities]
    impl CompatD3fef61Activities {
        #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
        async fn fetch_decompose_context(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: FetchDecomposeContextInput,
        ) -> Result<FetchDecomposeContextOutput, ActivityError> {
            Ok(FetchDecomposeContextOutput {
                parent_issue_number: input.parent_issue_number,
                parent_issue_title: "Parent feature d3fef61".into(),
                issue_body_sha256: "sha-parent".into(),
                base_branch: input.base_branch,
                base_sha: "base-sha-d3fef61".into(),
                prompt_packet_md: "context".into(),
                included_discoveries: 0,
                existing_sub_issues_count: 0,
                broker_context: BrokerContextSnapshot::default(),
            })
        }

        #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
        async fn execute_agent_run(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: ExecuteAgentRunInput,
        ) -> Result<ExecuteAgentRunOutput, ActivityError> {
            let (harness, model, family, proposal) = match input.role {
                AgentTaskRole::Wayfinder => (
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ModelFamily::Gemini,
                    RunProposal::WayfinderTurn(WayfinderTurnProposal {
                        action: WayfinderAction::ResolveTicket,
                        markdown_body: "Compat d3fef61 spec summary".into(),
                        new_tickets: vec![],
                        child_modes: std::collections::BTreeMap::new(),
                        map_ready_for_decompose: true,
                    }),
                ),
                AgentTaskRole::DecisionArbiter => (
                    HarnessKind::Codex,
                    "gpt-6.3-astra",
                    ModelFamily::OpenAi,
                    RunProposal::DecisionVerdict(DecisionVerdictProposal {
                        summary: "Accepted cleanly".into(),
                        evidence: vec!["ADR-0019".into()],
                        verdict: DecisionVerdict::Accept,
                    }),
                ),
                _ => (
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ModelFamily::Gemini,
                    RunProposal::DecomposePlan(DecomposePlanProposal {
                        rationale_md: Some("Compat d3fef61 DAG".into()),
                        children: vec![ChildSpec {
                            id: "c1".into(),
                            title: "Child 1".into(),
                            body_md: "Body 1".into(),
                            depends_on: vec![],
                            external_blocked_by: Vec::new(),
                            contract: None,
                        }],
                    }),
                ),
            };
            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(harness),
                model: Some(model.into()),
                observed_model_family: Some(family),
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
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 10,
                started_at_ms: 100,
                finished_at_ms: 110,
            })
        }

        #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
        async fn publish_decompose_effects(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: PublishDecomposeEffectsInput,
        ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
            Ok(PublishDecomposeEffectsOutput {
                run_id: input.run_id,
                reconciled_nodes: vec![ReconciledDecomposeNodeSummary {
                    node_slug: "c1".into(),
                    issue_number: 101,
                    issue_database_id: 900_101,
                    title: "Child 1".into(),
                    created: true,
                    blocked_by_issue_numbers: vec![],
                    initial_label: "tsf:proposed".into(),
                    contract_sha256: "contract-sha-101".into(),
                }],
                frontier_started: vec![],
                pinned_comment_id: None,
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
            Ok(ApproveDecomposePlanOutput {
                parent_issue_number: input.parent_issue_number,
                promoted_issue_numbers: vec![101],
                started_frontier_issue_numbers: vec![101],
                blocked_issue_numbers: vec![],
                pinned_comment_id: None,
                failure_code: None,
            })
        }

        #[activity(definition = tsf_workflows::activities::SyncFeatureLedgerState)]
        async fn sync_feature_ledger_state(
            self: Arc<Self>,
            _ctx: ActivityContext,
            _input: SyncFeatureLedgerStateInput,
        ) -> Result<SyncFeatureLedgerStateOutput, ActivityError> {
            Ok(SyncFeatureLedgerStateOutput {
                synced: true,
                ledger_blocker_id: None,
                detail: "synced".into(),
                updated_checkpoint_package: None,
            })
        }

        #[activity(definition = tsf_workflows::activities::VerifyHumanBlocker)]
        async fn verify_human_blocker(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: VerifyHumanBlockerInput,
        ) -> Result<VerifyHumanBlockerOutput, ActivityError> {
            Ok(VerifyHumanBlockerOutput {
                blocker_id: input.blocker.blocker_id,
                verified: true,
                detail: "verified".into(),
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

    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    pub async fn capture_d3fef61_histories() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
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

        let acts = CompatD3fef61Activities;
        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<CompatD3fef61FeatureWorkflow>()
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
        let (auto_bytes, cp_empty_reject_bytes, cap_repark_bytes) = local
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

                let mk_input = |wf_id: &str| WorkItemWorkflowInput {
                    workitem_id: wf_id.into(),
                    project_id: "demo".into(),
                    owner: "mikeacjones".into(),
                    repo: "demo".into(),
                    kind: WorkItemKind::Planning,
                    timing: WorkflowTimingConfig::fast_test(),
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    enable_check_execution: false,
                    enable_implement_execution: false,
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
                    enable_explore_execution: false,
                    explore_auto_ready: false,
                };

                // 1. `d3fef61` Autonomous history (marker BEFORE PublishDecomposeEffects!)
                let auto_wf_id = "workitem/mikeacjones/demo/issue/60";
                let auto_h = client
                    .signal_with_start_workflow(
                        CompatD3fef61FeatureWorkflow::run,
                        mk_input(auto_wf_id),
                        CompatD3fef61FeatureWorkflow::start_feature_planning,
                        StartFeaturePlanningSignal {
                            feature_request: FeatureRequest {
                                feature_id: "feat-auto-d3fef61".into(),
                                project_id: "demo".into(),
                                repo: "mikeacjones/demo".into(),
                                parent_issue_number: 60,
                                involvement: FeatureInvolvement::Autonomous,
                                request_body_sha256: "sha-auto-d3".into(),
                                planning_revision: 1,
                                policy_revision: "v1".into(),
                                limits: FeaturePlanningLimits::default(),
                            },
                            request_prompt: "Autonomous d3fef61".into(),
                            decision_topics: vec![],
                            max_parallel_tickets: None,
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, auto_wf_id).build(),
                    )
                    .await
                    .unwrap();
                loop {
                    let st = auto_h
                        .query(
                            CompatD3fef61FeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "frontier_active" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                auto_h
                    .signal(
                        CompatD3fef61FeatureWorkflow::close,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
                let _ = auto_h.get_result(Default::default()).await.unwrap();
                let auto_json = auto_h
                    .fetch_history(WorkflowFetchHistoryOptions::default())
                    .to_json()
                    .await
                    .unwrap();

                // 2. `d3fef61` Checkpoint empty-approval rejection history
                let cp_wf_id = "workitem/mikeacjones/demo/issue/61";
                let cp_h = client
                    .signal_with_start_workflow(
                        CompatD3fef61FeatureWorkflow::run,
                        mk_input(cp_wf_id),
                        CompatD3fef61FeatureWorkflow::start_feature_planning,
                        StartFeaturePlanningSignal {
                            feature_request: FeatureRequest {
                                feature_id: "feat-cp-d3fef61".into(),
                                project_id: "demo".into(),
                                repo: "mikeacjones/demo".into(),
                                parent_issue_number: 61,
                                involvement: FeatureInvolvement::Checkpoint,
                                request_body_sha256: "sha-cp-d3".into(),
                                planning_revision: 1,
                                policy_revision: "v1".into(),
                                limits: FeaturePlanningLimits::default(),
                            },
                            request_prompt: "Checkpoint d3fef61 empty reject".into(),
                            decision_topics: vec![],
                            max_parallel_tickets: None,
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, cp_wf_id).build(),
                    )
                    .await
                    .unwrap();
                loop {
                    let st = cp_h
                        .query(
                            CompatD3fef61FeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "awaiting_approval" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let expected_plan_sha = compute_feature_plan_sha256(
                    1,
                    "Compat d3fef61 spec summary",
                    &[CheckpointTicketNode {
                        node_slug: "c1".into(),
                        issue_number: 101,
                        title: "Child 1".into(),
                        blocked_by_issue_numbers: vec![],
                        contract_sha256: "contract-sha-101".into(),
                    }],
                );
                // First send EMPTY child list -> rejected fail-closed!
                cp_h.signal(
                    CompatD3fef61FeatureWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: 1,
                        plan_sha256: expected_plan_sha.clone(),
                        approved_child_issue_numbers: vec![],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
                loop {
                    let st = cp_h
                        .query(
                            CompatD3fef61FeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "rejected_empty" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                // Then send explicit valid child list [101] -> promotes!
                cp_h.signal(
                    CompatD3fef61FeatureWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: 1,
                        plan_sha256: expected_plan_sha,
                        approved_child_issue_numbers: vec![101],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
                loop {
                    let st = cp_h
                        .query(
                            CompatD3fef61FeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "frontier_active" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                cp_h.signal(
                    CompatD3fef61FeatureWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
                let _ = cp_h.get_result(Default::default()).await.unwrap();
                let cp_json = cp_h
                    .fetch_history(WorkflowFetchHistoryOptions::default())
                    .to_json()
                    .await
                    .unwrap();

                // 3. Pre-patch resolved cap blocker history (without `feature-cap-override-advance-v1`)
                let cap_wf_id = "workitem/mikeacjones/demo/issue/62";
                let cap_h = client
                    .signal_with_start_workflow(
                        CompatD3fef61FeatureWorkflow::run,
                        mk_input(cap_wf_id),
                        CompatD3fef61FeatureWorkflow::start_feature_planning,
                        StartFeaturePlanningSignal {
                            feature_request: FeatureRequest {
                                feature_id: "feat-cap-d3fef61".into(),
                                project_id: "demo".into(),
                                repo: "mikeacjones/demo".into(),
                                parent_issue_number: 62,
                                involvement: FeatureInvolvement::Checkpoint,
                                request_body_sha256: "sha-cap-d3".into(),
                                planning_revision: 1,
                                policy_revision: "v1".into(),
                                limits: FeaturePlanningLimits {
                                    max_planning_turns: 1,
                                    ..FeaturePlanningLimits::default()
                                },
                            },
                            request_prompt: "Pre-patch cap resolve d3fef61".into(),
                            decision_topics: vec![],
                            max_parallel_tickets: None,
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, cap_wf_id).build(),
                    )
                    .await
                    .unwrap();
                let blk_id = loop {
                    let st = cap_h
                        .query(
                            CompatD3fef61FeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if let Some(id) = st.strip_prefix("parked:") {
                        break id.to_string();
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                };
                cap_h
                    .signal(
                        CompatD3fef61FeatureWorkflow::resolve_human_blocker,
                        ResolveHumanBlockerSignal {
                            blocker_id: blk_id,
                            resolution_note: "cap_override:planning_turn_cap_exceeded:rev-1".into(),
                            resolved_by_principal: Some("mikeacjones".into()),
                            verification_passed: true,
                        },
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
                loop {
                    let st = cap_h
                        .query(
                            CompatD3fef61FeatureWorkflow::compat_stage,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if st == "reparked" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                cap_h
                    .signal(
                        CompatD3fef61FeatureWorkflow::close,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
                let _ = cap_h.get_result(Default::default()).await.unwrap();
                let cap_json = cap_h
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
                (auto_json, cp_json, cap_json)
            })
            .await;

        env.shutdown().await.unwrap();
        (auto_bytes, cp_empty_reject_bytes, cap_repark_bytes)
    }
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn feature_planning_d3fef61_histories_replay_deterministically_under_current_workitem_workflow() {
    let (auto_bytes, cp_empty_reject_bytes, cap_repark_bytes) =
        compat_d3fef61_feature_fixture::capture_d3fef61_histories().await;
    let auto_history =
        WorkflowHistory::from_json(&auto_bytes).expect("parse d3fef61 autonomous history");
    let cp_empty_reject_history = WorkflowHistory::from_json(&cp_empty_reject_bytes)
        .expect("parse d3fef61 empty-approval rejection history");
    let cap_repark_history = WorkflowHistory::from_json(&cap_repark_bytes)
        .expect("parse d3fef61 pre-patch cap-resolve history");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<tsf_workflows::workitem::WorkItemWorkflow>()
        .expect("register production WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer.replay_workflow(auto_history).await.expect(
        "Finding #1: d3fef61 Autonomous history (patch marker BEFORE PublishDecomposeEffects) MUST replay cleanly!",
    );
    replayer.replay_workflow(cp_empty_reject_history).await.expect(
        "Finding #3: d3fef61 empty-approval rejection history MUST replay cleanly without authorizing all DAG children!",
    );
    replayer.replay_workflow(cap_repark_history).await.expect(
        "Finding #2: pre-patch resolved cap-blocker history MUST replay cleanly without advancing limits!",
    );
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn p4a_golden_history_path(filename: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/histories")
        .join(filename)
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn load_p4a_golden_history(filename: &str) -> WorkflowHistory {
    let path = p4a_golden_history_path(filename);
    let bytes = std::fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "committed pre-Phase-4 golden history '{}' must exist: {err}",
            path.display()
        )
    });
    WorkflowHistory::from_json(&bytes)
        .unwrap_or_else(|err| panic!("valid snake_case WorkflowHistory '{filename}': {err}"))
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
async fn replay_golden_history_file(filename: &str) {
    let history = load_p4a_golden_history(filename);
    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<tsf_workflows::RunWorkflow>()
        .expect("register RunWorkflow")
        .register_workflow::<tsf_workflows::CapacityCoordinatorWorkflow>()
        .expect("register CapacityCoordinatorWorkflow")
        .register_workflow::<tsf_workflows::ScheduledTriggerWorkflow>()
        .expect("register ScheduledTriggerWorkflow")
        .register_workflow::<tsf_workflows::InteractiveTurnWorkflow>()
        .expect("register InteractiveTurnWorkflow")
        .register_workflow::<tsf_workflows::WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer.replay_workflow(history).await.unwrap_or_else(|err| {
        panic!("pre-Phase-4 golden history '{filename}' must replay without [TMPRL1100]: {err}")
    });
}

#[allow(dead_code)]
mod p4a_publish_recovery_fixture {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use temporalio_client::{
        ClientOptions, WorkflowFetchHistoryOptions, WorkflowHistory, WorkflowQueryOptions,
        WorkflowSignalOptions, WorkflowStartOptions,
    };
    use temporalio_common::protos::temporal::api::history::v1::history_event;
    use temporalio_macros::activities;
    use temporalio_sdk::activities::{ActivityContext, ActivityError};
    use temporalio_sdk::error::ApplicationFailure;
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use tokio::task::LocalSet;
    use tsf_policy::capacity::CapacityBudget;
    use tsf_policy::config::{AutonomyMode, RunnerPool};
    use tsf_policy::fault::FaultCode;
    use tsf_policy::triage::BaseCheckResult;
    use tsf_policy::workitem::WorkItemKind;
    use tsf_workflows::activities::{
        ExecuteCheckRunInput, ExecuteCheckRunOutput, LookupBaseCheckCacheInput,
        PublishCheckEffectsInput, PublishCheckEffectsOutput,
    };
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
    use tsf_workflows::run::RunWorkflow;
    use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput};
    use tsf_workflows::{
        COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
        WorkflowTimingConfig,
    };

    #[derive(Clone, Default)]
    struct PublishRecoveryActivities {
        publish_check_attempts: Arc<AtomicUsize>,
    }

    #[activities]
    impl PublishRecoveryActivities {
        #[activity(definition = tsf_workflows::activities::LookupBaseCheckCache)]
        async fn lookup_base_check_cache(
            self: Arc<Self>,
            _ctx: ActivityContext,
            _input: LookupBaseCheckCacheInput,
        ) -> Result<Option<BaseCheckResult>, ActivityError> {
            Ok(None)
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
                check_config_sha: "cfg-p4a-recovery-v1".into(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "all checks passed".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 25,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1_766_200_000_000,
                finished_at_ms: 1_766_200_000_025,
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
            })
        }

        #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
        async fn publish_check_effects(
            self: Arc<Self>,
            _ctx: ActivityContext,
            input: PublishCheckEffectsInput,
        ) -> Result<PublishCheckEffectsOutput, ActivityError> {
            let attempt_idx = self.publish_check_attempts.fetch_add(1, Ordering::SeqCst);
            if attempt_idx == 0 {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(
                        "simulated transient GitHub 503 during publish_check_effects",
                    )
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .next_retry_delay(Duration::from_millis(50))
                    .build(),
                )));
            }
            Ok(PublishCheckEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(102),
                ledger_recorded: true,
                base_cache_written: false,
                pinned_comment_id: Some(56),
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

    pub async fn assert_publish_recovery_history_metadata(history: WorkflowHistory) {
        let events = history.into_events().await.expect("decode history events");
        let publish_sched_ids: Vec<i64> = events
            .iter()
            .filter_map(|e| match &e.attributes {
                Some(history_event::Attributes::ActivityTaskScheduledEventAttributes(attr))
                    if attr
                        .activity_type
                        .as_ref()
                        .is_some_and(|t| t.name == "publish_check_effects") =>
                {
                    Some(e.event_id)
                }
                _ => None,
            })
            .collect();
        assert!(
            !publish_sched_ids.is_empty(),
            "publish-recovery history must schedule publish_check_effects"
        );
        let has_retry_started = events.iter().any(|e| match &e.attributes {
            Some(history_event::Attributes::ActivityTaskStartedEventAttributes(attr)) => {
                publish_sched_ids.contains(&attr.scheduled_event_id)
                    && attr.attempt >= 2
                    && attr.last_failure.is_some()
            }
            _ => false,
        });
        assert!(
            has_retry_started,
            "publish_check_effects ActivityTaskStarted must record attempt >= 2 and non-null last_failure"
        );
    }

    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    pub async fn capture_p4a_publish_recovery_history_file(filename: &str) {
        let path = super::p4a_golden_history_path(filename);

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

        let acts = PublishRecoveryActivities::default();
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
            .register_activities(acts.clone())
            .build();

        let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
        let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
        let orch_sd = orch_w.shutdown_handle();
        let runner_sd = runner_w.shutdown_handle();

        let local = LocalSet::new();
        let json_bytes = local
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

                let wf_id = "workitem/mikeacjones/demo/pr/12";
                let handle = client
                    .signal_with_start_workflow(
                        WorkItemWorkflow::run,
                        WorkItemWorkflowInput {
                            workitem_id: wf_id.into(),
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
                        WorkItemSignal {
                            delivery_id: "d-p4a-publish-recovery-1".into(),
                            event_type: "pull_request".into(),
                            action: Some("opened".into()),
                            sender: Some("mikeacjones".into()),
                            payload_summary: "sha-p4a-publish-recovery".into(),
                            pr_number: Some(12),
                            head_sha: Some("sha-p4a-publish-recovery".into()),
                            base_sha: Some("sha-p4a-base".into()),
                            head_branch: Some("feat/p4a-publish-recovery".into()),
                            is_draft: Some(false),
                            by_human: Some(true),
                            ..Default::default()
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                    )
                    .await
                    .unwrap();

                loop {
                    let snap = handle
                        .query(
                            WorkItemWorkflow::snapshot,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if snap.completed_check_runs >= 1 && snap.phase_label == "idle" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }

                handle
                    .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                    .await
                    .unwrap();
                let _ = handle.get_result(Default::default()).await.unwrap();
                let hist_json = handle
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
                hist_json
            })
            .await;

        env.shutdown().await.unwrap();
        assert!(
            acts.publish_check_attempts.load(Ordering::SeqCst) >= 2,
            "publish_check_effects must have retried after attempt 1 failure"
        );
        let parsed = WorkflowHistory::from_json(&json_bytes)
            .expect("parse captured publish-recovery WorkflowHistory");
        assert_publish_recovery_history_metadata(parsed).await;
        std::fs::write(&path, &json_bytes).expect("write golden publish-recovery history");
    }
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4a_run_workflow_pre_phase4_history_replays_cleanly() {
    replay_golden_history_file("p4a-run-workflow-pre-phase4.json").await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4a_capacity_coordinator_pre_phase4_history_replays_cleanly() {
    replay_golden_history_file("p4a-capacity-coordinator-pre-phase4.json").await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4a_scheduled_trigger_pre_phase4_history_replays_cleanly() {
    replay_golden_history_file("p4a-scheduled-trigger-pre-phase4.json").await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4a_interactive_turn_pre_phase4_history_replays_cleanly() {
    replay_golden_history_file("p4a-interactive-turn-pre-phase4.json").await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4a_workitem_pr_check_cancel_pre_phase4_history_replays_cleanly() {
    replay_golden_history_file("p4a-workitem-pr-check-cancel-pre-phase4.json").await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4a_workitem_publish_recovery_pre_phase4_history_replays_cleanly() {
    let filename = "p4a-workitem-publish-recovery-pre-phase4.json";
    let path = p4a_golden_history_path(filename);
    assert!(
        path.exists(),
        "committed P4A golden history '{}' is missing — refusing silent regeneration (run ignored capture test intentionally if updating baselines)",
        path.display()
    );
    let history_for_meta = load_p4a_golden_history(filename);
    p4a_publish_recovery_fixture::assert_publish_recovery_history_metadata(history_for_meta).await;
    replay_golden_history_file(filename).await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
#[ignore = "explicit one-time baseline capture only; never run during normal replay verification"]
async fn capture_p4a_publish_recovery_golden_history() {
    p4a_publish_recovery_fixture::capture_p4a_publish_recovery_history_file(
        "p4a-workitem-publish-recovery-pre-phase4.json",
    )
    .await;
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4h_f776baa_two_passing_companion_checks_replays_cleanly() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/histories/workitem-f776baa-two-passing-companion-checks.json");
    assert!(
        path.exists(),
        "committed f776baa two-passing-companion-checks golden history is missing at {}",
        path.display()
    );
    let bytes = std::fs::read(&path).expect("read f776baa golden history");
    let history = WorkflowHistory::from_json(&bytes).expect("parse f776baa WorkflowHistory");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<tsf_workflows::workitem::WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer
        .replay_workflow(history)
        .await
        .expect("f776baa two-passing-companion-checks history MUST replay without nondeterminism");
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn p4h_f776baa_companion_check_then_rework_replays_cleanly() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/histories/workitem-f776baa-companion-check-then-rework.json");
    assert!(
        path.exists(),
        "committed f776baa companion-check-then-rework golden history is missing at {}",
        path.display()
    );
    let bytes = std::fs::read(&path).expect("read f776baa rework golden history");
    let history = WorkflowHistory::from_json(&bytes).expect("parse f776baa rework WorkflowHistory");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<tsf_workflows::workitem::WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer
        .replay_workflow(history)
        .await
        .expect("f776baa companion-check-then-rework history MUST replay without nondeterminism");
}
