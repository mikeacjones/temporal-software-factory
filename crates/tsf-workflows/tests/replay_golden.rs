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
                            head_sha: head_sha.clone(),
                            base_sha: Some(context.base_sha.clone()),
                            pr_number: Some(pr_num),
                            is_base_check: false,
                            pool: input.default_pool,
                            timeout_minutes: None,
                            extra_refspecs: vec![format!(
                                "+refs/pull/{pr_num}/head:refs/pull/{pr_num}/head"
                            )],
                            priority: LeasePriority::P1,
                            max_project_workitems: input.max_project_workitems,
                            verification_contract: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            climb_name: None,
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
