#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowGetResultOptions, WorkflowQueryOptions, WorkflowSignalOptions,
    WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::adversarial::RedOnBaseFailureKind;
use tsf_policy::config::{AutonomyMode, CheckTier, RunnerPool};
use tsf_policy::contract::{ContractCheck, VerificationContract, compute_contract_sha256};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, ReviewVerdictProposal, RunProposal,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    AdversarialEffectKind, ExecuteAdversarialStage1Input, ExecuteAdversarialStage1Output,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchReworkContextInput,
    FetchReworkContextOutput, FetchWorkItemContextInput, FetchWorkItemContextOutput,
    ImplementEffectKind, LookupBaseCheckCacheInput, PublishAdversarialEffectsInput,
    PublishAdversarialEffectsOutput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    PublishImplementEffectsInput, PublishImplementEffectsOutput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput, PublishRunEffectsInput, PublishRunEffectsOutput,
    ReapOrphanRunInput, ReapOrphanRunOutput, ReviewEffectKind, ReworkTriggerSpec,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

struct ScriptedAdvState {
    contract: Option<VerificationContract>,
    force_human_merge_on_publish: bool,
    check_forbidden_path: Option<String>,
    adversarial_outcomes: VecDeque<(bool, String)>,
    observed_rework_triggers: Vec<ReworkTriggerSpec>,
    published_adversarial: Vec<PublishAdversarialEffectsInput>,
    published_checks: Vec<PublishCheckEffectsInput>,
    published_reviews: Vec<PublishReviewEffectsInput>,
    landed_shas: VecDeque<String>,
    current_head_sha: String,
    adversarial_calls: usize,
    review_calls: usize,
}

#[derive(Clone)]
struct ScriptedAdvActivities {
    state: Arc<Mutex<ScriptedAdvState>>,
}

#[allow(dead_code)]
#[activities]
impl ScriptedAdvActivities {
    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let forbidden = self.state.lock().unwrap().check_forbidden_path.clone();
        if let Some(msg) = forbidden {
            return Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: "cfg-p2b".into(),
                flaky_reruns_allowed: 0,
                failing_step: Some("policy-floor".into()),
                exit_code: Some(1),
                raw_excerpt: format!("=== TSF CHECK ERROR SUMMARY ===\nERROR {msg}"),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 5,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 100,
                finished_at_ms: 105,
                adversarial_enabled: true,
                force_human_merge: false,
                policy_floor_relaxations: vec![msg.clone()],
                forbidden_path_failure: Some(msg),
                climb_measurement: None,
                executed_tests: None,
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
            });
        }
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-p2b".into(),
            flaky_reruns_allowed: 0,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "all green".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 10,
            step_results: Vec::new(),
            archive_path: None,
            started_at_ms: 100,
            finished_at_ms: 110,
            adversarial_enabled: true,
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

    #[activity(definition = tsf_workflows::activities::ExecuteAdversarialStage1Run)]
    async fn execute_adversarial_stage1_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAdversarialStage1Input,
    ) -> Result<ExecuteAdversarialStage1Output, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.adversarial_calls += 1;
        let (passed, reason) = st
            .adversarial_outcomes
            .pop_front()
            .unwrap_or((true, "Red-on-Base verified".into()));
        Ok(ExecuteAdversarialStage1Output {
            run_id: input.run_id,
            passed,
            evaluated_change_kind: input
                .verification_contract
                .as_ref()
                .map(|c| c.expected_change_kind)
                .unwrap_or(ChangeKind::Bugfix),
            untested_exempt: false,
            base_executed_tests: Some(4),
            head_executed_tests: Some(5),
            red_on_base_exit_code: Some(if passed { 1 } else { 0 }),
            red_on_base_classification: Some(if passed {
                RedOnBaseFailureKind::RuntimeTestFailure
            } else {
                RedOnBaseFailureKind::PassedUnexpectedly
            }),
            deleted_assertions: Vec::new(),
            newly_added_skips: Vec::new(),
            transplanted_test_paths: vec!["tests/repro.rs".into()],
            expect_fail_on_base_results: Vec::new(),
            summary: reason.clone(),
            failure_reasons: if passed {
                Vec::new()
            } else {
                vec![reason.clone()]
            },
            raw_excerpt: reason,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            archive_path: None,
            duration_ms: 15,
            started_at_ms: 200,
            finished_at_ms: 215,
            stage2_required: false,
            stage2_ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        match input.role {
            AgentTaskRole::Implement | AgentTaskRole::Rework => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: "fix: clamp zero timer".into(),
                    summary_md: "Clamped zero.".into(),
                    evidence_md: "Added regression test.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some("/tmp/bundle".into()),
                proposal_path: Some("/tmp/proposal.json".into()),
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 2,
                usage: UsageStats::default(),
                duration_ms: 20,
                started_at_ms: 100,
                finished_at_ms: 120,
            }),
            AgentTaskRole::AutomatedReview => {
                self.state.lock().unwrap().review_calls += 1;
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Claude),
                    model: Some("opus".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::ReviewVerdict(ReviewVerdictProposal {
                        blocking: Vec::new(),
                        judgement_calls: Vec::new(),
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
                    duration_ms: 15,
                    started_at_ms: 300,
                    finished_at_ms: 315,
                })
            }
            AgentTaskRole::Simplify => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::SimplifyOutcome(
                    tsf_policy::mcp::SimplifyOutcomeProposal {
                        changed: false,
                        summary: "No simplification needed.".into(),
                        changes_made: Vec::new(),
                    },
                )),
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
                started_at_ms: 320,
                finished_at_ms: 330,
            }),
            other => panic!("unexpected role: {other:?}"),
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

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        let contract = self.state.lock().unwrap().contract.clone();
        let contract_sha = contract.as_ref().map(compute_contract_sha256);
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: "Fix timer zero underflow".into(),
            issue_body_sha256: compute_issue_body_sha256("Timer bugfix"),
            open_blockers: 0,
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            branch_name: "tsf/issue-46-fix-timer".into(),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "# Spec\n".into(),
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256: contract_sha,
            verification_contract: contract,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchReworkContext)]
    async fn fetch_rework_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReworkContextInput,
    ) -> Result<FetchReworkContextOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.observed_rework_triggers.push(input.trigger.clone());
        let contract = st.contract.clone();
        let contract_sha = contract.as_ref().map(compute_contract_sha256);
        let head_sha = input
            .head_sha_hint
            .unwrap_or_else(|| st.current_head_sha.clone());
        Ok(FetchReworkContextOutput {
            pr_number: input.pr_number,
            issue_number: input.issue_number,
            pr_title: "fix: clamp zero timer".into(),
            pr_is_draft: true,
            head_branch: "tsf/issue-46-fix-timer".into(),
            head_sha,
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            issue_body_sha256: Some(compute_issue_body_sha256("Timer bugfix")),
            prompt_packet_md: "# Rework\n".into(),
            included_prior_attempts: 1,
            included_discoveries: 0,
            broker_context: Default::default(),
            contract_sha256: contract_sha,
            verification_contract: contract,
            thrash_detected: false,
            included_invariants: 0,
            structural_drift: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        match &input.effect {
            ImplementEffectKind::CodeChange {
                base_sha,
                branch_name,
                ..
            } => {
                let next_sha = st
                    .landed_shas
                    .pop_front()
                    .unwrap_or_else(|| format!("head-{}", input.run_id));
                st.current_head_sha = next_sha.clone();
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: true,
                    pr_number: Some(46),
                    pr_url: Some("https://github.com/mikeacjones/demo/pull/46".into()),
                    head_sha: Some(next_sha),
                    base_sha: Some(base_sha.clone()),
                    branch_name: Some(branch_name.clone()),
                    pinned_comment_id: Some(88),
                    fault_code: None,
                    fault_detail: None,
                    observed_remote_head_sha: None,
                    published_repos: Vec::new(),
                    force_human_merge: st.force_human_merge_on_publish,
                })
            }
            _ => Ok(PublishImplementEffectsOutput {
                run_id: input.run_id,
                published_pr: false,
                pr_number: Some(46),
                pr_url: None,
                head_sha: None,
                base_sha: None,
                branch_name: None,
                pinned_comment_id: Some(88),
                fault_code: None,
                fault_detail: None,
                observed_remote_head_sha: None,
                published_repos: Vec::new(),
                force_human_merge: false,
            }),
        }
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
        self.state
            .lock()
            .unwrap()
            .published_checks
            .push(input.clone());
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(7001),
            ledger_recorded: true,
            base_cache_written: false,
            pinned_comment_id: Some(88),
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
        let run_id = input.effects.run_id;
        self.state
            .lock()
            .unwrap()
            .published_checks
            .push(input.effects);
        Ok(tsf_workflows::activities::PersistBrakeOutcomeOutput {
            run_id,
            external_id,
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
            check_run_id: Some(7001),
            pinned_comment_id: Some(88),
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

    #[activity(definition = tsf_workflows::activities::PublishAdversarialEffects)]
    async fn publish_adversarial_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishAdversarialEffectsInput,
    ) -> Result<PublishAdversarialEffectsOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .published_adversarial
            .push(input.clone());
        Ok(PublishAdversarialEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(8001),
            ledger_recorded: true,
            event_recorded: true,
            pinned_comment_id: Some(88),
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: "PR_46".into(),
            pr_title: "fix: clamp zero timer".into(),
            pr_state: "open".into(),
            pr_is_draft: true,
            has_tsf_review_label: false,
            head_branch: "tsf/issue-46-fix-timer".into(),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| st.current_head_sha.clone()),
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            changed_paths: vec!["src/timer.rs".into(), "tests/repro.rs".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Cold Review\n".into(),
            broker_context: Default::default(),
            contract_sha256: st.contract.as_ref().map(compute_contract_sha256),
            verification_contract: st.contract.clone(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishReviewEffects)]
    async fn publish_review_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishReviewEffectsInput,
    ) -> Result<PublishReviewEffectsOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .published_reviews
            .push(input.clone());
        Ok(PublishReviewEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(9001),
            conclusion: Some(CheckRunConclusion::Success),
            review_id: None,
            undrafted: true,
            review_requested: true,
            merge_conflict: false,
            pinned_comment_id: Some(88),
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

#[tokio::test]
async fn delivery_runs_stage1_adversarial_wakes_rework_on_failure_and_advances_to_review_on_pass() {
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

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "repro".into(),
            cmd: "cargo test timer_repro".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: true,
        }],
        must_touch_globs: vec!["src/**".into(), "tests/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: Vec::new(),
    };
    let expected_contract_sha = compute_contract_sha256(&contract);

    let state = Arc::new(Mutex::new(ScriptedAdvState {
        contract: Some(contract),
        force_human_merge_on_publish: false,
        check_forbidden_path: None,
        adversarial_outcomes: VecDeque::from([
            (
                false,
                "Red-on-Base failed: transplanted tests passed on base_sha".into(),
            ),
            (true, "Stage-1 0-token Red-on-Base verified".into()),
        ]),
        observed_rework_triggers: Vec::new(),
        published_adversarial: Vec::new(),
        published_checks: Vec::new(),
        published_reviews: Vec::new(),
        landed_shas: VecDeque::from(["head111111111111".into(), "head222222222222".into()]),
        current_head_sha: String::new(),
        adversarial_calls: 0,
        review_calls: 0,
    }));

    let acts = ScriptedAdvActivities {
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
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let shutdown_orch = orch_worker.shutdown_handle();
    let shutdown_runner = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let _h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let _h2 = tokio::task::spawn_local(async move { runner_worker.run().await });
            let _coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput::default(),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 46);
            let handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig::fast_test(),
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
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                )
                .await
                .unwrap();

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        label: Some("tsf:ready".into()),
                        issue_number: Some(46),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // Wait until Implement -> Check -> Adversarial(Fail) -> Rework -> Check -> Adversarial(Pass) -> Review(Pass)
            let snap = loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.phase_label == "awaiting_human_review" {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            };

            assert_eq!(snap.completed_implement_runs, 1);
            assert_eq!(snap.completed_rework_runs, 1);
            assert_eq!(snap.rework_attempts_in_epoch, 1);
            assert_eq!(snap.completed_check_runs, 2);
            assert_eq!(snap.completed_adversarial_runs, 2);
            assert_eq!(
                snap.last_adversarial_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert_eq!(snap.completed_review_runs, 1);
            assert_eq!(
                snap.contract_sha256.as_deref(),
                Some(expected_contract_sha.as_str())
            );

            {
                let st = state.lock().unwrap();
                assert_eq!(st.observed_rework_triggers.len(), 1);
                assert!(matches!(
                    st.observed_rework_triggers[0],
                    ReworkTriggerSpec::AdversarialFailed { .. }
                ));
                assert_eq!(st.published_adversarial.len(), 2);
            }

            // Now test `/tsf verify` explicit re-run on the same SHA (`force = true`):
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-slash-verify".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        by_human: Some(true),
                        issue_number: Some(46),
                        comment_body: Some("/tsf verify".into()),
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
                if s.completed_adversarial_runs == 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }

            // Test `/tsf skip-verify <reason>` under `HumanMerge`: posts Neutral conclusion!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-slash-skip-verify".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        by_human: Some(true),
                        issue_number: Some(46),
                        comment_body: Some("/tsf skip-verify legacy snapshot migration".into()),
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
                if s.last_adversarial_conclusion == Some(CheckRunConclusion::Neutral) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }

            {
                let st = state.lock().unwrap();
                assert!(matches!(
                    st.published_adversarial.last().unwrap().effect,
                    AdversarialEffectKind::SkipVerifyNeutral { .. }
                ));
            }

            handle
                .signal(
                    WorkItemWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = handle
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();
            shutdown_orch();
            shutdown_runner();
        })
        .await;

    let _ = env.shutdown().await;
}

#[tokio::test]
async fn autonomous_squash_refuses_skip_verify_halts_on_base_floor_forbidden_path_and_honors_force_human_merge()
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

    let state = Arc::new(Mutex::new(ScriptedAdvState {
        contract: None,
        force_human_merge_on_publish: false,
        check_forbidden_path: Some(
            "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash".into(),
        ),
        adversarial_outcomes: VecDeque::new(),
        observed_rework_triggers: Vec::new(),
        published_adversarial: Vec::new(),
        published_checks: Vec::new(),
        published_reviews: Vec::new(),
        landed_shas: VecDeque::from(["head-forbidden-1".into(), "head-force-hm-2".into()]),
        current_head_sha: String::new(),
        adversarial_calls: 0,
        review_calls: 0,
    }));

    let acts = ScriptedAdvActivities {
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
        .register_activities(acts.clone())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let shutdown_orch = orch_worker.shutdown_handle();
    let shutdown_runner = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let _h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let _h2 = tokio::task::spawn_local(async move { runner_worker.run().await });
            let _coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput::default(),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // 1. AutonomousSquash workflow hits ForbiddenPath on Check and refuses `/tsf skip-verify`!
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 47);
            let handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: true,
                        enable_rework_execution: true,
                        autonomy_mode: AutonomyMode::AutonomousSquash,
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
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                )
                .await
                .unwrap();

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-47-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        label: Some("tsf:ready".into()),
                        issue_number: Some(47),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let halted_snap = loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.halted {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            };
            assert_eq!(halted_snap.last_fault_code, Some(FaultCode::ForbiddenPath));
            assert_eq!(
                halted_snap.last_check_conclusion,
                Some(CheckRunConclusion::ActionRequired)
            );
            assert_eq!(halted_snap.rework_attempts_in_epoch, 0);

            // Attempt `/tsf skip-verify` under `AutonomousSquash` -> MUST be refused!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-47-skip-refused".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        by_human: Some(true),
                        issue_number: Some(47),
                        comment_body: Some("/tsf skip-verify try bypass".into()),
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
                if s.last_delivery_id.as_deref() == Some("d-47-skip-refused") {
                    assert_eq!(s.last_adversarial_conclusion, None);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            assert!(state.lock().unwrap().published_adversarial.is_empty());

            handle
                .signal(
                    WorkItemWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = handle
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();

            // 2. When `force_human_merge = true` is raised, even an `AutonomousSquash` workflow
            //    forces `handoff_to_human_review = true` (`awaiting_human_review`) instead of `ready_to_autonomous_merge`!
            {
                let mut st = state.lock().unwrap();
                st.check_forbidden_path = None;
                st.force_human_merge_on_publish = true;
            }
            let wf_id_2 = workitem_issue_workflow_id("mikeacjones", "demo", 48);
            let handle_2 = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id_2.clone(),
                        project_id: "demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: true,
                        enable_rework_execution: true,
                        autonomy_mode: AutonomyMode::AutonomousSquash,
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
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id_2).build(),
                )
                .await
                .unwrap();

            handle_2
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-48-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        label: Some("tsf:ready".into()),
                        issue_number: Some(48),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let hm_snap = loop {
                let s = handle_2
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.phase_label == "awaiting_human_review" {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            };
            assert!(hm_snap.force_human_merge);
            {
                let st = state.lock().unwrap();
                let rev_eff = &st.published_reviews.last().unwrap().effect;
                assert!(matches!(
                    rev_eff,
                    ReviewEffectKind::Verdict {
                        handoff_to_human_review: true,
                        ..
                    } | ReviewEffectKind::HandoffToHumanReview { .. }
                ));
            }

            handle_2
                .signal(
                    WorkItemWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = handle_2
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();
            shutdown_orch();
            shutdown_runner();
        })
        .await;

    let _ = env.shutdown().await;
}

#[derive(Clone)]
struct TimeoutStage1Activities;

#[allow(dead_code)]
#[activities]
impl TimeoutStage1Activities {
    #[activity(definition = tsf_workflows::activities::ExecuteAdversarialStage1Run)]
    async fn execute_adversarial_stage1_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ExecuteAdversarialStage1Input,
    ) -> Result<ExecuteAdversarialStage1Output, ActivityError> {
        tokio::time::sleep(Duration::from_secs(10)).await;
        unreachable!("activity should time out before sleeping completes")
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

#[tokio::test]
async fn stage1_activity_timeout_classifies_as_timeout_exceeded_instead_of_runner_reaped() {
    use tsf_policy::id::RunId;
    use tsf_workflows::run::{RunAdversarialStage1TaskInput, RunTaskKind, RunWorkflowInput};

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

    let acts = TimeoutStage1Activities;
    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(TimeoutStage1Activities)
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(acts)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let shutdown_orch = orch_worker.shutdown_handle();
    let shutdown_runner = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let _h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let _h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let run_id = RunId::from_parts(1_765_900_000_000, 1);
            let mut timing = WorkflowTimingConfig::fast_test();
            timing.run_timeout_secs = 1;
            timing.heartbeat_timeout_secs = 30;

            let handle = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id,
                        workitem_id: Some("workitem/mikeacjones/demo/issue/84".into()),
                        project_id: "demo".into(),
                        task_kind: RunTaskKind::AdversarialStage1(RunAdversarialStage1TaskInput {
                            owner: "mikeacjones".into(),
                            repo: "demo".into(),
                            git_host: None,
                            base_sha: "base111".into(),
                            head_sha: "head222".into(),
                            pool: RunnerPool::LinuxStandard,
                            timeout_minutes: Some(1),
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            priority: tsf_policy::capacity::LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            contract_sha256: None,
                            change_kind_hint: Some(ChangeKind::Bugfix),
                            autonomy_mode: AutonomyMode::HumanMerge,
                            resolved_plan: None,
                        }),
                        coordinator_workflow_id: None,
                        timing,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_id.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            let out = handle
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();
            assert!(!out.succeeded);
            assert!(!out.reaped_on_drain);
            let adv_out = out
                .adversarial_stage1_outcome
                .expect("adversarial_stage1_outcome");
            assert_eq!(
                adv_out.runner_failure,
                Some(RunnerFailureKind::TimeoutExceeded),
                "Stage-1 StartToClose timeout must classify as TimeoutExceeded, got: {adv_out:?}"
            );

            // Fix #29: A Heartbeat timeout (e.g., worker restart during deploy or worker crash)
            // MUST classify as `RunnerReaped` (eligible for 1x quiet fresh-Runner retry), NOT
            // `TimeoutExceeded`.
            let hb_run_id = RunId::from_parts(1_765_900_000_000, 2);
            let mut hb_timing = WorkflowTimingConfig::fast_test();
            hb_timing.run_timeout_secs = 30;
            hb_timing.heartbeat_timeout_secs = 1;

            let hb_handle = client
                .start_workflow(
                    RunWorkflow::run,
                    RunWorkflowInput {
                        run_id: hb_run_id,
                        workitem_id: Some("workitem/mikeacjones/demo/issue/84".into()),
                        project_id: "demo".into(),
                        task_kind: RunTaskKind::AdversarialStage1(RunAdversarialStage1TaskInput {
                            owner: "mikeacjones".into(),
                            repo: "demo".into(),
                            git_host: None,
                            base_sha: "base111".into(),
                            head_sha: "head222".into(),
                            pool: RunnerPool::LinuxStandard,
                            timeout_minutes: Some(1),
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            priority: tsf_policy::capacity::LeasePriority::P1,
                            max_project_workitems: 2,
                            verification_contract: None,
                            contract_sha256: None,
                            change_kind_hint: Some(ChangeKind::Bugfix),
                            autonomy_mode: AutonomyMode::HumanMerge,
                            resolved_plan: None,
                        }),
                        coordinator_workflow_id: None,
                        timing: hb_timing,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, hb_run_id.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            let hb_out = hb_handle
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();
            assert!(!hb_out.succeeded);
            let hb_adv_out = hb_out
                .adversarial_stage1_outcome
                .expect("hb adversarial_stage1_outcome");
            assert_eq!(
                hb_adv_out.runner_failure,
                Some(RunnerFailureKind::RunnerReaped),
                "Stage-1 Heartbeat timeout must classify as RunnerReaped (Fix #29), got: {hb_adv_out:?}"
            );

            shutdown_orch();
            shutdown_runner();
        })
        .await;

    let _ = env.shutdown().await;
}
