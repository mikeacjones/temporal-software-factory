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
use tsf_policy::adversarial::{RedOnBaseFailureKind, Stage2UiRuntimeToolGrant};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::contract::{VerificationContract, compute_contract_sha256};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AdversarialProbeOutcome, AdversarialProbeProposal, AgentTaskRole, ChangeKind,
    CodeChangeProposal, ReviewVerdictProposal, RunProposal,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    AutonomousMergeDisposition, BrokerContextSnapshot, ExecuteAdversarialStage1Input,
    ExecuteAdversarialStage1Output, ExecuteAgentRunInput, ExecuteAgentRunOutput,
    ExecuteAutonomousMergeInput, ExecuteAutonomousMergeOutput, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, FetchAdversarialStage2ContextInput, FetchAdversarialStage2ContextOutput,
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

struct ScriptedStage2State {
    contract: Option<VerificationContract>,
    force_human_merge_on_publish: bool,
    stage2_ui_grant: Stage2UiRuntimeToolGrant,
    stage2_outcomes: VecDeque<AdversarialProbeProposal>,
    review_outcomes: VecDeque<ReviewVerdictProposal>,
    automerge_dispositions: VecDeque<AutonomousMergeDisposition>,
    observed_stage2_agent_inputs: Vec<ExecuteAgentRunInput>,
    observed_rework_triggers: Vec<ReworkTriggerSpec>,
    published_adversarial: Vec<PublishAdversarialEffectsInput>,
    published_reviews: Vec<PublishReviewEffectsInput>,
    published_implements: Vec<PublishImplementEffectsInput>,
    observed_automerge_inputs: Vec<ExecuteAutonomousMergeInput>,
    landed_shas: VecDeque<String>,
    current_head_sha: String,
}

#[derive(Clone)]
struct ScriptedStage2Activities {
    state: Arc<Mutex<ScriptedStage2State>>,
}

#[allow(dead_code)]
#[activities]
impl ScriptedStage2Activities {
    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-p2d".into(),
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
        let ui_grant = self.state.lock().unwrap().stage2_ui_grant;
        Ok(ExecuteAdversarialStage1Output {
            run_id: input.run_id,
            passed: true,
            evaluated_change_kind: ChangeKind::NewFeature,
            untested_exempt: false,
            base_executed_tests: Some(4),
            head_executed_tests: Some(5),
            red_on_base_exit_code: Some(1),
            red_on_base_classification: Some(RedOnBaseFailureKind::RuntimeTestFailure),
            deleted_assertions: Vec::new(),
            newly_added_skips: Vec::new(),
            transplanted_test_paths: vec!["tests/timer.rs".into()],
            expect_fail_on_base_results: Vec::new(),
            summary: "Stage-1 0-token passed".into(),
            failure_reasons: Vec::new(),
            raw_excerpt: "ok".into(),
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
            stage2_required: true,
            stage2_ui_grant: ui_grant,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchAdversarialStage2Context)]
    async fn fetch_adversarial_stage2_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchAdversarialStage2ContextInput,
    ) -> Result<FetchAdversarialStage2ContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        let head_sha = input
            .head_sha_hint
            .unwrap_or_else(|| st.current_head_sha.clone());
        Ok(FetchAdversarialStage2ContextOutput {
            pr_number: input.pr_number,
            pr_title: "feat: add Pause button".into(),
            pr_state: "open".into(),
            pr_is_draft: true,
            head_branch: "tsf/issue-52-pause".into(),
            head_sha,
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            changed_paths: vec!["src/ui/TimerView.tsx".into()],
            ui_grant: st.stage2_ui_grant,
            matched_ui_paths: vec!["src/ui/TimerView.tsx".into()],
            system_prompt: "Cold Stage-2 adversarial system prompt".into(),
            prompt_packet_md: "# Cold Stage-2 Packet\n".into(),
            broker_context: BrokerContextSnapshot {
                stage2_ui_grant: st.stage2_ui_grant,
                ..Default::default()
            },
            contract_sha256: st.contract.as_ref().map(compute_contract_sha256),
            verification_contract: st.contract.clone(),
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
                harness: Some(HarnessKind::Claude),
                model: Some("claude-opus-4-6".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: "feat: add Pause button".into(),
                    summary_md: "Added Pause button.".into(),
                    evidence_md: "Tested.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::NewFeature,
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
            AgentTaskRole::AdversarialVerify => {
                let mut st = self.state.lock().unwrap();
                st.observed_stage2_agent_inputs.push(input.clone());
                let probe = st
                    .stage2_outcomes
                    .pop_front()
                    .unwrap_or(AdversarialProbeProposal {
                        outcome: AdversarialProbeOutcome::Survived,
                        test_diff: None,
                        failing_step: None,
                        failure_excerpt: None,
                    });
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-2.5-pro".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::AdversarialProbeResult(probe)),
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
                    num_turns: 3,
                    usage: UsageStats::default(),
                    duration_ms: 25,
                    started_at_ms: 220,
                    finished_at_ms: 245,
                })
            }
            AgentTaskRole::AutomatedReview => {
                let verdict = self
                    .state
                    .lock()
                    .unwrap()
                    .review_outcomes
                    .pop_front()
                    .unwrap_or(ReviewVerdictProposal {
                        blocking: Vec::new(),
                        judgement_calls: Vec::new(),
                    });
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-2.5-pro".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::ReviewVerdict(verdict)),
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

    #[activity(definition = tsf_workflows::activities::ExecuteAutonomousMerge)]
    async fn execute_autonomous_merge(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAutonomousMergeInput,
    ) -> Result<ExecuteAutonomousMergeOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.observed_automerge_inputs.push(input.clone());
        let disposition =
            st.automerge_dispositions
                .pop_front()
                .unwrap_or(AutonomousMergeDisposition::Merged {
                    merge_commit_sha: "merged_sha_52".into(),
                    undrafted: true,
                    companion_merged_prs: Vec::new(),
                    retro_watermark_dispatched: None,
                });
        Ok(ExecuteAutonomousMergeOutput {
            run_id: input.run_id,
            disposition,
            pinned_comment_id: Some(99),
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
            issue_title: "Add Pause button".into(),
            issue_body_sha256: compute_issue_body_sha256("Pause button spec"),
            open_blockers: 0,
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            branch_name: "tsf/issue-52-pause".into(),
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
            pr_title: "feat: add Pause button".into(),
            pr_is_draft: true,
            head_branch: "tsf/issue-52-pause".into(),
            head_sha,
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            issue_body_sha256: Some(compute_issue_body_sha256("Pause button spec")),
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
        st.published_implements.push(input.clone());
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
                    pr_number: Some(52),
                    pr_url: Some("https://github.com/mikeacjones/demo/pull/52".into()),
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
                pr_number: Some(52),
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
            pr_node_id: "PR_52".into(),
            pr_title: "feat: add Pause button".into(),
            pr_state: "open".into(),
            pr_is_draft: true,
            has_tsf_review_label: false,
            head_branch: "tsf/issue-52-pause".into(),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| st.current_head_sha.clone()),
            base_branch: "main".into(),
            base_sha: "base000000000000".into(),
            changed_paths: vec!["src/ui/TimerView.tsx".into()],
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
            undrafted: false,
            review_requested: false,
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
async fn stage2_cold_ui_counterexample_wakes_rework_then_survived_and_clean_review_execute_autonomous_squash_merge()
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

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: Vec::new(),
        must_touch_globs: vec!["src/ui/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: vec![
            "Clicking Pause freezes countdown immediately.".into(),
            "Clicking Pause while paused is a no-op.".into(),
        ],
    };

    let state = Arc::new(Mutex::new(ScriptedStage2State {
        contract: Some(contract),
        force_human_merge_on_publish: false,
        stage2_ui_grant: Stage2UiRuntimeToolGrant::PlaywrightReadOnly,
        stage2_outcomes: VecDeque::from([
            AdversarialProbeProposal {
                outcome: AdversarialProbeOutcome::CounterexampleFound,
                test_diff: Some("+await page.click('text=Pause');".into()),
                failing_step: Some("playwright: click Pause".into()),
                failure_excerpt: Some(
                    "Display-only Pause button stub did not freeze countdown.".into(),
                ),
            },
            AdversarialProbeProposal {
                outcome: AdversarialProbeOutcome::Survived,
                test_diff: None,
                failing_step: None,
                failure_excerpt: None,
            },
        ]),
        review_outcomes: VecDeque::from([
            // Parallel Stage-2 review on the initial counterexample SHA ALSO finds a blocking
            // defect; Fix #55 must merge it into the single AdversarialFailed rework trigger
            // without double-charging `rework_attempts_in_epoch`.
            ReviewVerdictProposal {
                blocking: vec![tsf_policy::mcp::ReviewFinding {
                    repo: "acme/app".into(),
                    path: "src/ui/TimerView.tsx".into(),
                    start_line: 42,
                    end_line: 48,
                    message: "Pause handler leaks interval timer on unmount".into(),
                    suggestion: Some("clear interval in useEffect cleanup".into()),
                }],
                judgement_calls: Vec::new(),
            },
            ReviewVerdictProposal {
                blocking: Vec::new(),
                judgement_calls: Vec::new(),
            },
        ]),
        automerge_dispositions: VecDeque::from([AutonomousMergeDisposition::Merged {
            merge_commit_sha: "merged_sha_52".into(),
            undrafted: true,
            companion_merged_prs: Vec::new(),
            retro_watermark_dispatched: None,
        }]),
        observed_stage2_agent_inputs: Vec::new(),
        observed_rework_triggers: Vec::new(),
        published_adversarial: Vec::new(),
        published_reviews: Vec::new(),
        published_implements: Vec::new(),
        observed_automerge_inputs: Vec::new(),
        landed_shas: VecDeque::from(["head_stub_1111".into(), "head_fixed_2222".into()]),
        current_head_sha: String::new(),
    }));

    let acts = ScriptedStage2Activities {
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let orch_task = tokio::task::spawn_local(async move {
                let _ = orch_worker.run().await;
            });
            let runner_task = tokio::task::spawn_local(async move {
                let _ = runner_worker.run().await;
            });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput::default(),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 52);
            let wf_input = WorkItemWorkflowInput {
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
            };
            let ready_sig = WorkItemSignal {
                delivery_id: "del-52-1".into(),
                event_type: "issues".into(),
                action: Some("labeled".into()),
                issue_number: Some(52),
                label: Some("tsf:ready".into()),
                has_tsf_ready_label: Some(true),
                by_human: Some(true),
                ..Default::default()
            };
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    ready_sig,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            let mut snap = None;
            for _ in 0..120 {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.phase_label == "merged" {
                    snap = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap = snap.expect("expected WorkItemWorkflow to reach phase_label == 'merged'");
            assert_eq!(snap.merged_commit_sha.as_deref(), Some("merged_sha_52"));
            assert_eq!(snap.rework_attempts_in_epoch, 1);
            assert_eq!(
                snap.last_adversarial_conclusion,
                Some(CheckRunConclusion::Success)
            );

            // Verify cross-family `--effort high` routing (`Implement` ran on Claude -> Stage-2
            // ran on `RoutingTier::CrossFamilyBrake { coded_by: ModelFamily::Claude, heavy_origin: true }`)
            // and read-only UI tool grant propagation!
            {
                let g = state.lock().unwrap();
                assert_eq!(g.observed_stage2_agent_inputs.len(), 2);
                assert_eq!(
                    g.observed_stage2_agent_inputs[0].tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Claude,
                        heavy_origin: true,
                    }
                );
                assert_eq!(
                    g.observed_stage2_agent_inputs[0]
                        .broker_context
                        .stage2_ui_grant,
                    Stage2UiRuntimeToolGrant::PlaywrightReadOnly
                );

                // Stage-2 counterexample woke Rework ONCE (no double-charge!) with BOTH the
                // adversarial counterexample AND the concurrent blocking review finding (Fix #55)!
                assert_eq!(g.observed_rework_triggers.len(), 1);
                match &g.observed_rework_triggers[0] {
                    ReworkTriggerSpec::AdversarialFailed {
                        stage,
                        excerpt,
                        concurrent_review_findings,
                        ..
                    } => {
                        assert_eq!(stage, "stage2_cross_family_probe");
                        assert!(excerpt.contains("Display-only Pause button stub"));
                        assert_eq!(concurrent_review_findings.len(), 1);
                        assert!(
                            concurrent_review_findings[0]
                                .message
                                .contains("Pause handler leaks interval timer on unmount")
                        );
                    }
                    other => panic!("expected AdversarialFailed rework trigger, got: {other:?}"),
                }

                // Cold review under `autonomous_squash` ran in parallel with Stage-2
                // `AdversarialVerify` on both the initial counterexample SHA and the fixed SHA
                // (Fix #53), both published with `handoff_to_human_review == false`
                // (zero reviewer request noise before `ExecuteAutonomousMerge`)!
                assert_eq!(g.published_reviews.len(), 2);
                for published in &g.published_reviews {
                    match &published.effect {
                        ReviewEffectKind::Verdict {
                            handoff_to_human_review,
                            ..
                        } => {
                            assert!(
                                !*handoff_to_human_review,
                                "autonomous_squash must not request human review handoff"
                            );
                        }
                        other => panic!("expected ReviewEffectKind::Verdict, got: {other:?}"),
                    }
                }

                // `ExecuteAutonomousMerge` ran synchronously on `head_fixed_2222`!
                assert_eq!(g.observed_automerge_inputs.len(), 1);
                assert_eq!(g.observed_automerge_inputs[0].head_sha, "head_fixed_2222");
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

            orch_shutdown();
            runner_shutdown();
            let _ = orch_task.await;
            let _ = runner_task.await;
        })
        .await;
}

#[tokio::test]
async fn autonomous_squash_caps_pre_merge_conflict_rework_at_1_per_epoch_and_excludes_force_human_merge()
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

    let state = Arc::new(Mutex::new(ScriptedStage2State {
        contract: None,
        force_human_merge_on_publish: false,
        stage2_ui_grant: Stage2UiRuntimeToolGrant::None,
        stage2_outcomes: VecDeque::new(),
        review_outcomes: VecDeque::new(),
        automerge_dispositions: VecDeque::from([
            AutonomousMergeDisposition::MergeConflict {
                base_branch: "main".into(),
                base_sha: "base_advanced_1".into(),
                detail: "HTTP 405: Pull Request is not mergeable".into(),
            },
            AutonomousMergeDisposition::MergeConflict {
                base_branch: "main".into(),
                base_sha: "base_advanced_2".into(),
                detail: "HTTP 405: Pull Request is still conflicted".into(),
            },
        ]),
        observed_stage2_agent_inputs: Vec::new(),
        observed_rework_triggers: Vec::new(),
        published_adversarial: Vec::new(),
        published_reviews: Vec::new(),
        published_implements: Vec::new(),
        observed_automerge_inputs: Vec::new(),
        landed_shas: VecDeque::from([
            "head_conflict_1".into(),
            "head_conflict_2".into(),
            "head_forced_human".into(),
        ]),
        current_head_sha: String::new(),
    }));

    let acts = ScriptedStage2Activities {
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let orch_task = tokio::task::spawn_local(async move {
                let _ = orch_worker.run().await;
            });
            let runner_task = tokio::task::spawn_local(async move {
                let _ = runner_worker.run().await;
            });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput::default(),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // 1. Conflict rework capped at `1` per epoch -> 2nd conflict halts at `ReworkCapReached`!
            let wf_conflict = workitem_issue_workflow_id("mikeacjones", "demo", 53);
            let h_conflict = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_conflict.clone(),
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
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "del-53-1".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        issue_number: Some(53),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_conflict).build(),
                )
                .await
                .unwrap();

            let mut halted_snap = None;
            for _ in 0..120 {
                let s = h_conflict
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                let effect_published = state
                    .lock()
                    .unwrap()
                    .published_implements
                    .iter()
                    .any(|p| matches!(p.effect, ImplementEffectKind::ReworkCapReached { .. }));
                if s.halted && effect_published {
                    halted_snap = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let halted_snap =
                halted_snap.expect("expected 2nd conflict to halt at ReworkCapReached");
            assert_eq!(
                halted_snap.last_fault_code,
                Some(FaultCode::ReworkCapReached)
            );
            assert_eq!(halted_snap.completed_rework_runs, 1);

            {
                let g = state.lock().unwrap();
                assert_eq!(g.observed_rework_triggers.len(), 1);
                assert!(matches!(
                    g.observed_rework_triggers[0],
                    ReworkTriggerSpec::BaseMergeConflict { .. }
                ));
                assert!(
                    g.published_implements
                        .iter()
                        .any(|p| matches!(p.effect, ImplementEffectKind::ReworkCapReached { .. }))
                );
            }

            h_conflict
                .signal(
                    WorkItemWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = h_conflict
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();

            // 2. `force_human_merge = true` PR under `AutonomousSquash` -> NEVER calls ExecuteAutonomousMerge,
            //    transitions to `awaiting_human_review`!
            {
                let mut g = state.lock().unwrap();
                g.force_human_merge_on_publish = true;
                g.observed_automerge_inputs.clear();
            }
            let wf_forced = workitem_issue_workflow_id("mikeacjones", "demo", 54);
            let h_forced = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_forced.clone(),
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
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "del-54-1".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        issue_number: Some(54),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_forced).build(),
                )
                .await
                .unwrap();

            let mut human_snap = None;
            for _ in 0..120 {
                let s = h_forced
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.phase_label == "awaiting_human_review" {
                    human_snap = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let human_snap =
                human_snap.expect("expected force_human_merge PR to await human review");
            assert!(human_snap.force_human_merge);
            assert!(state.lock().unwrap().observed_automerge_inputs.is_empty());

            h_forced
                .signal(
                    WorkItemWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = h_forced
                .get_result(WorkflowGetResultOptions::default())
                .await
                .unwrap();

            orch_shutdown();
            runner_shutdown();
            let _ = orch_task.await;
            let _ = runner_task.await;
        })
        .await;
}
