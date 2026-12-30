#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

//! Focused Temporal workflow regression tests for factory bugs:
//! - `#66`: `/tsf retry` clears `awaiting_clarification` and exposes it on `WorkItemWorkflowSnapshot`
//! - `#72`: `/tsf skip-review` cancels an active/queued `ActiveChildRun::Review` immediately
//! - `#78`: `/tsf retry` before `Check` re-hydrates operator `VerificationContract` overrides
//! - `#70`: defensive guard closing an idle `Delivery` `WorkItemWorkflow` on `pull_request.closed`
//! - `#79`: bounded retry policy + clean `needs-human` halt on `publish_implement_effects` failures

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, CheckTier, RunnerPool};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::external_ci::{ExternalCiEvaluation, ExternalCiFailureDetail};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, NeedsClarificationProposal,
    ReviewVerdictProposal, RunProposal,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchReworkContextInput,
    FetchReworkContextOutput, FetchWorkItemContextInput, FetchWorkItemContextOutput,
    ImplementEffectKind, InspectExternalCiInput, InspectExternalCiOutput,
    LookupBaseCheckCacheInput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    PublishImplementEffectsInput, PublishImplementEffectsOutput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput, PublishRunEffectsInput, PublishRunEffectsOutput,
    ReapOrphanRunInput, ReapOrphanRunOutput, ReviewEffectKind, ReworkTriggerSpec,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

#[derive(Clone)]
enum PublishCodeChangeBehavior {
    Succeed { head_sha: String, pr_number: u64 },
    NonRetryableError { message: String },
    AlwaysRetryableNetworkBlip { message: String },
    ProjectDisabledOnceThenSucceed { head_sha: String, pr_number: u64 },
}

#[derive(Default)]
struct RegressionTestState {
    implement_proposals: VecDeque<RunProposal>,
    check_outcomes: VecDeque<(bool, Option<RunnerFailureKind>)>,
    current_contract: Option<(VerificationContract, String)>,
    observed_check_contracts: Vec<Option<VerificationContract>>,
    publish_code_change_behavior: Option<PublishCodeChangeBehavior>,
    publish_code_change_attempts: usize,
    published_implement_effects: Vec<PublishImplementEffectsInput>,
    published_review_effects: Vec<PublishReviewEffectsInput>,
    rework_triggers: Vec<ReworkTriggerSpec>,
    external_ci_evaluations: VecDeque<InspectExternalCiOutput>,
    external_ci_inspect_calls: usize,
    block_review_until_cancelled: bool,
    fail_next_review_auth: bool,
    review_started: Arc<AtomicBool>,
    review_cancelled: Arc<AtomicUsize>,
    block_check_sha: Option<String>,
    blocked_check_started: Arc<AtomicBool>,
    observed_review_head_shas: Vec<String>,
    pr_head_sha: String,
    pr_base_sha: String,
    pr_number: u64,
}

#[derive(Clone)]
struct ScriptedRegressionActivities {
    state: Arc<Mutex<RegressionTestState>>,
}

#[activities]
impl ScriptedRegressionActivities {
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
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let (should_block, blocked_started) = {
            let st = self.state.lock().unwrap();
            (
                !input.is_base_check
                    && st.block_check_sha.as_deref() == Some(input.head_sha.as_str()),
                st.blocked_check_started.clone(),
            )
        };
        if should_block {
            blocked_started.store(true, Ordering::SeqCst);
            loop {
                tokio::select! {
                    _ = ctx.cancelled() => {
                        return Err(ActivityError::Cancelled { details: None });
                    }
                    _ = tokio::time::sleep(Duration::from_millis(40)) => {
                        let _ = ctx.record_heartbeat("checking").await;
                    }
                }
            }
        }
        let (passed, runner_failure) = {
            let mut st = self.state.lock().unwrap();
            if !input.is_base_check {
                st.observed_check_contracts
                    .push(input.verification_contract.clone());
                st.check_outcomes.pop_front().unwrap_or((true, None))
            } else {
                (true, None)
            }
        };

        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed,
            check_config_sha: "cfg-regression".into(),
            flaky_reruns_allowed: 0,
            failing_step: (!passed).then(|| "contract:samples-test".into()),
            exit_code: Some(if passed { 0 } else { 137 }),
            raw_excerpt: if passed {
                "all checks passed".into()
            } else {
                "killed (OOM)".into()
            },
            preflight_failure: None,
            runner_failure,
            disk_floor_refused: None,
            duration_ms: 10,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 1_000,
            finished_at_ms: 1_010,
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

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        match input.role {
            AgentTaskRole::Implement | AgentTaskRole::Rework => {
                let proposal = self
                    .state
                    .lock()
                    .unwrap()
                    .implement_proposals
                    .pop_front()
                    .unwrap_or_else(|| {
                        RunProposal::CodeChange(CodeChangeProposal {
                            pr_title: "fix: regression test change".into(),
                            summary_md: "Implemented fix.".into(),
                            evidence_md: "Tests passed.".into(),
                            merge_danger_md: "Low.".into(),
                            change_kind: ChangeKind::Bugfix,
                            review_replies: vec![],
                        })
                    });
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Claude),
                    model: Some("claude-opus-5-5".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(proposal),
                    failure_bucket: None,
                    fault_code: None,
                    error_detail: None,
                    quota_exhausted_reset_ms: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    bundle_path: Some("/tmp/bundle.git".into()),
                    proposal_path: Some("/tmp/proposal.json".into()),
                    staged_artifact_ids: vec![],
                    transcript_path: None,
                    hooks_path: None,
                    manifest_path: None,
                    discoveries_recorded: 0,
                    num_turns: 2,
                    duration_ms: 25,
                    started_at_ms: 1_000,
                    finished_at_ms: 1_025,
                    usage: UsageStats::default(),
                })
            }
            AgentTaskRole::AutomatedReview => {
                let (should_block, review_started, review_cancelled) = {
                    let mut st = self.state.lock().unwrap();
                    if let Some(sha) = input.head_sha.clone() {
                        st.observed_review_head_shas.push(sha);
                    }
                    (
                        st.block_review_until_cancelled,
                        st.review_started.clone(),
                        st.review_cancelled.clone(),
                    )
                };
                review_started.store(true, Ordering::SeqCst);
                if should_block {
                    loop {
                        tokio::select! {
                            _ = ctx.cancelled() => {
                                review_cancelled.fetch_add(1, Ordering::SeqCst);
                                return Err(ActivityError::Cancelled { details: None });
                            }
                            _ = tokio::time::sleep(Duration::from_millis(40)) => {
                                let _ = ctx.record_heartbeat("reviewing").await;
                            }
                        }
                    }
                }
                if self.state.lock().unwrap().fail_next_review_auth {
                    self.state.lock().unwrap().fail_next_review_auth = false;
                    return Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: false,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        observed_model_family: Some(tsf_policy::harness::ModelFamily::OpenAi),
                        rebind_cli_slot: None,
                        proposal: None,
                        failure_bucket: Some(tsf_policy::fault::FailureBucket::PolicyStop),
                        fault_code: Some(FaultCode::AuthFailed),
                        error_detail: Some("simulated codex auth failure".into()),
                        quota_exhausted_reset_ms: None,
                        runner_failure: None,
                        disk_floor_refused: None,
                        bundle_path: None,
                        proposal_path: None,
                        staged_artifact_ids: vec![],
                        transcript_path: None,
                        hooks_path: None,
                        manifest_path: None,
                        discoveries_recorded: 0,
                        num_turns: 0,
                        duration_ms: 10,
                        started_at_ms: 2_000,
                        finished_at_ms: 2_010,
                        usage: UsageStats::default(),
                    });
                }
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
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
                    staged_artifact_ids: vec![],
                    transcript_path: None,
                    hooks_path: None,
                    manifest_path: None,
                    discoveries_recorded: 0,
                    num_turns: 2,
                    duration_ms: 20,
                    started_at_ms: 2_000,
                    finished_at_ms: 2_020,
                    usage: UsageStats::default(),
                })
            }
            other => panic!("unexpected agent role {other:?}"),
        }
    }

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    async fn reap_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: RunnerFailureKind::RunnerReaped,
            container_removed: false,
            detail: "mock reap".into(),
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

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        let (verification_contract, contract_sha256, base_sha) = {
            let st = self.state.lock().unwrap();
            let (vc, sha) = match &st.current_contract {
                Some((c, s)) => (Some(c.clone()), Some(s.clone())),
                None => (None, None),
            };
            let base = if st.pr_base_sha.is_empty() {
                "base000000000000000000000000000000000000".into()
            } else {
                st.pr_base_sha.clone()
            };
            (vc, sha, base)
        };
        let body = format!("Ticket #{} body", input.issue_number);
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: format!("Issue #{}", input.issue_number),
            issue_body_sha256: compute_issue_body_sha256(&body),
            open_blockers: 0,
            base_branch: input.base_branch,
            base_sha,
            branch_name: format!("tsf/issue-{}-fix", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: body,
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256,
            verification_contract,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchReworkContext)]
    async fn fetch_rework_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReworkContextInput,
    ) -> Result<FetchReworkContextOutput, ActivityError> {
        let (head_sha, base_sha, vc, c_sha) = {
            let mut st = self.state.lock().unwrap();
            st.rework_triggers.push(input.trigger.clone());
            let (vc, sha) = match &st.current_contract {
                Some((c, s)) => (Some(c.clone()), Some(s.clone())),
                None => (None, None),
            };
            (st.pr_head_sha.clone(), st.pr_base_sha.clone(), vc, sha)
        };
        Ok(FetchReworkContextOutput {
            pr_number: input.pr_number,
            issue_number: input.issue_number,
            pr_title: "fix: regression".into(),
            head_branch: "tsf/issue-fix".into(),
            head_sha,
            base_branch: "main".into(),
            base_sha,
            pr_is_draft: true,
            issue_body_sha256: None,
            prompt_packet_md: "rework".into(),
            included_prior_attempts: 0,
            included_discoveries: 0,
            broker_context: Default::default(),
            contract_sha256: c_sha,
            verification_contract: vc,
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
        if matches!(input.effect, ImplementEffectKind::CodeChange { .. }) {
            st.publish_code_change_attempts += 1;
            if let Some(behavior) = st.publish_code_change_behavior.clone() {
                match behavior {
                    PublishCodeChangeBehavior::Succeed {
                        head_sha,
                        pr_number,
                    } => {
                        st.pr_head_sha = head_sha.clone();
                        st.pr_number = pr_number;
                        st.published_implement_effects.push(input.clone());
                        return Ok(PublishImplementEffectsOutput {
                            run_id: input.run_id,
                            published_pr: true,
                            pr_number: Some(pr_number),
                            pr_url: Some(format!(
                                "https://github.com/mikeacjones/demo/pull/{pr_number}"
                            )),
                            head_sha: Some(head_sha),
                            base_sha: Some(st.pr_base_sha.clone()),
                            branch_name: Some(format!("tsf/issue-{}-fix", input.issue_number)),
                            pinned_comment_id: Some(77),
                            fault_code: None,
                            fault_detail: None,
                            observed_remote_head_sha: None,
                            published_repos: Vec::new(),
                            force_human_merge: false,
                        });
                    }
                    PublishCodeChangeBehavior::NonRetryableError { message } => {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(message),
                        )));
                    }
                    PublishCodeChangeBehavior::AlwaysRetryableNetworkBlip { message } => {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::builder(message)
                                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                .next_retry_delay(Duration::from_millis(10))
                                .build(),
                        )));
                    }
                    PublishCodeChangeBehavior::ProjectDisabledOnceThenSucceed {
                        head_sha,
                        pr_number,
                    } => {
                        if st.publish_code_change_attempts == 1 {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::builder(
                                    "project 'demo' is disabled in '/tmp/projects.toml'",
                                )
                                .type_name(
                                    tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string(),
                                )
                                .non_retryable(true)
                                .build(),
                            )));
                        }
                        st.pr_head_sha = head_sha.clone();
                        st.pr_number = pr_number;
                        st.published_implement_effects.push(input.clone());
                        return Ok(PublishImplementEffectsOutput {
                            run_id: input.run_id,
                            published_pr: true,
                            pr_number: Some(pr_number),
                            pr_url: Some(format!(
                                "https://github.com/mikeacjones/demo/pull/{pr_number}"
                            )),
                            head_sha: Some(head_sha),
                            base_sha: Some(st.pr_base_sha.clone()),
                            branch_name: Some(format!("tsf/issue-{}-fix", input.issue_number)),
                            pinned_comment_id: Some(77),
                            fault_code: None,
                            fault_detail: None,
                            observed_remote_head_sha: None,
                            published_repos: Vec::new(),
                            force_human_merge: false,
                        });
                    }
                }
            }
        }

        st.published_implement_effects.push(input.clone());
        match &input.effect {
            ImplementEffectKind::CodeChange {
                base_sha,
                branch_name,
                ..
            } => {
                let head_sha = "head111111111111111111111111111111111111".to_string();
                let pr_number = if st.pr_number == 0 { 724 } else { st.pr_number };
                st.pr_head_sha = head_sha.clone();
                st.pr_base_sha = base_sha.clone();
                st.pr_number = pr_number;
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: true,
                    pr_number: Some(pr_number),
                    pr_url: Some(format!(
                        "https://github.com/mikeacjones/demo/pull/{pr_number}"
                    )),
                    head_sha: Some(head_sha),
                    base_sha: Some(base_sha.clone()),
                    branch_name: Some(branch_name.clone()),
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
        let (head_sha, base_sha, vc, c_sha) = {
            let st = self.state.lock().unwrap();
            let (vc, sha) = match &st.current_contract {
                Some((c, s)) => (Some(c.clone()), Some(s.clone())),
                None => (None, None),
            };
            (st.pr_head_sha.clone(), st.pr_base_sha.clone(), vc, sha)
        };
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: format!("PR_{}", input.pr_number),
            pr_title: "fix: regression".into(),
            pr_state: "open".into(),
            head_branch: "tsf/issue-fix".into(),
            head_sha,
            base_branch: "main".into(),
            base_sha,
            pr_is_draft: true,
            has_tsf_review_label: false,
            changed_paths: vec!["src/lib.zig".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "review packet".into(),
            broker_context: Default::default(),
            contract_sha256: c_sha,
            verification_contract: vc,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishReviewEffects)]
    async fn publish_review_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishReviewEffectsInput,
    ) -> Result<PublishReviewEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.published_review_effects.push(input.clone());
        let (conclusion, handoff) = match &input.effect {
            ReviewEffectKind::Verdict {
                verdict,
                handoff_to_human_review,
                ..
            } => (
                Some(if verdict.blocking.is_empty() {
                    CheckRunConclusion::Success
                } else {
                    CheckRunConclusion::Failure
                }),
                *handoff_to_human_review,
            ),
            ReviewEffectKind::SkipReviewNeutral {
                handoff_to_human_review,
                ..
            } => (Some(CheckRunConclusion::Neutral), *handoff_to_human_review),
            ReviewEffectKind::HandoffToHumanReview { .. } => (None, true),
            _ => (None, false),
        };
        Ok(PublishReviewEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(901),
            conclusion,
            review_id: Some(902),
            undrafted: handoff,
            review_requested: handoff,
            merge_conflict: false,
            pinned_comment_id: Some(77),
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
        _input: InspectExternalCiInput,
    ) -> Result<InspectExternalCiOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.external_ci_inspect_calls += 1;
        Ok(st
            .external_ci_evaluations
            .pop_front()
            .unwrap_or_else(InspectExternalCiOutput::no_external_checks))
    }

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(801),
            ledger_recorded: true,
            base_cache_written: false,
            pinned_comment_id: Some(77),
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
            check_run_id: Some(801),
            pinned_comment_id: Some(77),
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

fn make_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "samples-test".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["Positive: contract step passes.".into()],
    }
}

fn delivery_input(wf_id: &str) -> WorkItemWorkflowInput {
    WorkItemWorkflowInput {
        workitem_id: wf_id.into(),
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
    }
}

fn make_signal(
    delivery_id: &str,
    event_type: &str,
    action: &str,
    issue_number: Option<u64>,
    pr_number: Option<u64>,
) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery_id.into(),
        event_type: event_type.into(),
        action: Some(action.into()),
        sender: Some("mikeacjones".into()),
        payload_summary: format!("{event_type}.{action}"),
        pr_number,
        issue_number,
        by_human: Some(true),
        ..Default::default()
    }
}

fn spawn_workers<S>(
    env: &WorkflowEnvironment<S>,
    acts: ScriptedRegressionActivities,
) -> (Worker, Worker, impl FnOnce(), impl FnOnce()) {
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let client = env.client().clone();
    let orch = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(acts.clone())
            .build(),
    )
    .unwrap();
    let runner = Worker::new(
        &runtime,
        client,
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(acts)
            .build(),
    )
    .unwrap();
    let orch_sd = orch.shutdown_handle();
    let runner_sd = runner.shutdown_handle();
    (orch, runner, orch_sd, runner_sd)
}

#[tokio::test]
async fn issue_66_retry_after_needs_clarification_clears_flag_and_runs_automated_review() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([
            RunProposal::NeedsClarification(NeedsClarificationProposal {
                question_md: "Waiting on prerequisite #662 — proceed once merged?".into(),
                options: vec!["Proceed".into()],
            }),
            RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "feat: issue 66 after retry".into(),
                summary_md: "Implemented after /tsf retry.".into(),
                evidence_md: "Green.".into(),
                merge_danger_md: "Low.".into(),
                change_kind: ChangeKind::Bugfix,
                review_replies: vec![],
            }),
        ]),
        check_outcomes: VecDeque::from([(true, None)]),
        pr_base_sha: "base666666666666666666666666666666666666".into(),
        pr_number: 724,
        ..Default::default()
    }));
    let acts = ScriptedRegressionActivities {
        state: state.clone(),
    };
    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(&env, acts);
    let client = env.client().clone();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch.run().await });
            let h2 = tokio::task::spawn_local(async move { runner.run().await });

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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 718);
            let mut ready = make_signal("d-66-ready", "issues", "labeled", Some(718), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // 1. Wait until parked in NeedsClarification; verify snapshot exposes awaiting_clarification = true.
            let mut parked: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_clarification" {
                    parked = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let parked = parked.expect("workitem must park in awaiting_clarification");
            assert!(
                parked.awaiting_clarification,
                "WorkItemWorkflowSnapshot must expose awaiting_clarification = true"
            );

            // 2. Operator posts `/tsf retry` -> clears awaiting_clarification, runs Implement -> Check -> AutomatedReview!
            let mut retry = make_signal("d-66-retry", "issue_comment", "created", Some(718), None);
            retry.comment_body = Some("/tsf retry".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    retry,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut done: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 && snap.phase_label == "awaiting_human_review" {
                    done = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let done = done.expect(
                "after /tsf retry -> Implement -> Check SUCCESS, Automated review MUST run and hand off to awaiting_human_review",
            );
            assert!(
                !done.awaiting_clarification,
                "awaiting_clarification must be false after /tsf retry"
            );
            assert_eq!(done.completed_check_runs, 1);
            assert_eq!(done.completed_review_runs, 1);
            assert_eq!(done.last_review_conclusion, Some(CheckRunConclusion::Success));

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
}

#[tokio::test]
async fn issue_72_skip_review_cancels_active_review_and_publishes_neutral_immediately() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let review_started = Arc::new(AtomicBool::new(false));
    let review_cancelled = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(Mutex::new(RegressionTestState {
        check_outcomes: VecDeque::from([(true, None)]),
        block_review_until_cancelled: true,
        review_started: review_started.clone(),
        review_cancelled: review_cancelled.clone(),
        pr_base_sha: "base727272727272727272727272727272727272".into(),
        pr_number: 734,
        ..Default::default()
    }));
    let acts = ScriptedRegressionActivities {
        state: state.clone(),
    };
    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(&env, acts);
    let client = env.client().clone();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch.run().await });
            let h2 = tokio::task::spawn_local(async move { runner.run().await });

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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 483);
            let mut ready = make_signal("d-72-ready", "issues", "labeled", Some(483), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // Wait until AutomatedReview child RunWorkflow is actively running.
            for _ in 0..100 {
                if review_started.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                review_started.load(Ordering::SeqCst),
                "AutomatedReview child run should be running before /tsf skip-review"
            );

            // Operator posts `/tsf skip-review` while AutomatedReview is running.
            let mut skip = make_signal(
                "d-72-skip",
                "issue_comment",
                "created",
                Some(483),
                Some(734),
            );
            skip.comment_body = Some("/tsf skip-review Verified manually during quota crunch".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    skip,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // Must cancel the active review immediately, publish NEUTRAL, and mark PR ready!
            let mut done: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.last_review_conclusion == Some(CheckRunConclusion::Neutral)
                    && snap.phase_label == "awaiting_human_review"
                {
                    done = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let done = done.expect(
                "/tsf skip-review must cancel active AutomatedReview and immediately publish NEUTRAL + awaiting_human_review",
            );
            assert_eq!(done.cancelled_review_runs, 1);
            assert_eq!(done.completed_review_runs, 0);
            assert!(
                review_cancelled.load(Ordering::SeqCst) >= 1,
                "active AutomatedReview activity must observe cancellation"
            );

            let (skipped_published, handed_off) = {
                let st = state.lock().unwrap();
                (
                    st.published_review_effects
                        .iter()
                        .any(|e| matches!(&e.effect, ReviewEffectKind::SkipReviewNeutral { .. })),
                    st.published_review_effects.iter().any(|e| {
                        matches!(&e.effect, ReviewEffectKind::HandoffToHumanReview { .. })
                    }),
                )
            };
            assert!(skipped_published, "must publish SkipReviewNeutral");
            assert!(
                handed_off,
                "must complete HandoffToHumanReview after external CI gate passes"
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
}

#[tokio::test]
async fn issue_78_check_retry_rehydrates_operator_verification_contract_override() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let contract_v1 = make_contract("zig build samples-test");
    let contract_v2 = make_contract("zig build -j4 samples-test");
    let state = Arc::new(Mutex::new(RegressionTestState {
        // Check #1 with `zig build samples-test` hits RunnerOOM and halts;
        // once `/tsf retry` re-hydrates `zig build -j4 samples-test`, Check #2 passes!
        check_outcomes: VecDeque::from([(false, Some(RunnerFailureKind::RunnerOom)), (true, None)]),
        current_contract: Some((contract_v1.clone(), "contract-sha-v1".into())),
        pr_base_sha: "base787878787878787878787878787878787878".into(),
        pr_number: 741,
        ..Default::default()
    }));
    let acts = ScriptedRegressionActivities {
        state: state.clone(),
    };
    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(&env, acts);
    let client = env.client().clone();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch.run().await });
            let h2 = tokio::task::spawn_local(async move { runner.run().await });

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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 320);
            let mut ready = make_signal("d-78-ready", "issues", "labeled", Some(320), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // 1. Wait until Check #1 halts on RunnerOOM with v1 contract.
            let mut halted: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::RunnerOom) {
                    halted = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let halted = halted.expect("initial Check must halt on RunnerOOM");
            assert_eq!(halted.contract_sha256.as_deref(), Some("contract-sha-v1"));

            // 2. Operator posts updated `<!-- tsf-verification-contract ... -->` comment on #320,
            //    then posts `/tsf retry` on PR #741.
            state.lock().unwrap().current_contract =
                Some((contract_v2.clone(), "contract-sha-v2".into()));
            let mut retry = make_signal(
                "d-78-retry",
                "issue_comment",
                "created",
                Some(320),
                Some(741),
            );
            retry.comment_body = Some("/tsf retry".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    retry,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // 3. Wait for retried Check in epoch 2 to succeed and verify fresh contract_v2 was passed!
            let mut retried: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.epoch_id >= 2
                    && snap.last_check_conclusion == Some(CheckRunConclusion::Success)
                {
                    retried = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let retried = retried.expect("retried Check must succeed in epoch 2");
            assert_eq!(
                retried.contract_sha256.as_deref(),
                Some("contract-sha-v2"),
                "snapshot contract_sha256 must reflect operator override after /tsf retry"
            );

            let observed = state.lock().unwrap().observed_check_contracts.clone();
            assert!(
                observed.len() >= 2,
                "expected at least 2 Check runs (initial OOM + retried), got {}",
                observed.len()
            );
            assert_eq!(
                observed.first().unwrap().as_ref(),
                Some(&contract_v1),
                "initial Check must have used contract_v1"
            );
            assert_eq!(
                observed.last().unwrap().as_ref(),
                Some(&contract_v2),
                "retried Check after /tsf retry MUST receive the re-hydrated operator override contract_v2"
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
}

#[tokio::test]
async fn issue_70_pull_request_closed_on_idle_delivery_workitem_exits_cleanly() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let state = Arc::new(Mutex::new(RegressionTestState::default()));
    let acts = ScriptedRegressionActivities { state };
    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(&env, acts);
    let client = env.client().clone();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch.run().await });
            let h2 = tokio::task::spawn_local(async move { runner.run().await });

            // Simulate the #70 race: a fresh idle Delivery WorkItemWorkflow receives `pull_request.closed`
            // with `issue_number = Some(655)` and `pr_number = Some(729)`.
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 655);
            let pr_closed = make_signal(
                "d-70-pr-closed",
                "pull_request",
                "closed",
                Some(655),
                Some(729),
            );

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    pr_closed,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            // Must exit cleanly with closed = true instead of hanging forever as an idle zombie!
            let final_snap = tokio::time::timeout(
                Duration::from_secs(10),
                handle.get_result(Default::default()),
            )
            .await
            .expect(
                "idle WorkItemWorkflow receiving pull_request.closed must exit instead of hanging",
            )
            .unwrap();
            assert!(final_snap.closed);
            assert_eq!(final_snap.phase_label, "completed");

            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn issue_79_publish_implement_effects_non_retryable_and_bounded_retries_halt_cleanly() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let state = Arc::new(Mutex::new(RegressionTestState {
        publish_code_change_behavior: Some(PublishCodeChangeBehavior::NonRetryableError {
            message: "inspect_bundle_changed_paths failed: bundle contains zero commits ahead of base 'dd94013d'".into(),
        }),
        pr_base_sha: "base797979797979797979797979797979797979".into(),
        ..Default::default()
    }));
    let acts = ScriptedRegressionActivities {
        state: state.clone(),
    };
    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(&env, acts);
    let client = env.client().clone();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch.run().await });
            let h2 = tokio::task::spawn_local(async move { runner.run().await });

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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 320);
            let mut ready = make_signal("d-79-ready", "issues", "labeled", Some(320), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // 1. Non-retryable zero-commits error must fail after 1 attempt and halt cleanly with loud needs-human Fault.
            let mut halted_non_retryable: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.halted && snap.phase_label == "halted" {
                    halted_non_retryable = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let halted_1 = halted_non_retryable
                .expect("non-retryable publish_implement_effects error must halt cleanly instead of failing workflow");
            assert_eq!(
                halted_1.last_fault_code,
                Some(FaultCode::SchemaProposalInvalid)
            );
            assert_eq!(
                state.lock().unwrap().publish_code_change_attempts,
                1,
                "non-retryable failure must not retry"
            );
            assert!(
                state
                    .lock()
                    .unwrap()
                    .published_implement_effects
                    .iter()
                    .any(|e| matches!(
                        &e.effect,
                        ImplementEffectKind::Fault {
                            fault_code: FaultCode::SchemaProposalInvalid,
                            loud_escalation: true,
                            add_labels,
                            ..
                        } if add_labels.iter().any(|l| l == "needs-human")
                    )),
                "must emit loud needs-human Fault on non-retryable publish failure"
            );

            // 2. Retryable NetworkBlip error must stop after bounded maximum_attempts (5) and halt cleanly!
            {
                let mut st = state.lock().unwrap();
                st.publish_code_change_attempts = 0;
                st.published_implement_effects.clear();
                st.publish_code_change_behavior =
                    Some(PublishCodeChangeBehavior::AlwaysRetryableNetworkBlip {
                        message: "persistent simulated transient failure".into(),
                    });
            }
            let mut retry = make_signal("d-79-retry", "issue_comment", "created", Some(320), None);
            retry.comment_body = Some("/tsf retry".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    retry,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut halted_bounded: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if snap.epoch_id == 2 && snap.halted && snap.phase_label == "halted" {
                    halted_bounded = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let halted_2 = halted_bounded
                .expect("retryable publish_implement_effects error must terminate at bounded maximum_attempts and halt cleanly");
            assert_eq!(halted_2.last_fault_code, Some(FaultCode::NetworkBlip));
            assert_eq!(
                state.lock().unwrap().publish_code_change_attempts,
                5,
                "publish_implement_effects must cap retries at maximum_attempts = 5"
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
}

#[tokio::test]
async fn issue_98_brake_retry_skips_redundant_check_when_sha_and_contract_unchanged() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let contract = make_contract("zig build test");
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([RunProposal::CodeChange(CodeChangeProposal {
            pr_title: "fix: issue 98".into(),
            summary_md: "Fix.".into(),
            evidence_md: "Tested.".into(),
            merge_danger_md: "Low.".into(),
            change_kind: ChangeKind::Bugfix,
            review_replies: vec![],
        })]),
        check_outcomes: VecDeque::from([(true, None)]),
        current_contract: Some((contract, "sha-contract-v1".into())),
        fail_next_review_auth: true,
        ..Default::default()
    }));

    let (mut orch_w, mut runner_w, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedRegressionActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 980);
            let mut ready = make_signal("d-98-ready", "issues", "labeled", Some(980), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // Wait until AutomatedReview halts with AuthFailed after tsf/check passed once.
            let mut halted = false;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::AuthFailed) {
                    halted = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(halted, "AutomatedReview must halt with AuthFailed");
            assert_eq!(
                state.lock().unwrap().observed_check_contracts.len(),
                1,
                "initial tsf/check must have executed once"
            );

            // Operator posts `/tsf retry` with unchanged head_sha and unchanged contract.
            let mut retry = make_signal("d-98-retry", "issue_comment", "created", Some(980), None);
            retry.comment_body = Some("/tsf retry".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    retry,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut resumed: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 2
                    && !snap.halted
                    && snap.last_review_conclusion == Some(CheckRunConclusion::Success)
                    && snap.phase_label == "awaiting_human_review"
                {
                    resumed = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let resumed = resumed.expect("retry must resume straight to AutomatedReview and pass");
            assert_eq!(resumed.completed_check_runs, 1);
            assert_eq!(
                state.lock().unwrap().observed_check_contracts.len(),
                1,
                "Brake-only /tsf retry on unchanged green (head_sha, contract_sha256) must NOT re-run tsf/check"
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
}

/// Regression: when a Project is paused (`enabled = false` in `projects.toml`) while a
/// `WorkItemWorkflow` is in flight, external-effect activities fail closed with
/// `ProjectDisabled` (`non_retryable`). `WorkItemWorkflow` MUST NOT crash with
/// `WorkflowExecutionFailed`; it must suspend cleanly in `paused_project` (`project_paused = true`)
/// and resume automatically when `set_project_paused(false)` is signaled.
#[tokio::test]
async fn project_disabled_activity_suspends_workitem_cleanly_until_resumed() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let head_sha = "dddd4444dddd4444dddd4444dddd4444dddd4444".to_string();
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([RunProposal::CodeChange(CodeChangeProposal {
            pr_title: "fix: survives project pause".into(),
            summary_md: "Fix.".into(),
            evidence_md: "Tested.".into(),
            merge_danger_md: "Low.".into(),
            change_kind: ChangeKind::Bugfix,
            review_replies: vec![],
        })]),
        publish_code_change_behavior: Some(
            PublishCodeChangeBehavior::ProjectDisabledOnceThenSucceed {
                head_sha: head_sha.clone(),
                pr_number: 799,
            },
        ),
        check_outcomes: VecDeque::from([(true, None)]),
        ..Default::default()
    }));

    let (mut orch_w, mut runner_w, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedRegressionActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 799);
            let mut ready = make_signal("d-799-ready", "issues", "labeled", Some(799), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            // 1. Wait until `publish_implement_effects` hits `ProjectDisabled` and suspends cleanly.
            let mut suspended = false;
            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.project_paused && snap.phase_label == "paused_project" {
                    suspended = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                suspended,
                "WorkItemWorkflow must suspend in paused_project instead of failing when ProjectDisabled occurs"
            );
            assert_eq!(state.lock().unwrap().publish_code_change_attempts, 1);

            // 2. Resume the project (`tsf ctl project resume`) -> workflow retries publish and completes Check!
            handle
                .signal(
                    WorkItemWorkflow::set_project_paused,
                    false,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut completed_after_resume = false;
            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if !snap.project_paused
                    && snap.pr_number == Some(799)
                    && snap.completed_check_runs >= 1
                {
                    completed_after_resume = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                completed_after_resume,
                "WorkItemWorkflow must resume and complete publish + Check after set_project_paused(false)"
            );
            assert_eq!(state.lock().unwrap().publish_code_change_attempts, 2);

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
}

/// Regression: when external CI on the PR's `head_sha` is `Pending`, `WorkItemWorkflow` MUST
/// hold the PR in Draft (`phase_label = "awaiting_external_ci"`), NOT call
/// `HandoffToHumanReview`, wake on `check_run.completed` / poll, and undraft ONLY once
/// external CI reports `AllGreen`.
#[tokio::test]
async fn external_ci_pending_holds_draft_and_wakes_on_check_run_completed_to_handoff() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let head_sha = "eeee1111eeee1111eeee1111eeee1111eeee1111".to_string();
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([RunProposal::CodeChange(CodeChangeProposal {
            pr_title: "feat: gated on external CI".into(),
            summary_md: "Impl.".into(),
            evidence_md: "Tested.".into(),
            merge_danger_md: "Low.".into(),
            change_kind: ChangeKind::NewFeature,
            review_replies: vec![],
        })]),
        publish_code_change_behavior: Some(PublishCodeChangeBehavior::Succeed {
            head_sha: head_sha.clone(),
            pr_number: 851,
        }),
        check_outcomes: VecDeque::from([(true, None)]),
        external_ci_evaluations: VecDeque::from([
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::Pending {
                    pending_checks: vec!["unit-test (aarch64-macos, ReleaseSafe)".into()],
                    passed_count: 5,
                },
                pr_closed: false,
                observed_head_sha: Some(head_sha.clone()),
            },
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::Pending {
                    pending_checks: vec!["unit-test (aarch64-macos, ReleaseSafe)".into()],
                    passed_count: 5,
                },
                pr_closed: false,
                observed_head_sha: Some(head_sha.clone()),
            },
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::AllGreen { passed_count: 6 },
                pr_closed: false,
                observed_head_sha: Some(head_sha.clone()),
            },
        ]),
        ..Default::default()
    }));

    let (mut orch_w, mut runner_w, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedRegressionActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 851);
            let mut ready = make_signal("d-851-ready", "issues", "labeled", Some(851), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            // 1. Wait until external CI gate holds Draft in `awaiting_external_ci`.
            let mut saw_awaiting_ci = false;
            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_external_ci" {
                    assert!(
                        !state.lock().unwrap().published_review_effects.iter().any(|e| {
                            matches!(e.effect, ReviewEffectKind::HandoffToHumanReview { .. })
                        }),
                        "PR must stay Draft (no HandoffToHumanReview) while external CI is pending"
                    );
                    saw_awaiting_ci = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(saw_awaiting_ci, "expected phase_label == awaiting_external_ci");

            // 2. Send check_run.completed wakeup signal -> finishes handoff once AllGreen!
            let mut done_sig =
                make_signal("d-851-ci-done", "check_run", "completed", Some(851), Some(851));
            done_sig.head_sha = Some(head_sha.clone());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    done_sig,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut handed_off = false;
            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    handed_off = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                handed_off,
                "PR must transition to awaiting_human_review and undraft once external CI turns AllGreen"
            );

            {
                let st = state.lock().unwrap();
                assert!(
                    st.external_ci_inspect_calls >= 3,
                    "expected >= 3 inspect_external_ci polls, got {}",
                    st.external_ci_inspect_calls
                );
                assert!(
                    st.published_review_effects
                        .iter()
                        .any(|e| matches!(e.effect, ReviewEffectKind::HandoffToHumanReview { .. })),
                    "expected explicit HandoffToHumanReview only after AllGreen"
                );
                assert!(
                    st.rework_triggers.is_empty(),
                    "pending->green external CI must not trigger rework"
                );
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
}

/// Regression: when external CI reports `Failed` after all 3 TSF brakes passed, `WorkItemWorkflow`
/// MUST keep the PR in Draft (NEVER undrafting it) and automatically route to `Rework` with
/// `ReworkTriggerSpec::ExternalCiFailed`.
#[tokio::test]
async fn external_ci_failed_holds_draft_and_wakes_rework_with_failure_details() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let head_sha = "ffff2222ffff2222ffff2222ffff2222ffff2222".to_string();
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([
            RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "feat: fails macOS CI".into(),
                summary_md: "Impl.".into(),
                evidence_md: "Tested.".into(),
                merge_danger_md: "Low.".into(),
                change_kind: ChangeKind::NewFeature,
                review_replies: vec![],
            }),
            RunProposal::NeedsClarification(NeedsClarificationProposal {
                question_md: "macOS runner failed on checkout".into(),
                options: vec!["Fix runner".into(), "Retry".into()],
            }),
        ]),
        publish_code_change_behavior: Some(PublishCodeChangeBehavior::Succeed {
            head_sha: head_sha.clone(),
            pr_number: 852,
        }),
        check_outcomes: VecDeque::from([(true, None)]),
        external_ci_evaluations: VecDeque::from([InspectExternalCiOutput {
            evaluation: ExternalCiEvaluation::Failed {
                failed_checks: vec![ExternalCiFailureDetail {
                    name: "unit-test (aarch64-macos, ReleaseSafe)".into(),
                    conclusion: "failure".into(),
                    details_url: Some("https://github.com/mikeacjones/demo/actions/runs/9".into()),
                    summary: Some("src/foo.zig:42 [failure]: test failed on macOS".into()),
                }],
                pending_checks: vec![],
                passed_count: 4,
            },
            pr_closed: false,
            observed_head_sha: Some(head_sha.clone()),
        }]),
        ..Default::default()
    }));

    let (mut orch_w, mut runner_w, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedRegressionActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 852);
            let mut ready = make_signal("d-852-ready", "issues", "labeled", Some(852), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            let mut saw_rework_finished = false;
            for _ in 0..160 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.awaiting_clarification {
                    saw_rework_finished = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                saw_rework_finished,
                "failed external CI must wake Rework and never undraft the PR"
            );

            {
                let st = state.lock().unwrap();
                assert!(
                    !st.published_review_effects
                        .iter()
                        .any(|e| matches!(e.effect, ReviewEffectKind::HandoffToHumanReview { .. })),
                    "HandoffToHumanReview must NEVER be called when external CI is red"
                );
                assert_eq!(st.rework_triggers.len(), 1);
                match &st.rework_triggers[0] {
                    ReworkTriggerSpec::ExternalCiFailed {
                        head_sha: sha,
                        failed_checks,
                    } => {
                        assert_eq!(sha, &head_sha);
                        assert_eq!(failed_checks.len(), 1);
                        assert_eq!(
                            failed_checks[0].name,
                            "unit-test (aarch64-macos, ReleaseSafe)"
                        );
                    }
                    other => panic!("expected ExternalCiFailed rework trigger, got {other:?}"),
                }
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
}

/// Regression: when external CI reports `CancelledOrBlocked` (zero code failures), the workflow
/// MUST hold Draft in `external_ci_blocked` without waking spurious code `Rework`, and advance
/// to `awaiting_human_review` once the checks are re-run and pass.
#[tokio::test]
async fn external_ci_cancelled_holds_draft_without_spurious_rework_until_rerun_green() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let head_sha = "cccc3333cccc3333cccc3333cccc3333cccc3333".to_string();
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([RunProposal::CodeChange(CodeChangeProposal {
            pr_title: "feat: cancelled external CI rerun".into(),
            summary_md: "Impl.".into(),
            evidence_md: "Tested.".into(),
            merge_danger_md: "Low.".into(),
            change_kind: ChangeKind::NewFeature,
            review_replies: vec![],
        })]),
        publish_code_change_behavior: Some(PublishCodeChangeBehavior::Succeed {
            head_sha: head_sha.clone(),
            pr_number: 853,
        }),
        check_outcomes: VecDeque::from([(true, None)]),
        external_ci_evaluations: VecDeque::from([
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::CancelledOrBlocked {
                    cancelled_checks: vec!["samples-test (macos-latest)".into()],
                    pending_checks: vec![],
                    passed_count: 5,
                },
                pr_closed: false,
                observed_head_sha: Some(head_sha.clone()),
            },
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::AllGreen { passed_count: 6 },
                pr_closed: false,
                observed_head_sha: Some(head_sha.clone()),
            },
        ]),
        ..Default::default()
    }));

    let (mut orch_w, mut runner_w, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedRegressionActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 853);
            let mut ready = make_signal("d-853-ready", "issues", "labeled", Some(853), None);
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id),
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            let mut handed_off = false;
            for _ in 0..160 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    handed_off = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                handed_off,
                "cancelled external CI must hand off cleanly once re-run passes"
            );

            {
                let st = state.lock().unwrap();
                assert!(
                    st.rework_triggers.is_empty(),
                    "cancelled external CI must NOT trigger spurious code rework"
                );
                assert!(st.external_ci_inspect_calls >= 2);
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
}

/// Regression (Fix #39): when `/tsf rework` cancels an in-flight `Check` run after an earlier
/// SHA already passed `Check` (`last_check_conclusion == Some(Success)`), the workflow MUST NOT
/// enqueue downstream `Adversarial` or `AutomatedReview` for the cancelled/unchecked SHA and
/// MUST proceed directly to `Rework`.
#[tokio::test]
async fn slash_rework_cancelling_check_skips_stale_downstream_verification_and_runs_rework() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let sha1 = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111".to_string();
    let sha2 = "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222".to_string();
    let sha3 = "cccc3333cccc3333cccc3333cccc3333cccc3333".to_string();

    let blocked_check_started = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(RegressionTestState {
        implement_proposals: VecDeque::from([
            RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "feat: initial pass".into(),
                summary_md: "Impl.".into(),
                evidence_md: "Tested.".into(),
                merge_danger_md: "Low.".into(),
                change_kind: ChangeKind::NewFeature,
                review_replies: vec![],
            }),
            RunProposal::CodeChange(CodeChangeProposal {
                pr_title: "fix: rework pass".into(),
                summary_md: "Reworked.".into(),
                evidence_md: "Tested.".into(),
                merge_danger_md: "Low.".into(),
                change_kind: ChangeKind::Bugfix,
                review_replies: vec![],
            }),
        ]),
        publish_code_change_behavior: Some(PublishCodeChangeBehavior::Succeed {
            head_sha: sha1.clone(),
            pr_number: 844,
        }),
        check_outcomes: VecDeque::from([(true, None), (true, None)]),
        external_ci_evaluations: VecDeque::from([
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::AllGreen { passed_count: 6 },
                pr_closed: false,
                observed_head_sha: Some(sha1.clone()),
            },
            InspectExternalCiOutput {
                evaluation: ExternalCiEvaluation::AllGreen { passed_count: 6 },
                pr_closed: false,
                observed_head_sha: Some(sha3.clone()),
            },
        ]),
        block_check_sha: Some(sha2.clone()),
        blocked_check_started: blocked_check_started.clone(),
        ..Default::default()
    }));

    let (mut orch_worker, mut runner_worker, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedRegressionActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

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

            let wi_id = workitem_issue_workflow_id("mikeacjones", "demo", 799);
            let mut ready_sig = make_signal("d-ready-799", "issues", "labeled", Some(799), None);
            ready_sig.label = Some("tsf:ready".into());
            ready_sig.has_tsf_ready_label = Some(true);

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wi_id),
                    WorkItemWorkflow::on_trigger,
                    ready_sig,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id).build(),
                )
                .await
                .unwrap();

            // 1. Wait for sha1 to complete Check + Review -> awaiting_human_review.
            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review"
                    && snap.active_head_sha.as_deref() == Some(sha1.as_str())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // 2. Push sha2 (blocked in Check) and wait until Check is actively running on sha2.
            {
                let mut st = state.lock().unwrap();
                st.publish_code_change_behavior = Some(PublishCodeChangeBehavior::Succeed {
                    head_sha: sha3.clone(),
                    pr_number: 844,
                });
            }
            let mut sync_sig =
                make_signal("d-sync-sha2", "pull_request", "synchronize", Some(799), Some(844));
            sync_sig.head_sha = Some(sha2.clone());
            handle
                .signal(WorkItemWorkflow::on_trigger, sync_sig, WorkflowSignalOptions::default())
                .await
                .unwrap();

            for _ in 0..100 {
                if blocked_check_started.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                blocked_check_started.load(Ordering::SeqCst),
                "Check on sha2 must have started before /tsf rework"
            );

            // 3. Post `/tsf rework` while Check on sha2 is in flight!
            let mut rw_sig =
                make_signal("d-slash-rework-799", "issue_comment", "created", Some(799), Some(844));
            rw_sig.comment_body = Some("/tsf rework fix musl runtime_test failure".into());
            handle
                .signal(WorkItemWorkflow::on_trigger, rw_sig, WorkflowSignalOptions::default())
                .await
                .unwrap();

            // 4. Workflow MUST skip Review/Adversarial for cancelled sha2, run Rework -> sha3 -> handoff.
            let mut landed_sha3 = false;
            for _ in 0..150 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review"
                    && snap.active_head_sha.as_deref() == Some(sha3.as_str())
                {
                    landed_sha3 = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(landed_sha3, "rework after cancelled Check must land sha3 cleanly");

            let observed_reviews = state.lock().unwrap().observed_review_head_shas.clone();
            assert!(
                !observed_reviews.iter().any(|s| s == &sha2),
                "cancelled/unchecked sha2 MUST NEVER be sent to AutomatedReview! observed={observed_reviews:?}"
            );
            assert!(
                observed_reviews.iter().any(|s| s == &sha3),
                "reworked sha3 must be reviewed after passing Check; observed={observed_reviews:?}"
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
}
