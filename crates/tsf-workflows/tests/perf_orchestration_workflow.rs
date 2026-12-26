#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

//! Workflow & Temporal replay tests for Track 2 performance orchestration (`#109`, Spec §3.3 & §3.4):
//! 1. `p2-skip-green-check-on-retry-v2`: skips redundant `tsf/check` on Brake-only `/tsf retry`
//!    when `(head_sha, base_sha, contract_sha256, perf_sha, toolchain_fp)` all match, and re-runs
//!    `tsf/check` whenever `base_sha` or `perf_sha` drifts.
//! 2. Shared post-review polish slot (`p2-per-pr-perf-optimize-v1`): selects `Optimize` when
//!    `PerfEvidenceSnapshot` indicates `optimize_enabled && !eligible_optimize_guards.is_empty()`,
//!    consumes `polish_attempted_this_epoch` BEFORE dispatching the child RunWorkflow so a `Noop`
//!    or failure never loops or falls through to `Simplify`.
//! 3. Accepted `Optimize` commit (`OptimizeStatus::Optimized`) publishes via
//!    `PublishImplementEffects` (`task_role: Some(AgentTaskRole::Optimize)`), re-enters full
//!    `Check -> AdversarialVerify -> AutomatedReview`, and hands off without a second polish pass.
//! 4. Non-perf PRs continue to run `Simplify` (never `Optimize`).
//! 5. Replay determinism verification via `WorkflowReplayer`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowFetchHistoryOptions, WorkflowHistory, WorkflowQueryOptions,
    WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::workflow_replayer::{WorkflowReplayer, WorkflowReplayerOptions};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, CheckTier, PerfDirection, PerfGuardMode, RunnerPool};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::fault::{CheckRunConclusion, FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, OptimizeOutcomeProposal, OptimizeStatus,
    ReviewVerdictProposal, RunProposal, SimplifyOutcomeProposal,
};
use tsf_policy::perf_guard::{PerfGuardVerdict, compute_perf_fingerprint};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApplyJudgementCallDispositionsInput, ApplyJudgementCallDispositionsOutput,
    AutonomousMergeDisposition, ExecuteAdversarialStage1Input, ExecuteAdversarialStage1Output,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteAutonomousMergeInput,
    ExecuteAutonomousMergeOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchOpenReviewThreadsInput, FetchOpenReviewThreadsOutput, FetchReviewContextInput,
    FetchReviewContextOutput, FetchWorkItemContextInput, FetchWorkItemContextOutput,
    ImplementEffectKind, LookupBaseCheckCacheInput, PerfEvidenceSnapshot, PerfGuardResult,
    PublishAdversarialEffectsInput, PublishAdversarialEffectsOutput, PublishCheckEffectsInput,
    PublishCheckEffectsOutput, PublishImplementEffectsInput, PublishImplementEffectsOutput,
    PublishReviewEffectsInput, PublishReviewEffectsOutput, PublishRunEffectsInput,
    PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput, ReviewEffectKind,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemCarryOverState, WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput,
    WorkItemWorkflowSnapshot, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

#[derive(Clone)]
struct ScriptedCheckReply {
    passed: bool,
    adversarial_enabled: bool,
    perf_evidence: Option<PerfEvidenceSnapshot>,
}

type ScriptedOptimizeReply = Result<(OptimizeOutcomeProposal, Option<String>, Option<String>), FaultCode>;
type ScriptedSimplifyReply = Result<(SimplifyOutcomeProposal, Option<String>), FaultCode>;

#[derive(Default)]
struct PerfTestState {
    check_queue: VecDeque<ScriptedCheckReply>,
    observed_check_inputs: Vec<ExecuteCheckRunInput>,
    observed_adversarial_shas: Vec<String>,
    observed_agent_inputs: Vec<ExecuteAgentRunInput>,
    published_implements: Vec<PublishImplementEffectsInput>,
    published_reviews: Vec<PublishReviewEffectsInput>,
    automerge_calls: Vec<ExecuteAutonomousMergeInput>,
    optimize_queue: VecDeque<ScriptedOptimizeReply>,
    simplify_queue: VecDeque<ScriptedSimplifyReply>,
    fail_next_review_auth: bool,
    current_contract: Option<(VerificationContract, String)>,
    next_landed_sha: Option<String>,
    pr_number: u64,
    pr_head_sha: String,
    pr_base_sha: String,
    pr_is_draft: bool,
}

#[derive(Clone)]
struct ScriptedPerfActivities {
    state: Arc<Mutex<PerfTestState>>,
}

#[activities]
impl ScriptedPerfActivities {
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
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let scripted = {
            let mut st = self.state.lock().unwrap();
            if !input.is_base_check {
                st.observed_check_inputs.push(input.clone());
                st.check_queue.pop_front().unwrap_or(ScriptedCheckReply {
                    passed: true,
                    adversarial_enabled: false,
                    perf_evidence: None,
                })
            } else {
                ScriptedCheckReply {
                    passed: true,
                    adversarial_enabled: false,
                    perf_evidence: None,
                }
            }
        };

        let perf_results = scripted
            .perf_evidence
            .as_ref()
            .map(|e| e.results.clone())
            .unwrap_or_default();

        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: scripted.passed,
            check_config_sha: "cfg-perf-v1".into(),
            flaky_reruns_allowed: 0,
            failing_step: (!scripted.passed).then(|| "perf-guard".into()),
            exit_code: Some(if scripted.passed { 0 } else { 1 }),
            raw_excerpt: if scripted.passed { "ok".into() } else { "regressed".into() },
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 15,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 1_000,
            finished_at_ms: 1_015,
            adversarial_enabled: scripted.adversarial_enabled,
            force_human_merge: false,
            policy_floor_relaxations: vec![],
            forbidden_path_failure: None,
            climb_measurement: None,
            executed_tests: Some(12),
            perf_guard_results: perf_results,
            perf_evidence: scripted.perf_evidence,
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
        self.state
            .lock()
            .unwrap()
            .observed_adversarial_shas
            .push(input.head_sha.clone());
        Ok(ExecuteAdversarialStage1Output {
            run_id: input.run_id,
            passed: true,
            evaluated_change_kind: ChangeKind::Refactor,
            untested_exempt: false,
            base_executed_tests: Some(10),
            head_executed_tests: Some(12),
            red_on_base_exit_code: None,
            red_on_base_classification: None,
            deleted_assertions: vec![],
            newly_added_skips: vec![],
            transplanted_test_paths: vec![],
            expect_fail_on_base_results: vec![],
            summary: "Stage-1 adversarial passed".into(),
            failure_reasons: vec![],
            raw_excerpt: "ok".into(),
            force_human_merge: false,
            policy_floor_relaxations: vec![],
            forbidden_path_failure: None,
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            archive_path: None,
            duration_ms: 10,
            started_at_ms: 1_500,
            finished_at_ms: 1_510,
            stage2_required: false,
            stage2_ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishAdversarialEffects)]
    async fn publish_adversarial_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishAdversarialEffectsInput,
    ) -> Result<PublishAdversarialEffectsOutput, ActivityError> {
        Ok(PublishAdversarialEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(701),
            ledger_recorded: true,
            event_recorded: true,
            pinned_comment_id: Some(77),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.observed_agent_inputs.push(input.clone());

        match input.role {
            AgentTaskRole::Implement | AgentTaskRole::Rework => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: "feat: shelfcore search".into(),
                    summary_md: "Implemented search.".into(),
                    evidence_md: "Tests passed.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::NewFeature,
                    review_replies: vec![],
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some(format!("/tmp/runs/{}/workspace.bundle", input.run_id)),
                proposal_path: Some(format!("/tmp/runs/{}/proposal.json", input.run_id)),
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 2,
                usage: UsageStats::default(),
                duration_ms: 20,
                started_at_ms: 1_000,
                finished_at_ms: 1_020,
            }),
            AgentTaskRole::AutomatedReview => {
                if st.fail_next_review_auth {
                    st.fail_next_review_auth = false;
                    return Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: false,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        observed_model_family: Some(tsf_policy::harness::ModelFamily::OpenAi),
                        rebind_cli_slot: None,
                        proposal: None,
                        failure_bucket: Some(FailureBucket::PolicyStop),
                        fault_code: Some(FaultCode::AuthFailed),
                        error_detail: Some("simulated review auth failure".into()),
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
                        num_turns: 0,
                        usage: UsageStats::default(),
                        duration_ms: 10,
                        started_at_ms: 2_000,
                        finished_at_ms: 2_010,
                    });
                }
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Codex),
                    model: Some("gpt-6.3-astra".into()),
                    observed_model_family: Some(tsf_policy::harness::ModelFamily::OpenAi),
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
                    proposal_path: Some(format!("/tmp/runs/{}/proposal.json", input.run_id)),
                    transcript_path: None,
                    hooks_path: None,
                    manifest_path: None,
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 1,
                    usage: UsageStats::default(),
                    duration_ms: 20,
                    started_at_ms: 2_000,
                    finished_at_ms: 2_020,
                })
            }
            AgentTaskRole::Optimize => {
                let next = st.optimize_queue.pop_front().unwrap_or_else(|| {
                    Ok((
                        OptimizeOutcomeProposal {
                            status: OptimizeStatus::Noop,
                            target_guard: "shelfcore-search-queries".into(),
                            summary: "No further material speedup found.".into(),
                            hypothesis: None,
                            changes_made: vec![],
                            before_value: None,
                            after_value: None,
                        },
                        None,
                        None,
                    ))
                });
                match next {
                    Ok((prop, bundle_path_override, landed_sha)) => {
                        let bundle_path = if prop.status == OptimizeStatus::Optimized {
                            if let Some(sha) = landed_sha {
                                st.next_landed_sha = Some(sha);
                            }
                            bundle_path_override.or_else(|| {
                                Some(format!("/tmp/runs/{}/workspace-opt.bundle", input.run_id))
                            })
                        } else {
                            None
                        };
                        Ok(ExecuteAgentRunOutput {
                            run_id: input.run_id,
                            succeeded: true,
                            harness: Some(HarnessKind::Agy),
                            model: Some("gemini-4-neon-high".into()),
                            observed_model_family: None,
                            rebind_cli_slot: None,
                            proposal: Some(RunProposal::OptimizeOutcome(prop)),
                            failure_bucket: None,
                            fault_code: None,
                            error_detail: None,
                            quota_exhausted_reset_ms: None,
                            runner_failure: None,
                            disk_floor_refused: None,
                            bundle_path,
                            proposal_path: Some(format!("/tmp/runs/{}/proposal.json", input.run_id)),
                            transcript_path: None,
                            hooks_path: None,
                            manifest_path: None,
                            staged_artifact_ids: vec![],
                            discoveries_recorded: 0,
                            num_turns: 2,
                            usage: UsageStats::default(),
                            duration_ms: 25,
                            started_at_ms: 2_500,
                            finished_at_ms: 2_525,
                        })
                    }
                    Err(fault) => Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: false,
                        harness: Some(HarnessKind::Agy),
                        model: Some("gemini-4-neon-high".into()),
                        observed_model_family: None,
                        rebind_cli_slot: None,
                        proposal: None,
                        failure_bucket: Some(FailureBucket::TaskFailure),
                        fault_code: Some(fault),
                        error_detail: Some(format!("scripted optimize failure: {}", fault.as_str())),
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
                        duration_ms: 15,
                        started_at_ms: 2_500,
                        finished_at_ms: 2_515,
                    }),
                }
            }
            AgentTaskRole::Simplify => {
                let next = st.simplify_queue.pop_front().unwrap_or_else(|| {
                    Ok((
                        SimplifyOutcomeProposal {
                            changed: false,
                            summary: "No net-less-code simplification opportunities found.".into(),
                            changes_made: vec![],
                        },
                        None,
                    ))
                });
                match next {
                    Ok((prop, landed_sha)) => {
                        let bundle_path = if prop.changed {
                            st.next_landed_sha =
                                Some(landed_sha.unwrap_or_else(|| "sha-simplified".into()));
                            Some(format!("/tmp/runs/{}/workspace-simp.bundle", input.run_id))
                        } else {
                            None
                        };
                        Ok(ExecuteAgentRunOutput {
                            run_id: input.run_id,
                            succeeded: true,
                            harness: Some(HarnessKind::Agy),
                            model: Some("gemini-4-neon-high".into()),
                            observed_model_family: None,
                            rebind_cli_slot: None,
                            proposal: Some(RunProposal::SimplifyOutcome(prop)),
                            failure_bucket: None,
                            fault_code: None,
                            error_detail: None,
                            quota_exhausted_reset_ms: None,
                            runner_failure: None,
                            disk_floor_refused: None,
                            bundle_path,
                            proposal_path: Some(format!("/tmp/runs/{}/proposal.json", input.run_id)),
                            transcript_path: None,
                            hooks_path: None,
                            manifest_path: None,
                            staged_artifact_ids: vec![],
                            discoveries_recorded: 0,
                            num_turns: 1,
                            usage: UsageStats::default(),
                            duration_ms: 15,
                            started_at_ms: 2_600,
                            finished_at_ms: 2_615,
                        })
                    }
                    Err(fault) => Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: false,
                        harness: Some(HarnessKind::Agy),
                        model: Some("gemini-4-neon-high".into()),
                        observed_model_family: None,
                        rebind_cli_slot: None,
                        proposal: None,
                        failure_bucket: Some(FailureBucket::TaskFailure),
                        fault_code: Some(fault),
                        error_detail: Some(format!("scripted simplify failure: {}", fault.as_str())),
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
                        duration_ms: 15,
                        started_at_ms: 2_600,
                        finished_at_ms: 2_615,
                    }),
                }
            }
            other => panic!("unexpected agent role: {other:?}"),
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
            container_removed: true,
            detail: input.error_detail,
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
        let (vc, c_sha, base_sha) = {
            let st = self.state.lock().unwrap();
            let (vc, sha) = match &st.current_contract {
                Some((c, s)) => (Some(c.clone()), Some(s.clone())),
                None => (None, None),
            };
            let base = if st.pr_base_sha.is_empty() {
                "base-111111111111".into()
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
            branch_name: format!("tsf/issue-{}-perf", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: body,
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256: c_sha,
            verification_contract: vc,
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
                let head_sha = st
                    .next_landed_sha
                    .take()
                    .unwrap_or_else(|| "head-111111111111".into());
                let pr_number = if st.pr_number == 0 { 109 } else { st.pr_number };
                st.pr_number = pr_number;
                st.pr_head_sha = head_sha.clone();
                st.pr_base_sha = base_sha.clone();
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
                    published_repos: vec![],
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
                published_repos: vec![],
                force_human_merge: false,
            }),
        }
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

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        let (head_sha, base_sha, is_draft, vc, c_sha) = {
            let st = self.state.lock().unwrap();
            let (vc, sha) = match &st.current_contract {
                Some((c, s)) => (Some(c.clone()), Some(s.clone())),
                None => (None, None),
            };
            (
                st.pr_head_sha.clone(),
                st.pr_base_sha.clone(),
                st.pr_is_draft,
                vc,
                sha,
            )
        };
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: format!("PR_{}", input.pr_number),
            pr_title: "feat: shelfcore search".into(),
            pr_state: "open".into(),
            head_branch: "tsf/issue-109-perf".into(),
            head_sha,
            base_branch: "main".into(),
            base_sha,
            pr_is_draft: is_draft,
            has_tsf_review_label: false,
            changed_paths: vec!["ShelfCore/Sources/SearchIndex.swift".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Ticket spec\nImprove search.".into(),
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
        st.published_reviews.push(input.clone());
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
            ReviewEffectKind::HandoffToHumanReview { .. } => (None, true),
            _ => (None, false),
        };
        if handoff {
            st.pr_is_draft = false;
        }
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
        _input: FetchOpenReviewThreadsInput,
    ) -> Result<FetchOpenReviewThreadsOutput, ActivityError> {
        Ok(Default::default())
    }

    #[activity(definition = tsf_workflows::activities::ApplyJudgementCallDispositions)]
    async fn apply_judgement_call_dispositions(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ApplyJudgementCallDispositionsInput,
    ) -> Result<ApplyJudgementCallDispositionsOutput, ActivityError> {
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

    #[activity(definition = tsf_workflows::activities::ExecuteAutonomousMerge)]
    async fn execute_autonomous_merge(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAutonomousMergeInput,
    ) -> Result<ExecuteAutonomousMergeOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.automerge_calls.push(input.clone());
        st.pr_is_draft = false;
        Ok(ExecuteAutonomousMergeOutput {
            run_id: input.run_id,
            disposition: AutonomousMergeDisposition::Merged {
                merge_commit_sha: "merged-sha-999".into(),
                undrafted: true,
                companion_merged_prs: vec![],
                retro_watermark_dispatched: None,
            },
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

fn spawn_workers<S>(
    env: &WorkflowEnvironment<S>,
    acts: ScriptedPerfActivities,
) -> (
    Worker,
    Worker,
    impl FnOnce(),
    impl FnOnce(),
) {
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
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
    let orch = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let runner = Worker::new(&runtime, client, runner_opts).unwrap();
    let orch_sd = orch.shutdown_handle();
    let runner_sd = runner.shutdown_handle();
    (orch, runner, orch_sd, runner_sd)
}

fn delivery_input(wf_id: &str, autonomy_mode: AutonomyMode) -> WorkItemWorkflowInput {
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
        autonomy_mode,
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

fn make_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: cmd.into(),
            tier: CheckTier::Host,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["ShelfCore/**".into()],
        must_not_modify_globs: vec!["ShelfCore/Tests/PerfBudgetTests/**".into()],
        behavioral_criteria: vec!["Search stays accurate and fast.".into()],
    }
}

fn make_perf_evidence(
    base_sha: &str,
    head_sha: &str,
    perf_config_sha: &str,
    harness_tree_sha: &str,
    optimize_enabled: bool,
    eligible_guards: Vec<&str>,
) -> PerfEvidenceSnapshot {
    let fp = compute_perf_fingerprint(base_sha, perf_config_sha, harness_tree_sha);
    let results = vec![PerfGuardResult {
        name: "shelfcore-search-queries".into(),
        direction: PerfDirection::LowerIsBetter,
        mode: PerfGuardMode::Advisory,
        baseline_median: 12.0,
        candidate_median: 14.0,
        delta: 2.0,
        rel_delta: 2.0 / 12.0,
        tolerance: 1.0,
        unit: "queries".into(),
        verdict: PerfGuardVerdict::AdvisoryRegression,
        paired: false,
        baseline_samples: vec![12.0],
        candidate_samples: vec![14.0],
        optimize_eligible: !eligible_guards.is_empty(),
    }];
    PerfEvidenceSnapshot {
        base_sha: base_sha.into(),
        head_sha: head_sha.into(),
        perf_config_sha: perf_config_sha.into(),
        harness_tree_sha: harness_tree_sha.into(),
        perf_fingerprint: Some(fp),
        results,
        optimize_enabled,
        eligible_optimize_guards: eligible_guards.into_iter().map(String::from).collect(),
        optimize_min_gain_rel: Some(0.10),
    }
}

fn ready_signal(delivery_id: &str, issue_number: u64) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery_id.into(),
        event_type: "issues".into(),
        action: Some("labeled".into()),
        sender: Some("mikeacjones".into()),
        payload_summary: "tsf:ready".into(),
        issue_number: Some(issue_number),
        by_human: Some(true),
        label: Some("tsf:ready".into()),
        has_tsf_ready_label: Some(true),
        ..Default::default()
    }
}

fn comment_signal(delivery_id: &str, issue_number: u64, body: &str) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery_id.into(),
        event_type: "issue_comment".into(),
        action: Some("created".into()),
        sender: Some("mikeacjones".into()),
        payload_summary: body.into(),
        issue_number: Some(issue_number),
        by_human: Some(true),
        comment_body: Some(body.into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn skip_check_v2_skips_when_all_match_and_reruns_on_base_or_perf_drift() {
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

    let contract = make_contract("swift test");
    let state = Arc::new(Mutex::new(PerfTestState {
        check_queue: VecDeque::from([
            // Case A: initial green check with perf evidence at base-v1
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-v1",
                    "head-v1",
                    "perf-cfg-1",
                    "harness-1",
                    false,
                    vec![],
                )),
            },
            // Case B: initial green check at base-b1, then re-run check at base-b2
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-b1",
                    "head-b1",
                    "perf-cfg-1",
                    "harness-1",
                    false,
                    vec![],
                )),
            },
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-b2",
                    "head-b1",
                    "perf-cfg-1",
                    "harness-1",
                    false,
                    vec![],
                )),
            },
            // Case C: carried perf_sha drift forces re-run
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-c1",
                    "head-c1",
                    "perf-cfg-2",
                    "harness-2",
                    false,
                    vec![],
                )),
            },
        ]),
        current_contract: Some((contract, "contract-sha-v1".into())),
        fail_next_review_auth: true,
        next_landed_sha: Some("head-v1".into()),
        pr_base_sha: "base-v1".into(),
        pr_is_draft: true,
        ..Default::default()
    }));

    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedPerfActivities {
            state: Arc::clone(&state),
        },
    );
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

            // --- Case A: All 5 v2 keys match -> /tsf retry SKIPS redundant tsf/check ---
            let wf_a = workitem_issue_workflow_id("mikeacjones", "demo", 1091);
            let handle_a = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_a, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1091-ready", 1091),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_a).build(),
                )
                .await
                .unwrap();

            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::AuthFailed) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(state.lock().unwrap().observed_check_inputs.len(), 1);

            handle_a
                .signal(
                    WorkItemWorkflow::on_trigger,
                    comment_signal("d-1091-retry", 1091, "/tsf retry"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut snap_a = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 2 && snap.phase_label == "awaiting_human_review" {
                    snap_a = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_a = snap_a.expect("Case A must resume and reach awaiting_human_review");
            assert_eq!(snap_a.completed_check_runs, 1);
            assert_eq!(
                state.lock().unwrap().observed_check_inputs.len(),
                1,
                "v2 must skip tsf/check when head_sha, base_sha, contract_sha256, perf_sha, toolchain_fp all match"
            );
            handle_a
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_a.get_result(Default::default()).await.unwrap();

            // --- Case B: base_sha advances from base-b1 -> base-b2 -> /tsf retry MUST re-run tsf/check ---
            {
                let mut st = state.lock().unwrap();
                st.observed_check_inputs.clear();
                st.fail_next_review_auth = true;
                st.next_landed_sha = Some("head-b1".into());
                st.pr_base_sha = "base-b1".into();
                st.pr_number = 0;
                st.pr_is_draft = true;
            }
            let wf_b = workitem_issue_workflow_id("mikeacjones", "demo", 1092);
            let handle_b = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_b, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1092-ready", 1092),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_b).build(),
                )
                .await
                .unwrap();

            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::AuthFailed) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(state.lock().unwrap().observed_check_inputs.len(), 1);

            // Advance base_sha on main before /tsf retry!
            state.lock().unwrap().pr_base_sha = "base-b2".into();
            handle_b
                .signal(
                    WorkItemWorkflow::on_trigger,
                    comment_signal("d-1092-retry", 1092, "/tsf retry"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut snap_b = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 2 && snap.phase_label == "awaiting_human_review" {
                    snap_b = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_b = snap_b.expect("Case B must re-run Check and reach awaiting_human_review");
            assert_eq!(snap_b.completed_check_runs, 2);
            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.observed_check_inputs.len(),
                    2,
                    "v2 must re-run tsf/check when base_sha changed"
                );
                assert_eq!(
                    st.observed_check_inputs[1].base_sha.as_deref(),
                    Some("base-b2"),
                    "re-run Check must receive refreshed base_sha"
                );
            }
            handle_b
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_b.get_result(Default::default()).await.unwrap();

            // --- Case C: perf_sha drift in carried state -> /tsf retry MUST re-run tsf/check ---
            {
                let mut st = state.lock().unwrap();
                st.observed_check_inputs.clear();
                st.fail_next_review_auth = false;
                st.pr_base_sha = "base-c1".into();
                st.pr_head_sha = "head-c1".into();
                st.pr_number = 777;
                st.pr_is_draft = true;
            }
            let wf_c = workitem_issue_workflow_id("mikeacjones", "demo", 1093);
            let mut input_c = delivery_input(&wf_c, AutonomyMode::HumanMerge);
            input_c.carried_state = Some(WorkItemCarryOverState {
                active_head_sha: Some("head-c1".into()),
                last_base_sha: Some("base-c1".into()),
                last_pr_number: Some(777),
                last_issue_number: Some(1093),
                branch_name: Some("tsf/issue-1093-perf".into()),
                pr_is_draft: true,
                halted: true,
                epoch_id: 1,
                contract_sha256: Some("contract-sha-v1".into()),
                verification_contract: Some(make_contract("swift test")),
                last_green_check_sha: Some("head-c1".into()),
                last_green_check_contract_sha256: Some("contract-sha-v1".into()),
                last_green_check_base_sha: Some("base-c1".into()),
                // Drifted perf_sha vs last_perf_evidence's fingerprint!
                last_green_check_perf_sha: Some("stale-perf-fingerprint".into()),
                last_perf_evidence: Some(make_perf_evidence(
                    "base-c1",
                    "head-c1",
                    "perf-cfg-2",
                    "harness-2",
                    false,
                    vec![],
                )),
                ..Default::default()
            });
            let handle_c = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    input_c,
                    WorkItemWorkflow::on_trigger,
                    comment_signal("d-1093-retry", 1093, "/tsf retry"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_c).build(),
                )
                .await
                .unwrap();

            let mut snap_c = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_c
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 2 && snap.phase_label == "awaiting_human_review" {
                    snap_c = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_c = snap_c.expect("Case C must re-run Check on perf_sha drift");
            assert_eq!(snap_c.completed_check_runs, 1);
            assert_eq!(
                state.lock().unwrap().observed_check_inputs.len(),
                1,
                "v2 must re-run tsf/check when perf_sha drifted"
            );

            handle_c
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_c.get_result(Default::default()).await.unwrap();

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
async fn shared_polish_slot_optimize_noop_and_failure_consume_slot_without_simplify_or_loop() {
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

    let contract = make_contract("swift test");
    let state = Arc::new(Mutex::new(PerfTestState {
        check_queue: VecDeque::from([
            // Sub-case A: perf evidence triggers Optimize -> returns Noop
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-opt-a",
                    "head-opt-a",
                    "perf-cfg-a",
                    "harness-a",
                    true,
                    vec!["shelfcore-search-queries"],
                )),
            },
            // Sub-case B: perf evidence triggers Optimize -> fails with TimeoutExceeded in AutonomousSquash
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: true,
                perf_evidence: Some(make_perf_evidence(
                    "base-opt-b",
                    "head-opt-b",
                    "perf-cfg-b",
                    "harness-b",
                    true,
                    vec!["shelfcore-search-queries"],
                )),
            },
        ]),
        optimize_queue: VecDeque::from([
            Ok((
                OptimizeOutcomeProposal {
                    status: OptimizeStatus::Noop,
                    target_guard: "shelfcore-search-queries".into(),
                    summary: "No safe optimization improves query count over head_sha.".into(),
                    hypothesis: None,
                    changes_made: vec![],
                    before_value: None,
                    after_value: None,
                },
                None,
                None,
            )),
            Err(FaultCode::TimeoutExceeded),
        ]),
        current_contract: Some((contract, "contract-opt-1".into())),
        next_landed_sha: Some("head-opt-a".into()),
        pr_base_sha: "base-opt-a".into(),
        pr_is_draft: true,
        ..Default::default()
    }));

    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedPerfActivities {
            state: Arc::clone(&state),
        },
    );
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

            // --- Sub-case A: Optimize(Noop) consumes polish slot -> zero Simplify, hands off, forced /tsf review does NOT re-polish ---
            let wf_a = workitem_issue_workflow_id("mikeacjones", "demo", 1094);
            let handle_a = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_a, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1094-ready", 1094),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_a).build(),
                )
                .await
                .unwrap();

            let mut snap_a = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    snap_a = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_a = snap_a.expect("Optimize(Noop) must proceed to awaiting_human_review");
            assert!(!snap_a.halted);
            assert_eq!(snap_a.completed_simplify_runs, 0);
            {
                let st = state.lock().unwrap();
                assert!(!st.pr_is_draft);
                let opt_inputs: Vec<_> = st
                    .observed_agent_inputs
                    .iter()
                    .filter(|i| i.role == AgentTaskRole::Optimize)
                    .collect();
                let simp_count = st
                    .observed_agent_inputs
                    .iter()
                    .filter(|i| i.role == AgentTaskRole::Simplify)
                    .count();
                assert_eq!(opt_inputs.len(), 1, "Optimize must execute exactly once");
                assert_eq!(
                    simp_count, 0,
                    "Simplify must NEVER run after Optimize in the same epoch"
                );
                let opt_in = opt_inputs[0];
                assert_eq!(opt_in.tier, RoutingTier::Standard);
                assert!(opt_in.immutable_globs.iter().any(|g| g == ".tsf.toml"));
                assert!(
                    opt_in
                        .immutable_globs
                        .iter()
                        .any(|g| g == "ShelfCore/Tests/PerfBudgetTests/**")
                );
                assert!(opt_in.system_prompt.contains("shelfcore-search-queries"));
                assert!(opt_in.system_prompt.contains("actor isolation"));
                assert!(opt_in.system_prompt.contains("head-opt-a"));
                assert!(opt_in.prompt.contains("shelfcore-search-queries"));
                assert!(opt_in.prompt.contains("advisory_regression"));
            }

            // Force another AutomatedReview in the SAME epoch -> polish slot already consumed!
            handle_a
                .signal(
                    WorkItemWorkflow::on_trigger,
                    comment_signal("d-1094-review", 1094, "/tsf review"),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| matches!(
                            i.role,
                            AgentTaskRole::Optimize | AgentTaskRole::Simplify
                        ))
                        .count(),
                    1,
                    "pre-dispatch polish_attempted_this_epoch must prevent any second polish run in the same epoch"
                );
            }

            handle_a
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_a.get_result(Default::default()).await.unwrap();

            // --- Sub-case B: Optimize failure degrades gracefully without halting, never runs Simplify, and proceeds to AutonomousMerge ---
            {
                let mut st = state.lock().unwrap();
                st.observed_agent_inputs.clear();
                st.automerge_calls.clear();
                st.next_landed_sha = Some("head-opt-b".into());
                st.pr_base_sha = "base-opt-b".into();
                st.pr_number = 0;
                st.pr_is_draft = true;
            }
            let wf_b = workitem_issue_workflow_id("mikeacjones", "demo", 1095);
            let handle_b = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_b, AutonomyMode::AutonomousSquash),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1095-ready", 1095),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_b).build(),
                )
                .await
                .unwrap();

            let mut snap_b = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.merged_commit_sha.is_some() {
                    snap_b = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_b = snap_b
                .expect("unpublished Optimize failure must degrade gracefully and proceed to AutonomousMerge");
            assert!(!snap_b.halted, "Optimize failure must never halt a clean PR");
            assert_eq!(snap_b.merged_commit_sha.as_deref(), Some("merged-sha-999"));
            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| i.role == AgentTaskRole::Optimize)
                        .count(),
                    1
                );
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| i.role == AgentTaskRole::Simplify)
                        .count(),
                    0
                );
                assert_eq!(st.automerge_calls.len(), 1);
            }

            handle_b
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_b.get_result(Default::default()).await.unwrap();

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
async fn accepted_optimize_commit_reenters_full_verification_hands_off_once_and_replays_cleanly() {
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

    let contract = make_contract("swift test");
    let state = Arc::new(Mutex::new(PerfTestState {
        check_queue: VecDeque::from([
            // Pass 1 (Implement head-opt-1): triggers Optimize
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: true,
                perf_evidence: Some(make_perf_evidence(
                    "base-1096",
                    "head-opt-1",
                    "perf-cfg-1096",
                    "harness-1096",
                    true,
                    vec!["shelfcore-search-queries"],
                )),
            },
            // Pass 2 (Optimized head-opt-2): STILL has optimize_enabled=true -> must NOT trigger a 2nd polish!
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: true,
                perf_evidence: Some(make_perf_evidence(
                    "base-1096",
                    "head-opt-2",
                    "perf-cfg-1096",
                    "harness-1096",
                    true,
                    vec!["shelfcore-search-queries"],
                )),
            },
        ]),
        optimize_queue: VecDeque::from([Ok((
            OptimizeOutcomeProposal {
                status: OptimizeStatus::Optimized,
                target_guard: "shelfcore-search-queries".into(),
                summary: "Batch-fetch chapter metadata in a single SQLite query.".into(),
                hypothesis: Some("Eliminating N+1 loop cuts query count by 40%.".into()),
                changes_made: vec!["Replaced per-item lookup with single IN (...) query.".into()],
                before_value: Some(14.0),
                after_value: Some(8.0),
            },
            Some("/tmp/runs/opt/workspace.bundle".into()),
            Some("head-opt-2".into()),
        ))]),
        current_contract: Some((contract, "contract-1096".into())),
        next_landed_sha: Some("head-opt-1".into()),
        pr_base_sha: "base-1096".into(),
        pr_is_draft: true,
        ..Default::default()
    }));

    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedPerfActivities {
            state: Arc::clone(&state),
        },
    );
    let client = env.client().clone();
    let local = LocalSet::new();
    let hist_bytes = local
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 1096);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1096-ready", 1096),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            let mut final_snap = None;
            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    final_snap = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap = final_snap.expect("Optimized PR must complete full re-verification and hand off");
            assert_eq!(snap.active_head_sha.as_deref(), Some("head-opt-2"));
            assert_eq!(snap.completed_check_runs, 2);
            assert_eq!(snap.completed_adversarial_runs, 2);
            assert_eq!(snap.completed_review_runs, 2);
            assert_eq!(snap.completed_simplify_runs, 0);
            assert!(!snap.halted);

            {
                let st = state.lock().unwrap();
                assert!(!st.pr_is_draft);
                assert_eq!(
                    st.observed_adversarial_shas,
                    vec!["head-opt-1", "head-opt-2"],
                    "AdversarialVerify must re-run on the optimized commit"
                );
                assert!(
                    st.published_implements
                        .iter()
                        .any(|p| p.task_role == Some(AgentTaskRole::Optimize)),
                    "Optimize commit must publish via PublishImplementEffects with task_role=Optimize"
                );
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| i.role == AgentTaskRole::Optimize)
                        .count(),
                    1,
                    "Optimize must run only once per epoch"
                );
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| i.role == AgentTaskRole::Simplify)
                        .count(),
                    0,
                    "Simplify must never run after Optimize in the same epoch"
                );
                let handoff_shas: Vec<&str> = st
                    .published_reviews
                    .iter()
                    .filter(|r| {
                        matches!(
                            r.effect,
                            ReviewEffectKind::HandoffToHumanReview { .. }
                                | ReviewEffectKind::Verdict {
                                    handoff_to_human_review: true,
                                    ..
                                }
                        )
                    })
                    .map(|r| r.head_sha.as_str())
                    .collect();
                assert_eq!(
                    handoff_shas,
                    vec!["head-opt-2"],
                    "PR must stay Draft through Optimize and hand off once on head-opt-2"
                );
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

    // Replay captured Optimize orchestration history with nondeterminism detection enabled.
    let history = WorkflowHistory::from_json(&hist_bytes).expect("valid Optimize WorkflowHistory");
    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");
    replayer
        .replay_workflow(history)
        .await
        .expect("p2-per-pr-perf-optimize-v1 history must replay cleanly");
}

#[tokio::test]
async fn non_perf_pr_still_runs_simplify_instead_of_optimize() {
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

    let state = Arc::new(Mutex::new(PerfTestState {
        check_queue: VecDeque::from([ScriptedCheckReply {
            passed: true,
            adversarial_enabled: false,
            // perf_guards ran, but [perf_optimize].enabled == false -> must fall back to Simplify!
            perf_evidence: Some(make_perf_evidence(
                "base-nonperf",
                "head-nonperf",
                "perf-cfg-np",
                "harness-np",
                false,
                vec![],
            )),
        }]),
        next_landed_sha: Some("head-nonperf".into()),
        pr_base_sha: "base-nonperf".into(),
        pr_is_draft: true,
        ..Default::default()
    }));

    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedPerfActivities {
            state: Arc::clone(&state),
        },
    );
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 1097);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_id, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1097-ready", 1097),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            let mut final_snap = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    final_snap = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap = final_snap.expect("non-perf PR must complete Simplify and hand off");
            assert_eq!(snap.completed_simplify_runs, 1);
            assert!(!snap.halted);
            {
                let st = state.lock().unwrap();
                assert!(!st.pr_is_draft);
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| i.role == AgentTaskRole::Simplify)
                        .count(),
                    1,
                    "non-perf PR must run Simplify"
                );
                assert_eq!(
                    st.observed_agent_inputs
                        .iter()
                        .filter(|i| i.role == AgentTaskRole::Optimize)
                        .count(),
                    0,
                    "non-perf PR must never run Optimize"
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

#[tokio::test]
async fn optimize_below_min_gain_rel_or_missing_metrics_skips_publish_and_preserves_green_head() {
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

    let contract = make_contract("swift test");
    let state = Arc::new(Mutex::new(PerfTestState {
        check_queue: VecDeque::from([
            // Case 1: Optimize claims 3.6% gain (14.0 -> 13.5) when min_gain_rel = 10% -> must skip publish!
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-gain-1",
                    "head-gain-1",
                    "perf-cfg-g1",
                    "harness-g1",
                    true,
                    vec!["shelfcore-search-queries"],
                )),
            },
            // Case 2: Optimize omits before_value/after_value -> must skip publish!
            ScriptedCheckReply {
                passed: true,
                adversarial_enabled: false,
                perf_evidence: Some(make_perf_evidence(
                    "base-gain-2",
                    "head-gain-2",
                    "perf-cfg-g2",
                    "harness-g2",
                    true,
                    vec!["shelfcore-search-queries"],
                )),
            },
        ]),
        optimize_queue: VecDeque::from([
            Ok((
                OptimizeOutcomeProposal {
                    status: OptimizeStatus::Optimized,
                    target_guard: "shelfcore-search-queries".into(),
                    summary: "Tiny micro-tweak below min_gain_rel.".into(),
                    hypothesis: Some("Minor tweak".into()),
                    changes_made: vec!["Micro tweak".into()],
                    before_value: Some(14.0),
                    after_value: Some(13.5),
                },
                Some("/tmp/runs/opt-small/workspace.bundle".into()),
                Some("head-gain-1-bad".into()),
            )),
            Ok((
                OptimizeOutcomeProposal {
                    status: OptimizeStatus::Optimized,
                    target_guard: "shelfcore-search-queries".into(),
                    summary: "Unmeasured optimization.".into(),
                    hypothesis: None,
                    changes_made: vec!["Unverified tweak".into()],
                    before_value: None,
                    after_value: None,
                },
                Some("/tmp/runs/opt-unmeasured/workspace.bundle".into()),
                Some("head-gain-2-bad".into()),
            )),
        ]),
        current_contract: Some((contract, "contract-gain-1".into())),
        next_landed_sha: Some("head-gain-1".into()),
        pr_base_sha: "base-gain-1".into(),
        pr_is_draft: true,
        ..Default::default()
    }));

    let (mut orch, mut runner, orch_sd, runner_sd) = spawn_workers(
        &env,
        ScriptedPerfActivities {
            state: Arc::clone(&state),
        },
    );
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

            // --- Case 1: Gain below min_gain_rel (10%) ---
            let wf_1 = workitem_issue_workflow_id("mikeacjones", "demo", 1098);
            let handle_1 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_1, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1098-ready", 1098),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_1).build(),
                )
                .await
                .unwrap();

            let mut snap_1 = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_1
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    snap_1 = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_1 = snap_1.expect("below-threshold Optimize must preserve green head");
            assert!(!snap_1.halted);
            assert_eq!(snap_1.active_head_sha.as_deref(), Some("head-gain-1"));
            {
                let st = state.lock().unwrap();
                let opt_publishes = st
                    .published_implements
                    .iter()
                    .filter(|p| p.task_role == Some(AgentTaskRole::Optimize))
                    .count();
                assert_eq!(
                    opt_publishes, 0,
                    "Optimize below min_gain_rel must NOT overwrite green PR head"
                );
            }
            handle_1
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_1.get_result(Default::default()).await.unwrap();

            // --- Case 2: Missing measured before_value/after_value ---
            {
                let mut st = state.lock().unwrap();
                st.published_implements.clear();
                st.next_landed_sha = Some("head-gain-2".into());
                st.pr_base_sha = "base-gain-2".into();
                st.pr_number = 0;
                st.pr_is_draft = true;
            }
            let wf_2 = workitem_issue_workflow_id("mikeacjones", "demo", 1099);
            let handle_2 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(&wf_2, AutonomyMode::HumanMerge),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-1099-ready", 1099),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_2).build(),
                )
                .await
                .unwrap();

            let mut snap_2 = None;
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_2
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    snap_2 = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_2 = snap_2.expect("unmeasured Optimize must preserve green head");
            assert!(!snap_2.halted);
            assert_eq!(snap_2.active_head_sha.as_deref(), Some("head-gain-2"));
            {
                let st = state.lock().unwrap();
                let opt_publishes = st
                    .published_implements
                    .iter()
                    .filter(|p| p.task_role == Some(AgentTaskRole::Optimize))
                    .count();
                assert_eq!(
                    opt_publishes, 0,
                    "Optimize without measured metrics must NOT overwrite green PR head"
                );
            }
            handle_2
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_2.get_result(Default::default()).await.unwrap();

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
