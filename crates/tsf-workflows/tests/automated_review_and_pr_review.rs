#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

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
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, JudgementCallAction, JudgementCallDisposition,
    JudgementCallDispositionsProposal, ReviewFinding, ReviewVerdictProposal, RunProposal,
    SimplifyOutcomeProposal,
};
use tsf_policy::review::{
    OpenReviewThread, SIMPLIFY_DIFF_VERBATIM_DIRECTIVE, evaluate_review_verdict_conclusion,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::{
    QuietHoursConfig, WorkItemKind, compute_waking_deadline_ms,
};
use tsf_workflows::activities::{
    ApplyJudgementCallDispositionsInput, ApplyJudgementCallDispositionsOutput,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteAutonomousMergeInput,
    ExecuteAutonomousMergeOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchOpenReviewThreadsInput, FetchOpenReviewThreadsOutput, FetchReviewContextInput,
    FetchReviewContextOutput, FetchReworkContextInput, FetchReworkContextOutput,
    FetchWorkItemContextInput, FetchWorkItemContextOutput, ImplementEffectKind,
    LookupBaseCheckCacheInput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    PublishImplementEffectsInput, PublishImplementEffectsOutput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput, PublishRunEffectsInput, PublishRunEffectsOutput,
    ReapOrphanRunInput, ReapOrphanRunOutput, ReconcileOrphanResourcesInput,
    ReconcileOrphanResourcesOutput, ReplayMissedWebhooksInput, ReplayMissedWebhooksOutput,
    ReviewEffectKind, RunHotBackupsInput, RunHotBackupsOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Clone)]
struct ScriptedCodingReply {
    harness: HarnessKind,
    model: String,
    landed_sha: String,
}

#[derive(Default)]
struct ReviewWorkflowTestState {
    coding_queue: VecDeque<ScriptedCodingReply>,
    review_queue: VecDeque<ReviewVerdictProposal>,
    open_threads_queue: VecDeque<FetchOpenReviewThreadsOutput>,
    arbiter_queue: VecDeque<Result<JudgementCallDispositionsProposal, FaultCode>>,
    simplify_queue: VecDeque<Result<(SimplifyOutcomeProposal, Option<String>), FaultCode>>,
    observed_agent_inputs: Vec<ExecuteAgentRunInput>,
    published_reviews: Vec<PublishReviewEffectsInput>,
    published_implements: Vec<PublishImplementEffectsInput>,
    applied_dispositions: Vec<ApplyJudgementCallDispositionsInput>,
    automerge_calls: Vec<ExecuteAutonomousMergeInput>,
    next_landed_sha: Option<String>,
    pr_is_draft: bool,
    handoff_merge_conflict_once: bool,
    pr_has_review_label: bool,
    pr_head_branch: String,
    pr_head_sha: String,
    pr_base_sha: String,
}

#[derive(Clone)]
struct ScriptedReviewWorkflowActivities {
    state: Arc<Mutex<ReviewWorkflowTestState>>,
}

#[activities]
impl ScriptedReviewWorkflowActivities {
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
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-1".into(),
            flaky_reruns_allowed: 1,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "ok".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 10,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 1000,
            finished_at_ms: 1010,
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
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.observed_agent_inputs.push(input.clone());

        match input.role {
            AgentTaskRole::Implement | AgentTaskRole::Rework => {
                let scripted = st.coding_queue.pop_front().unwrap_or(ScriptedCodingReply {
                    harness: HarnessKind::Agy,
                    model: "gemini-4-neon-high".into(),
                    landed_sha: "sha-default".into(),
                });
                st.next_landed_sha = Some(scripted.landed_sha);
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(scripted.harness),
                    model: Some(scripted.model),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                        pr_title: "feat: update".into(),
                        summary_md: "Updated code.".into(),
                        evidence_md: "Tests green.".into(),
                        merge_danger_md: "Low.".into(),
                        change_kind: ChangeKind::Bugfix,
                        review_replies: vec![],
                    })),
                    failure_bucket: None,
                    fault_code: None,
                    error_detail: None,
                    quota_exhausted_reset_ms: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    bundle_path: Some(format!("/tmp/runs/{}/workspace-demo.bundle", input.run_id)),
                    proposal_path: Some(format!("/tmp/runs/{}/proposal.json", input.run_id)),
                    transcript_path: None,
                    hooks_path: None,
                    manifest_path: None,
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 2,
                    usage: UsageStats::default(),
                    duration_ms: 30,
                    started_at_ms: 1000,
                    finished_at_ms: 1030,
                })
            }
            AgentTaskRole::AutomatedReview => {
                let verdict = st
                    .review_queue
                    .pop_front()
                    .unwrap_or(ReviewVerdictProposal {
                        blocking: vec![],
                        judgement_calls: vec![],
                    });
                let (harness, model) = match input.tier {
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Claude,
                        ..
                    } => (HarnessKind::Agy, "gemini-4-carbon-high".to_string()),
                    _ => (HarnessKind::Claude, "opus".to_string()),
                };
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(harness),
                    model: Some(model),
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
                    proposal_path: Some(format!("/tmp/runs/{}/proposal.json", input.run_id)),
                    transcript_path: None,
                    hooks_path: None,
                    manifest_path: None,
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 1,
                    usage: UsageStats::default(),
                    duration_ms: 25,
                    started_at_ms: 2000,
                    finished_at_ms: 2025,
                })
            }
            AgentTaskRole::JudgementCallArbiter => {
                let (harness, model) = match input.tier {
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Claude,
                        ..
                    } => (HarnessKind::Agy, "gemini-4-carbon-high".to_string()),
                    _ => (HarnessKind::Claude, "opus".to_string()),
                };
                match st.arbiter_queue.pop_front() {
                    Some(Ok(prop)) => Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(harness),
                        model: Some(model),
                        observed_model_family: None,
                        rebind_cli_slot: None,
                        proposal: Some(RunProposal::JudgementCallDispositions(prop)),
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
                        started_at_ms: 2100,
                        finished_at_ms: 2120,
                    }),
                    Some(Err(fault)) => {
                        let reset_ms = if fault == FaultCode::QuotaExhausted {
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis() as u64;
                            Some(now_ms + 150)
                        } else {
                            None
                        };
                        Ok(ExecuteAgentRunOutput {
                            run_id: input.run_id,
                            succeeded: false,
                            harness: Some(harness),
                            model: Some(model),
                            observed_model_family: None,
                            rebind_cli_slot: None,
                            proposal: None,
                            failure_bucket: Some(if fault == FaultCode::QuotaExhausted {
                                FailureBucket::PolicyStop
                            } else {
                                FailureBucket::TaskFailure
                            }),
                            fault_code: Some(fault),
                            error_detail: Some(format!(
                                "scripted arbiter failure: {}",
                                fault.as_str()
                            )),
                            quota_exhausted_reset_ms: reset_ms,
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
                            duration_ms: 20,
                            started_at_ms: 2100,
                            finished_at_ms: 2120,
                        })
                    }
                    None => {
                        panic!("unexpected JudgementCallArbiter invocation with empty arbiter_queue")
                    }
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
                            Some(format!("/tmp/runs/{}/workspace-demo.bundle", input.run_id))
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
                            proposal_path: Some(format!(
                                "/tmp/runs/{}/proposal.json",
                                input.run_id
                            )),
                            transcript_path: None,
                            hooks_path: None,
                            manifest_path: None,
                            staged_artifact_ids: vec![],
                            discoveries_recorded: 0,
                            num_turns: 1,
                            usage: UsageStats::default(),
                            duration_ms: 15,
                            started_at_ms: 2200,
                            finished_at_ms: 2215,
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
                        error_detail: Some(format!(
                            "scripted simplify failure: {}",
                            fault.as_str()
                        )),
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
                        started_at_ms: 2200,
                        finished_at_ms: 2215,
                    }),
                }
            }
            other => panic!("unexpected agent role in test: {other:?}"),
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
        let st = self.state.lock().unwrap();
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: "Widget spec".into(),
            issue_body_sha256: compute_issue_body_sha256("Widget spec body"),
            open_blockers: 0,
            base_branch: input.base_branch,
            base_sha: st.pr_base_sha.clone(),
            branch_name: format!("tsf/issue-{}-widget-spec", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "# Ticket\n\nWidget spec body".into(),
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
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
                let sha = st
                    .next_landed_sha
                    .take()
                    .unwrap_or_else(|| "sha-landed".into());
                st.pr_head_sha = sha.clone();
                st.pr_head_branch = branch_name.clone();
                let pr_num = if input.workitem_id.contains("/pr/77") {
                    77
                } else {
                    101
                };
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: true,
                    pr_number: Some(pr_num),
                    pr_url: Some(format!("https://github.com/mikeacjones/demo/pull/{pr_num}")),
                    head_sha: Some(sha),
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

    #[activity(definition = tsf_workflows::activities::FetchReworkContext)]
    async fn fetch_rework_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReworkContextInput,
    ) -> Result<FetchReworkContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        let head_sha = input
            .head_sha_hint
            .unwrap_or_else(|| st.pr_head_sha.clone());
        let base_sha = input
            .base_sha_hint
            .unwrap_or_else(|| st.pr_base_sha.clone());
        Ok(FetchReworkContextOutput {
            pr_number: input.pr_number,
            issue_number: input.issue_number,
            pr_title: "PR under rework".into(),
            pr_is_draft: st.pr_is_draft,
            head_branch: if st.pr_head_branch.is_empty() {
                "feat/human-branch".into()
            } else {
                st.pr_head_branch.clone()
            },
            head_sha,
            base_branch: "main".into(),
            base_sha,
            issue_body_sha256: Some(compute_issue_body_sha256("PR under rework")),
            prompt_packet_md: "# Rework Packet".into(),
            included_prior_attempts: 0,
            included_discoveries: 0,
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
            thrash_detected: false,
            included_invariants: 0,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        let head_sha = input
            .head_sha_hint
            .unwrap_or_else(|| st.pr_head_sha.clone());
        let base_sha = input
            .base_sha_hint
            .unwrap_or_else(|| st.pr_base_sha.clone());
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: format!("PR_node_{}", input.pr_number),
            pr_title: "PR under cold review".into(),
            pr_state: "open".into(),
            pr_is_draft: st.pr_is_draft,
            has_tsf_review_label: st.pr_has_review_label,
            head_branch: if st.pr_head_branch.is_empty() {
                "feat/human-branch".into()
            } else {
                st.pr_head_branch.clone()
            },
            head_sha,
            base_branch: "main".into(),
            base_sha,
            changed_paths: vec![".tsf.toml".into(), "src/lib.rs".into()],
            has_tsf_toml_diff: true,
            prompt_packet_md: "# Cold Automated Review\n\n## Security & Brake Integrity Alert: `.tsf.toml` Modified\n".into(),
            broker_context: Default::default(),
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
        let mut st = self.state.lock().unwrap();
        st.published_reviews.push(input.clone());
        match &input.effect {
            ReviewEffectKind::Verdict {
                verdict,
                handoff_to_human_review,
                ..
            } => {
                let conclusion = evaluate_review_verdict_conclusion(verdict);
                let mut undrafted = false;
                let mut review_requested = false;
                let mut merge_conflict = false;
                if *handoff_to_human_review && verdict.blocking.is_empty() {
                    if st.handoff_merge_conflict_once {
                        st.handoff_merge_conflict_once = false;
                        merge_conflict = true;
                    } else {
                        if st.pr_is_draft {
                            st.pr_is_draft = false;
                            undrafted = true;
                        }
                        review_requested = true;
                    }
                }
                Ok(PublishReviewEffectsOutput {
                    run_id: input.run_id,
                    check_run_id: Some(9001),
                    conclusion: Some(conclusion),
                    review_id: (!verdict.blocking.is_empty() || !verdict.judgement_calls.is_empty())
                        .then_some(8001),
                    undrafted,
                    review_requested,
                    merge_conflict,
                    pinned_comment_id: Some(77),
                })
            }
            ReviewEffectKind::SkipReviewNeutral {
                handoff_to_human_review,
                ..
            } => {
                let undrafted = *handoff_to_human_review && st.pr_is_draft;
                if undrafted {
                    st.pr_is_draft = false;
                }
                Ok(PublishReviewEffectsOutput {
                    run_id: input.run_id,
                    check_run_id: Some(9002),
                    conclusion: Some(CheckRunConclusion::Neutral),
                    review_id: None,
                    undrafted,
                    review_requested: *handoff_to_human_review,
                    merge_conflict: false,
                    pinned_comment_id: Some(77),
                })
            }
            ReviewEffectKind::HandoffToHumanReview { .. } => {
                if st.handoff_merge_conflict_once {
                    st.handoff_merge_conflict_once = false;
                    return Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
                        merge_conflict: true,
                        pinned_comment_id: Some(77),
                    });
                }
                let undrafted = st.pr_is_draft;
                st.pr_is_draft = false;
                Ok(PublishReviewEffectsOutput {
                    run_id: input.run_id,
                    check_run_id: None,
                    conclusion: None,
                    review_id: None,
                    undrafted,
                    review_requested: true,
                    merge_conflict: false,
                    pinned_comment_id: Some(77),
                })
            }
            _ => Ok(PublishReviewEffectsOutput {
                run_id: input.run_id,
                check_run_id: None,
                conclusion: None,
                review_id: None,
                undrafted: false,
                review_requested: false,
                merge_conflict: false,
                pinned_comment_id: Some(77),
            }),
        }
    }

    #[activity(definition = tsf_workflows::activities::FetchOpenReviewThreads)]
    async fn fetch_open_review_threads(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: FetchOpenReviewThreadsInput,
    ) -> Result<FetchOpenReviewThreadsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        Ok(st.open_threads_queue.pop_front().unwrap_or_default())
    }

    #[activity(definition = tsf_workflows::activities::ApplyJudgementCallDispositions)]
    async fn apply_judgement_call_dispositions(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApplyJudgementCallDispositionsInput,
    ) -> Result<ApplyJudgementCallDispositionsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        let accepted = input
            .dispositions
            .iter()
            .filter(|d| d.action == JudgementCallAction::Accept)
            .count() as u32;
        let rework = input
            .dispositions
            .iter()
            .filter(|d| d.action == JudgementCallAction::Rework)
            .count() as u32;
        let escalated = input
            .dispositions
            .iter()
            .filter(|d| d.action == JudgementCallAction::EscalateHuman)
            .count() as u32;
        let superseded = input.superseded_blocking_thread_ids.len() as u32;
        st.applied_dispositions.push(input);
        Ok(ApplyJudgementCallDispositionsOutput {
            accepted_resolved: accepted,
            rework_replied: rework,
            escalated_replied: escalated,
            superseded_blocking_resolved: superseded,
        })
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
        Ok(ExecuteAutonomousMergeOutput {
            run_id: input.run_id,
            disposition: tsf_workflows::activities::AutonomousMergeDisposition::Merged {
                merge_commit_sha: format!("merge-{}", input.head_sha),
                undrafted: true,
                companion_merged_prs: vec![],
                retro_watermark_dispatched: None,
            },
            pinned_comment_id: Some(99),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAdversarialStage1Run)]
    async fn execute_adversarial_stage1_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ExecuteAdversarialStage1Input,
    ) -> Result<tsf_workflows::activities::ExecuteAdversarialStage1Output, ActivityError> {
        Ok(tsf_workflows::activities::ExecuteAdversarialStage1Output {
            run_id: input.run_id,
            passed: true,
            evaluated_change_kind: ChangeKind::Bugfix,
            untested_exempt: false,
            base_executed_tests: Some(4),
            head_executed_tests: Some(5),
            red_on_base_exit_code: Some(1),
            red_on_base_classification: Some(
                tsf_policy::adversarial::RedOnBaseFailureKind::RuntimeTestFailure,
            ),
            deleted_assertions: Vec::new(),
            newly_added_skips: Vec::new(),
            transplanted_test_paths: Vec::new(),
            expect_fail_on_base_results: Vec::new(),
            summary: "Stage-1 passed".into(),
            failure_reasons: Vec::new(),
            raw_excerpt: "ok".into(),
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            archive_path: None,
            duration_ms: 10,
            started_at_ms: 1500,
            finished_at_ms: 1510,
            stage2_required: false,
            stage2_ui_grant: Default::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishAdversarialEffects)]
    async fn publish_adversarial_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PublishAdversarialEffectsInput,
    ) -> Result<tsf_workflows::activities::PublishAdversarialEffectsOutput, ActivityError> {
        Ok(tsf_workflows::activities::PublishAdversarialEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(8001),
            ledger_recorded: true,
            event_recorded: true,
            pinned_comment_id: Some(88),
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

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(5001),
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
            check_run_id: Some(5001),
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

    #[activity(definition = tsf_workflows::activities::RunHotBackups)]
    async fn run_hot_backups(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: RunHotBackupsInput,
    ) -> Result<RunHotBackupsOutput, ActivityError> {
        unreachable!()
    }

    #[activity(definition = tsf_workflows::activities::ReplayMissedWebhooks)]
    async fn replay_missed_webhooks(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReplayMissedWebhooksInput,
    ) -> Result<ReplayMissedWebhooksOutput, ActivityError> {
        unreachable!()
    }

    #[activity(definition = tsf_workflows::activities::ReconcileOrphanResources)]
    async fn reconcile_orphan_resources(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ReconcileOrphanResourcesInput,
    ) -> Result<ReconcileOrphanResourcesOutput, ActivityError> {
        unreachable!()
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

fn make_workitem_input(
    workitem_id: String,
    kind: WorkItemKind,
    timing: WorkflowTimingConfig,
) -> WorkItemWorkflowInput {
    WorkItemWorkflowInput {
        workitem_id,
        project_id: "demo".into(),
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        kind,
        timing,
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
    }
}

#[tokio::test]
async fn delivery_runs_cross_family_cold_review_deduplicates_sha_and_arms_quiet_hours_8h_stall_timer() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            // Round 1: Gemini-coded diff -> must route cold review to CrossFamilyBrake(Gemini)
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-gemini-1".into(),
            },
            // Round 2: Claude-fallback diff (via Agy 3P) -> must route cold review to CrossFamilyBrake(Claude)
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "claude-opus-5-5-high".into(),
                landed_sha: "sha-claude-2".into(),
            },
        ]),
        review_queue: VecDeque::from([
            // Review 1 (on sha-gemini-1): 1 blocking finding -> failure, NO undraft!
            ReviewVerdictProposal {
                blocking: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/lib.rs".into(),
                    start_line: 10,
                    end_line: 12,
                    message: "Off-by-one frame length.".into(),
                    suggestion: None,
                }],
                judgement_calls: vec![],
            },
            // Review 2 (forced via `/tsf review` on sha-gemini-1): still 1 blocking
            ReviewVerdictProposal {
                blocking: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/lib.rs".into(),
                    start_line: 10,
                    end_line: 12,
                    message: "Still failing.".into(),
                    suggestion: None,
                }],
                judgement_calls: vec![],
            },
            // Review 3 (on sha-claude-2): 0 blocking, 1 judgement_call -> PASS, undraft + request review + 8h quiet-hours stall timer!
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/lib.rs".into(),
                    start_line: 4,
                    end_line: 4,
                    message: "Consider doc comment.".into(),
                    suggestion: None,
                }],
            },
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::production(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 32);
            // Use production timing (`stall_deadline_secs = 8 * 3600`) to verify quiet-hours 8-waking-hour deadline!
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    make_workitem_input(
                        wf_id.clone(),
                        WorkItemKind::Delivery,
                        WorkflowTimingConfig::production(),
                    ),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-32".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(32),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            // 1. Wait for Implement (Gemini) -> Check -> Cold AutomatedReview #1 (blocking failure)
            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap1: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap1.completed_implement_runs, 1);
            assert_eq!(snap1.completed_check_runs, 1);
            assert_eq!(snap1.completed_review_runs, 1);
            assert_eq!(
                snap1.last_review_conclusion,
                Some(CheckRunConclusion::Failure)
            );
            assert_eq!(snap1.last_review_blocking_count, 1);
            assert!(snap1.stall_deadline_ms.is_none(), "must NOT arm stall timer when blocking > 0");
            assert!(state.lock().unwrap().pr_is_draft, "PR must stay Draft when blocking > 0");

            // Verify CrossFamilyBrake routed Gemini-coded diff to `coded_by: ModelFamily::Gemini`
            {
                let st = state.lock().unwrap();
                let review_in = st
                    .observed_agent_inputs
                    .iter()
                    .find(|i| i.role == AgentTaskRole::AutomatedReview)
                    .expect("AutomatedReview input");
                assert_eq!(
                    review_in.tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Gemini,
                        heavy_origin: false,
                    }
                );
            }

            // 2. Duplicate PR webhook for the ALREADY-REVIEWED `(101, "sha-gemini-1")` -> MUST NOT re-review!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-dup-pr-edited".into(),
                        event_type: "pull_request".into(),
                        action: Some("edited".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "edited".into(),
                        pr_number: Some(101),
                        issue_number: Some(32),
                        head_sha: Some("sha-gemini-1".into()),
                        base_sha: Some("base-000".into()),
                        head_branch: Some("tsf/issue-32-widget-spec".into()),
                        is_draft: Some(true),
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            let snap_dup: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(
                snap_dup.completed_review_runs, 1,
                "(pr_number, head_sha) idempotency must suppress duplicate cold review"
            );

            // 3. Explicit `/tsf review` from mikeacjones -> forces fresh cold review #2 on same SHA!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-force-review".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "/tsf review".into(),
                        pr_number: Some(101),
                        issue_number: Some(32),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: Some("/tsf review".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..60 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // 4. Operator triggers `/tsf rework` -> Claude fallback lands `sha-claude-2` -> Check ->
            //    CrossFamilyBrake(Claude -> Gemini) passes with 0 blocking + 1 judgement_call ->
            //    undrafts + requests review + arms quiet-hours-aware 8-waking-hour stall timer!
            let before_handoff_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;

            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-rework-2".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "/tsf rework".into(),
                        pr_number: Some(101),
                        issue_number: Some(32),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: Some("/tsf rework Fix frame length".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 3 && snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let after_handoff_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;

            let snap3: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap3.phase_label, "awaiting_human_review");
            assert_eq!(
                snap3.last_review_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert_eq!(snap3.last_review_blocking_count, 0);
            assert!(
                !state.lock().unwrap().pr_is_draft,
                "Draft Delivery PR must be undrafted after all Brakes pass"
            );

            // Verify CrossFamilyBrake flipped to `coded_by: ModelFamily::Claude` on Review #3!
            {
                let st = state.lock().unwrap();
                let review_inputs: Vec<_> = st
                    .observed_agent_inputs
                    .iter()
                    .filter(|i| i.role == AgentTaskRole::AutomatedReview)
                    .collect();
                assert_eq!(review_inputs.len(), 3);
                assert_eq!(
                    review_inputs[2].tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Claude,
                        heavy_origin: false,
                    }
                );
            }

            // Verify armed stall_deadline_ms matches quiet-hours-aware 8-waking-hour math!
            let armed_deadline = snap3.stall_deadline_ms.expect("armed 8h stall_deadline_ms");
            let quiet = QuietHoursConfig::america_new_york_default();
            let min_expected = compute_waking_deadline_ms(before_handoff_ms, 8, &quiet);
            let max_expected = compute_waking_deadline_ms(after_handoff_ms + 2_000, 8, &quiet);
            assert!(
                armed_deadline >= min_expected && armed_deadline <= max_expected,
                "stall_deadline_ms ({armed_deadline}) must match quiet-hours 8-waking-hour window [{min_expected}, {max_expected}]"
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn standalone_pr_review_runs_check_on_push_defers_draft_review_stops_report_only_and_reworks_only_on_slash_command() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([ScriptedCodingReply {
            harness: HarnessKind::Agy,
            model: "gemini-4-neon-high".into(),
            landed_sha: "pr-sha-reworked-2".into(),
        }]),
        review_queue: VecDeque::from([
            // Review 1 (when Draft PR #77 gets `tsf:review` label): 2 blocking findings -> MUST stop report-only (NO auto Rework, NO undraft!)
            ReviewVerdictProposal {
                blocking: vec![
                    ReviewFinding {
                        repo: "demo".into(),
                        path: "src/lib.rs".into(),
                        start_line: 5,
                        end_line: 5,
                        message: "Bug 1".into(),
                        suggestion: None,
                    },
                    ReviewFinding {
                        repo: "demo".into(),
                        path: "src/lib.rs".into(),
                        start_line: 9,
                        end_line: 9,
                        message: "Bug 2".into(),
                        suggestion: None,
                    },
                ],
                judgement_calls: vec![],
            },
            // Review 2 (after explicit `/tsf rework` lands `pr-sha-reworked-2`): clean pass -> stops report-only!
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
        ]),
        pr_is_draft: true,
        pr_has_review_label: false,
        pr_head_branch: "feat/human-standalone".into(),
        pr_head_sha: "pr-sha-1".into(),
        pr_base_sha: "base-main".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            let wf_id = workitem_pr_workflow_id("mikeacjones", "demo", 77);
            // 1. Standalone human Draft PR opened WITHOUT `tsf:review` label -> runs `tsf/check`, skips cold review!
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    make_workitem_input(
                        wf_id.clone(),
                        WorkItemKind::PrReview,
                        WorkflowTimingConfig::fast_test(),
                    ),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "pr-open-draft".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "opened draft human PR".into(),
                        pr_number: Some(77),
                        issue_number: None,
                        head_sha: Some("pr-sha-1".into()),
                        base_sha: Some("base-main".into()),
                        head_branch: Some("feat/human-standalone".into()),
                        is_draft: Some(true),
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..60 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_check_runs >= 1 && snap.phase_label == "report_only_idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            let draft_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(draft_snap.completed_check_runs, 1);
            assert_eq!(
                draft_snap.completed_review_runs, 0,
                "Draft standalone PR without tsf:review must defer cold AutomatedReview"
            );
            assert_eq!(draft_snap.phase_label, "report_only_idle");

            // 2. Add `tsf:review` label to Draft PR #77 -> runs report-only cold AutomatedReview (2 blocking findings)
            //    and STOPS in `report_only_idle` WITHOUT waking Rework and WITHOUT undrafting!
            state.lock().unwrap().pr_has_review_label = true;
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "pr-label-review".into(),
                        event_type: "pull_request".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "labeled tsf:review".into(),
                        pr_number: Some(77),
                        issue_number: None,
                        head_sha: Some("pr-sha-1".into()),
                        base_sha: Some("base-main".into()),
                        head_branch: Some("feat/human-standalone".into()),
                        is_draft: Some(true),
                        check_name: None,
                        by_human: Some(true),
                        label: Some("tsf:review".into()),
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..60 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 && snap.phase_label == "report_only_idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            let reviewed_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(reviewed_snap.completed_review_runs, 1);
            assert_eq!(
                reviewed_snap.last_review_conclusion,
                Some(CheckRunConclusion::Failure)
            );
            assert_eq!(reviewed_snap.last_review_blocking_count, 2);
            assert_eq!(
                reviewed_snap.completed_implement_runs, 0,
                "standalone pr-review MUST NEVER auto-wake Rework even when blocking > 0"
            );
            assert_eq!(reviewed_snap.phase_label, "report_only_idle");
            assert!(
                state.lock().unwrap().pr_is_draft,
                "standalone pr-review must never undraft the human's Draft PR"
            );

            // 3. Human subsequently marks PR ready_for_review on the SAME `pr-sha-1` -> `(77, pr-sha-1)` idempotency prevents duplicate review!
            state.lock().unwrap().pr_is_draft = false;
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "pr-ready-same-sha".into(),
                        event_type: "pull_request".into(),
                        action: Some("ready_for_review".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "ready_for_review".into(),
                        pr_number: Some(77),
                        issue_number: None,
                        head_sha: Some("pr-sha-1".into()),
                        base_sha: Some("base-main".into()),
                        head_branch: Some("feat/human-standalone".into()),
                        is_draft: Some(false),
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            let after_ready_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(after_ready_snap.completed_review_runs, 1);

            // 4. Operator explicitly posts `/tsf rework Fix both bugs` -> wakes Rework (`AgentTaskRole::Rework`),
            //    pushes `pr-sha-reworked-2`, runs `tsf/check` + cold `AutomatedReview` #2, and stops in `report_only_idle`!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "pr-slash-rework".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "/tsf rework".into(),
                        pr_number: Some(77),
                        issue_number: None,
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: Some("/tsf rework Fix both bugs".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 2 && snap.phase_label == "report_only_idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let final_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(final_snap.epoch_id, 2);
            assert_eq!(final_snap.completed_rework_runs, 1);
            assert_eq!(final_snap.completed_check_runs, 2);
            assert_eq!(final_snap.completed_review_runs, 2);
            assert_eq!(
                final_snap.active_head_sha.as_deref(),
                Some("pr-sha-reworked-2")
            );
            assert_eq!(
                final_snap.last_review_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert_eq!(final_snap.phase_label, "report_only_idle");
            assert!(
                final_snap.stall_deadline_ms.is_none(),
                "standalone pr-review must never arm Delivery stall timer"
            );
            {
                let st = state.lock().unwrap();
                assert!(
                    st.observed_agent_inputs
                        .iter()
                        .any(|i| i.role == AgentTaskRole::Rework),
                    "expected explicit /tsf rework to dispatch AgentTaskRole::Rework"
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn judgement_call_arbiter_routes_opposite_family_resolves_threads_and_enables_automerge() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([ScriptedCodingReply {
            harness: HarnessKind::Agy,
            model: "gemini-4-neon-high".into(),
            landed_sha: "sha-gemini-jc-1".into(),
        }]),
        review_queue: VecDeque::from([ReviewVerdictProposal {
            blocking: vec![],
            judgement_calls: vec![ReviewFinding {
                repo: "demo".into(),
                path: "src/lib.rs".into(),
                start_line: 12,
                end_line: 12,
                message: "Consider extracting helper.".into(),
                suggestion: None,
            }],
        }]),
        open_threads_queue: VecDeque::from([FetchOpenReviewThreadsOutput {
            judgement_call_threads: vec![OpenReviewThread {
                thread_id: "PRRT_jc_1".into(),
                path: "src/lib.rs".into(),
                line: Some(12),
                author_login: "tsf-factory".into(),
                body: "**[Judgement call]** Consider extracting helper.".into(),
                is_resolved: false,
            }],
            superseded_blocking_threads: vec![OpenReviewThread {
                thread_id: "PRRT_old_blk_1".into(),
                path: "src/lib.rs".into(),
                line: Some(4),
                author_login: "tsf-factory[bot]".into(),
                body: "**[Blocking]** Earlier commit bug.".into(),
                is_resolved: false,
            }],
         prior_accepted_arbiter_decisions: vec![], }]),
        arbiter_queue: VecDeque::from([Ok(JudgementCallDispositionsProposal {
            summary: "Trade-off is reasonable; accepting.".into(),
            dispositions: vec![JudgementCallDisposition {
                thread_id: "PRRT_jc_1".into(),
                action: JudgementCallAction::Accept,
                reply: "Keeping inline avoids unnecessary indirection.".into(),
                rework_instruction: None,
            }],
        })]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 831);
            let mut wf_input = make_workitem_input(
                wf_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_input.autonomy_mode = AutonomyMode::AutonomousSquash;

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-831".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(831),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                if !state.lock().unwrap().automerge_calls.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.automerge_calls.len(),
                    1,
                    "AllAccepted must proceed to autonomous merge"
                );
                let review_in = st
                    .observed_agent_inputs
                    .iter()
                    .find(|i| i.role == AgentTaskRole::AutomatedReview)
                    .expect("AutomatedReview ran");
                assert_eq!(
                    review_in.tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Gemini,
                        heavy_origin: false,
                    }
                );
                let arbiter_in = st
                    .observed_agent_inputs
                    .iter()
                    .find(|i| i.role == AgentTaskRole::JudgementCallArbiter)
                    .expect("JudgementCallArbiter ran");
                // Opposite family from AutomatedReview: Gemini coded -> Claude reviewed -> Gemini arbitrates!
                assert_eq!(
                    arbiter_in.tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Claude,
                        heavy_origin: false,
                    }
                );
                assert_eq!(
                    arbiter_in.broker_context.expected_judgement_thread_ids,
                    vec!["PRRT_jc_1".to_string()]
                );
                assert_eq!(st.applied_dispositions.len(), 1);
                assert_eq!(st.applied_dispositions[0].dispositions.len(), 1);
                assert_eq!(
                    st.applied_dispositions[0].superseded_blocking_thread_ids,
                    vec!["PRRT_old_blk_1".to_string()]
                );
            }

            let _ = handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await;
            let _ = handle.get_result(Default::default()).await;

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn judgement_call_arbiter_rework_wakes_automated_rework_without_undrafting_then_hands_off() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            // Claude coded initial PR -> Gemini reviews -> Claude arbitrates -> triggers Rework!
            ScriptedCodingReply {
                harness: HarnessKind::Claude,
                model: "opus".into(),
                landed_sha: "sha-claude-1".into(),
            },
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-reworked-2".into(),
            },
        ]),
        review_queue: VecDeque::from([
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/parser.rs".into(),
                    start_line: 30,
                    end_line: 30,
                    message: "Empty input returns Ok(None) instead of Err.".into(),
                    suggestion: None,
                }],
            },
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
        ]),
        open_threads_queue: VecDeque::from([
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_jc_rework".into(),
                    path: "src/parser.rs".into(),
                    line: Some(30),
                    author_login: "tsf-factory".into(),
                    body: "**[Judgement call]** Empty input returns Ok(None) instead of Err.".into(),
                    is_resolved: false,
                }],
                superseded_blocking_threads: vec![],
             prior_accepted_arbiter_decisions: vec![], },
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![],
                superseded_blocking_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_stale_blk".into(),
                    path: "src/parser.rs".into(),
                    line: Some(10),
                    author_login: "tsf-factory".into(),
                    body: "**[Blocking]** Old defect.".into(),
                    is_resolved: false,
                }],
             prior_accepted_arbiter_decisions: vec![], },
        ]),
        arbiter_queue: VecDeque::from([Ok(JudgementCallDispositionsProposal {
            summary: "AC2 requires Err on empty input; triggering rework.".into(),
            dispositions: vec![JudgementCallDisposition {
                thread_id: "PRRT_jc_rework".into(),
                action: JudgementCallAction::Rework,
                reply: "AC2 specifies returning Err on empty input.".into(),
                rework_instruction: Some("Return Err(Empty) in src/parser.rs:30.".into()),
            }],
        })]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 832);
            let mut wf_input = make_workitem_input(
                wf_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_input.enable_rework_execution = true;

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-832".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(832),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 2 && snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap.phase_label, "awaiting_human_review");
            assert_eq!(snap.completed_rework_runs, 1);
            assert_eq!(snap.completed_review_runs, 2);

            {
                let st = state.lock().unwrap();
                // First review Verdict MUST NOT have requested handoff_to_human_review (kept Draft during rework!)
                match &st.published_reviews[0].effect {
                    ReviewEffectKind::Verdict {
                        handoff_to_human_review,
                        ..
                    } => assert!(
                        !handoff_to_human_review,
                        "Review #1 with judgement_calls must defer undraft until arbiter completes"
                    ),
                    other => panic!("expected Verdict on review #1, got {other:?}"),
                }
                // Claude coded -> Gemini reviewed -> Claude arbitrated!
                let arbiter_in = st
                    .observed_agent_inputs
                    .iter()
                    .find(|i| i.role == AgentTaskRole::JudgementCallArbiter)
                    .expect("JudgementCallArbiter ran");
                assert_eq!(
                    arbiter_in.tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Gemini,
                        heavy_origin: false,
                    }
                );
                assert!(
                    st.observed_agent_inputs
                        .iter()
                        .any(|i| i.role == AgentTaskRole::Rework),
                    "arbiter Rework disposition must wake automated Rework"
                );
                assert_eq!(st.applied_dispositions.len(), 2);
                assert_eq!(
                    st.applied_dispositions[1].superseded_blocking_thread_ids,
                    vec!["PRRT_stale_blk".to_string()]
                );
                assert!(
                    !st.pr_is_draft,
                    "PR must be undrafted after clean post-rework review"
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn judgement_call_arbiter_escalate_human_and_failure_degrade_to_human_review_never_automerge()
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

    // Sub-case A: EscalateHuman in AutonomousSquash -> forces human merge, never auto-merges!
    // Sub-case B: Arbiter fails (TimeoutExceeded) in AutonomousSquash -> degrades gracefully to awaiting_human_review (never halts or auto-merges)!
    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-esc-1".into(),
            },
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-fail-2".into(),
            },
        ]),
        review_queue: VecDeque::from([
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/api.rs".into(),
                    start_line: 10,
                    end_line: 10,
                    message: "Public API naming choice.".into(),
                    suggestion: None,
                }],
            },
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/api.rs".into(),
                    start_line: 20,
                    end_line: 20,
                    message: "Another trade-off.".into(),
                    suggestion: None,
                }],
            },
        ]),
        open_threads_queue: VecDeque::from([
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_esc_1".into(),
                    path: "src/api.rs".into(),
                    line: Some(10),
                    author_login: "tsf-factory".into(),
                    body: "**[Judgement call]** Public API naming choice.".into(),
                    is_resolved: false,
                }],
                superseded_blocking_threads: vec![],
             prior_accepted_arbiter_decisions: vec![], },
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_fail_2".into(),
                    path: "src/api.rs".into(),
                    line: Some(20),
                    author_login: "tsf-factory".into(),
                    body: "**[Judgement call]** Another trade-off.".into(),
                    is_resolved: false,
                }],
                superseded_blocking_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_old_blk_on_fail".into(),
                    path: "src/api.rs".into(),
                    line: Some(5),
                    author_login: "tsf-factory".into(),
                    body: "**[Blocking]** Superseded.".into(),
                    is_resolved: false,
                }],
             prior_accepted_arbiter_decisions: vec![], },
        ]),
        arbiter_queue: VecDeque::from([
            Ok(JudgementCallDispositionsProposal {
                summary: "Genuine public API naming ambiguity.".into(),
                dispositions: vec![JudgementCallDisposition {
                    thread_id: "PRRT_esc_1".into(),
                    action: JudgementCallAction::EscalateHuman,
                    reply: "Please confirm preferred public enum variant name.".into(),
                    rework_instruction: None,
                }],
            }),
            Err(FaultCode::TimeoutExceeded),
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            // Sub-case A: EscalateHuman
            let wf_a_id = workitem_issue_workflow_id("mikeacjones", "demo", 833);
            let mut wf_a_input = make_workitem_input(
                wf_a_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_a_input.autonomy_mode = AutonomyMode::AutonomousSquash;

            let handle_a = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_a_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-833".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(833),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_a_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_a: WorkItemWorkflowSnapshot = handle_a
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap_a.phase_label, "awaiting_human_review");
            assert!(!snap_a.halted);
            assert!(
                state.lock().unwrap().automerge_calls.is_empty(),
                "EscalateHuman MUST force human merge and never auto-merge"
            );

            handle_a
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_a.get_result(Default::default()).await.unwrap();

            // Sub-case B: Arbiter timeout/failure degrades gracefully to awaiting_human_review
            state.lock().unwrap().pr_is_draft = true;
            let wf_b_id = workitem_issue_workflow_id("mikeacjones", "demo", 834);
            let mut wf_b_input = make_workitem_input(
                wf_b_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_b_input.autonomy_mode = AutonomyMode::AutonomousSquash;

            let handle_b = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_b_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-834".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(834),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_b_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_b: WorkItemWorkflowSnapshot = handle_b
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(
                snap_b.phase_label, "awaiting_human_review",
                "arbiter failure must degrade gracefully to awaiting_human_review"
            );
            assert!(!snap_b.halted, "arbiter failure must NEVER halt a clean PR");
            {
                let st = state.lock().unwrap();
                assert!(st.automerge_calls.is_empty());
                assert!(!st.pr_is_draft);
                assert_eq!(
                    st.applied_dispositions
                        .last()
                        .unwrap()
                        .superseded_blocking_thread_ids,
                    vec!["PRRT_old_blk_on_fail".to_string()],
                    "superseded blocking threads should still be cleaned up on arbiter degradation"
                );
            }

            handle_b
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_b.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn post_review_simplify_noop_and_changed_loop_through_full_reverification() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            // Workflow A (noop simplify)
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-noop-1".into(),
            },
            // Workflow B (simplify changes code once, then second pass says changed=false)
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-simp-1".into(),
            },
        ]),
        review_queue: VecDeque::from([
            // Workflow A: clean review
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
            // Workflow B: clean review #1 on sha-simp-1
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
            // Workflow B: clean review #2 on sha-simp-2 (after Simplify #1 committed)
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
        ]),
        simplify_queue: VecDeque::from([
            // Workflow A: Simplify returns changed=false -> immediate handoff with 0 extra commits/checks!
            Ok((
                SimplifyOutcomeProposal {
                    changed: false,
                    summary: "No net-less-code simplification opportunities found.".into(),
                    changes_made: vec![],
                },
                None,
            )),
            // Workflow B pass 1: Simplify returns changed=true -> publishes signed commit keeping PR Draft & re-runs Check + Review!
            Ok((
                SimplifyOutcomeProposal {
                    changed: true,
                    summary: "Inlined single-use helper and removed redundant check.".into(),
                    changes_made: vec!["Inlined helper_foo (-12/+3)".into()],
                },
                Some("sha-simp-2".into()),
            )),
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            // Sub-case A: Simplify changed=false -> undrafts with 0 extra commits/checks
            let wf_a_id = workitem_issue_workflow_id("mikeacjones", "demo", 861);
            let mut wf_a_input = make_workitem_input(
                wf_a_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_a_input.enable_rework_execution = true;
            let handle_a = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_a_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-861".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(861),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_a_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_a: WorkItemWorkflowSnapshot = handle_a
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap_a.phase_label, "awaiting_human_review");
            assert_eq!(snap_a.completed_check_runs, 1);
            assert_eq!(snap_a.completed_review_runs, 1);
            assert_eq!(snap_a.completed_simplify_runs, 1);
            assert_eq!(snap_a.simplify_passes_this_epoch, 0);
            {
                let st = state.lock().unwrap();
                assert!(!st.pr_is_draft);
                assert_eq!(st.published_implements.len(), 1, "zero extra commits on changed=false");
                let simp_in = st
                    .observed_agent_inputs
                    .iter()
                    .find(|i| i.role == AgentTaskRole::Simplify)
                    .expect("Simplify ran");
                assert_eq!(simp_in.tier, RoutingTier::Standard);
                assert!(simp_in.system_prompt.contains(SIMPLIFY_DIFF_VERBATIM_DIRECTIVE));
                assert!(simp_in.system_prompt.contains("codebase-design"));
                assert!(simp_in.system_prompt.contains("tdd"));
                assert!(simp_in.system_prompt.contains("domain-modeling"));
                let rev_in = st
                    .observed_agent_inputs
                    .iter()
                    .find(|i| i.role == AgentTaskRole::AutomatedReview)
                    .expect("AutomatedReview ran");
                assert!(rev_in.system_prompt.contains("code-review"));
                assert!(rev_in.system_prompt.contains("codebase-design"));
                assert!(rev_in.system_prompt.contains("domain-modeling"));
            }

            handle_a
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_a.get_result(Default::default()).await.unwrap();

            // Sub-case B: Simplify changed=true -> publishes signed commit keeping PR Draft -> re-runs Check + Review -> cap (1) reached -> undrafts!
            {
                let mut st = state.lock().unwrap();
                st.pr_is_draft = true;
                st.published_implements.clear();
                st.published_reviews.clear();
                st.observed_agent_inputs.clear();
            }
            let wf_b_id = workitem_issue_workflow_id("mikeacjones", "demo", 862);
            let mut wf_b_input = make_workitem_input(
                wf_b_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_b_input.enable_rework_execution = true;
            let handle_b = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_b_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-862".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(862),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_b_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_b: WorkItemWorkflowSnapshot = handle_b
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            // Fix #52: Pre-brake Simplify runs before AutomatedReview so a clean simplified PR
            // runs Check twice (pre- and post-simplify) and heavy AutomatedReview strictly ONCE!
            assert_eq!(snap_b.phase_label, "awaiting_human_review");
            assert_eq!(snap_b.completed_check_runs, 2);
            assert_eq!(snap_b.completed_review_runs, 1);
            assert_eq!(snap_b.completed_simplify_runs, 1);
            assert_eq!(snap_b.simplify_passes_this_epoch, 1);
            assert_eq!(snap_b.active_head_sha.as_deref(), Some("sha-simp-2"));
            {
                let st = state.lock().unwrap();
                assert!(!st.pr_is_draft);
                assert!(
                    st.published_implements
                        .iter()
                        .any(|p| p.task_role == Some(AgentTaskRole::Simplify)),
                    "Simplify must publish signed commit via PublishImplementEffects with task_role=Simplify"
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
                    vec!["sha-simp-2"],
                    "PR must stay Draft through Simplify(changed=true) and hand off once on sha-simp-2"
                );
            }

            handle_b
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_b.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn post_review_simplify_enforces_epoch_cap_and_degrades_gracefully_on_failure() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            // Workflow A: cap test (MAX_SIMPLIFY_PASSES_PER_EPOCH = 1)
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-cap-1".into(),
            },
            // Workflow B: failure degradation test
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-fail-1".into(),
            },
        ]),
        review_queue: VecDeque::from([
            // Workflow A: 2 clean reviews (sha-cap-1, sha-cap-2)
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
            // Workflow B: 1 clean review
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
        ]),
        simplify_queue: VecDeque::from([
            // Workflow A pass 1 -> sha-cap-2 (hits MAX_SIMPLIFY_PASSES_PER_EPOCH = 1!)
            Ok((
                SimplifyOutcomeProposal {
                    changed: true,
                    summary: "Simplify pass 1".into(),
                    changes_made: vec!["Pass 1".into()],
                },
                Some("sha-cap-2".into()),
            )),
            // Workflow B: Simplify fails -> degrades gracefully to awaiting_human_review!
            Err(FaultCode::TimeoutExceeded),
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            // Sub-case A: Cap enforcement (1 pass max in epoch, then undrafts without 2nd Simplify)
            let wf_a_id = workitem_issue_workflow_id("mikeacjones", "demo", 863);
            let mut wf_a_input = make_workitem_input(
                wf_a_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_a_input.enable_rework_execution = true;
            let handle_a = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_a_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-863".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(863),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_a_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle_a
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_a: WorkItemWorkflowSnapshot = handle_a
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            // Fix #52: Pre-brake Simplify runs once (cap = 1) before AutomatedReview -> 1 review total!
            assert_eq!(snap_a.phase_label, "awaiting_human_review");
            assert_eq!(snap_a.completed_check_runs, 2);
            assert_eq!(snap_a.completed_review_runs, 1);
            assert_eq!(snap_a.completed_simplify_runs, 1);
            assert_eq!(snap_a.simplify_passes_this_epoch, 1);
            assert_eq!(snap_a.active_head_sha.as_deref(), Some("sha-cap-2"));
            assert!(!state.lock().unwrap().pr_is_draft);

            handle_a
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_a.get_result(Default::default()).await.unwrap();

            // Sub-case B: Simplify failure degrades gracefully to human review without halting or auto-merging
            state.lock().unwrap().pr_is_draft = true;
            let wf_b_id = workitem_issue_workflow_id("mikeacjones", "demo", 864);
            let mut wf_b_input = make_workitem_input(
                wf_b_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_b_input.enable_rework_execution = true;
            wf_b_input.autonomy_mode = AutonomyMode::AutonomousSquash;
            let handle_b = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_b_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-864".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(864),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_b_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_b
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_b: WorkItemWorkflowSnapshot = handle_b
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap_b.phase_label, "awaiting_human_review");
            assert!(!snap_b.halted, "Simplify failure must NEVER halt a clean PR");
            assert!(snap_b.force_human_merge);
            assert!(
                state.lock().unwrap().automerge_calls.is_empty(),
                "degraded Simplify must force human review instead of auto-merging"
            );
            assert!(!state.lock().unwrap().pr_is_draft);

            handle_b
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_b.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn issue_99_judgement_call_arbiter_reworks_capped_at_1_per_epoch() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-99-1".into(),
            },
            ScriptedCodingReply {
                harness: HarnessKind::Agy,
                model: "gemini-4-neon-high".into(),
                landed_sha: "sha-99-2".into(),
            },
        ]),
        review_queue: VecDeque::from([
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/lib.rs".into(),
                    start_line: 10,
                    end_line: 10,
                    message: "Polish #1.".into(),
                    suggestion: None,
                }],
            },
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/lib.rs".into(),
                    start_line: 20,
                    end_line: 20,
                    message: "Polish #2.".into(),
                    suggestion: None,
                }],
            },
        ]),
        open_threads_queue: VecDeque::from([
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_99_1".into(),
                    path: "src/lib.rs".into(),
                    line: Some(10),
                    author_login: "tsf-factory".into(),
                    body: "**[Judgement call]** Polish #1.".into(),
                    is_resolved: false,
                }],
                superseded_blocking_threads: vec![],
             prior_accepted_arbiter_decisions: vec![], },
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![OpenReviewThread {
                    thread_id: "PRRT_99_2".into(),
                    path: "src/lib.rs".into(),
                    line: Some(20),
                    author_login: "tsf-factory".into(),
                    body: "**[Judgement call]** Polish #2.".into(),
                    is_resolved: false,
                }],
                superseded_blocking_threads: vec![],
             prior_accepted_arbiter_decisions: vec![], },
        ]),
        arbiter_queue: VecDeque::from([
            Ok(JudgementCallDispositionsProposal {
                summary: "Triggering first polish rework.".into(),
                dispositions: vec![JudgementCallDisposition {
                    thread_id: "PRRT_99_1".into(),
                    action: JudgementCallAction::Rework,
                    reply: "Worth fixing polish #1.".into(),
                    rework_instruction: Some("Apply polish #1.".into()),
                }],
            }),
            Ok(JudgementCallDispositionsProposal {
                summary: "Trying second polish rework in same epoch (must be capped!).".into(),
                dispositions: vec![JudgementCallDisposition {
                    thread_id: "PRRT_99_2".into(),
                    action: JudgementCallAction::Rework,
                    reply: "Polish #2.".into(),
                    rework_instruction: Some("Apply polish #2.".into()),
                }],
            }),
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-990".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 990);
            let mut wf_input = make_workitem_input(
                wf_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_input.enable_rework_execution = true;

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-990".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(990),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..120 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 2 && snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap.phase_label, "awaiting_human_review");
            assert_eq!(
                snap.completed_rework_runs, 1,
                "second JudgementCallArbiter Rework in same epoch must be capped at 1"
            );
            assert_eq!(snap.arbiter_reworks_in_epoch, 1);
            assert_eq!(snap.completed_review_runs, 2);

            {
                let st = state.lock().unwrap();
                assert_eq!(st.applied_dispositions.len(), 2);
                assert_eq!(
                    st.applied_dispositions[0].dispositions[0].action,
                    JudgementCallAction::Rework
                );
                assert_eq!(
                    st.applied_dispositions[1].dispositions[0].action,
                    JudgementCallAction::Accept,
                    "capped second arbiter disposition must downgrade Rework -> Accept so thread resolves"
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn human_merge_handoff_merge_conflict_holds_draft_and_triggers_conflict_rework() {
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

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([
            ScriptedCodingReply {
                harness: HarnessKind::Claude,
                model: "claude-opus-4-7".into(),
                landed_sha: "1111111111111111111111111111111111111111".into(),
            },
            ScriptedCodingReply {
                harness: HarnessKind::Claude,
                model: "claude-opus-4-7".into(),
                landed_sha: "2222222222222222222222222222222222222222".into(),
            },
        ]),
        review_queue: VecDeque::from([
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
            ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![],
            },
        ]),
        simplify_queue: VecDeque::from([
            Ok((
                SimplifyOutcomeProposal {
                    changed: false,
                    summary: "No-op simplify".into(),
                    changes_made: vec![],
                },
                None,
            )),
            Ok((
                SimplifyOutcomeProposal {
                    changed: false,
                    summary: "No-op simplify".into(),
                    changes_made: vec![],
                },
                None,
            )),
        ]),
        pr_is_draft: true,
        handoff_merge_conflict_once: true,
        pr_head_branch: "feature-conflict".into(),
        pr_base_sha: "base-991".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 991);
            let mut wf_input = make_workitem_input(
                wf_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_input.enable_rework_execution = true;

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-991".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(991),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..160 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 2 && snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap.phase_label, "awaiting_human_review");
            assert_eq!(
                snap.completed_rework_runs, 1,
                "human_merge merge_conflict on handoff must trigger 1 conflict-resolution Rework"
            );
            assert_eq!(snap.completed_review_runs, 2);
            assert!(!state.lock().unwrap().pr_is_draft);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn fix57_judgement_call_arbiter_quota_exhausted_pauses_and_resumes_only_arbiter_into_automerge()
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

    let jc_thread = OpenReviewThread {
        thread_id: "PRRT_jc_quota_1".into(),
        path: "src/lib.rs".into(),
        line: Some(12),
        author_login: "tsf-factory[bot]".into(),
        body: "**[Judgement call]** Inline helper could be extracted.".into(),
        is_resolved: false,
    };

    let state = Arc::new(Mutex::new(ReviewWorkflowTestState {
        coding_queue: VecDeque::from([ScriptedCodingReply {
            harness: HarnessKind::Agy,
            model: "gemini-4-neon-high".into(),
            landed_sha: "sha-arbiter-quota-1".into(),
        }]),
        review_queue: VecDeque::from([ReviewVerdictProposal {
            blocking: vec![],
            judgement_calls: vec![ReviewFinding {
                repo: "demo".into(),
                path: "src/lib.rs".into(),
                start_line: 12,
                end_line: 14,
                message: "Inline helper could be extracted.".into(),
                suggestion: None,
            }],
        }]),
        open_threads_queue: VecDeque::from([
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![jc_thread.clone()],
                superseded_blocking_threads: vec![],
                prior_accepted_arbiter_decisions: vec![],
            },
            FetchOpenReviewThreadsOutput {
                judgement_call_threads: vec![jc_thread],
                superseded_blocking_threads: vec![],
                prior_accepted_arbiter_decisions: vec![],
            },
        ]),
        arbiter_queue: VecDeque::from([
            Err(FaultCode::QuotaExhausted),
            Ok(JudgementCallDispositionsProposal {
                summary: "Trade-off is reasonable; accepting after quota reset.".into(),
                dispositions: vec![JudgementCallDisposition {
                    thread_id: "PRRT_jc_quota_1".into(),
                    action: JudgementCallAction::Accept,
                    reply: "Keeping inline is clearer.".into(),
                    rework_instruction: None,
                }],
            }),
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-000".into(),
        ..Default::default()
    }));

    let activities = ScriptedReviewWorkflowActivities {
        state: state.clone(),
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
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 857);
            let mut wf_input = make_workitem_input(
                wf_id.clone(),
                WorkItemKind::Delivery,
                WorkflowTimingConfig::fast_test(),
            );
            wf_input.autonomy_mode = AutonomyMode::AutonomousSquash;

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    wf_input,
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ready-857".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(857),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..160 {
                if !state.lock().unwrap().automerge_calls.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.automerge_calls.len(),
                    1,
                    "quota-paused arbiter must wake after reset and proceed to autonomous merge"
                );
                let review_runs = st
                    .observed_agent_inputs
                    .iter()
                    .filter(|i| i.role == AgentTaskRole::AutomatedReview)
                    .count();
                let arbiter_runs = st
                    .observed_agent_inputs
                    .iter()
                    .filter(|i| i.role == AgentTaskRole::JudgementCallArbiter)
                    .count();
                assert_eq!(
                    review_runs, 1,
                    "resuming after arbiter quota pause must NOT re-run full AutomatedReview"
                );
                assert_eq!(
                    arbiter_runs, 2,
                    "JudgementCallArbiter should run twice (initial QuotaExhausted + post-reset success)"
                );
                assert!(
                    st.published_reviews
                        .iter()
                        .any(|r| matches!(r.effect, ReviewEffectKind::QuotaPaused { .. })),
                    "expected ReviewEffectKind::QuotaPaused on arbiter QuotaExhausted"
                );
                assert!(
                    !st.published_reviews
                        .iter()
                        .any(|r| matches!(r.effect, ReviewEffectKind::HandoffToHumanReview { .. })),
                    "quota-paused arbiter must NEVER demote clean PR to human review"
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
