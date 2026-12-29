#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, ReviewFinding, ReviewVerdictProposal,
    RunProposal,
};
use tsf_policy::review::evaluate_review_verdict_conclusion;
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchReworkContextInput,
    FetchReworkContextOutput, FetchWorkItemContextInput, FetchWorkItemContextOutput,
    ImplementEffectKind, LookupBaseCheckCacheInput, PublishCheckEffectsInput,
    PublishCheckEffectsOutput, PublishImplementEffectsInput, PublishImplementEffectsOutput,
    PublishReviewEffectsInput, PublishReviewEffectsOutput, PublishRunEffectsInput,
    PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput, ReviewEffectKind,
    ReworkTriggerSpec,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    DEFAULT_CONTINUE_AS_NEW_EVENTS, WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput,
    WorkItemWorkflowSnapshot, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

#[derive(Default)]
struct EpochReworkTestState {
    check_outcomes: VecDeque<(bool, Option<String>)>,
    review_verdicts: VecDeque<ReviewVerdictProposal>,
    landed_shas: VecDeque<String>,
    simulate_human_push_race_on_next_publish: Option<String>,
    observed_rework_triggers: Vec<ReworkTriggerSpec>,
    observed_rework_rebase_flags: Vec<bool>,
    observed_implement_agent_inputs: Vec<ExecuteAgentRunInput>,
    observed_rework_agent_inputs: Vec<ExecuteAgentRunInput>,
    published_implements: Vec<PublishImplementEffectsInput>,
    published_reviews: Vec<PublishReviewEffectsInput>,
    pr_is_draft: bool,
    pr_head_sha: String,
    pr_base_sha: String,
}

#[derive(Clone)]
struct ScriptedEpochReworkActivities {
    state: Arc<Mutex<EpochReworkTestState>>,
}

#[activities]
impl ScriptedEpochReworkActivities {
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
        if input.is_base_check {
            return Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: true,
                check_config_sha: "cfg-zig".into(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "base green".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 5,
                step_results: vec![],
                archive_path: None,
                started_at_ms: 100,
                finished_at_ms: 105,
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
            });
        }

        let (passed, err_text) = self
            .state
            .lock()
            .unwrap()
            .check_outcomes
            .pop_front()
            .unwrap_or((true, None));
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed,
            check_config_sha: "cfg-zig".into(),
            flaky_reruns_allowed: 0,
            failing_step: (!passed).then(|| "zig-test".into()),
            exit_code: Some(if passed { 0 } else { 1 }),
            raw_excerpt: err_text.unwrap_or_else(|| "ok".into()),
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
        match input.role {
            AgentTaskRole::Implement | AgentTaskRole::Rework => {
                {
                    let mut st = self.state.lock().unwrap();
                    if input.role == AgentTaskRole::Implement {
                        st.observed_implement_agent_inputs.push(input.clone());
                    } else {
                        st.observed_rework_agent_inputs.push(input.clone());
                    }
                }
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                        pr_title: "feat: zig poll".into(),
                        summary_md: "Implemented zig poll.".into(),
                        evidence_md: "zig build test green.".into(),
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
                    started_at_ms: 1000,
                    finished_at_ms: 1020,
                })
            }
            AgentTaskRole::AutomatedReview => {
                let verdict = self
                    .state
                    .lock()
                    .unwrap()
                    .review_verdicts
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
                    proposal_path: None,
                    transcript_path: None,
                    hooks_path: None,
                    manifest_path: None,
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 1,
                    usage: UsageStats::default(),
                    duration_ms: 15,
                    started_at_ms: 1100,
                    finished_at_ms: 1115,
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
                        changes_made: vec![],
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
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 10,
                started_at_ms: 1120,
                finished_at_ms: 1130,
            }),
            other => panic!("unexpected role {other:?}"),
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
            issue_title: "Add zig gRPC client".into(),
            issue_body_sha256: compute_issue_body_sha256("Zig client spec"),
            open_blockers: 0,
            base_branch: input.base_branch,
            base_sha: st.pr_base_sha.clone(),
            branch_name: format!("tsf/issue-{}-add-zig-grpc-client", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "# Ticket\n\nZig client spec".into(),
            included_discoveries: 0,
            stripped_bot_comments: 0,
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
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
        Ok(FetchReworkContextOutput {
            pr_number: input.pr_number,
            issue_number: input.issue_number,
            pr_title: "feat: zig poll".into(),
            pr_is_draft: st.pr_is_draft,
            head_branch: input
                .branch_name_hint
                .unwrap_or_else(|| "tsf/issue-11-add-zig-grpc-client".into()),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| st.pr_head_sha.clone()),
            base_branch: "main".into(),
            base_sha: input
                .base_sha_hint
                .unwrap_or_else(|| st.pr_base_sha.clone()),
            issue_body_sha256: Some(compute_issue_body_sha256("Zig client spec")),
            prompt_packet_md: "# Rework Context\n".into(),
            included_prior_attempts: 1,
            included_discoveries: 0,
            broker_context: Default::default(),
            contract_sha256: None,
            verification_contract: None,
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
                allow_force_with_lease_rebase,
                ..
            } => {
                st.observed_rework_rebase_flags
                    .push(*allow_force_with_lease_rebase);
                if let Some(human_sha) = st.simulate_human_push_race_on_next_publish.take() {
                    st.pr_head_sha = human_sha.clone();
                    return Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: Some(12),
                        pr_url: None,
                        head_sha: None,
                        base_sha: Some(base_sha.clone()),
                        branch_name: Some(branch_name.clone()),
                        pinned_comment_id: Some(77),
                        fault_code: Some(FaultCode::NeedsClarification),
                        fault_detail: Some("ParentTipMismatch".into()),
                        observed_remote_head_sha: Some(human_sha),
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    });
                }
                let next_sha = st
                    .landed_shas
                    .pop_front()
                    .unwrap_or_else(|| format!("sha-auto-{}", input.run_id));
                st.pr_head_sha = next_sha.clone();
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: true,
                    pr_number: Some(12),
                    pr_url: Some("https://github.com/mikeacjones/temporal-sdk-zig/pull/12".into()),
                    head_sha: Some(next_sha),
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
                pr_number: Some(12),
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
        let st = self.state.lock().unwrap();
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: "PR_12".into(),
            pr_title: "feat: zig poll".into(),
            pr_state: "open".into(),
            pr_is_draft: st.pr_is_draft,
            has_tsf_review_label: false,
            head_branch: "tsf/issue-11-add-zig-grpc-client".into(),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| st.pr_head_sha.clone()),
            base_branch: "main".into(),
            base_sha: input
                .base_sha_hint
                .unwrap_or_else(|| st.pr_base_sha.clone()),
            changed_paths: vec!["src/client.zig".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Cold Review\n".into(),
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
                if *handoff_to_human_review && verdict.blocking.is_empty() && st.pr_is_draft {
                    st.pr_is_draft = false;
                    undrafted = true;
                }
                Ok(PublishReviewEffectsOutput {
                    run_id: input.run_id,
                    check_run_id: Some(9001),
                    conclusion: Some(conclusion),
                    review_id: Some(8001),
                    undrafted,
                    review_requested: *handoff_to_human_review && verdict.blocking.is_empty(),
                    merge_conflict: false,
                    pinned_comment_id: Some(77),
                })
            }
            ReviewEffectKind::SkipReviewNeutral {
                handoff_to_human_review,
                ..
            } => {
                if *handoff_to_human_review && st.pr_is_draft {
                    st.pr_is_draft = false;
                }
                Ok(PublishReviewEffectsOutput {
                    run_id: input.run_id,
                    check_run_id: Some(9002),
                    conclusion: Some(CheckRunConclusion::Neutral),
                    review_id: None,
                    undrafted: *handoff_to_human_review,
                    review_requested: *handoff_to_human_review,
                    merge_conflict: false,
                    pinned_comment_id: Some(77),
                })
            }
            ReviewEffectKind::HandoffToHumanReview { .. } => {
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

fn blocking_verdict(msg: &str) -> ReviewVerdictProposal {
    ReviewVerdictProposal {
        blocking: vec![ReviewFinding {
            repo: "temporal-sdk-zig".into(),
            path: "src/client.zig".into(),
            start_line: 10,
            end_line: 12,
            message: msg.into(),
            suggestion: None,
        }],
        judgement_calls: vec![],
    }
}

fn clean_verdict() -> ReviewVerdictProposal {
    ReviewVerdictProposal {
        blocking: vec![],
        judgement_calls: vec![],
    }
}

fn make_signal(delivery_id: &str, event_type: &str, action: &str) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery_id.into(),
        event_type: event_type.into(),
        action: Some(action.into()),
        sender: Some("mikeacjones".into()),
        payload_summary: format!("{event_type}.{action}"),
        pr_number: Some(12),
        issue_number: Some(11),
        head_sha: None,
        base_sha: None,
        head_branch: None,
        is_draft: None,
        check_name: None,
        by_human: Some(true),
        label: None,
        has_tsf_ready_label: None,
        issue_body_sha256: None,
        comment_body: None,
        close_reason: None,
        blocker_issue_number: None,
        remaining_open_blockers: None,
        mergeable: None,
        review_id: None,
        review_state: None,
        review_body: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn epoch_rework_enforces_3_strike_cap_active_failure_packets_slash_commands_and_human_commit_recovery()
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

    let state = Arc::new(Mutex::new(EpochReworkTestState {
        check_outcomes: VecDeque::from([
            // sha_0: Check fails -> Strike 1 Rework
            (false, Some("error: test_poll_timeout failed".into())),
            // sha_1: Check passes -> Review #1 fails -> Strike 2 Rework
            (true, None),
            // sha_2: Check passes -> Review #2 fails -> Strike 3 Rework
            (true, None),
            // sha_3: Check passes -> Review #3 fails -> PolicyStop:ReworkCapReached (3/3)!
            (true, None),
            // sha_4 (after `/tsf rework`): Check passes -> Review #4 fails (strike 1 in epoch 2)
            // wait: let's have Review #4 pass or test skip-review! Let's fail Review #4 once -> Rework -> wait:
            // Better: on sha_4 Check passes, Review #4 clean OR let's fail Check/Review then skip-review!
            (true, None),
        ]),
        review_verdicts: VecDeque::from([
            blocking_verdict("Blocking finding #1"),
            blocking_verdict("Blocking finding #2"),
            blocking_verdict("Blocking finding #3 — hits 3-strike cap"),
            clean_verdict(),
            clean_verdict(),
            clean_verdict(),
            clean_verdict(),
        ]),
        landed_shas: VecDeque::from([
            "sha-0".into(),
            "sha-1".into(),
            "sha-2".into(),
            "sha-3".into(),
            "sha-4".into(),
            "sha-7-conflict-fixed".into(),
        ]),
        pr_is_draft: true,
        pr_base_sha: "base-0".into(),
        ..Default::default()
    }));

    let activities = ScriptedEpochReworkActivities {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "temporal-sdk-zig", 11);
            let mut ready = make_signal("d-ready", "issues", "labeled");
            ready.pr_number = None;
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            let _started_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "temporal-sdk-zig".into(),
                        owner: "mikeacjones".into(),
                        repo: "temporal-sdk-zig".into(),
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
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();
            let handle = client.get_workflow_handle::<WorkItemWorkflow>(&wf_id);

            // 1. Wait until 3 automated Rework attempts are exhausted and workflow halts at PolicyStop:ReworkCapReached!
            for _ in 0..160 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::ReworkCapReached) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let cap_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(cap_snap.halted);
            assert_eq!(cap_snap.last_fault_code, Some(FaultCode::ReworkCapReached));
            assert_eq!(cap_snap.epoch_id, 1);
            assert_eq!(cap_snap.rework_attempts_in_epoch, 3);
            assert_eq!(cap_snap.completed_implement_runs, 1);
            assert_eq!(cap_snap.completed_rework_runs, 3);

            // Verify strictly active failure packets across the 3 automated Rework runs:
            // #1 = CheckFailed, #2 = AutomatedReviewBlocking, #3 = AutomatedReviewBlocking
            {
                let st = state.lock().unwrap();
                assert_eq!(st.observed_rework_triggers.len(), 3);
                assert!(matches!(
                    st.observed_rework_triggers[0],
                    ReworkTriggerSpec::CheckFailed { .. }
                ));
                assert!(matches!(
                    st.observed_rework_triggers[1],
                    ReworkTriggerSpec::AutomatedReviewBlocking { .. }
                ));
                assert!(matches!(
                    st.observed_rework_triggers[2],
                    ReworkTriggerSpec::AutomatedReviewBlocking { .. }
                ));
            }

            // 2. Unauthorized commenter attempting `/tsf retry` MUST be completely ignored!
            let mut unauth = make_signal("d-unauth", "issue_comment", "created");
            unauth.sender = Some("mallory".into());
            unauth.comment_body = Some("/tsf retry".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    unauth,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            let after_unauth: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(after_unauth.halted);
            assert_eq!(after_unauth.epoch_id, 1);
            assert_eq!(after_unauth.completed_rework_runs, 3);

            // 3. Authorized `/tsf pause` from `mikeacjones` pauses automated triggers!
            let mut pause_sig = make_signal("d-pause", "issue_comment", "created");
            pause_sig.comment_body = Some("/tsf pause".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pause_sig,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..40 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.paused {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let paused_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(paused_snap.paused);
            assert_eq!(paused_snap.phase_label, "paused_by_operator");

            // Automated PR push while paused MUST NOT run Check!
            let checks_before = paused_snap.completed_check_runs;
            let mut ignored_push = make_signal("d-push-while-paused", "pull_request", "synchronize");
            ignored_push.head_sha = Some("sha-ignored-while-paused".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    ignored_push,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            let still_paused: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(still_paused.paused);
            assert_eq!(still_paused.completed_check_runs, checks_before);

            // 4. `/tsf skip-review Hotfix verified manually` on `human_merge` Project posts `conclusion: neutral`!
            let mut skip_rev = make_signal("d-skip-rev", "issue_comment", "created");
            skip_rev.comment_body = Some("/tsf skip-review Hotfix verified manually".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    skip_rev,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..40 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.last_review_conclusion == Some(CheckRunConclusion::Neutral) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // 5. `/tsf rework Use arena allocator` unpauses, increments `epoch_id` to 2, resets
            //    `rework_attempts_in_epoch = 0`, clears `needs-human` & `tsf:paused`, and lands `sha-4`!
            let mut slash_rework = make_signal("d-slash-rework", "issue_comment", "created");
            slash_rework.comment_body = Some("/tsf rework Use arena allocator".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    slash_rework,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.epoch_id == 2
                    && snap.active_head_sha.as_deref() == Some("sha-4")
                    && snap.phase_label == "awaiting_human_review"
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let ep2_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(!ep2_snap.paused);
            assert!(!ep2_snap.halted);
            assert_eq!(ep2_snap.epoch_id, 2);
            assert_eq!(ep2_snap.rework_attempts_in_epoch, 0);
            assert_eq!(ep2_snap.phase_label, "awaiting_human_review");

            {
                let st = state.lock().unwrap();
                assert!(!st.observed_implement_agent_inputs.is_empty());
                for impl_in in &st.observed_implement_agent_inputs {
                    for skill in ["tdd", "codebase-design", "domain-modeling", "diagnosing-bugs", "pr"] {
                        assert!(
                            impl_in.system_prompt.contains(skill),
                            "Implement system_prompt missing skill '{skill}': {}",
                            impl_in.system_prompt
                        );
                    }
                }
                assert!(!st.observed_rework_agent_inputs.is_empty());
                for rw_in in &st.observed_rework_agent_inputs {
                    assert!(
                        rw_in
                            .extra_refspecs
                            .iter()
                            .any(|r| r == "+refs/heads/main:refs/remotes/origin/main"),
                        "Rework extra_refspecs must fetch origin/main (#85): {:?}",
                        rw_in.extra_refspecs
                    );
                    assert!(
                        rw_in.system_prompt.contains("origin/main"),
                        "Rework system_prompt must mention origin/main staged locally (#85): {}",
                        rw_in.system_prompt
                    );
                    for skill in ["tdd", "codebase-design", "domain-modeling", "diagnosing-bugs", "pr"] {
                        assert!(
                            rw_in.system_prompt.contains(skill),
                            "Rework system_prompt missing skill '{skill}': {}",
                            rw_in.system_prompt
                        );
                    }
                }
            }

            // 6. Human `pull_request_review.submitted` (`changes_requested`) + ParentTipMismatch direct human commit race!
            //    When Rework tries to publish on `sha-4`, it sees a direct human commit `sha-human-6` landed first:
            //    MUST NOT clobber or halt — instead resets epoch and re-enters cleanly at `Check` on `sha-human-6`!
            state.lock().unwrap().simulate_human_push_race_on_next_publish =
                Some("sha-human-6".into());
            let mut human_rev = make_signal("d-human-rev", "pull_request_review", "submitted");
            human_rev.review_id = Some(777);
            human_rev.review_state = Some("changes_requested".into());
            human_rev.review_body = Some("Please free slice on error path.".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    human_rev,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.active_head_sha.as_deref() == Some("sha-human-6")
                    && snap.phase_label == "awaiting_human_review"
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let race_recovered: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(!race_recovered.halted);
            assert_eq!(
                race_recovered.active_head_sha.as_deref(),
                Some("sha-human-6")
            );
            assert!(
                race_recovered.epoch_id >= 4,
                "human review (epoch 3) + direct human commit race recovery (epoch 4) must both increment epoch_id"
            );
            assert_eq!(race_recovered.rework_attempts_in_epoch, 0);
            {
                let st = state.lock().unwrap();
                assert!(
                    st.observed_rework_triggers.iter().any(|t| matches!(
                        t,
                        ReworkTriggerSpec::HumanChangesRequested { review_id: 777, .. }
                    )),
                    "expected HumanChangesRequested(777) trigger"
                );
            }

            // 7. Pre-merge base-branch conflict (`mergeable: Some(false)`): capped at `1` automated conflict-resolution Run!
            let mut conflict1 = make_signal("d-conflict-1", "pull_request", "synchronize");
            conflict1.head_sha = Some("sha-human-6".into());
            conflict1.base_sha = Some("base-advanced-1".into());
            conflict1.mergeable = Some(false);
            conflict1.by_human = Some(false);
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    conflict1,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..100 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.active_head_sha.as_deref() == Some("sha-7-conflict-fixed")
                    && snap.phase_label == "awaiting_human_review"
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Second base conflict in the SAME epoch exceeds the 1-run conflict cap -> halts for human!
            let mut conflict2 = make_signal("d-conflict-2", "pull_request", "synchronize");
            conflict2.head_sha = Some("sha-7-conflict-fixed".into());
            conflict2.base_sha = Some("base-advanced-2".into());
            conflict2.mergeable = Some(false);
            conflict2.by_human = Some(false);
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    conflict2,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..60 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let conflict_capped: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(
                conflict_capped.halted,
                "2nd base conflict in same epoch must halt at 1-run cap"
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
async fn proactive_continue_as_new_at_real_500_history_events_preserves_epoch_and_buffered_mailbox_signals()
 {
    assert_eq!(DEFAULT_CONTINUE_AS_NEW_EVENTS, 500);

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

    let state = Arc::new(Mutex::new(EpochReworkTestState {
        pr_is_draft: true,
        pr_base_sha: "base-can".into(),
        ..Default::default()
    }));
    let activities = ScriptedEpochReworkActivities {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "temporal-sdk-zig", 500);
            let mut ready = make_signal("d-can-ready", "issues", "labeled");
            ready.pr_number = None;
            ready.label = Some("tsf:ready".into());
            ready.has_tsf_ready_label = Some(true);

            // `continue_as_new_event_threshold: None` exercises the real `>= 500` history events threshold!
            client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "temporal-sdk-zig".into(),
                        owner: "mikeacjones".into(),
                        repo: "temporal-sdk-zig".into(),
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
                    WorkItemWorkflow::on_trigger,
                    ready,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            let handle = client.get_workflow_handle::<WorkItemWorkflow>(wf_id.clone());

            // Wait for initial Implement -> Check -> Review
            for _ in 0..80 {
                if let Ok(snap) = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    && snap.completed_review_runs >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }

            // Bump epoch via `/tsf retry` so we verify non-default epoch_id survives Continue-As-New,
            // then stream signals + rerequested checks to exceed 500 history events!
            let mut retry_sig = make_signal("d-can-epoch2", "issue_comment", "created");
            retry_sig.comment_body = Some("/tsf retry".into());
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    retry_sig,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut total_sent = 2u64; // initial ready + retry_sig
            for i in 0..420 {
                let mut sig = make_signal(&format!("d-can-burst-{i}"), "issue_comment", "created");
                if i % 35 == 0 {
                    sig.event_type = "check_run".into();
                    sig.action = Some("rerequested".into());
                    sig.comment_body = None;
                } else {
                    sig.comment_body = Some(format!("Human note #{i}"));
                }
                handle
                    .signal(
                        WorkItemWorkflow::on_trigger,
                        sig,
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();
                total_sent += 1;
            }

            // Wait for Continue-As-New to fire at >= 500 events and drain all signals!
            let mut final_snap = None;
            for _ in 0..150 {
                if let Ok(snap) = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                {
                    if snap.continue_as_new_count >= 1 && snap.received_signals >= total_sent {
                        final_snap = Some(snap);
                        break;
                    }
                    final_snap = Some(snap);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap = final_snap.expect("query continued-as-new workflow");
            assert!(
                snap.continue_as_new_count >= 1,
                "expected proactive Continue-As-New at >= 500 events; snap={snap:?}"
            );
            assert_eq!(
                snap.received_signals, total_sent,
                "zero mailbox signals may be lost across Continue-As-New"
            );
            assert_eq!(snap.epoch_id, 2, "epoch_id must survive Continue-As-New");
            assert_eq!(snap.pr_number, Some(12));

            handle
                .signal(
                    WorkItemWorkflow::close,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let closed = handle.get_result(Default::default()).await.unwrap();
            assert!(closed.closed);
            assert!(closed.continue_as_new_count >= 1);

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
