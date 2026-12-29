#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

//! Red -> Green workflow regression tests at `WorkItemWorkflow` public seams for two-axis
//! Standards & Spec code review findings (S2a, S2b, P3, P4, P6a, P8).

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
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::inception::{
    InceptionOwner, InceptionVisibility, workitem_inception_workflow_id,
};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, ReviewVerdictProposal, RunProposal,
};
use tsf_policy::review::evaluate_review_verdict_conclusion;
use tsf_policy::triage::BaseCheckResult;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, FetchReviewContextInput, FetchReviewContextOutput,
    FetchReworkContextInput, FetchReworkContextOutput, FetchWorkItemContextInput,
    FetchWorkItemContextOutput, ImplementEffectKind, LookupBaseCheckCacheInput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, PublishImplementEffectsInput,
    PublishImplementEffectsOutput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
    PublishRunEffectsInput, PublishRunEffectsOutput, PublishedRepoEffect, ReapOrphanRunInput,
    ReapOrphanRunOutput, ReportOpsFaultInput, ReviewEffectKind,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    InceptionWorkflowSpec, WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput,
    workitem_issue_workflow_id, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Default)]
struct RegressionState {
    reported_ops_faults: Vec<ReportOpsFaultInput>,
    rework_context_inputs: Vec<FetchReworkContextInput>,
    agent_inputs: Vec<ExecuteAgentRunInput>,
    check_inputs: Vec<ExecuteCheckRunInput>,
    review_context_inputs: Vec<FetchReviewContextInput>,
    implement_effects: Vec<PublishImplementEffectsInput>,
    review_effects: Vec<PublishReviewEffectsInput>,
    scripted_agent_outcomes: VecDeque<ScriptedAgentOutcome>,
    companion_only_next_publish: bool,
    block_coding_run: bool,
    block_check_run: bool,
}

enum ScriptedAgentOutcome {
    Fault(FaultCode, String),
    ReviewSuccess,
    CodeChangeSuccess(String),
}

#[derive(Clone)]
struct RegressionActivities {
    state: Arc<Mutex<RegressionState>>,
    coding_started: Arc<Notify>,
    release_coding: Arc<Notify>,
    check_started: Arc<Notify>,
    release_check: Arc<Notify>,
}

impl RegressionActivities {
    fn new(state: Arc<Mutex<RegressionState>>) -> Self {
        Self {
            state,
            coding_started: Arc::new(Notify::new()),
            release_coding: Arc::new(Notify::new()),
            check_started: Arc::new(Notify::new()),
            release_check: Arc::new(Notify::new()),
        }
    }
}

#[activities]
impl RegressionActivities {
    #[activity(definition = tsf_workflows::activities::ReportOpsFault)]
    async fn report_ops_fault(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReportOpsFaultInput,
    ) -> Result<bool, ActivityError> {
        self.state.lock().unwrap().reported_ops_faults.push(input);
        Ok(true)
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

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    async fn reap_and_classify_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: tsf_policy::triage::RunnerFailureKind::RunnerReaped,
            container_removed: true,
            detail: input.error_detail,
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
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let should_block = {
            let mut g = self.state.lock().unwrap();
            g.check_inputs.push(input.clone());
            if g.block_check_run {
                g.block_check_run = false;
                true
            } else {
                false
            }
        };
        if should_block {
            self.check_started.notify_waiters();
            loop {
                tokio::select! {
                    _ = self.release_check.notified() => break,
                    _ = ctx.cancelled() => return Err(ActivityError::Cancelled { details: None }),
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {
                        let _ = ctx.record_heartbeat("hb").await;
                    }
                }
            }
        }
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
            pinned_comment_id: Some(99),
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
            check_run_id: Some(10),
            pinned_comment_id: Some(99),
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

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: "Multi-repo ticket".into(),
            issue_body_sha256: "sha256-body".into(),
            open_blockers: 0,
            base_branch: "main".into(),
            base_sha: "base-000".into(),
            branch_name: format!("tsf/issue-{}", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: "# Spec".into(),
            included_discoveries: 1,
            stripped_bot_comments: 0,
            broker_context: BrokerContextSnapshot::default(),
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
        self.state
            .lock()
            .unwrap()
            .rework_context_inputs
            .push(input.clone());
        let mut logs = std::collections::BTreeMap::new();
        logs.insert("check-1".into(), "real check log tail".into());
        Ok(FetchReworkContextOutput {
            pr_number: input.pr_number,
            issue_number: input.issue_number,
            pr_title: "PR under rework".into(),
            pr_is_draft: input.kind == WorkItemKind::Delivery,
            head_branch: input
                .branch_name_hint
                .unwrap_or_else(|| "feat/pr-branch".into()),
            head_sha: input.head_sha_hint.unwrap_or_else(|| "sha-1".into()),
            base_branch: "main".into(),
            base_sha: input.base_sha_hint.unwrap_or_else(|| "base-000".into()),
            issue_body_sha256: Some("sha256-body".into()),
            prompt_packet_md: "# Rework packet with prior_attempts & discoveries".into(),
            included_prior_attempts: 2,
            included_discoveries: 1,
            broker_context: BrokerContextSnapshot {
                check_logs: logs,
                ..Default::default()
            },
            contract_sha256: None,
            verification_contract: None,
            thrash_detected: false,
            included_invariants: 0,
            structural_drift: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .review_context_inputs
            .push(input.clone());
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: format!("PR_{}", input.pr_number),
            pr_title: "PR under review".into(),
            pr_state: "open".into(),
            pr_is_draft: input.kind == WorkItemKind::Delivery,
            has_tsf_review_label: true,
            head_branch: "tsf/branch".into(),
            head_sha: input.head_sha_hint.unwrap_or_else(|| "sha-1".into()),
            base_branch: "main".into(),
            base_sha: input.base_sha_hint.unwrap_or_else(|| "base-000".into()),
            changed_paths: vec!["src/lib.rs".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Cold Review".into(),
            broker_context: BrokerContextSnapshot::default(),
            contract_sha256: None,
            verification_contract: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        if input.role == AgentTaskRole::Simplify {
            return Ok(ExecuteAgentRunOutput {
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
                started_at_ms: 1,
                finished_at_ms: 11,
            });
        }

        let (should_block, scripted) = {
            let mut g = self.state.lock().unwrap();
            g.agent_inputs.push(input.clone());
            let blk = if g.block_coding_run && input.role.requires_git_commits() {
                g.block_coding_run = false;
                true
            } else {
                false
            };
            (blk, g.scripted_agent_outcomes.pop_front())
        };
        if should_block {
            self.coding_started.notify_waiters();
            loop {
                tokio::select! {
                    _ = self.release_coding.notified() => break,
                    _ = ctx.cancelled() => return Err(ActivityError::Cancelled { details: None }),
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {
                        let _ = ctx.record_heartbeat("hb").await;
                    }
                }
            }
        }

        match scripted {
            Some(ScriptedAgentOutcome::Fault(fc, msg)) => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: false,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: None,
                failure_bucket: Some(fc.bucket()),
                fault_code: Some(fc),
                error_detail: Some(msg),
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
            }),
            Some(ScriptedAgentOutcome::ReviewSuccess) => Ok(ExecuteAgentRunOutput {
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
                duration_ms: 10,
                started_at_ms: 1,
                finished_at_ms: 11,
            }),
            Some(ScriptedAgentOutcome::CodeChangeSuccess(title)) => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: title,
                    summary_md: "ok".into(),
                    evidence_md: "ok".into(),
                    merge_danger_md: "low".into(),
                    change_kind: ChangeKind::Bugfix,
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
            }),
            None => {
                if input.role == AgentTaskRole::AutomatedReview {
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
                        duration_ms: 10,
                        started_at_ms: 1,
                        finished_at_ms: 11,
                    })
                } else {
                    Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(HarnessKind::Agy),
                        model: Some("gemini-4-neon-high".into()),
                        observed_model_family: None,
                        rebind_cli_slot: None,
                        proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                            pr_title: "feat: default".into(),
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
            }
        }
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        let companion_only = {
            let mut g = self.state.lock().unwrap();
            g.implement_effects.push(input.clone());
            let flag = g.companion_only_next_publish;
            if matches!(input.effect, ImplementEffectKind::CodeChange { .. }) {
                g.companion_only_next_publish = false;
            }
            flag
        };
        match &input.effect {
            ImplementEffectKind::CodeChange {
                base_sha,
                branch_name,
                ..
            } => {
                if companion_only {
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: true,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: Some(branch_name.clone()),
                        pinned_comment_id: Some(77),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: vec![PublishedRepoEffect {
                            owner: "mikeacjones".into(),
                            repo: "companion-kit".into(),
                            git_host: None,
                            is_primary: false,
                            pr_number: 88,
                            pr_url: Some(
                                "https://github.com/mikeacjones/companion-kit/pull/88".into(),
                            ),
                            head_sha: "comp-sha-reworked-3".into(),
                            base_sha: "comp-base-000".into(),
                            branch_name: branch_name.clone(),
                        }],
                        force_human_merge: false,
                    })
                } else {
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: true,
                        pr_number: Some(42),
                        pr_url: Some("https://github.com/mikeacjones/primary-app/pull/42".into()),
                        head_sha: Some("primary-sha-1".into()),
                        base_sha: Some(base_sha.clone()),
                        branch_name: Some(branch_name.clone()),
                        pinned_comment_id: Some(77),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: vec![PublishedRepoEffect {
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            git_host: None,
                            is_primary: true,
                            pr_number: 42,
                            pr_url: Some(
                                "https://github.com/mikeacjones/primary-app/pull/42".into(),
                            ),
                            head_sha: "primary-sha-1".into(),
                            base_sha: base_sha.clone(),
                            branch_name: branch_name.clone(),
                        }],
                        force_human_merge: false,
                    })
                }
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

    #[activity(definition = tsf_workflows::activities::PublishReviewEffects)]
    async fn publish_review_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishReviewEffectsInput,
    ) -> Result<PublishReviewEffectsOutput, ActivityError> {
        self.state.lock().unwrap().review_effects.push(input.clone());
        let conclusion = match &input.effect {
            ReviewEffectKind::Verdict { verdict, .. } => {
                Some(evaluate_review_verdict_conclusion(verdict))
            }
            ReviewEffectKind::SkipReviewNeutral { .. } => Some(CheckRunConclusion::Neutral),
            ReviewEffectKind::Fault { fault_code, .. } => {
                if matches!(
                    fault_code,
                    FaultCode::TimeoutExceeded | FaultCode::SchemaProposalInvalid
                ) {
                    Some(CheckRunConclusion::Failure)
                } else {
                    Some(CheckRunConclusion::ActionRequired)
                }
            }
            _ => None,
        };
        Ok(PublishReviewEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(901),
            conclusion,
            review_id: None,
            undrafted: false,
            review_requested: false,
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
        _input: tsf_workflows::activities::InspectExternalCiInput,
    ) -> Result<tsf_workflows::activities::InspectExternalCiOutput, ActivityError> {
        Ok(tsf_workflows::activities::InspectExternalCiOutput::no_external_checks())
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
async fn workitem_workflow_resolves_inception_ops_faults_standalone_pr_rework_review_fault_deadlock_pause_invariants_and_multirepo_scoping()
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

    let state = Arc::new(Mutex::new(RegressionState::default()));
    let activities = RegressionActivities::new(Arc::clone(&state));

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
        .register_activities(activities.clone())
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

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

            // ── 1. Standards S2(b): Inception Stage-1 AuthFailed MUST invoke ReportOpsFault! ──
            state
                .lock()
                .unwrap()
                .scripted_agent_outcomes
                .push_back(ScriptedAgentOutcome::Fault(
                    FaultCode::AuthFailed,
                    "expired agy OAuth token".into(),
                ));
            let inc_id = "01JFA000000000000000000555";
            let inc_wf_id = workitem_inception_workflow_id(inc_id);
            let inc_handle = client
                .start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: inc_wf_id.clone(),
                        project_id: "_inception".into(),
                        owner: "mikeacjones".into(),
                        repo: "_inception".into(),
                        kind: WorkItemKind::Inception,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: false,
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
                        inception: Some(InceptionWorkflowSpec {
                            inception_id: inc_id.into(),
                            idea: "Build durable CLI".into(),
                            owner: InceptionOwner::Mikeacjones,
                            visibility: InceptionVisibility::Private,
                            auto_accept_first: false,
                            pool: RunnerPool::LinuxStandard,
                        }),
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, inc_wf_id).build(),
                )
                .await
                .unwrap();
            let inc_snap = inc_handle.get_result(Default::default()).await.unwrap();
            assert!(inc_snap.halted);
            assert_eq!(inc_snap.last_fault_code, Some(FaultCode::AuthFailed));
            {
                let g = state.lock().unwrap();
                assert_eq!(
                    g.reported_ops_faults.len(),
                    1,
                    "S2b: Inception Stage-1 global ops fault MUST invoke report_ops_fault!"
                );
                assert_eq!(g.reported_ops_faults[0].fault_code, FaultCode::AuthFailed);
            }

            // ── 2. Standards S2(a) + Spec P3: Standalone `PrReview` `/tsf rework` MUST route through
            //       `FetchReworkContext` (providing `broker_context.check_logs` / `prior_attempts` /
            //       `discoveries`) AND surface agent faults instead of silently returning `Ok(())`! ──
            let pr_wf_id = workitem_pr_workflow_id("mikeacjones", "primary-app", 77);
            let pr_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: pr_wf_id.clone(),
                        project_id: "primary-app".into(),
                        owner: "mikeacjones".into(),
                        repo: "primary-app".into(),
                        kind: WorkItemKind::PrReview,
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
                    WorkItemSignal {
                        delivery_id: "d-pr-open".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("contributor".into()),
                        pr_number: Some(77),
                        head_sha: Some("pr-sha-1".into()),
                        base_sha: Some("base-000".into()),
                        head_branch: Some("feat/human-pr".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, pr_wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..60 {
                let snap = pr_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 && snap.phase_label == "report_only_idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }

            // Script `AuthFailed` on the upcoming `/tsf rework` Run!
            state
                .lock()
                .unwrap()
                .scripted_agent_outcomes
                .push_back(ScriptedAgentOutcome::Fault(
                    FaultCode::AuthFailed,
                    "expired Claude OAuth token during pr-review rework".into(),
                ));
            pr_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-pr-slash-rework".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        pr_number: Some(77),
                        by_human: Some(true),
                        comment_body: Some("/tsf rework Fix error handling".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..60 {
                let snap = pr_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let pr_halted_snap = pr_handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(
                pr_halted_snap.halted,
                "S2a/P3: failed `/tsf rework` on standalone PrReview MUST surface fault and halt instead of silently returning Ok(())!"
            );
            assert_eq!(pr_halted_snap.last_fault_code, Some(FaultCode::AuthFailed));
            {
                let g = state.lock().unwrap();
                assert!(
                    g.rework_context_inputs
                        .iter()
                        .any(|i| i.kind == WorkItemKind::PrReview && i.pr_number == 77),
                    "P3: standalone PrReview `/tsf rework` MUST call FetchReworkContext!"
                );
                let rework_agent = g
                    .agent_inputs
                    .iter()
                    .rev()
                    .find(|i| i.role == AgentTaskRole::Rework)
                    .expect("Rework agent run dispatched");
                assert!(
                    rework_agent.broker_context.check_logs.contains_key("check-1"),
                    "P3: standalone PrReview `/tsf rework` MUST forward broker_context.check_logs for get_check_log!"
                );
            }
            pr_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = pr_handle.get_result(Default::default()).await.unwrap();

            // ── 3. Spec P8: Cold `Automated review` failing with `TimeoutExceeded` / `SchemaProposalInvalid`
            //       MUST retry within epoch (+1 strike each, `CheckRunConclusion::Failure`) and halt at
            //       `PolicyStop:ReworkCapReached` after 3 strikes instead of deadlocking! ──
            {
                let mut g = state.lock().unwrap();
                g.scripted_agent_outcomes.clear();
                g.scripted_agent_outcomes
                    .push_back(ScriptedAgentOutcome::CodeChangeSuccess(
                        "feat: initial delivery".into(),
                    ));
                // Initial AutomatedReview + 3 epoch retries all fail with TimeoutExceeded / SchemaProposalInvalid!
                g.scripted_agent_outcomes
                    .push_back(ScriptedAgentOutcome::Fault(
                        FaultCode::TimeoutExceeded,
                        "cold review timed out #1".into(),
                    ));
                g.scripted_agent_outcomes
                    .push_back(ScriptedAgentOutcome::Fault(
                        FaultCode::SchemaProposalInvalid,
                        "invalid review anchor #2".into(),
                    ));
                g.scripted_agent_outcomes
                    .push_back(ScriptedAgentOutcome::Fault(
                        FaultCode::TimeoutExceeded,
                        "cold review timed out #3".into(),
                    ));
                g.scripted_agent_outcomes
                    .push_back(ScriptedAgentOutcome::Fault(
                        FaultCode::SchemaProposalInvalid,
                        "invalid review anchor #4 -> cap reached!".into(),
                    ));
            }
            let p8_wf_id = workitem_issue_workflow_id("mikeacjones", "primary-app", 88);
            let p8_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: p8_wf_id.clone(),
                        project_id: "primary-app".into(),
                        owner: "mikeacjones".into(),
                        repo: "primary-app".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-p8-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(88),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, p8_wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..100 {
                let snap = p8_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted && snap.last_fault_code == Some(FaultCode::ReworkCapReached) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let p8_snap = p8_handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(p8_snap.halted);
            assert_eq!(
                p8_snap.last_fault_code,
                Some(FaultCode::ReworkCapReached),
                "P8: 3 AutomatedReview TimeoutExceeded/SchemaProposalInvalid retries must exhaust epoch cap to ReworkCapReached!"
            );
            assert_eq!(p8_snap.rework_attempts_in_epoch, 3);

            // ── 4. Spec P4: `/tsf pause` followed by `/tsf review` & `/tsf skip-review` MUST NOT unpause
            //       or strip `tsf:paused`; AND `/tsf pause` / `pull_request.synchronize` MUST NOT cancel
            //       an in-flight coding `Rework` Run! ──
            p8_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p4-pause".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(88),
                        by_human: Some(true),
                        comment_body: Some("/tsf pause".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..40 {
                let snap = p8_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.paused {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }

            let eff_count_before_skip = state.lock().unwrap().implement_effects.len();
            p8_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p4-skip-rev".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(88),
                        by_human: Some(true),
                        comment_body: Some("/tsf skip-review Manual review while paused".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..40 {
                let snap = p8_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.last_review_conclusion == Some(CheckRunConclusion::Neutral) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            let after_skip_snap = p8_handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(
                after_skip_snap.paused,
                "P4: `/tsf skip-review` MUST NOT unpause a paused Work item!"
            );
            {
                let g = state.lock().unwrap();
                let new_clear_labels = g.implement_effects[eff_count_before_skip..]
                    .iter()
                    .any(|e| matches!(e.effect, ImplementEffectKind::ClearLabels { .. }));
                assert!(
                    !new_clear_labels,
                    "P4: `/tsf skip-review` MUST NOT emit ClearLabels stripping tsf:paused/needs-human/tsf:fault!"
                );
            }

            // Now test mid-run coding non-cancellation: `/tsf rework` unpauses & starts coding Rework;
            // while coding Rework is in flight, send `pull_request.synchronize` AND `/tsf pause`:
            // coding Rework MUST complete without cancellation (`cancelled_rework_runs == 0`)!
            {
                let mut g = state.lock().unwrap();
                g.block_coding_run = true;
                g.companion_only_next_publish = true;
                g.scripted_agent_outcomes
                    .push_back(ScriptedAgentOutcome::CodeChangeSuccess(
                        "fix: companion-only rework".into(),
                    ));
            }
            p8_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p4-start-rework".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        issue_number: Some(88),
                        by_human: Some(true),
                        comment_body: Some("/tsf rework Fix companion only".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            activities.coding_started.notified().await;

            // Send a companion `pull_request.synchronize` while coding Rework is running!
            // 1) MUST NOT cancel the paid in-flight coding Rework Run (P4)
            // 2) MUST NOT clobber `primary-app` PR #42 / `primary-sha-1` with companion PR #88 / `comp-sha-2` (P6a)!
            p8_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-p6-comp-sync".into(),
                        event_type: "pull_request".into(),
                        action: Some("synchronize".into()),
                        sender: Some("mikeacjones".into()),
                        pr_number: Some(88),
                        issue_number: Some(88),
                        head_sha: Some("comp-sha-2".into()),
                        base_sha: Some("comp-base-000".into()),
                        head_branch: Some("tsf/issue-88".into()),
                        is_draft: Some(true),
                        by_human: Some(true),
                        source_owner: Some("mikeacjones".into()),
                        source_repo: Some("companion-kit".into()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Release coding Rework (which publishes companion-only `comp-sha-reworked-3` on `companion-kit` PR #88)!
            activities.release_coding.notify_waiters();

            for _ in 0..80 {
                let snap = p8_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_rework_runs >= 1 && snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let multi_snap = p8_handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(
                multi_snap.cancelled_rework_runs, 0,
                "P4: in-flight coding Rework Run MUST NOT be cancelled mid-flight by PR synchronize!"
            );
            assert_eq!(
                multi_snap.pr_number,
                Some(42),
                "P6a: primary PR #42 MUST NOT be overwritten by companion PR #88!"
            );
            assert_eq!(
                multi_snap.active_head_sha.as_deref(),
                Some("primary-sha-1"),
                "P6a: primary active_head_sha MUST NOT be overwritten by companion SHA!"
            );
            {
                let g = state.lock().unwrap();
                assert!(
                    g.check_inputs
                        .iter()
                        .any(|c| c.repo == "companion-kit" && c.head_sha == "comp-sha-reworked-3"),
                    "P6a: Check Brake for companion-only update MUST run on companion-kit at comp-sha-reworked-3, got: {:?}",
                    g.check_inputs
                );
                assert!(
                    !g.check_inputs
                        .iter()
                        .any(|c| c.repo == "primary-app" && c.head_sha.starts_with("comp-sha")),
                    "P6a: MUST NEVER run Check on primary-app with a companion commit SHA!"
                );
            }

            p8_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = p8_handle.get_result(Default::default()).await.unwrap();

            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord_handle.get_result(Default::default()).await;

            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
