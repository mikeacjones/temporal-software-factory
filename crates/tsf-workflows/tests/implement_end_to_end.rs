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
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::implement::{clarification_marker, compute_issue_body_sha256};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, NeedsClarificationProposal,
    ReviewVerdictProposal, RunProposal,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchWorkItemContextInput,
    FetchWorkItemContextOutput, ImplementEffectKind, LookupBaseCheckCacheInput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, PublishImplementEffectsInput,
    PublishImplementEffectsOutput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
    PublishRunEffectsInput, PublishRunEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    ReconcileOrphanResourcesInput, ReconcileOrphanResourcesOutput, ReplayMissedWebhooksInput,
    ReplayMissedWebhooksOutput, RunHotBackupsInput, RunHotBackupsOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Debug, Clone)]
enum ScriptedAgentBehavior {
    CodeChange { pr_title: String },
    NeedsClarification { question: String, options: Vec<String> },
    QuotaExhausted { offset_from_now_ms: Option<u64> },
    ForbiddenPathBundle,
    Fault {
        bucket: FailureBucket,
        fault_code: FaultCode,
        detail: String,
    },
}

#[derive(Default)]
struct ScriptedImplState {
    open_blockers: u32,
    issue_body: String,
    agent_script: Vec<ScriptedAgentBehavior>,
    agent_calls: usize,
    review_calls: usize,
    active_agent_runs: usize,
    max_concurrent_agent_runs: usize,
    publish_implement_calls: usize,
    fail_first_code_change_publish_with_503: bool,
    published_effects: Vec<PublishImplementEffectsInput>,
    check_shas: Vec<String>,
    published_checks: Vec<PublishCheckEffectsInput>,
    gate_first_agent_run: bool,
}

#[derive(Clone)]
struct ScriptedImplementActivities {
    state: Arc<Mutex<ScriptedImplState>>,
    agent_started: Arc<Notify>,
    agent_release: Arc<Notify>,
    transient_failures_left: Arc<AtomicUsize>,
}

#[activities]
impl ScriptedImplementActivities {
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
        self.state
            .lock()
            .unwrap()
            .check_shas
            .push(input.head_sha.clone());
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-v1".into(),
            flaky_reruns_allowed: 1,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "all green".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 15,
            step_results: vec![],
            archive_path: None,
            started_at_ms: 1000,
            finished_at_ms: 1015,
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
        if input.role == AgentTaskRole::AutomatedReview {
            self.state.lock().unwrap().review_calls += 1;
            return Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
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
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 15,
                started_at_ms: 2000,
                finished_at_ms: 2015,
            });
        }

        let (behavior, should_gate) = {
            let mut st = self.state.lock().unwrap();
            st.agent_calls += 1;
            st.active_agent_runs += 1;
            if st.active_agent_runs > st.max_concurrent_agent_runs {
                st.max_concurrent_agent_runs = st.active_agent_runs;
            }
            let idx = (st.agent_calls - 1).min(st.agent_script.len().saturating_sub(1));
            let b = st.agent_script[idx].clone();
            let gate = st.gate_first_agent_run && st.agent_calls == 1;
            (b, gate)
        };

        if should_gate {
            self.agent_started.notify_one();
            self.agent_release.notified().await;
        }

        self.state.lock().unwrap().active_agent_runs -= 1;

        match behavior {
            ScriptedAgentBehavior::CodeChange { pr_title } => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title,
                    summary_md: "Implemented requested feature.".into(),
                    evidence_md: "All unit tests pass.".into(),
                    merge_danger_md: "Low risk.".into(),
                    change_kind: ChangeKind::NewFeature,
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
                discoveries_recorded: 1,
                num_turns: 3,
                usage: UsageStats::default(),
                duration_ms: 50,
                started_at_ms: 1000,
                finished_at_ms: 1050,
            }),
            ScriptedAgentBehavior::ForbiddenPathBundle => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: "FORBIDDEN_PATH_MARKER".into(),
                    summary_md: "Touches forbidden workflow file.".into(),
                    evidence_md: "All unit tests pass.".into(),
                    merge_danger_md: "High risk.".into(),
                    change_kind: ChangeKind::Chore,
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
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 20,
                started_at_ms: 1000,
                finished_at_ms: 1020,
            }),
            ScriptedAgentBehavior::NeedsClarification { question, options } => {
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::NeedsClarification(NeedsClarificationProposal {
                        question_md: question,
                        options,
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
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 1,
                    usage: UsageStats::default(),
                    duration_ms: 20,
                    started_at_ms: 1000,
                    finished_at_ms: 1020,
                })
            }
            ScriptedAgentBehavior::QuotaExhausted { offset_from_now_ms } => {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64;
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: false,
                    harness: None,
                    model: None,
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: None,
                    failure_bucket: Some(FailureBucket::PolicyStop),
                    fault_code: Some(FaultCode::QuotaExhausted),
                    error_detail: Some("all quota pools exhausted".into()),
                    quota_exhausted_reset_ms: offset_from_now_ms.map(|off| now_ms + off),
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
                    duration_ms: 5,
                    started_at_ms: now_ms as i64,
                    finished_at_ms: (now_ms + 5) as i64,
                })
            }
            ScriptedAgentBehavior::Fault {
                bucket,
                fault_code,
                detail,
            } => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: false,
                harness: Some(HarnessKind::Claude),
                model: Some("claude-opus-4-6".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: None,
                failure_bucket: Some(bucket),
                fault_code: Some(fault_code),
                error_detail: Some(detail),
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
                num_turns: 2,
                usage: UsageStats::default(),
                duration_ms: 25,
                started_at_ms: 1000,
                finished_at_ms: 1025,
            }),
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
        let body = if st.issue_body.is_empty() {
            "Default spec body".to_string()
        } else {
            st.issue_body.clone()
        };
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: "Add widget validator".into(),
            issue_body_sha256: compute_issue_body_sha256(&body),
            open_blockers: st.open_blockers,
            base_branch: input.base_branch,
            base_sha: "base111111111111111111111111111111111111".into(),
            branch_name: format!("tsf/issue-{}-add-widget-validator", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: format!("# Ticket #{}\n\n{body}", input.issue_number),
            included_discoveries: 1,
            stripped_bot_comments: 1,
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
        if matches!(input.effect, ImplementEffectKind::CodeChange { .. })
            && self
                .transient_failures_left
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    if v > 0 { Some(v - 1) } else { None }
                })
                .is_ok()
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder("simulated transient GitHub 503")
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .next_retry_delay(Duration::from_millis(50))
                    .build(),
            )));
        }

        let mut st = self.state.lock().unwrap();
        st.publish_implement_calls += 1;
        st.published_effects.push(input.clone());

        match &input.effect {
            ImplementEffectKind::CodeChange {
                proposal,
                branch_name,
                base_sha,
                ..
            } => {
                if proposal.pr_title == "FORBIDDEN_PATH_MARKER" {
                    return Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: Some(base_sha.clone()),
                        branch_name: Some(branch_name.clone()),
                        pinned_comment_id: Some(77),
                        fault_code: Some(FaultCode::ForbiddenPath),
                        fault_detail: Some(".github/workflows/ci.yml forbidden".into()),
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    });
                }
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: true,
                    pr_number: Some(101),
                    pr_url: Some("https://github.com/mikeacjones/demo/pull/101".into()),
                    head_sha: Some("head222222222222222222222222222222222222".into()),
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
        self.state.lock().unwrap().published_checks.push(input.clone());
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

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: "PR_node_101".into(),
            pr_title: "feat: widget".into(),
            pr_state: "open".into(),
            pr_is_draft: true,
            has_tsf_review_label: false,
            head_branch: "tsf/issue-42-add-widget-validator".into(),
            head_sha: input
                .head_sha_hint
                .unwrap_or_else(|| "head222222222222222222222222222222222222".into()),
            base_branch: "main".into(),
            base_sha: input
                .base_sha_hint
                .unwrap_or_else(|| "base111111111111111111111111111111111111".into()),
            changed_paths: vec!["src/lib.rs".into()],
            has_tsf_toml_diff: false,
            prompt_packet_md: "# Cold Automated Review".into(),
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
        Ok(PublishReviewEffectsOutput {
            run_id: input.run_id,
            check_run_id: Some(6001),
            conclusion: Some(CheckRunConclusion::Success),
            review_id: None,
            undrafted: true,
            review_requested: true,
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

fn ready_signal(delivery_id: &str, issue_number: u64) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery_id.into(),
        event_type: "issues".into(),
        action: Some("labeled".into()),
        sender: Some("mikeacjones".into()),
        payload_summary: format!("issue #{issue_number} labeled tsf:ready"),
        pr_number: None,
        issue_number: Some(issue_number),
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
    }
}

fn delivery_input(issue_number: u64, timing: WorkflowTimingConfig) -> WorkItemWorkflowInput {
    WorkItemWorkflowInput {
        workitem_id: workitem_issue_workflow_id("mikeacjones", "demo", issue_number),
        project_id: "demo".into(),
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        kind: WorkItemKind::Delivery,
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
async fn implement_blocked_parks_quietly_then_unblocked_retries_publish_503_zero_re_runs_and_auto_triggers_check() {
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

    let state = Arc::new(Mutex::new(ScriptedImplState {
        open_blockers: 2,
        issue_body: "Build widget".into(),
        agent_script: vec![ScriptedAgentBehavior::CodeChange {
            pr_title: "feat: build widget".into(),
        }],
        gate_first_agent_run: true,
        ..Default::default()
    }));
    let agent_started = Arc::new(Notify::new());
    let agent_release = Arc::new(Notify::new());
    let activities = ScriptedImplementActivities {
        state: state.clone(),
        agent_started: agent_started.clone(),
        agent_release: agent_release.clone(),
        transient_failures_left: Arc::new(AtomicUsize::new(1)),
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 42);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(42, WorkflowTimingConfig::fast_test()),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-blocked", 42),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            // 1. Wait until workflow parks in BlockedOnDependencies with 0 agent runs
            for _ in 0..40 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "blocked_on_dependencies" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let blocked_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(blocked_snap.phase_label, "blocked_on_dependencies");
            assert_eq!(blocked_snap.open_blockers, 2);
            assert_eq!(state.lock().unwrap().agent_calls, 0);

            // 2. Unblock & trigger tsf:ready + send concurrent duplicate tsf:ready while running (serialization!)
            state.lock().unwrap().open_blockers = 0;
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-unblocked-1", 42),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            agent_started.notified().await;
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-concurrent-dup", 42),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            agent_release.notify_one();

            // 3. Wait until Implement lands Draft PR (after 503 retry!) AND auto-Check passes!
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

            let final_snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(final_snap.pr_number, Some(101));
            assert_eq!(
                final_snap.active_head_sha.as_deref(),
                Some("head222222222222222222222222222222222222")
            );
            assert_eq!(final_snap.completed_implement_runs, 1);
            assert_eq!(final_snap.completed_check_runs, 1);
            assert_eq!(
                final_snap.last_check_conclusion,
                Some(CheckRunConclusion::Success)
            );

            {
                let st = state.lock().unwrap();
                // ExecuteAgentRun was called STRICTLY ONCE despite transient 503 on PublishImplementEffects!
                assert_eq!(st.agent_calls, 1);
                assert_eq!(st.max_concurrent_agent_runs, 1);
                assert_eq!(
                    st.check_shas,
                    vec!["head222222222222222222222222222222222222".to_string()]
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
async fn needs_clarification_enforces_prompt_rev_body_sha_and_resumes_on_valid_reply() {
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

    let body_text = "Ambiguous widget spec";
    let body_sha = compute_issue_body_sha256(body_text);
    let state = Arc::new(Mutex::new(ScriptedImplState {
        open_blockers: 0,
        issue_body: body_text.into(),
        agent_script: vec![
            ScriptedAgentBehavior::NeedsClarification {
                question: "Pick option 1 or 2?".into(),
                options: vec!["Option 1".into(), "Option 2".into()],
            },
            ScriptedAgentBehavior::CodeChange {
                pr_title: "feat: resolved after clarification".into(),
            },
        ],
        ..Default::default()
    }));
    let activities = ScriptedImplementActivities {
        state: state.clone(),
        agent_started: Arc::new(Notify::new()),
        agent_release: Arc::new(Notify::new()),
        transient_failures_left: Arc::new(AtomicUsize::new(0)),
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 55);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(55, WorkflowTimingConfig::fast_test()),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-ready-55", 55),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..60 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_clarification" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let parked: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(parked.phase_label, "awaiting_clarification");
            assert_eq!(parked.prompt_rev, 1);
            assert_eq!(parked.issue_body_sha256.as_deref(), Some(body_sha.as_str()));

            // Send STALE reply with wrong prompt_rev (0 != 1) -> must be rejected cleanly!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-stale-reply".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "stale reply".into(),
                        pr_number: None,
                        issue_number: Some(55),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: Some(body_sha.clone()),
                        comment_body: Some(format!(
                            "{}\nGo with option 1",
                            clarification_marker(0, &body_sha)
                        )),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(state.lock().unwrap().agent_calls, 1);

            // Send VALID reply matching (prompt_rev=1, issue_body_sha256) -> resumes Implement & auto-Check!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-valid-reply".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "valid reply".into(),
                        pr_number: None,
                        issue_number: Some(55),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: Some(body_sha.clone()),
                        comment_body: Some(format!(
                            "{}\nGo with option 2",
                            clarification_marker(1, &body_sha)
                        )),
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
                if snap.completed_review_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let resumed: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(resumed.completed_implement_runs, 1);
            assert_eq!(resumed.completed_check_runs, 1);
            assert_eq!(state.lock().unwrap().agent_calls, 2);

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
async fn quota_exhausted_sleeps_on_zero_slot_timer_under_ceiling_and_escalates_above_ceiling() {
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

    let state = Arc::new(Mutex::new(ScriptedImplState {
        open_blockers: 0,
        issue_body: "Quota test".into(),
        agent_script: vec![
            // Run 1: QuotaExhausted resetting in 200ms (<= 1000ms fast_test ceiling!) -> sleeps & retries!
            ScriptedAgentBehavior::QuotaExhausted {
                offset_from_now_ms: Some(200),
            },
            // Run 2: succeeds -> lands PR & triggers Check!
            ScriptedAgentBehavior::CodeChange {
                pr_title: "feat: landed after quota pause".into(),
            },
            // Run 3 (issue #78): QuotaExhausted resetting in 5000ms (> 1000ms ceiling) -> escalates needs-human!
            ScriptedAgentBehavior::QuotaExhausted {
                offset_from_now_ms: Some(5000),
            },
        ],
        ..Default::default()
    }));
    let activities = ScriptedImplementActivities {
        state: state.clone(),
        agent_started: Arc::new(Notify::new()),
        agent_release: Arc::new(Notify::new()),
        transient_failures_left: Arc::new(AtomicUsize::new(0)),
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

            // Issue #77: short quota pause (200ms <= 1s ceiling) -> sleeps & auto-retries -> lands PR + Check!
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 77);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(77, WorkflowTimingConfig::fast_test()),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-quota-77", 77),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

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
            let snap77: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap77.completed_implement_runs, 1);
            assert_eq!(snap77.completed_check_runs, 1);
            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            // Issue #78: quota wait > ceiling -> escalates needs-human immediately without sleeping!
            let wf_id_78 = workitem_issue_workflow_id("mikeacjones", "demo", 78);
            let handle78 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(78, WorkflowTimingConfig::fast_test()),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-quota-78", 78),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_78).build(),
                )
                .await
                .unwrap();

            for _ in 0..60 {
                let snap: WorkItemWorkflowSnapshot = handle78
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap78: WorkItemWorkflowSnapshot = handle78
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(snap78.halted);
            assert_eq!(snap78.last_fault_code, Some(FaultCode::QuotaExhausted));

            {
                let st = state.lock().unwrap();
                assert!(st.published_effects.iter().any(|e| matches!(
                    &e.effect,
                    ImplementEffectKind::QuotaPaused {
                        escalate_needs_human: false,
                        ..
                    }
                )));
                assert!(st.published_effects.iter().any(|e| matches!(
                    &e.effect,
                    ImplementEffectKind::QuotaResumed
                )));
                assert!(st.published_effects.iter().any(|e| matches!(
                    &e.effect,
                    ImplementEffectKind::QuotaPaused {
                        escalate_needs_human: true,
                        ..
                    }
                )));
            }

            handle78
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle78.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn forbidden_path_from_publish_implement_effects_halts_without_triggering_check() {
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

    let state = Arc::new(Mutex::new(ScriptedImplState {
        open_blockers: 0,
        issue_body: "Forbidden path test".into(),
        agent_script: vec![ScriptedAgentBehavior::ForbiddenPathBundle],
        ..Default::default()
    }));
    let activities = ScriptedImplementActivities {
        state: state.clone(),
        agent_started: Arc::new(Notify::new()),
        agent_release: Arc::new(Notify::new()),
        transient_failures_left: Arc::new(AtomicUsize::new(0)),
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 88);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(88, WorkflowTimingConfig::fast_test()),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-forb-88", 88),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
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
            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(snap.halted);
            assert_eq!(snap.last_fault_code, Some(FaultCode::ForbiddenPath));
            assert_eq!(snap.pr_number, None);
            assert_eq!(snap.completed_check_runs, 0);
            assert!(state.lock().unwrap().check_shas.is_empty());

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
async fn implement_schema_proposal_invalid_retries_in_epoch_then_escalates_loudly_with_needs_human()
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

    // Initial Implement + MAX_REWORK_ATTEMPTS_PER_EPOCH (3) in-epoch retries all fail with
    // SchemaProposalInvalid (4 total attempts before PolicyStop:ReworkCapReached!).
    let state = Arc::new(Mutex::new(ScriptedImplState {
        open_blockers: 0,
        issue_body: "Retryable Implement schema fault test".into(),
        agent_script: (1..=4)
            .map(|n| ScriptedAgentBehavior::Fault {
                bucket: FailureBucket::TaskFailure,
                fault_code: FaultCode::SchemaProposalInvalid,
                detail: format!("missing submit_proposal on attempt {n}"),
            })
            .collect(),
        ..Default::default()
    }));
    let activities = ScriptedImplementActivities {
        state: state.clone(),
        agent_started: Arc::new(Notify::new()),
        agent_release: Arc::new(Notify::new()),
        transient_failures_left: Arc::new(AtomicUsize::new(0)),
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 61);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    delivery_input(61, WorkflowTimingConfig::fast_test()),
                    WorkItemWorkflow::on_trigger,
                    ready_signal("d-retry-61", 61),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.halted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(snap.halted, "workitem must halt once retry cap is reached");
            assert_eq!(snap.phase_label, "halted");
            assert_eq!(snap.rework_attempts_in_epoch, 3);
            assert_eq!(snap.last_fault_code, Some(FaultCode::ReworkCapReached));

            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.agent_calls, 4,
                    "expected 1 initial Implement + 3 in-epoch retries before halting"
                );
                assert_eq!(st.published_effects.len(), 4);
                for (idx, eff) in st.published_effects[..3].iter().enumerate() {
                    match &eff.effect {
                        ImplementEffectKind::Fault {
                            fault_code,
                            loud_escalation,
                            add_labels,
                            ..
                        } => {
                            assert_eq!(
                                *fault_code,
                                FaultCode::SchemaProposalInvalid,
                                "retry {idx} must log SchemaProposalInvalid"
                            );
                            assert!(
                                !*loud_escalation,
                                "in-epoch retry {idx} must be quiet pinned status only"
                            );
                            assert!(
                                add_labels.is_empty(),
                                "in-epoch retry {idx} must not apply halt labels"
                            );
                        }
                        other => panic!("expected quiet Fault effect on retry {idx}, got {other:?}"),
                    }
                }
                match &st.published_effects[3].effect {
                    ImplementEffectKind::Fault {
                        fault_code,
                        loud_escalation,
                        add_labels,
                        ..
                    } => {
                        assert_eq!(*fault_code, FaultCode::ReworkCapReached);
                        assert!(
                            *loud_escalation,
                            "cap exhaustion MUST escalate loudly so operator is notified"
                        );
                        assert_eq!(add_labels, &vec!["needs-human".to_string()]);
                    }
                    other => panic!("expected loud ReworkCapReached Fault effect, got {other:?}"),
                }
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
