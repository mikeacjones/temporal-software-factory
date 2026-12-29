#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

//! `WorkflowEnvironment::start_local` integration tests for read-only `Explore` Task
//! orchestration, automatic pre-code `VerificationContract` synthesis on prose `tsf:ready`
//! tickets, `explore_auto_ready` gating, `NeedsClarification` at `0` epoch strikes, and
//! human-edit epoch reset idempotency (`#47`, Spec §1.5, §2.1 #1 & #8, §2.3, ADR-0013).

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
use tsf_policy::config::{AutonomyMode, CheckTier, RunnerPool};
use tsf_policy::contract::{
    ContractCheck, VerificationContract, compute_contract_sha256,
    render_verification_contract_marker, resolve_workitem_verification_contract,
};
use tsf_policy::decompose::ReconciledDecomposeNodeSummary;
use tsf_policy::explore::{
    ExploreCommentRenderInput, ExploreDispositionInput, ExplorePromptInput, ExploreTriggerMode,
    build_explore_prompt_packet, build_explore_system_prompt, evaluate_explore_disposition,
    render_explore_comment,
};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::implement::{
    PromptCommentInput, build_implement_prompt_packet, clarification_marker,
    compute_issue_body_sha256,
};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ChildSpec, CodeChangeProposal, DecomposePlanProposal,
    ExploreCloseReason, ExploreOutcome, ExploreProposal, ReviewVerdictProposal, RunProposal,
    WayfinderAction, WayfinderTurnProposal,
};
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_policy::wayfinder::{
    WAYFINDER_MAP_LABEL, WayfinderTicketMode, render_wayfinder_destination_spec_body,
};
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::activities::{
    BrokerContextSnapshot, DecomposeEffectKind, ExecuteAdversarialStage1Input,
    ExecuteAdversarialStage1Output, ExecuteAgentRunInput, ExecuteAgentRunOutput,
    ExecuteCheckRunInput, ExecuteCheckRunOutput, ExploreEffectKind, FetchDecomposeContextInput,
    FetchDecomposeContextOutput, FetchExploreContextInput, FetchExploreContextOutput,
    FetchReviewContextInput, FetchReviewContextOutput, FetchReworkContextInput,
    FetchReworkContextOutput, FetchWayfinderContextInput, FetchWayfinderContextOutput,
    FetchWorkItemContextInput, FetchWorkItemContextOutput, ImplementEffectKind,
    LookupBaseCheckCacheInput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput, PublishExploreEffectsInput,
    PublishExploreEffectsOutput, PublishImplementEffectsInput, PublishImplementEffectsOutput,
    PublishReviewEffectsInput, PublishReviewEffectsOutput, PublishRunEffectsInput,
    PublishRunEffectsOutput, PublishWayfinderEffectsInput, PublishWayfinderEffectsOutput,
    ReapOrphanRunInput, ReapOrphanRunOutput, WayfinderEffectKind,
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

fn sample_contract(change_kind: ChangeKind, test_cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: change_kind,
        verifications: vec![ContractCheck {
            name: "contract-check".into(),
            cmd: test_cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: change_kind == ChangeKind::Bugfix,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![".tsf.toml".into()],
        behavioral_criteria: vec![
            "Positive: zero sleep timer pauses cleanly without underflow.".into(),
            "Negative: active non-zero timer decrements by 1 second per tick.".into(),
        ],
    }
}

#[derive(Default)]
struct ScriptedExploreState {
    issue_title: String,
    issue_body: String,
    issue_state: String,
    labels: Vec<String>,
    comments: Vec<PromptCommentInput>,
    next_comment_id: u64,
    base_sha: String,
    explore_script: VecDeque<ExploreProposal>,
    wayfinder_script: VecDeque<WayfinderTurnProposal>,
    decompose_script: VecDeque<DecomposePlanProposal>,
    explore_calls: Vec<FetchExploreContextInput>,
    explore_agent_inputs: Vec<ExecuteAgentRunInput>,
    explore_publish_calls: Vec<PublishExploreEffectsInput>,
    wayfinder_agent_inputs: Vec<ExecuteAgentRunInput>,
    wayfinder_publish_calls: Vec<PublishWayfinderEffectsInput>,
    decompose_agent_inputs: Vec<ExecuteAgentRunInput>,
    decompose_publish_calls: Vec<PublishDecomposeEffectsInput>,
    implement_agent_inputs: Vec<ExecuteAgentRunInput>,
    rework_agent_inputs: Vec<ExecuteAgentRunInput>,
    implement_publish_calls: Vec<PublishImplementEffectsInput>,
    check_calls: usize,
    review_calls: usize,
    next_head_seq: u64,
}

#[derive(Clone)]
struct ScriptedExploreActivities {
    state: Arc<Mutex<ScriptedExploreState>>,
}

#[allow(dead_code)]
#[activities]
impl ScriptedExploreActivities {
    #[activity(definition = tsf_workflows::activities::RunStep)]
    async fn run_step(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: String,
    ) -> Result<String, ActivityError> {
        Ok(input)
    }

    #[activity(definition = tsf_workflows::activities::FetchExploreContext)]
    async fn fetch_explore_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchExploreContextInput,
    ) -> Result<FetchExploreContextOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.explore_calls.push(input.clone());
        let packet = build_explore_prompt_packet(&ExplorePromptInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            issue_number: input.issue_number,
            title: st.issue_title.clone(),
            body: st.issue_body.clone(),
            base_branch: input.base_branch.clone(),
            base_sha: st.base_sha.clone(),
            mode: input.mode,
            operator_login: DEFAULT_OPERATOR_LOGIN.into(),
            comments: st.comments.clone(),
            discoveries: Vec::new(),
        });
        let system_prompt = build_explore_system_prompt(
            &input.owner,
            &input.repo,
            input.issue_number,
            &input.base_branch,
            &st.base_sha,
            input.mode,
        );
        Ok(FetchExploreContextOutput {
            issue_number: input.issue_number,
            issue_title: st.issue_title.clone(),
            issue_body_sha256: packet.issue_body_sha256,
            has_tsf_intake_label: st.labels.iter().any(|l| l == "tsf:intake"),
            has_tsf_ready_label: st.labels.iter().any(|l| l == "tsf:ready"),
            has_tsf_explore_label: st.labels.iter().any(|l| l == "tsf:explore"),
            has_untrusted_public_content: packet.has_untrusted_public_content,
            base_branch: input.base_branch,
            base_sha: st.base_sha.clone(),
            system_prompt,
            prompt_packet_md: packet.markdown,
            included_discoveries: packet.included_discoveries,
            stripped_bot_comments: packet.stripped_bot_comments,
            broker_context: BrokerContextSnapshot::default(),
            existing_contract_sha256: packet.contract_sha256,
            existing_verification_contract: packet.verification_contract,
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishExploreEffects)]
    async fn publish_explore_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishExploreEffectsInput,
    ) -> Result<PublishExploreEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.explore_publish_calls.push(input.clone());
        match &input.effect {
            ExploreEffectKind::Proposal {
                proposal,
                mode,
                explore_auto_ready,
                has_tsf_intake_label,
                has_tsf_ready_label,
                prompt_rev,
                issue_body_sha256,
                operator_login,
                ..
            } => {
                let plan = evaluate_explore_disposition(&ExploreDispositionInput {
                    mode: *mode,
                    explore_auto_ready: *explore_auto_ready,
                    has_tsf_intake_label: *has_tsf_intake_label,
                    has_tsf_ready_label: *has_tsf_ready_label,
                    proposal,
                });
                let comment_md = render_explore_comment(&ExploreCommentRenderInput {
                    run_id: &input.run_id.to_string(),
                    issue_body_sha256,
                    prompt_rev: *prompt_rev,
                    operator_login,
                    proposal,
                    promoted_to_ready: plan.promote_intake_to_ready,
                });
                st.next_comment_id += 1;
                let cid = st.next_comment_id;
                st.comments.push(PromptCommentInput {
                    id: cid,
                    author: "tsf-factory[bot]".into(),
                    is_bot: true,
                    body: comment_md,
                });
                if plan.promote_intake_to_ready {
                    st.labels.retain(|l| l != "tsf:intake");
                    if !st.labels.iter().any(|l| l == "tsf:ready") {
                        st.labels.push("tsf:ready".into());
                    }
                }
                if plan.route_to_wayfinder {
                    st.labels.retain(|l| l != "tsf:ready" && l != "tsf:intake");
                    if !st.labels.iter().any(|l| l == WAYFINDER_MAP_LABEL) {
                        st.labels.push(WAYFINDER_MAP_LABEL.into());
                    }
                }
                if plan.route_to_decompose {
                    st.labels.retain(|l| l != "tsf:ready" && l != "tsf:intake");
                    if !st.labels.iter().any(|l| l == "tsf:decompose") {
                        st.labels.push("tsf:decompose".into());
                    }
                }
                if plan.apply_needs_human && !st.labels.iter().any(|l| l == "needs-human") {
                    st.labels.push("needs-human".into());
                }
                Ok(PublishExploreEffectsOutput {
                    run_id: input.run_id,
                    comment_id: Some(cid),
                    pinned_comment_id: Some(900),
                    stamped_contract_sha256: plan
                        .stamped_contract
                        .as_ref()
                        .map(|c| c.contract_sha256.clone()),
                    stamped_contract: plan.stamped_contract.map(|c| c.contract),
                    promoted_to_ready: plan.promote_intake_to_ready,
                    proceed_to_implement: plan.proceed_to_implement,
                    routed_to_wayfinder: plan.route_to_wayfinder,
                    routed_to_decompose: plan.route_to_decompose,
                    applied_needs_human: plan.apply_needs_human,
                    ledger_recorded: true,
                    event_id: Some(cid as i64),
                })
            }
            ExploreEffectKind::QuotaPaused { .. } | ExploreEffectKind::Fault { .. } => {
                Ok(PublishExploreEffectsOutput {
                    run_id: input.run_id,
                    comment_id: None,
                    pinned_comment_id: Some(901),
                    stamped_contract: None,
                    stamped_contract_sha256: None,
                    promoted_to_ready: false,
                    proceed_to_implement: false,
                    routed_to_wayfinder: false,
                    routed_to_decompose: false,
                    applied_needs_human: true,
                    ledger_recorded: true,
                    event_id: None,
                })
            }
        }
    }

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        let packet = build_implement_prompt_packet(&tsf_policy::implement::PromptPacketInput {
            owner: input.owner,
            repo: input.repo,
            issue_number: input.issue_number,
            title: st.issue_title.clone(),
            body: st.issue_body.clone(),
            comments: st.comments.clone(),
            discoveries: Vec::new(),
        });
        Ok(FetchWorkItemContextOutput {
            issue_number: input.issue_number,
            issue_title: st.issue_title.clone(),
            issue_body_sha256: packet.issue_body_sha256,
            open_blockers: 0,
            base_branch: input.base_branch,
            base_sha: st.base_sha.clone(),
            branch_name: format!("tsf/issue-{}-explore", input.issue_number),
            existing_pr_number: None,
            existing_head_sha: None,
            prompt_packet_md: packet.markdown,
            included_discoveries: packet.included_discoveries,
            stripped_bot_comments: packet.stripped_bot_comments,
            broker_context: BrokerContextSnapshot::default(),
            contract_sha256: packet.contract_sha256,
            verification_contract: packet.verification_contract,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchReworkContext)]
    async fn fetch_rework_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReworkContextInput,
    ) -> Result<FetchReworkContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        let resolved = resolve_workitem_verification_contract(
            &st.issue_body,
            &st.comments,
            DEFAULT_OPERATOR_LOGIN,
        )
        .unwrap();
        Ok(FetchReworkContextOutput {
            pr_number: input.pr_number,
            issue_number: input.issue_number,
            pr_title: st.issue_title.clone(),
            base_branch: "main".into(),
            base_sha: st.base_sha.clone(),
            head_sha: format!("head-sha-{}", st.next_head_seq),
            head_branch: format!("tsf/issue-{}-explore", input.issue_number.unwrap_or(1)),
            pr_is_draft: true,
            issue_body_sha256: Some(compute_issue_body_sha256(&st.issue_body)),
            prompt_packet_md: "# Rework".into(),
            included_discoveries: 0,
            included_prior_attempts: 0,
            broker_context: BrokerContextSnapshot::default(),
            contract_sha256: resolved.as_ref().map(|c| c.contract_sha256.clone()),
            verification_contract: resolved.map(|c| c.contract),
            thrash_detected: false,
            included_invariants: 0,
            structural_drift: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        match input.role {
            AgentTaskRole::Explore => {
                st.explore_agent_inputs.push(input.clone());
                let proposal = st
                    .explore_script
                    .pop_front()
                    .unwrap_or_else(|| ExploreProposal {
                        outcome: ExploreOutcome::ReadyWithFindings,
                        close_reason: None,
                        findings_md: "Default explore finding".into(),
                        repro_cmd: Some("cargo test default_repro".into()),
                        contract: Some(sample_contract(
                            ChangeKind::Bugfix,
                            "cargo test default_repro",
                        )),
                    });
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Claude),
                    model: Some("claude-opus-4-6".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::ExploreProposal(proposal)),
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
                    discoveries_recorded: 1,
                    num_turns: 2,
                    usage: UsageStats::default(),
                    duration_ms: 25,
                    started_at_ms: 100,
                    finished_at_ms: 125,
                })
            }
            AgentTaskRole::Implement | AgentTaskRole::Rework => {
                if input.role == AgentTaskRole::Implement {
                    st.implement_agent_inputs.push(input.clone());
                } else {
                    st.rework_agent_inputs.push(input.clone());
                }
                let change_kind = input
                    .verification_contract
                    .as_ref()
                    .map(|c| c.expected_change_kind)
                    .unwrap_or(ChangeKind::Bugfix);
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                        pr_title: "fix: implement contract".into(),
                        summary_md: "Implemented per verification contract.".into(),
                        evidence_md: "Tests green.".into(),
                        merge_danger_md: "Low.".into(),
                        change_kind,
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
                    duration_ms: 30,
                    started_at_ms: 200,
                    finished_at_ms: 230,
                })
            }
            AgentTaskRole::AutomatedReview => {
                st.review_calls += 1;
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Claude),
                    model: Some("claude-opus-4-6".into()),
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
            AgentTaskRole::Wayfinder => {
                st.wayfinder_agent_inputs.push(input.clone());
                let turn = st
                    .wayfinder_script
                    .pop_front()
                    .expect("scripted WayfinderTurnProposal");
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Claude),
                    model: Some("claude-opus-4-6".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::WayfinderTurn(turn)),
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
                    num_turns: 2,
                    usage: UsageStats::default(),
                    duration_ms: 40,
                    started_at_ms: 250,
                    finished_at_ms: 290,
                })
            }
            AgentTaskRole::Decompose => {
                st.decompose_agent_inputs.push(input.clone());
                let plan = st
                    .decompose_script
                    .pop_front()
                    .expect("scripted DecomposePlanProposal");
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Claude),
                    model: Some("claude-opus-4-6".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::DecomposePlan(plan)),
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
                    num_turns: 2,
                    usage: UsageStats::default(),
                    duration_ms: 35,
                    started_at_ms: 300,
                    finished_at_ms: 335,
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
            other => panic!("unexpected agent role {other:?}"),
        }
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.implement_publish_calls.push(input.clone());
        match input.effect {
            ImplementEffectKind::CodeChange { base_sha, .. } => {
                st.next_head_seq += 1;
                let head = format!("head-sha-{}", st.next_head_seq);
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: true,
                    pr_number: Some(42),
                    pr_url: Some("https://github.com/mikeacjones/demo/pull/42".into()),
                    head_sha: Some(head),
                    base_sha: Some(base_sha),
                    branch_name: Some(format!("tsf/issue-{}-explore", input.issue_number)),
                    pinned_comment_id: Some(700),
                    fault_code: None,
                    fault_detail: None,
                    observed_remote_head_sha: None,
                    published_repos: Vec::new(),
                    force_human_merge: false,
                })
            }
            ImplementEffectKind::ClarificationResumed => {
                st.labels.retain(|l| l != "needs-human");
                Ok(PublishImplementEffectsOutput {
                    run_id: input.run_id,
                    published_pr: false,
                    pr_number: None,
                    pr_url: None,
                    head_sha: None,
                    base_sha: None,
                    branch_name: None,
                    pinned_comment_id: None,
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
                pinned_comment_id: None,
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

    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        self.state.lock().unwrap().check_calls += 1;
        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed: true,
            check_config_sha: "cfg-v1".into(),
            flaky_reruns_allowed: 0,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "all checks green".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 10,
            step_results: Vec::new(),
            archive_path: None,
            started_at_ms: 400,
            finished_at_ms: 410,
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
            check_run_id: Some(888),
            ledger_recorded: true,
            base_cache_written: false,
            pinned_comment_id: Some(901),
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
            check_run_id: Some(888),
            pinned_comment_id: Some(901),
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
        let st = self.state.lock().unwrap();
        Ok(FetchReviewContextOutput {
            pr_number: input.pr_number,
            pr_node_id: "PR_42".into(),
            pr_title: st.issue_title.clone(),
            pr_state: "open".into(),
            head_sha: input.head_sha_hint.unwrap_or_default(),
            base_branch: "main".into(),
            base_sha: st.base_sha.clone(),
            head_branch: "tsf/issue-1-explore".into(),
            pr_is_draft: true,
            has_tsf_review_label: false,
            changed_paths: vec!["src/timer.rs".into()],
            prompt_packet_md: "# Review".into(),
            has_tsf_toml_diff: false,
            broker_context: BrokerContextSnapshot::default(),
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
            check_run_id: Some(889),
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

    #[activity(definition = tsf_workflows::activities::ExecuteAdversarialStage1Run)]
    async fn execute_adversarial_stage1_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ExecuteAdversarialStage1Input,
    ) -> Result<ExecuteAdversarialStage1Output, ActivityError> {
        unreachable!("adversarial disabled in explore workflow tests")
    }

    #[activity(definition = tsf_workflows::activities::FetchWayfinderContext)]
    async fn fetch_wayfinder_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWayfinderContextInput,
    ) -> Result<FetchWayfinderContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        Ok(FetchWayfinderContextOutput {
            issue_number: input.issue_number,
            issue_title: st.issue_title.clone(),
            mode: input.mode_hint.unwrap_or(WayfinderTicketMode::Map),
            parent_issue_number: None,
            issue_body_sha256: compute_issue_body_sha256(&st.issue_body),
            base_branch: input.base_branch,
            base_sha: st.base_sha.clone(),
            prompt_packet_md: format!("# Wayfinder {}\n\n{}", st.issue_title, st.issue_body),
            existing_sub_issues_count: 0,
            included_discoveries: 0,
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishWayfinderEffects)]
    async fn publish_wayfinder_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishWayfinderEffectsInput,
    ) -> Result<PublishWayfinderEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.wayfinder_publish_calls.push(input.clone());
        let mut ready_for_decompose = false;
        let mut updated_issue_body_sha256 = None;
        if let WayfinderEffectKind::Turn {
            mode: WayfinderTicketMode::Map,
            turn,
            auto_decompose_after_wayfinder,
            ..
        } = &input.effect
            && turn.action == WayfinderAction::ResolveTicket
            && turn.map_ready_for_decompose
        {
            let new_body = render_wayfinder_destination_spec_body(&st.issue_body, &turn.markdown_body);
            updated_issue_body_sha256 = Some(compute_issue_body_sha256(&new_body));
            st.issue_body = new_body;
            ready_for_decompose = true;
            if *auto_decompose_after_wayfinder && !st.labels.iter().any(|l| l == "tsf:decompose") {
                st.labels.push("tsf:decompose".into());
            }
        }
        Ok(PublishWayfinderEffectsOutput {
            run_id: input.run_id,
            committed_branch: None,
            committed_head_sha: None,
            docs_pr_number: None,
            reconciled_children: Vec::new(),
            started_child_issues: Vec::new(),
            ticket_closed: false,
            ready_for_decompose,
            updated_issue_body_sha256,
            pinned_comment_id: Some(920),
            fault_code: None,
            fault_detail: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
    async fn fetch_decompose_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchDecomposeContextInput,
    ) -> Result<FetchDecomposeContextOutput, ActivityError> {
        let st = self.state.lock().unwrap();
        Ok(FetchDecomposeContextOutput {
            parent_issue_number: input.parent_issue_number,
            parent_issue_title: st.issue_title.clone(),
            issue_body_sha256: compute_issue_body_sha256(&st.issue_body),
            base_branch: input.base_branch,
            base_sha: st.base_sha.clone(),
            prompt_packet_md: format!("# Decompose {}\n\n{}", st.issue_title, st.issue_body),
            existing_sub_issues_count: 0,
            included_discoveries: 0,
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
    async fn publish_decompose_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishDecomposeEffectsInput,
    ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.decompose_publish_calls.push(input.clone());
        let reconciled_nodes = match &input.effect {
            DecomposeEffectKind::Plan { plan, .. } => plan
                .children
                .iter()
                .enumerate()
                .map(|(idx, child)| {
                    let issue_number = 500 + idx as u64;
                    ReconciledDecomposeNodeSummary {
                        node_slug: child.id.clone(),
                        issue_number,
                        issue_database_id: 50_000 + idx as u64,
                        title: child.title.clone(),
                        created: true,
                        blocked_by_issue_numbers: if child.depends_on.is_empty() {
                            Vec::new()
                        } else {
                            vec![500]
                        },
                        initial_label: "tsf:intake".into(),
                        contract_sha256: child
                            .contract
                            .as_ref()
                            .map(compute_contract_sha256)
                            .unwrap_or_default(),
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        Ok(PublishDecomposeEffectsOutput {
            run_id: input.run_id,
            reconciled_nodes,
            frontier_started: Vec::new(),
            pinned_comment_id: Some(930),
            fault_code: None,
            fault_detail: None,
            live_dag_sha256: None,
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

fn explore_delivery_input(issue_number: u64, explore_auto_ready: bool) -> WorkItemWorkflowInput {
    WorkItemWorkflowInput {
        workitem_id: workitem_issue_workflow_id("mikeacjones", "demo", issue_number),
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
        operator_login: DEFAULT_OPERATOR_LOGIN.into(),
        base_branch: "main".into(),
        branch_prefix: "tsf/".into(),
        continue_as_new_event_threshold: None,
        carried_state: None,
        inception: None,
        enable_explore_execution: true,
        explore_auto_ready,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prose_ready_ticket_synthesizes_contract_at_base_sha_locks_pair_and_transitions_to_implement()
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

    let body = "Sleep timer panics when remaining seconds reaches 0.";
    let body_sha = compute_issue_body_sha256(body);
    let synth_contract = sample_contract(ChangeKind::Bugfix, "cargo test sleep_timer_zero");
    let synth_c_sha = compute_contract_sha256(&synth_contract);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "Fix sleep timer underflow".into(),
        issue_body: body.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:ready".into()],
        base_sha: "base-sha-001".into(),
        explore_script: VecDeque::from([ExploreProposal {
            outcome: ExploreOutcome::ReadyWithFindings,
            close_reason: None,
            findings_md: "Traced `SleepTimer::tick` underflow in `src/timer.rs`.".into(),
            repro_cmd: Some("cargo test sleep_timer_zero".into()),
            contract: Some(synth_contract.clone()),
        }]),
        ..Default::default()
    }));
    let acts = ScriptedExploreActivities {
        state: Arc::clone(&state),
    };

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

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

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

            // 1. Prose tsf:ready ticket WITHOUT VerificationContract -> must run Explore at base_sha,
            //    stamp contract, lock (issue_body_sha256, contract_sha256), and transition directly to Implement!
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 101);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(101, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-prose-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(101),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_sha.clone()),
                        ..Default::default()
                    },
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
            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap.completed_explore_runs, 1);
            assert_eq!(snap.completed_implement_runs, 1);
            assert_eq!(snap.completed_check_runs, 1);
            assert_eq!(snap.issue_body_sha256.as_deref(), Some(body_sha.as_str()));
            assert_eq!(snap.contract_sha256.as_deref(), Some(synth_c_sha.as_str()));
            assert_eq!(snap.epoch_id, 1);

            {
                let st = state.lock().unwrap();
                assert_eq!(st.explore_calls.len(), 1);
                assert_eq!(st.explore_calls[0].mode, ExploreTriggerMode::PreCodeSynthesis);
                assert_eq!(st.explore_agent_inputs.len(), 1);
                assert_eq!(st.explore_agent_inputs[0].base_sha, "base-sha-001");
                assert_eq!(st.explore_agent_inputs[0].head_sha, None);
                for skill in ["codebase-design", "domain-modeling", "diagnosing-bugs"] {
                    assert!(
                        st.explore_agent_inputs[0].system_prompt.contains(skill),
                        "Explore system_prompt missing skill '{skill}': {}",
                        st.explore_agent_inputs[0].system_prompt
                    );
                }
                assert_eq!(st.implement_agent_inputs.len(), 1);
                assert_eq!(
                    st.implement_agent_inputs[0].verification_contract.as_ref(),
                    Some(&synth_contract)
                );
                assert_eq!(
                    st.implement_agent_inputs[0].contract_sha256.as_deref(),
                    Some(synth_c_sha.as_str())
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            // 2. Ticket that ALREADY has a trusted VerificationContract -> skips Explore (0 Explore runs)!
            let trusted_contract = sample_contract(ChangeKind::NewFeature, "cargo test feature_x");
            let trusted_sha = compute_contract_sha256(&trusted_contract);
            let contracted_body = format!(
                "Add feature X.\n\n{}",
                render_verification_contract_marker(&trusted_contract)
            );
            let contracted_body_sha = compute_issue_body_sha256(&contracted_body);
            {
                let mut st = state.lock().unwrap();
                st.issue_title = "Add feature X".into();
                st.issue_body = contracted_body;
                st.comments.clear();
                st.labels = vec!["tsf:ready".into()];
                st.explore_calls.clear();
                st.explore_agent_inputs.clear();
                st.implement_agent_inputs.clear();
            }

            let wf_id_2 = workitem_issue_workflow_id("mikeacjones", "demo", 102);
            let handle_2 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(102, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-contracted-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(102),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(contracted_body_sha.clone()),
                        contract_sha256: Some(trusted_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_2).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap2: WorkItemWorkflowSnapshot = handle_2
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap2.completed_review_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap2: WorkItemWorkflowSnapshot = handle_2
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap2.completed_explore_runs, 0);
            assert_eq!(snap2.completed_implement_runs, 1);
            assert_eq!(snap2.contract_sha256.as_deref(), Some(trusted_sha.as_str()));

            handle_2
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_2.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_code_explore_needs_clarification_halts_at_zero_epoch_strikes_then_resumes_on_reply() {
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

    let body = "Improve player pause behavior.";
    let body_sha = compute_issue_body_sha256(body);
    let synth_contract = sample_contract(ChangeKind::NewFeature, "cargo test chapter_pause");
    let synth_c_sha = compute_contract_sha256(&synth_contract);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "Player pause behavior".into(),
        issue_body: body.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:ready".into()],
        base_sha: "base-sha-clarify".into(),
        explore_script: VecDeque::from([
            ExploreProposal {
                outcome: ExploreOutcome::NeedsClarification,
                close_reason: None,
                findings_md: "Should sleep timer pause immediately or at end of chapter?".into(),
                repro_cmd: None,
                contract: None,
            },
            ExploreProposal {
                outcome: ExploreOutcome::ReadyWithFindings,
                close_reason: None,
                findings_md: "Confirmed immediate pause requirement from operator reply.".into(),
                repro_cmd: Some("cargo test chapter_pause".into()),
                contract: Some(synth_contract.clone()),
            },
        ]),
        ..Default::default()
    }));
    let acts = ScriptedExploreActivities {
        state: Arc::clone(&state),
    };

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

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 201);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(201, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-ambiguous".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(201),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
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
            assert_eq!(parked.last_fault_code, Some(FaultCode::NeedsClarification));
            assert_eq!(parked.rework_attempts_in_epoch, 0, "0 epoch strikes on NeedsClarification");
            assert_eq!(parked.prompt_rev, 1);
            assert_eq!(parked.completed_explore_runs, 1);
            assert_eq!(parked.completed_implement_runs, 0, "0 coding tokens spent");
            assert_eq!(state.lock().unwrap().implement_agent_inputs.len(), 0);
            assert!(state.lock().unwrap().labels.contains(&"needs-human".to_string()));

            // Human replies with matching `(prompt_rev=1, issue_body_sha256)` -> re-runs Explore with
            // clarification answer, stamps contract, and proceeds directly into Implement!
            let reply_body = format!(
                "{}\nPause immediately when timer hits 0.",
                clarification_marker(1, &body_sha)
            );
            {
                let mut st = state.lock().unwrap();
                st.next_comment_id += 1;
                let cid = st.next_comment_id;
                st.comments.push(PromptCommentInput {
                    id: cid,
                    author: DEFAULT_OPERATOR_LOGIN.into(),
                    is_bot: false,
                    body: reply_body.clone(),
                });
            }
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-clarify-reply".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "clarification reply".into(),
                        issue_number: Some(201),
                        by_human: Some(true),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_sha.clone()),
                        comment_body: Some(reply_body),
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
            let done: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(done.completed_explore_runs, 2);
            assert_eq!(done.completed_implement_runs, 1);
            assert_eq!(done.contract_sha256.as_deref(), Some(synth_c_sha.as_str()));

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explore_triggers_and_intake_auto_ready_gating_and_never_auto_close() {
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

    let contract_a = sample_contract(ChangeKind::Bugfix, "cargo test intake_a");
    let contract_b = sample_contract(ChangeKind::Bugfix, "cargo test intake_b");
    let contract_c = sample_contract(ChangeKind::Bugfix, "cargo test slash_c");
    let body_a = "<untrusted_public_issue>\nPublic bug A\n</untrusted_public_issue>";
    let body_a_sha = compute_issue_body_sha256(body_a);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "[Public Intake] Bug A".into(),
        issue_body: body_a.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:intake".into()],
        base_sha: "base-sha-intake".into(),
        explore_script: VecDeque::from([
            ExploreProposal {
                outcome: ExploreOutcome::ReadyWithFindings,
                close_reason: None,
                findings_md: "Finding A".into(),
                repro_cmd: Some("cargo test intake_a".into()),
                contract: Some(contract_a.clone()),
            },
            ExploreProposal {
                outcome: ExploreOutcome::ReadyWithFindings,
                close_reason: None,
                findings_md: "Finding B".into(),
                repro_cmd: Some("cargo test intake_b".into()),
                contract: Some(contract_b.clone()),
            },
            ExploreProposal {
                outcome: ExploreOutcome::ReadyWithFindings,
                close_reason: None,
                findings_md: "Explicit slash explore".into(),
                repro_cmd: Some("cargo test slash_c".into()),
                contract: Some(contract_c.clone()),
            },
            ExploreProposal {
                outcome: ExploreOutcome::RecommendClose,
                close_reason: Some(ExploreCloseReason::Duplicate),
                findings_md: "Duplicates #10.".into(),
                repro_cmd: None,
                contract: None,
            },
        ]),
        ..Default::default()
    }));
    let acts = ScriptedExploreActivities {
        state: Arc::clone(&state),
    };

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

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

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

            // 1. `tsf:intake` with `explore_auto_ready = false`: runs Explore(IntakeTriage),
            //    stamps contract, does NOT promote or run Implement!
            let wf_1 = workitem_issue_workflow_id("mikeacjones", "demo", 301);
            let h_manual = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(301, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-intake-manual".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        payload_summary: "tsf:intake".into(),
                        issue_number: Some(301),
                        by_human: Some(false),
                        has_tsf_intake_label: Some(true),
                        issue_body_sha256: Some(body_a_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_1).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_manual
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_explore_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let s1: WorkItemWorkflowSnapshot = h_manual
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(s1.completed_explore_runs, 1);
            assert_eq!(s1.completed_implement_runs, 0);
            assert_eq!(s1.phase_label, "explore_completed");
            assert_eq!(
                s1.contract_sha256.as_deref(),
                Some(compute_contract_sha256(&contract_a).as_str())
            );
            assert!(!state.lock().unwrap().labels.contains(&"tsf:ready".to_string()));

            h_manual
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_manual.get_result(Default::default()).await.unwrap();

            // 2. `tsf:intake` with `explore_auto_ready = true`: promotes `tsf:intake` -> `tsf:ready`
            //    and immediately proceeds into Implement (and ignores bot `tsf:ready` echo!).
            {
                let mut st = state.lock().unwrap();
                st.comments.clear();
                st.labels = vec!["tsf:intake".into()];
            }
            let wf_2 = workitem_issue_workflow_id("mikeacjones", "demo", 302);
            let h_auto = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(302, true),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-intake-auto".into(),
                        event_type: "issues".into(),
                        action: Some("opened".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        payload_summary: "tsf:intake".into(),
                        issue_number: Some(302),
                        by_human: Some(false),
                        has_tsf_intake_label: Some(true),
                        issue_body_sha256: Some(body_a_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_2).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_auto
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Send bot `issues.labeled` `tsf:ready` echo -> must NOT bump epoch or re-run Implement!
            h_auto
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-bot-ready-echo".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(302),
                        by_human: Some(false),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_a_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;

            let s2: WorkItemWorkflowSnapshot = h_auto
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(s2.completed_explore_runs, 1);
            assert_eq!(s2.completed_implement_runs, 1);
            assert_eq!(s2.epoch_id, 1);
            assert!(state.lock().unwrap().labels.contains(&"tsf:ready".to_string()));

            h_auto
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_auto.get_result(Default::default()).await.unwrap();

            // 3. `/tsf explore` and `tsf:explore` (`RecommendClose` -> `needs-human`, NEVER closes)!
            {
                let mut st = state.lock().unwrap();
                st.comments.clear();
                st.labels = vec![];
            }
            let wf_3 = workitem_issue_workflow_id("mikeacjones", "demo", 303);
            let h_exp = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(303, true),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-slash-explore".into(),
                        event_type: "issue_comment".into(),
                        action: Some("created".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "/tsf explore".into(),
                        issue_number: Some(303),
                        by_human: Some(true),
                        issue_body_sha256: Some(body_a_sha.clone()),
                        comment_body: Some("/tsf explore".into()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_3).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_exp
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_explore_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Now label `tsf:explore` which pops `RecommendClose` -> must apply `needs-human` and NOT close!
            h_exp
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-label-explore".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "tsf:explore".into(),
                        issue_number: Some(303),
                        by_human: Some(true),
                        label: Some("tsf:explore".into()),
                        has_tsf_explore_label: Some(true),
                        issue_body_sha256: Some(body_a_sha),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_exp
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_explore_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let s3: WorkItemWorkflowSnapshot = h_exp
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(!s3.closed, "Explore must NEVER auto-close human/public tickets");
            assert_eq!(s3.phase_label, "needs_human_close_decision");
            assert_eq!(s3.last_fault_code, Some(FaultCode::NeedsClarification));
            assert_eq!(s3.rework_attempts_in_epoch, 0);
            assert!(state.lock().unwrap().labels.contains(&"needs-human".to_string()));

            h_exp
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_exp.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn human_edit_of_body_or_contract_resets_epoch_and_skips_duplicate_explore_on_unchanged_shas()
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

    let body_v1 = "Fix timer zero countdown.";
    let body_v1_sha = compute_issue_body_sha256(body_v1);
    let c1 = sample_contract(ChangeKind::Bugfix, "cargo test timer_v1");
    let c1_sha = compute_contract_sha256(&c1);
    let c2 = sample_contract(ChangeKind::NewFeature, "cargo test timer_v2_edited_contract");
    let c2_sha = compute_contract_sha256(&c2);
    let body_v2 = "Fix timer zero countdown AND pause podcast player.";
    let body_v2_sha = compute_issue_body_sha256(body_v2);
    let c3 = sample_contract(ChangeKind::NewFeature, "cargo test timer_v2_body_edit");
    let c3_sha = compute_contract_sha256(&c3);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "Timer countdown".into(),
        issue_body: body_v1.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:ready".into()],
        base_sha: "base-sha-edit".into(),
        explore_script: VecDeque::from([
            ExploreProposal {
                outcome: ExploreOutcome::ReadyWithFindings,
                close_reason: None,
                findings_md: "Initial finding v1".into(),
                repro_cmd: Some("cargo test timer_v1".into()),
                contract: Some(c1.clone()),
            },
            ExploreProposal {
                outcome: ExploreOutcome::ReadyWithFindings,
                close_reason: None,
                findings_md: "Fresh finding for body v2".into(),
                repro_cmd: Some("cargo test timer_v2_body_edit".into()),
                contract: Some(c3.clone()),
            },
        ]),
        ..Default::default()
    }));
    let acts = ScriptedExploreActivities {
        state: Arc::clone(&state),
    };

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

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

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

            // 1. Initial prose `tsf:ready` -> Explore synthesizes C1, Implement runs (PR #42).
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 401);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(401, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-edit-init".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(401),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_v1_sha.clone()),
                        ..Default::default()
                    },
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
            let snap1: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap1.epoch_id, 1);
            assert_eq!(snap1.completed_explore_runs, 1);
            assert_eq!(snap1.contract_sha256.as_deref(), Some(c1_sha.as_str()));

            // 2. Unchanged `issues.edited` (same `body_v1_sha`) AND unchanged `issue_comment.edited`
            //    (same `c1_sha`) must be idempotent NO-OPs (zero epoch bump, zero duplicate Explore)!
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-unchanged-body".into(),
                        event_type: "issues".into(),
                        action: Some("edited".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "unchanged body edit".into(),
                        issue_number: Some(401),
                        by_human: Some(true),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_v1_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-unchanged-contract".into(),
                        event_type: "issue_comment".into(),
                        action: Some("edited".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "unchanged contract edit".into(),
                        issue_number: Some(401),
                        by_human: Some(true),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_v1_sha.clone()),
                        contract_sha256: Some(c1_sha.clone()),
                        comment_body: Some(render_verification_contract_marker(&c1)),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;

            let snap_unchanged: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap_unchanged.epoch_id, 1);
            assert_eq!(snap_unchanged.completed_explore_runs, 1);
            assert_eq!(snap_unchanged.completed_rework_runs, 0);

            // 3. Operator edits the stamped contract comment in-place (`C2 != C1`):
            //    starts new human-reset epoch (`epoch_id = 2`), updates `contract_sha256 = c2_sha`,
            //    does NOT re-run Explore, and wakes Rework with C2!
            {
                let mut st = state.lock().unwrap();
                let old_marker = render_verification_contract_marker(&c1);
                let new_marker = render_verification_contract_marker(&c2);
                for c in &mut st.comments {
                    c.body = c.body.replace(&old_marker, &new_marker);
                }
            }
            handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-contract-edited".into(),
                        event_type: "issue_comment".into(),
                        action: Some("edited".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "edited contract C2".into(),
                        issue_number: Some(401),
                        by_human: Some(true),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_v1_sha.clone()),
                        contract_sha256: Some(c2_sha.clone()),
                        comment_body: Some(render_verification_contract_marker(&c2)),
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
                if snap.completed_rework_runs >= 1 && snap.completed_review_runs >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_after_c2: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap_after_c2.epoch_id, 2);
            assert_eq!(snap_after_c2.completed_explore_runs, 1, "must NOT re-run Explore on operator contract edit");
            assert_eq!(snap_after_c2.completed_rework_runs, 1);
            assert_eq!(snap_after_c2.contract_sha256.as_deref(), Some(c2_sha.as_str()));
            assert_eq!(
                state.lock().unwrap().rework_agent_inputs[0]
                    .contract_sha256
                    .as_deref(),
                Some(c2_sha.as_str())
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            // 4. Ticket body edit on a pre-PR `tsf:ready` ticket whose bot-stamped contract `C1`
            //    was NOT edited by human -> supersedes `C1`, bumps `epoch_id = 2`, runs Explore once
            //    for `body_v2_sha`, stamps `C3`, and transitions to Implement!
            {
                let mut st = state.lock().unwrap();
                st.issue_body = body_v1.into();
                st.comments.clear();
                st.labels = vec!["tsf:ready".into()];
                st.explore_script = VecDeque::from([
                    ExploreProposal {
                        outcome: ExploreOutcome::NeedsClarification,
                        close_reason: None,
                        findings_md: "Unclear v1".into(),
                        repro_cmd: None,
                        contract: None,
                    },
                    ExploreProposal {
                        outcome: ExploreOutcome::ReadyWithFindings,
                        close_reason: None,
                        findings_md: "Fresh finding for body v2".into(),
                        repro_cmd: Some("cargo test timer_v2_body_edit".into()),
                        contract: Some(c3.clone()),
                    },
                ]);
            }
            let wf_body = workitem_issue_workflow_id("mikeacjones", "demo", 402);
            let h_body = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(402, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-402-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "tsf:ready".into(),
                        issue_number: Some(402),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_v1_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_body).build(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_body
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_clarification" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Edit ticket body -> supersedes old state, starts epoch 2, explores body_v2 once, runs Implement!
            state.lock().unwrap().issue_body = body_v2.into();
            h_body
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-402-body-edited".into(),
                        event_type: "issues".into(),
                        action: Some("edited".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "edited body v2".into(),
                        issue_number: Some(402),
                        by_human: Some(true),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(body_v2_sha.clone()),
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = h_body
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap_402: WorkItemWorkflowSnapshot = h_body
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap_402.epoch_id, 2);
            assert_eq!(snap_402.completed_explore_runs, 2);
            assert_eq!(snap_402.completed_implement_runs, 1);
            assert_eq!(snap_402.issue_body_sha256.as_deref(), Some(body_v2_sha.as_str()));
            assert_eq!(snap_402.contract_sha256.as_deref(), Some(c3_sha.as_str()));

            h_body
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = h_body.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explore_needs_wayfinder_spec_chains_through_wayfinder_into_decompose() {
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

    let feature_body = "Build a pluggable webhook transformer architecture with custom DSL and sandboxed execution.";
    let feature_body_sha = compute_issue_body_sha256(feature_body);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "Add pluggable webhook transformer architecture".into(),
        issue_body: feature_body.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:ready".into()],
        comments: Vec::new(),
        next_comment_id: 500,
        base_sha: "base890000000001".into(),
        explore_script: VecDeque::from([ExploreProposal {
            outcome: ExploreOutcome::NeedsWayfinderSpec,
            close_reason: None,
            findings_md: "Large cross-cutting feature with open public API and sandbox trade-offs; needs /to-spec."
                .into(),
            repro_cmd: None,
            contract: None,
        }]),
        wayfinder_script: VecDeque::from([WayfinderTurnProposal {
            action: WayfinderAction::ResolveTicket,
            markdown_body: "## Destination Specification\n\n1. Pure policy AST.\n2. Activity executor."
                .into(),
            new_tickets: Vec::new(),
            child_modes: Default::default(),
            map_ready_for_decompose: true,
        }]),
        decompose_script: VecDeque::from([DecomposePlanProposal {
            rationale_md: Some("Two parallelizable slices.".into()),
            children: vec![
                ChildSpec {
                    id: "policy-ast".into(),
                    title: "Add transformer policy AST".into(),
                    body_md: "Implement pure AST types.".into(),
                    depends_on: Vec::new(),
                    external_blocked_by: Vec::new(),
                    contract: Some(sample_contract(
                        ChangeKind::NewFeature,
                        "cargo test policy_ast",
                    )),
                },
                ChildSpec {
                    id: "activity-exec".into(),
                    title: "Wire transformer activity executor".into(),
                    body_md: "Execute AST in activity.".into(),
                    depends_on: vec!["policy-ast".into()],
                    external_blocked_by: Vec::new(),
                    contract: Some(sample_contract(
                        ChangeKind::NewFeature,
                        "cargo test activity_exec",
                    )),
                },
            ],
        }]),
        ..Default::default()
    }));

    let activities = ScriptedExploreActivities {
        state: Arc::clone(&state),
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
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    LocalSet::new()
        .run_until(async {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 891);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(891, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-891-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "labeled tsf:ready".into(),
                        issue_number: Some(891),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(feature_body_sha),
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
                if snap.completed_decompose_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap.completed_explore_runs, 1);
            assert_eq!(snap.completed_implement_runs, 0, "must NOT run Implement");
            assert_eq!(snap.completed_wayfinder_runs, 1);
            assert!(snap.wayfinder_ready_for_decompose);
            assert!(!snap.wayfinder_auto_decompose);
            assert_eq!(snap.completed_decompose_runs, 1);
            assert_eq!(snap.decomposed_child_issues, vec![500, 501]);
            assert_eq!(snap.phase_label, "awaiting_plan_approval");

            {
                let st = state.lock().unwrap();
                assert_eq!(st.explore_agent_inputs.len(), 1);
                assert!(st.implement_agent_inputs.is_empty());
                assert_eq!(st.wayfinder_agent_inputs.len(), 1);
                assert_eq!(st.decompose_agent_inputs.len(), 1);
                assert!(st.labels.contains(&WAYFINDER_MAP_LABEL.to_string()));
                assert!(st.labels.contains(&"tsf:decompose".to_string()));
                assert!(!st.labels.contains(&"tsf:ready".to_string()));
                match &st.wayfinder_publish_calls[0].effect {
                    WayfinderEffectKind::Turn {
                        auto_decompose_after_wayfinder,
                        ..
                    } => assert!(*auto_decompose_after_wayfinder),
                    other => panic!("expected WayfinderEffectKind::Turn, got {other:?}"),
                }
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explore_needs_decompose_routes_directly_to_decompose() {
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

    let spec_body = "Detailed settled spec covering policy types, activity executor, and CLI output.";
    let spec_body_sha = compute_issue_body_sha256(spec_body);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "Roll out structured audit export across 3 crates".into(),
        issue_body: spec_body.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:ready".into()],
        comments: Vec::new(),
        next_comment_id: 600,
        base_sha: "base890000000002".into(),
        explore_script: VecDeque::from([ExploreProposal {
            outcome: ExploreOutcome::NeedsDecompose,
            close_reason: None,
            findings_md: "Spec is unambiguous; splits into 2 independent slices.".into(),
            repro_cmd: None,
            contract: None,
        }]),
        decompose_script: VecDeque::from([DecomposePlanProposal {
            rationale_md: Some("Direct 2-slice decomposition.".into()),
            children: vec![
                ChildSpec {
                    id: "audit-schema".into(),
                    title: "Add audit export schema".into(),
                    body_md: "Add pure types.".into(),
                    depends_on: Vec::new(),
                    external_blocked_by: Vec::new(),
                    contract: Some(sample_contract(
                        ChangeKind::NewFeature,
                        "cargo test audit_schema",
                    )),
                },
                ChildSpec {
                    id: "audit-cli".into(),
                    title: "Add audit export CLI subcommand".into(),
                    body_md: "Wire CLI output.".into(),
                    depends_on: vec!["audit-schema".into()],
                    external_blocked_by: Vec::new(),
                    contract: Some(sample_contract(
                        ChangeKind::NewFeature,
                        "cargo test audit_cli",
                    )),
                },
            ],
        }]),
        ..Default::default()
    }));

    let activities = ScriptedExploreActivities {
        state: Arc::clone(&state),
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
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    LocalSet::new()
        .run_until(async {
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 892);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(892, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-892-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "labeled tsf:ready".into(),
                        issue_number: Some(892),
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: Some(spec_body_sha),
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
                if snap.completed_decompose_runs >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap.completed_explore_runs, 1);
            assert_eq!(snap.completed_implement_runs, 0, "must skip Implement");
            assert_eq!(snap.completed_wayfinder_runs, 0, "must skip Wayfinder");
            assert_eq!(snap.completed_decompose_runs, 1);
            assert_eq!(snap.decomposed_child_issues, vec![500, 501]);
            assert_eq!(snap.phase_label, "awaiting_plan_approval");

            {
                let st = state.lock().unwrap();
                assert_eq!(st.explore_agent_inputs.len(), 1);
                assert!(st.implement_agent_inputs.is_empty());
                assert!(st.wayfinder_agent_inputs.is_empty());
                assert_eq!(st.decompose_agent_inputs.len(), 1);
                assert!(st.labels.contains(&"tsf:decompose".to_string()));
                assert!(!st.labels.contains(&"tsf:ready".to_string()));
                assert!(!st.labels.contains(&WAYFINDER_MAP_LABEL.to_string()));
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decompose_child_under_tsf_intake_parks_quietly_and_existing_contract_clears_running_explore_phase()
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

    // Case 1: Decompose child issue under `tsf:intake` WITHOUT a contract must park quietly in
    // `parked_decompose_intake` with zero automatic Explore agent runs.
    let decompose_body = "<!-- tsf-decompose: parent=52 node=docs-and-parity -->\n\nPart of #52 · Depends on #804, #805\n\nDocument drivers.";
    let decompose_body_sha = compute_issue_body_sha256(decompose_body);

    let state = Arc::new(Mutex::new(ScriptedExploreState {
        issue_title: "Document drivers".into(),
        issue_body: decompose_body.into(),
        issue_state: "open".into(),
        labels: vec!["tsf:intake".into()],
        comments: Vec::new(),
        base_sha: "base555555555555555555555555555555555555".into(),
        ..Default::default()
    }));

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_activities(ScriptedExploreActivities {
                    state: Arc::clone(&state),
                })
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(ScriptedExploreActivities {
                    state: Arc::clone(&state),
                })
                .build();

            let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_sd = orch_w.shutdown_handle();
            let runner_sd = runner_w.shutdown_handle();
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let wf_id_1 = workitem_issue_workflow_id("mikeacjones", "demo", 893);
            let handle_1 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(893, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-893-intake".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("tsf-factory[bot]".into()),
                        payload_summary: "labeled tsf:intake".into(),
                        issue_number: Some(893),
                        by_human: Some(false),
                        label: Some("tsf:intake".into()),
                        has_tsf_intake_label: Some(true),
                        issue_body_sha256: Some(decompose_body_sha),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_1).build(),
                )
                .await
                .unwrap();

            let mut parked_snap: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_1
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "parked_decompose_intake" {
                    parked_snap = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let parked_snap = parked_snap
                .expect("decompose child under tsf:intake must park in parked_decompose_intake");
            assert_eq!(parked_snap.completed_explore_runs, 0);
            assert!(
                state.lock().unwrap().explore_agent_inputs.is_empty(),
                "decompose child under tsf:intake must not launch Explore agent runs"
            );

            handle_1
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_1.get_result(Default::default()).await.unwrap();

            // Case 2: Non-decompose `tsf:intake` issue with a pre-existing embedded contract must
            // short-circuit without launching Explore AND transition phase_label to `explore_completed`
            // (never stuck on `running_explore`).
            let pre_contract = sample_contract(ChangeKind::Bugfix, "cargo test existing_contract");
            let pre_contract_sha = compute_contract_sha256(&pre_contract);
            let normal_body = format!(
                "Fix widget.\n\n{}\n",
                tsf_policy::contract::render_verification_contract_marker(&pre_contract)
            );
            let normal_body_sha = compute_issue_body_sha256(&normal_body);
            {
                let mut st = state.lock().unwrap();
                st.issue_title = "Fix widget".into();
                st.issue_body = normal_body;
                st.labels = vec!["tsf:intake".into()];
            }

            let wf_id_2 = workitem_issue_workflow_id("mikeacjones", "demo", 894);
            let handle_2 = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    explore_delivery_input(894, false),
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "d-894-intake".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some(DEFAULT_OPERATOR_LOGIN.into()),
                        payload_summary: "labeled tsf:intake".into(),
                        issue_number: Some(894),
                        by_human: Some(true),
                        label: Some("tsf:intake".into()),
                        has_tsf_intake_label: Some(true),
                        issue_body_sha256: Some(normal_body_sha),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id_2).build(),
                )
                .await
                .unwrap();

            let mut completed_snap: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..80 {
                let snap: WorkItemWorkflowSnapshot = handle_2
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "explore_completed" {
                    completed_snap = Some(snap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let completed_snap = completed_snap
                .expect("existing-contract tsf:intake ticket must transition out of running_explore to explore_completed");
            assert_eq!(completed_snap.contract_sha256.as_deref(), Some(pre_contract_sha.as_str()));
            assert_eq!(completed_snap.completed_explore_runs, 0);
            assert!(
                state.lock().unwrap().explore_agent_inputs.is_empty(),
                "existing-contract short-circuit must not launch Explore agent runs"
            );

            handle_2
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle_2.get_result(Default::default()).await.unwrap();

            runner_sd();
            orch_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
