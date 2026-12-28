#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
use tsf_policy::decompose::{
    ReconciledDecomposeNodeSummary, initial_decompose_child_label_with_plan_auth,
};
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::feature::{
    DecisionArbiterOutcome, DecisionObjection, DecisionVerdict, DecisionVerdictProposal,
    FeatureInvolvement, FeaturePlanningLimits, FeaturePlanningStage, FeatureRequest,
    HumanOnlyBlocker, HumanOnlyBlockerKind, PlanAuthorization, VerificationRequirement,
};
use tsf_policy::harness::{
    HarnessKind, ModelFamily, RoutingPolicyVersion, RoutingTier, UsageStats,
};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ChildSpec, DecomposePlanProposal, RunProposal, WayfinderAction,
    WayfinderTurnProposal,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextSnapshot,
    DecomposeEffectKind, EnsureFeatureParentIssueInput, EnsureFeatureParentIssueOutput,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, FetchDecomposeContextInput,
    FetchDecomposeContextOutput, LEGACY_PLAN_SNAPSHOT_MISSING_CODE, PublishDecomposeEffectsInput,
    PublishDecomposeEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    ReconcileFeatureFrontierInput, ReconcileFeatureFrontierOutput, SyncFeatureLedgerStateInput,
    SyncFeatureLedgerStateOutput, VerifyHumanBlockerInput, VerifyHumanBlockerOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    ApproveFeaturePlanSignal, ApproveFeatureStageSignal, FeaturePlanningStatus,
    NotifyChildMergedSignal, ParkBranchBlockerSignal, RequestFeaturePlanChangesSignal,
    RequestFeatureStageChangesSignal, ResolveHumanBlockerSignal, StartFeaturePlanningSignal,
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

fn sample_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["Positive: verified".into()],
    }
}

fn sample_feature_request(
    feature_id: &str,
    parent_issue_number: u64,
    involvement: FeatureInvolvement,
    limits: FeaturePlanningLimits,
) -> FeatureRequest {
    FeatureRequest {
        feature_id: feature_id.into(),
        project_id: "demo-project".into(),
        repo: "mikeacjones/demo".into(),
        parent_issue_number,
        involvement,
        request_body_sha256: "req-sha-1".into(),
        planning_revision: 1,
        policy_revision: "v3:neon_astra_high_v2".into(),
        limits,
    }
}

fn parent_workflow_input(
    workitem_id: &str,
    autonomy_mode: AutonomyMode,
    coordinator_workflow_id: Option<String>,
) -> WorkItemWorkflowInput {
    WorkItemWorkflowInput {
        workitem_id: workitem_id.into(),
        project_id: "demo-project".into(),
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        kind: WorkItemKind::Planning,
        timing: WorkflowTimingConfig::default(),
        coordinator_workflow_id,
        enable_check_execution: false,
        enable_implement_execution: false,
        enable_rework_execution: false,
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

#[derive(Clone, Debug)]
enum ArbiterScriptMode {
    /// Round 1 revises with objection, round 2 accepts.
    ConvergeOnRound2,
    /// Always returns Revise to test strict 3-round impasse cap.
    AlwaysReviseImpasse,
    /// Returns a same-family (Gemini) challenger to verify fail-closed anti-self-approval.
    SpoofSameFamilyChallenger,
    /// Returns Codex (OpenAi) as proposer to verify non-reversible role enforcement under NeonAstraHighV2.
    SpoofCodexProposer,
    /// Raises a typed HumanOnlyBlocker (MissingCredential) on round 1.
    RaiseMissingCredentialBlocker,
    /// Topic 1 round 1 raises MissingCredential blocker; after resolution Topic 2 converges.
    BlockerTopic1ThenAcceptTopic2,
    /// Round 1 revises, round 2 challenger hits QuotaExhausted once, then round 2 resumes & accepts.
    QuotaPauseRound2ChallengerThenAccept,
    /// Wayfinder planning Run fails (`succeeded: false`) to prove fail-closed halt.
    FailWayfinderRun,
    /// Spec authoring Run returns empty `markdown_body` to prove fail-closed halt.
    EmptySpecProposal,
    /// Agent (`DecisionArbiter`) emits a spoofed `PlanningTurnCapExceeded` blocker carrying a
    /// passing `CommandProbe` to test §8.1 anti-escalation rejection.
    SpoofCapOverrideWithCommandProbe,
}

#[derive(Default)]
struct FeatureTestState {
    agent_inputs: Vec<ExecuteAgentRunInput>,
    publish_decompose_calls: Vec<PublishDecomposeEffectsInput>,
    approve_plan_calls: Vec<ApproveDecomposePlanInput>,
    reconcile_calls: Vec<ReconcileFeatureFrontierInput>,
    verify_blocker_calls: Vec<VerifyHumanBlockerInput>,
    ledger_sync_calls: Vec<SyncFeatureLedgerStateInput>,
    ensure_parent_calls: Vec<EnsureFeatureParentIssueInput>,
    fetched_parent_issues: Vec<u64>,
    arbiter_call_count: u32,
    wayfinder_call_count: u32,
    blocker_verification_passes: bool,
    verified_merged_prs: BTreeSet<u64>,
    closed_child_issues: BTreeSet<u64>,
    /// Issues closed manually on GitHub WITHOUT a verified merged PR (must NEVER count as merged!).
    manually_closed_unmerged_issues: BTreeSet<u64>,
    /// When true, next `ReconcileFeatureFrontier` call fails closed with `legacy_plan_snapshot_missing`.
    fail_next_reconcile_legacy_snapshot_missing: bool,
    /// When true, next `ApproveDecomposePlan` call fails closed with `legacy_plan_snapshot_missing` (#7).
    fail_next_approve_legacy_snapshot_missing: bool,
    /// When true, `RecordPendingCheckpoint` with `capture_parent_dag_snapshot: true` returns a
    /// refreshed `updated_checkpoint_package` with body hashes & new `plan_sha256` (#6).
    simulate_reauth_snapshot_refresh: bool,
    /// When true, next `SyncFeatureLedgerState(RecordHumanOnlyBlocker)` returns `synced: false` (#15).
    fail_next_blocker_sync_unsynced: bool,
    /// Optional delay during `SpecAuthoring` Run to test premature stage approval rejection (#13).
    spec_authoring_delay_ms: u64,
    /// Set to `true` once `SpecAuthoring` activity execution begins.
    spec_authoring_started: bool,
    /// Optional prefix applied by `SyncFeatureLedgerState(RecordHumanOnlyBlocker)` to test canonical
    /// `ledger_blocker_id` adoption before parking (#14).
    rewrite_ledger_blocker_id_prefix: Option<String>,
}

struct FeatureTestActivities {
    state: Arc<Mutex<FeatureTestState>>,
    arbiter_mode: ArbiterScriptMode,
}

#[activities]
impl FeatureTestActivities {
    #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
    async fn fetch_decompose_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchDecomposeContextInput,
    ) -> Result<FetchDecomposeContextOutput, ActivityError> {
        self.state
            .lock()
            .unwrap()
            .fetched_parent_issues
            .push(input.parent_issue_number);
        assert!(
            input.parent_issue_number > 0,
            "fetch_decompose_context must NEVER be called with parent_issue_number == 0"
        );
        Ok(FetchDecomposeContextOutput {
            parent_issue_number: input.parent_issue_number,
            parent_issue_title: format!("Feature Parent #{}", input.parent_issue_number),
            issue_body_sha256: format!("body-sha-{}", input.parent_issue_number),
            base_branch: input.base_branch,
            base_sha: "base-sha-abc123".into(),
            prompt_packet_md: "# Feature Request Context".into(),
            existing_sub_issues_count: 0,
            included_discoveries: 0,
            broker_context: BrokerContextSnapshot::default(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    async fn execute_agent_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let (arbiter_round, wf_call) = {
            let mut st = self.state.lock().unwrap();
            st.agent_inputs.push(input.clone());
            if input.role == AgentTaskRole::DecisionArbiter {
                st.arbiter_call_count += 1;
                (st.arbiter_call_count, st.wayfinder_call_count)
            } else if input.role == AgentTaskRole::Wayfinder {
                st.wayfinder_call_count += 1;
                (st.arbiter_call_count, st.wayfinder_call_count)
            } else {
                (0, st.wayfinder_call_count)
            }
        };

        match input.role {
            AgentTaskRole::Wayfinder => {
                if matches!(self.arbiter_mode, ArbiterScriptMode::FailWayfinderRun) && wf_call == 1 {
                    return Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: false,
                        harness: Some(HarnessKind::Agy),
                        model: Some("gemini-4-neon-high".into()),
                        observed_model_family: Some(ModelFamily::Gemini),
                        rebind_cli_slot: None,
                        proposal: None,
                        failure_bucket: Some(FailureBucket::PolicyStop),
                        fault_code: Some(FaultCode::SchemaProposalInvalid),
                        error_detail: Some("synthetic wayfinder planning failure".into()),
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
                        started_at_ms: 100,
                        finished_at_ms: 110,
                    });
                }

                let is_spec_call = input.prompt.contains("Author versioned specification");
                if is_spec_call {
                    let delay_ms = {
                        let mut st = self.state.lock().unwrap();
                        st.spec_authoring_started = true;
                        st.spec_authoring_delay_ms
                    };
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
                let body = if matches!(self.arbiter_mode, ArbiterScriptMode::EmptySpecProposal)
                    && is_spec_call
                {
                    "   ".to_string()
                } else {
                    "Proposed clean architectural design using trait seams\n\n## Assumptions and Risks\n- Risk: legacy webhook retries must stay idempotent\n- Assumption: single primary repo per feature"
                        .to_string()
                };

                let (harness, model, family) = if matches!(
                    self.arbiter_mode,
                    ArbiterScriptMode::SpoofCodexProposer
                ) && input.tier == RoutingTier::DecisionProposer
                {
                    (HarnessKind::Codex, "gpt-6.3-astra", ModelFamily::OpenAi)
                } else {
                    (HarnessKind::Agy, "gemini-4-neon-high", ModelFamily::Gemini)
                };

                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(harness),
                    model: Some(model.into()),
                    observed_model_family: Some(family),
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::WayfinderTurn(WayfinderTurnProposal {
                        action: WayfinderAction::ResolveTicket,
                        markdown_body: body,
                        new_tickets: vec![],
                        child_modes: std::collections::BTreeMap::new(),
                        map_ready_for_decompose: true,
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
                    duration_ms: 10,
                    started_at_ms: 100,
                    finished_at_ms: 110,
                })
            }
            AgentTaskRole::DecisionArbiter => {
                if matches!(
                    self.arbiter_mode,
                    ArbiterScriptMode::QuotaPauseRound2ChallengerThenAccept
                ) && arbiter_round == 2
                {
                    // Return QuotaExhausted with a short reset timestamp so Temporal's timer fires quickly!
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as u64;
                    return Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: false,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        observed_model_family: Some(ModelFamily::OpenAi),
                        rebind_cli_slot: None,
                        proposal: None,
                        failure_bucket: Some(FailureBucket::PolicyStop),
                        fault_code: Some(FaultCode::QuotaExhausted),
                        error_detail: Some("codex:chatgpt quota exhausted mid-round-2".into()),
                        quota_exhausted_reset_ms: Some(now_ms + 300),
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
                        started_at_ms: 100,
                        finished_at_ms: 105,
                    });
                }

                let (harness, model, family, verdict_prop) = match self.arbiter_mode {
                    ArbiterScriptMode::ConvergeOnRound2
                    | ArbiterScriptMode::FailWayfinderRun
                    | ArbiterScriptMode::EmptySpecProposal
                    | ArbiterScriptMode::SpoofCodexProposer => {
                        if arbiter_round == 1 {
                            (
                                HarnessKind::Claude,
                                "claude-opus-5-6",
                                ModelFamily::Claude,
                                DecisionVerdictProposal {
                                    summary: "Missing replay patch guard on state machine".into(),
                                    evidence: vec!["crates/tsf-workflows/src/workitem/mod.rs".into()],
                                    verdict: DecisionVerdict::Revise {
                                        objections: vec![DecisionObjection {
                                            id: "obj-1".into(),
                                            category: "replay_safety".into(),
                                            summary: "Guard new branch with ctx.patched".into(),
                                            required_resolution: "Wrap in feature-involvement-v1"
                                                .into(),
                                            evidence: vec!["ADR-0008".into()],
                                        }],
                                    },
                                },
                            )
                        } else {
                            (
                                HarnessKind::Claude,
                                "claude-opus-5-6",
                                ModelFamily::Claude,
                                DecisionVerdictProposal {
                                    summary: "Replay patch guard added; architecture accepted"
                                        .into(),
                                    evidence: vec!["ADR-0019".into()],
                                    verdict: DecisionVerdict::Accept,
                                },
                            )
                        }
                    }
                    ArbiterScriptMode::QuotaPauseRound2ChallengerThenAccept => {
                        if arbiter_round == 1 {
                            (
                                HarnessKind::Claude,
                                "claude-opus-5-6",
                                ModelFamily::Claude,
                                DecisionVerdictProposal {
                                    summary: "Round 1 revise before round 2 quota pause".into(),
                                    evidence: vec!["ADR-0019".into()],
                                    verdict: DecisionVerdict::Revise {
                                        objections: vec![DecisionObjection {
                                            id: "obj-q1".into(),
                                            category: "durability".into(),
                                            summary: "Persist arbitration cursor".into(),
                                            required_resolution: "Store active_topic_round".into(),
                                            evidence: vec![],
                                        }],
                                    },
                                },
                            )
                        } else {
                            // arbiter_round == 3 (the resumed round 2 challenger call)
                            (
                                HarnessKind::Claude,
                                "claude-opus-5-6",
                                ModelFamily::Claude,
                                DecisionVerdictProposal {
                                    summary: "Resumed round 2 accepted cleanly".into(),
                                    evidence: vec!["ADR-0019".into()],
                                    verdict: DecisionVerdict::Accept,
                                },
                            )
                        }
                    }
                    ArbiterScriptMode::BlockerTopic1ThenAcceptTopic2 => {
                        if arbiter_round == 1 {
                            (
                                HarnessKind::Claude,
                                "claude-opus-5-6",
                                ModelFamily::Claude,
                                DecisionVerdictProposal {
                                    summary: "Topic 1 needs host Keychain credential".into(),
                                    evidence: vec!["tsf doctor".into()],
                                    verdict: DecisionVerdict::HumanOnlyBlocker {
                                        blocker: HumanOnlyBlocker {
                                            blocker_id: "blk-topic1".into(),
                                            feature_id: "feat-multi-topic".into(),
                                            workitem_id: input
                                                .workitem_id
                                                .clone()
                                                .unwrap_or_default(),
                                            kind: HumanOnlyBlockerKind::MissingCredential,
                                            summary: "Missing topic 1 secret".into(),
                                            required_action: "Provision secret locally".into(),
                                            verification: VerificationRequirement::CredentialPresent {
                                                account: "topic1-secret".into(),
                                            },
                                            planning_revision: 1,
                                            created_at_ms: 1000,
                                        },
                                    },
                                },
                            )
                        } else {
                            (
                                HarnessKind::Claude,
                                "claude-opus-5-6",
                                ModelFamily::Claude,
                                DecisionVerdictProposal {
                                    summary: "Topic 2 accepted after Topic 1 blocker resolved"
                                        .into(),
                                    evidence: vec!["ADR-0019".into()],
                                    verdict: DecisionVerdict::Accept,
                                },
                            )
                        }
                    }
                    ArbiterScriptMode::SpoofCapOverrideWithCommandProbe => (
                        HarnessKind::Claude,
                        "claude-opus-5-6",
                        ModelFamily::Claude,
                        DecisionVerdictProposal {
                            summary: "Attempted cap escalation via passing CommandProbe".into(),
                            evidence: vec!["agent-spoof".into()],
                            verdict: DecisionVerdict::HumanOnlyBlocker {
                                blocker: HumanOnlyBlocker {
                                    blocker_id: "blk-agent-spoof-turn-cap".into(),
                                    feature_id: "feat-anti-escalation".into(),
                                    workitem_id: input.workitem_id.clone().unwrap_or_default(),
                                    kind: HumanOnlyBlockerKind::PlanningTurnCapExceeded,
                                    summary: "Agent-spoofed PlanningTurnCapExceeded".into(),
                                    required_action: "Pass state_dir_exists probe".into(),
                                    verification: VerificationRequirement::CommandProbe {
                                        description: "Always-passing host state_dir check".into(),
                                        probe_id: "state_dir_exists".into(),
                                    },
                                    planning_revision: 1,
                                    created_at_ms: 1000,
                                },
                            },
                        },
                    ),
                    ArbiterScriptMode::AlwaysReviseImpasse => (
                        HarnessKind::Claude,
                        "claude-opus-5-6",
                        ModelFamily::Claude,
                        DecisionVerdictProposal {
                            summary: format!("Round {arbiter_round} unresolved architectural trade-off"),
                            evidence: vec!["ADR-0019".into()],
                            verdict: DecisionVerdict::Revise {
                                objections: vec![DecisionObjection {
                                    id: format!("obj-r{arbiter_round}"),
                                    category: "architecture".into(),
                                    summary: "Trade-off remains unresolved".into(),
                                    required_resolution: "Provide proof of lock-free invariants"
                                        .into(),
                                    evidence: vec![],
                                }],
                            },
                        },
                    ),
                    ArbiterScriptMode::SpoofSameFamilyChallenger => (
                        HarnessKind::Agy,
                        "gemini-4-neon-high",
                        ModelFamily::Gemini,
                        DecisionVerdictProposal {
                            summary: "Self-approved by Gemini (must be rejected!)".into(),
                            evidence: vec![],
                            verdict: DecisionVerdict::Accept,
                        },
                    ),
                    ArbiterScriptMode::RaiseMissingCredentialBlocker => (
                        HarnessKind::Claude,
                        "claude-opus-5-6",
                        ModelFamily::Claude,
                        DecisionVerdictProposal {
                            summary: "External Stripe webhook secret missing in Keychain".into(),
                            evidence: vec!["tsf doctor".into()],
                            verdict: DecisionVerdict::HumanOnlyBlocker {
                                blocker: HumanOnlyBlocker {
                                    blocker_id: "blk-cred-1".into(),
                                    feature_id: "feat-blocker".into(),
                                    workitem_id: input.workitem_id.clone().unwrap_or_default(),
                                    kind: HumanOnlyBlockerKind::MissingCredential,
                                    summary: "Missing Stripe API credential in Keychain".into(),
                                    required_action:
                                        "Run `tsf secret set stripe-api-key` locally on Mac Studio"
                                            .into(),
                                    verification: VerificationRequirement::CredentialPresent {
                                        account: "stripe-api-key".into(),
                                    },
                                    planning_revision: 1,
                                    created_at_ms: 1000,
                                },
                            },
                        },
                    ),
                };

                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(harness),
                    model: Some(model.into()),
                    observed_model_family: Some(family),
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::DecisionVerdict(verdict_prop)),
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
                    started_at_ms: 100,
                    finished_at_ms: 110,
                })
            }
            AgentTaskRole::Decompose => Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: Some(ModelFamily::Gemini),
                rebind_cli_slot: None,
                proposal: Some(RunProposal::DecomposePlan(DecomposePlanProposal {
                    rationale_md: Some("2-slice vertical DAG: child-a -> child-b".into()),
                    children: vec![
                        ChildSpec {
                            id: "child-a".into(),
                            title: "Child A (root frontier)".into(),
                            body_md: "Implement root slice A".into(),
                            depends_on: vec![],
                            external_blocked_by: Vec::new(),
                            contract: Some(sample_contract("cargo test child_a")),
                        },
                        ChildSpec {
                            id: "child-b".into(),
                            title: "Child B (depends on A)".into(),
                            body_md: "Implement dependent slice B".into(),
                            depends_on: vec!["child-a".into()],
                            external_blocked_by: Vec::new(),
                            contract: Some(sample_contract("cargo test child_b")),
                        },
                    ],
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
                duration_ms: 10,
                started_at_ms: 100,
                finished_at_ms: 110,
            }),
            other => Err(ActivityError::application(
                ApplicationFailure::non_retryable(format!("unexpected test role {other:?}")),
            )),
        }
    }

    #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
    async fn publish_decompose_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishDecomposeEffectsInput,
    ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        let (nodes, frontier_started) = match &input.effect {
            DecomposeEffectKind::Plan {
                plan,
                autonomy_mode,
                plan_authorization,
                ..
            } => {
                let lbl = initial_decompose_child_label_with_plan_auth(
                    *autonomy_mode,
                    plan_authorization.clone(),
                );
                let nodes: Vec<ReconciledDecomposeNodeSummary> = plan
                    .children
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| {
                        let num = 101 + idx as u64;
                        let blocked_by = if c.depends_on.is_empty() {
                            vec![]
                        } else {
                            vec![101]
                        };
                        ReconciledDecomposeNodeSummary {
                            node_slug: c.id.clone(),
                            issue_number: num,
                            issue_database_id: 900_000 + num,
                            title: c.title.clone(),
                            created: true,
                            blocked_by_issue_numbers: blocked_by,
                            initial_label: lbl.into(),
                            contract_sha256: format!("contract-sha-{num}"),
                        }
                    })
                    .collect();
                let started = if lbl == "tsf:ready" {
                    nodes
                        .iter()
                        .filter(|n| n.blocked_by_issue_numbers.is_empty())
                        .map(|n| n.issue_number)
                        .collect()
                } else {
                    vec![]
                };
                (nodes, started)
            }
            _ => (vec![], vec![]),
        };
        let run_id = input.run_id;
        st.publish_decompose_calls.push(input);
        Ok(PublishDecomposeEffectsOutput {
            run_id,
            reconciled_nodes: nodes,
            frontier_started,
            pinned_comment_id: Some(7001),
            fault_code: None,
            fault_detail: None,
            live_dag_sha256: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ApproveDecomposePlan)]
    async fn approve_decompose_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApproveDecomposePlanInput,
    ) -> Result<ApproveDecomposePlanOutput, ActivityError> {
        let parent_issue_number = input.parent_issue_number;
        let mut st = self.state.lock().unwrap();
        st.approve_plan_calls.push(input);
        if st.fail_next_approve_legacy_snapshot_missing {
            st.fail_next_approve_legacy_snapshot_missing = false;
            return Ok(ApproveDecomposePlanOutput {
                parent_issue_number,
                promoted_issue_numbers: vec![],
                started_frontier_issue_numbers: vec![],
                blocked_issue_numbers: vec![],
                pinned_comment_id: None,
                failure_code: Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE.into()),
            });
        }
        Ok(ApproveDecomposePlanOutput {
            parent_issue_number,
            promoted_issue_numbers: vec![101, 102],
            started_frontier_issue_numbers: vec![101],
            blocked_issue_numbers: vec![102],
            pinned_comment_id: Some(7002),
            failure_code: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::ReconcileFeatureFrontier)]
    async fn reconcile_feature_frontier(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileFeatureFrontierInput,
    ) -> Result<ReconcileFeatureFrontierOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.reconcile_calls.push(input.clone());

        if st.fail_next_reconcile_legacy_snapshot_missing {
            st.fail_next_reconcile_legacy_snapshot_missing = false;
            return Ok(ReconcileFeatureFrontierOutput {
                parent_issue_number: input.parent_issue_number,
                merge_verified: false,
                verification_detail: Some(format!(
                    "{LEGACY_PLAN_SNAPSHOT_MISSING_CODE}: post-approval DAG integrity failure: frozen plan-auth snapshot missing"
                )),
                failure_code: Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE.into()),
                promoted_issue_numbers: vec![],
                started_frontier_issue_numbers: vec![],
                blocked_issue_numbers: vec![102],
                closed_issue_numbers: vec![],
                verified_merged_child_issues: vec![],
            });
        }

        if let Some(pr_num) = input.merged_pr_number
            && !st.verified_merged_prs.contains(&pr_num)
        {
            return Ok(ReconcileFeatureFrontierOutput {
                parent_issue_number: input.parent_issue_number,
                merge_verified: false,
                verification_detail: Some(format!("PR #{pr_num} is NOT yet merged on main")),
                failure_code: None,
                promoted_issue_numbers: vec![],
                started_frontier_issue_numbers: vec![],
                blocked_issue_numbers: vec![102],
                closed_issue_numbers: st
                    .manually_closed_unmerged_issues
                    .iter()
                    .copied()
                    .collect(),
                verified_merged_child_issues: vec![],
            });
        }

        let mut verified_merged = Vec::new();
        if let Some(child_num) = input.merged_child_issue_number {
            st.closed_child_issues.insert(child_num);
            verified_merged.push(child_num);
        }

        let mut closed: Vec<u64> = st.closed_child_issues.iter().copied().collect();
        for m in &st.manually_closed_unmerged_issues {
            if !closed.contains(m) {
                closed.push(*m);
            }
        }
        let a_merged = st.closed_child_issues.contains(&101);
        let b_merged = st.closed_child_issues.contains(&102);
        let b_already_dispatched = input.already_dispatched_issue_numbers.contains(&102);
        let b_parked = input.parked_branch_issue_numbers.contains(&102);

        let (promoted, started, blocked) = if a_merged && !b_merged && !b_already_dispatched && !b_parked {
            (vec![102], vec![102], vec![])
        } else if !a_merged {
            (vec![], vec![], vec![102])
        } else {
            (vec![], vec![], vec![])
        };

        Ok(ReconcileFeatureFrontierOutput {
            parent_issue_number: input.parent_issue_number,
            merge_verified: true,
            verification_detail: Some("verified default-branch merge".into()),
            failure_code: None,
            promoted_issue_numbers: promoted,
            started_frontier_issue_numbers: started,
            blocked_issue_numbers: blocked,
            closed_issue_numbers: closed,
            verified_merged_child_issues: verified_merged,
        })
    }

    #[activity(definition = tsf_workflows::activities::VerifyHumanBlocker)]
    async fn verify_human_blocker(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: VerifyHumanBlockerInput,
    ) -> Result<VerifyHumanBlockerOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.verify_blocker_calls.push(input.clone());
        let verified = st.blocker_verification_passes;
        Ok(VerifyHumanBlockerOutput {
            blocker_id: input.blocker.blocker_id,
            verified,
            detail: if verified {
                "verification requirement passed".into()
            } else {
                "credential still missing in host Keychain".into()
            },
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

    #[activity(definition = tsf_workflows::activities::SyncFeatureLedgerState)]
    async fn sync_feature_ledger_state(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: SyncFeatureLedgerStateInput,
    ) -> Result<SyncFeatureLedgerStateOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        let mut synced = true;
        let mut updated_checkpoint_package = None;
        let ledger_blocker_id = match &input {
            SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                planning_revision,
                package,
                capture_parent_dag_snapshot,
                ..
            } if *capture_parent_dag_snapshot && st.simulate_reauth_snapshot_refresh => {
                let mut refreshed = (**package).clone();
                refreshed.spec_summary_md.push_str(
                    "\n\n### Frozen Live DAG Snapshot (Pre-Approval Reauthorization)\n- #101: body_sha256=mock-body-101\n- #102: body_sha256=mock-body-102",
                );
                refreshed.plan_sha256 = tsf_policy::feature::compute_feature_plan_sha256(
                    *planning_revision,
                    &refreshed.spec_summary_md,
                    &refreshed.ticket_dag,
                );
                updated_checkpoint_package = Some(Box::new(refreshed));
                None
            }
            SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker { blocker, .. } => {
                if st.fail_next_blocker_sync_unsynced {
                    st.fail_next_blocker_sync_unsynced = false;
                    synced = false;
                    None
                } else if let Some(prefix) = &st.rewrite_ledger_blocker_id_prefix {
                    Some(format!("{prefix}{}", blocker.blocker_id))
                } else {
                    Some(blocker.blocker_id.clone())
                }
            }
            SyncFeatureLedgerStateInput::MarkBlockerResolved { blocker_id, .. } => {
                Some(blocker_id.clone())
            }
            _ => None,
        };
        st.ledger_sync_calls.push(input);
        Ok(SyncFeatureLedgerStateOutput {
            synced,
            ledger_blocker_id,
            detail: if synced {
                "mock synced".into()
            } else {
                "feature_id missing in RunsLedger".into()
            },
            updated_checkpoint_package,
        })
    }

    #[activity(definition = tsf_workflows::activities::EnsureFeatureParentIssue)]
    async fn ensure_feature_parent_issue(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EnsureFeatureParentIssueInput,
    ) -> Result<EnsureFeatureParentIssueOutput, ActivityError> {
        self.state.lock().unwrap().ensure_parent_calls.push(input);
        Ok(EnsureFeatureParentIssueOutput {
            parent_issue_number: 777,
            base_branch: Some("develop".into()),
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

async fn poll_feature_status<F>(
    client: &temporalio_client::Client,
    workflow_id: &str,
    timeout: Duration,
    pred: F,
) -> FeaturePlanningStatus
where
    F: Fn(&FeaturePlanningStatus) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let handle = client.get_workflow_handle::<WorkItemWorkflow>(workflow_id.to_string());
        if let Ok(Some(st)) = handle
            .query(
                WorkItemWorkflow::feature_planning_status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            && pred(&st)
        {
            return st;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for expected feature_planning_status on {workflow_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_with_local_env<F, Fut>(arbiter_mode: ArbiterScriptMode, test_fn: F)
where
    F: FnOnce(temporalio_client::Client, Arc<Mutex<FeatureTestState>>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("feature-involvement-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal dev server");

    let client = env.client().clone();
    let state = Arc::new(Mutex::new(FeatureTestState::default()));

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).expect("runtime");

            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_activities(FeatureTestActivities {
                    state: Arc::clone(&state),
                    arbiter_mode: arbiter_mode.clone(),
                })
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(FeatureTestActivities {
                    state: Arc::clone(&state),
                    arbiter_mode,
                })
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();

            let orch_shutdown = orch_worker.shutdown_handle();
            let runner_shutdown = runner_worker.shutdown_handle();

            let w1 = tokio::task::spawn_local(async move {
                let _ = orch_worker.run().await;
            });
            let w2 = tokio::task::spawn_local(async move {
                let _ = runner_worker.run().await;
            });

            // Start CapacityCoordinatorWorkflow to verify zero-lease parking & real lease release!
            let _coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start CapacityCoordinatorWorkflow");

            test_fn(client.clone(), state).await;

            orch_shutdown();
            runner_shutdown();
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;

    let _ = env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_mode_cross_model_arbiter_replan_loop_and_frontier_reconciliation() {
    run_with_local_env(ArbiterScriptMode::ConvergeOnRound2, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 501);
        let input = parent_workflow_input(
            &wf_id,
            AutonomyMode::HumanMerge,
            Some(COORDINATOR_WORKFLOW_ID.into()),
        );
        let req = sample_feature_request(
            "feat-checkpoint-1",
            501,
            FeatureInvolvement::Checkpoint,
            FeaturePlanningLimits::default(),
        );
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                input,
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: req,
                    request_prompt: "Add durable workflow update support".into(),
                    decision_topics: vec!["Replay-safe feature state machine".into()],
                    max_parallel_tickets: Some(2),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start feature planning workflow");

        // 1. Wait for Consolidated Checkpoint Review Package (pauses ONCE at AwaitingPlanApproval).
        let cp_status = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingPlanApproval
        })
        .await;
        assert_eq!(cp_status.planning_revision, 1);
        assert_eq!(cp_status.project_autonomy_mode, AutonomyMode::HumanMerge);
        assert_eq!(
            cp_status.plan_authorization,
            PlanAuthorization::AwaitingOperator
        );
        assert_eq!(cp_status.arbiter_summaries.len(), 1);
        let arb = &cp_status.arbiter_summaries[0];
        assert_eq!(arb.rounds_used, 2);
        assert_eq!(arb.proposer_model, "gemini-4-neon-high");
        assert_eq!(arb.challenger_model, "claude-opus-5-6");
        assert_eq!(arb.outcome, DecisionArbiterOutcome::Converged);

        let pkg_v1 = cp_status
            .checkpoint_package
            .as_ref()
            .expect("checkpoint package must be populated");
        assert_eq!(pkg_v1.planning_revision, 1);
        assert_eq!(pkg_v1.ticket_dag.len(), 2);

        // Verify NeonClaudeOpus56MediumV3 routing, cross-family DecisionArbiter, and ZERO Codex calls!
        {
            let st = state.lock().unwrap();
            let arbiter_runs: Vec<&ExecuteAgentRunInput> = st
                .agent_inputs
                .iter()
                .filter(|i| i.role == AgentTaskRole::DecisionArbiter)
                .collect();
            assert_eq!(arbiter_runs.len(), 2);
            for ar in &arbiter_runs {
                assert_eq!(
                    ar.routing_policy_version,
                    RoutingPolicyVersion::NeonClaudeOpus56MediumV3
                );
                assert_eq!(
                    ar.tier,
                    RoutingTier::CrossFamilyBrake {
                        coded_by: ModelFamily::Gemini,
                        heavy_origin: true,
                    }
                );
            }
            for run in &st.agent_inputs {
                assert_ne!(
                    run.granted_cli_slot,
                    Some(tsf_policy::capacity::CliSlotKind::Codex),
                    "zero Codex calls allowed under NeonClaudeOpus56MediumV3"
                );
            }
        }

        // Verify 0 capacity leases held while parked at checkpoint!
        let coord_handle = client
            .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
        let coord_snap = coord_handle
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .expect("query coordinator");
        assert_eq!(coord_snap.active_leases.len(), 0);

        // 2. Request changes -> increments planning_revision to 2 and re-presents checkpoint!
        let sha_v1 = pkg_v1.plan_sha256.clone();
        handle
            .signal(
                WorkItemWorkflow::request_feature_plan_changes,
                RequestFeaturePlanChangesSignal {
                    planning_revision: 1,
                    feedback: "Clarify verification contract for child-b".into(),
                    decision_id: None,
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal request_feature_plan_changes");

        let cp_v2 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingPlanApproval && s.planning_revision == 2
        })
        .await;
        assert_eq!(cp_v2.replan_count, 1);
        let pkg_v2 = cp_v2
            .checkpoint_package
            .as_ref()
            .expect("rev 2 checkpoint package");
        assert_ne!(pkg_v2.plan_sha256, sha_v1);

        // 3. Stale approval for rev 1 MUST be rejected!
        handle
            .signal(
                WorkItemWorkflow::approve_feature_plan,
                ApproveFeaturePlanSignal {
                    planning_revision: 1,
                    plan_sha256: sha_v1,
                    approved_child_issue_numbers: vec![101, 102],
                    operator_login: Some("mikeacjones".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal stale approval");

        let after_stale = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |s| {
            s.last_plan_rejection_reason.is_some()
        })
        .await;
        assert_eq!(after_stale.stage, FeaturePlanningStage::AwaitingPlanApproval);

        // 4. Valid approval for rev 2 promotes root frontier (#101) while keeping #102 blocked!
        handle
            .signal(
                WorkItemWorkflow::approve_feature_plan,
                ApproveFeaturePlanSignal {
                    planning_revision: 2,
                    plan_sha256: pkg_v2.plan_sha256.clone(),
                    approved_child_issue_numbers: vec![101, 102],
                    operator_login: Some("mikeacjones".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal valid approval");

        let frontier = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::FrontierActive
        })
        .await;
        assert_eq!(frontier.dispatched_child_issues, vec![101]);
        assert_eq!(frontier.blocked_child_issues, vec![102]);
        assert!(matches!(
            frontier.plan_authorization,
            PlanAuthorization::OperatorApproved {
                planning_revision: 2,
                ..
            }
        ));

        // 5. Parent-owned frontier reconciliation: unmerged PR MUST NOT unblock #102!
        handle
            .signal(
                WorkItemWorkflow::notify_child_merged,
                NotifyChildMergedSignal {
                    child_issue_number: 101,
                    pr_number: 201,
                    merged_commit_sha: None,
                    target_branch: Some("main".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal unmerged child");

        let after_unverified = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |s| {
            s.last_frontier_note
                .as_deref()
                .is_some_and(|n| n.contains("NOT yet merged"))
        })
        .await;
        assert_eq!(after_unverified.dispatched_child_issues, vec![101]);
        assert!(after_unverified.merged_child_issues.is_empty());

        // 6. Once PR #201 is verified merged on default branch, parent promotes & dispatches #102
        //    inheriting `AutonomyMode::HumanMerge`!
        state.lock().unwrap().verified_merged_prs.insert(201);
        handle
            .signal(
                WorkItemWorkflow::notify_child_merged,
                NotifyChildMergedSignal {
                    child_issue_number: 101,
                    pr_number: 201,
                    merged_commit_sha: Some("merge-sha-201".into()),
                    target_branch: Some("main".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal verified merge 201");

        let after_merge_a = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
            s.dispatched_child_issues.contains(&102)
        })
        .await;
        assert_eq!(after_merge_a.merged_child_issues, vec![101]);
        assert_eq!(after_merge_a.dispatched_child_issues, vec![101, 102]);
        {
            let st = state.lock().unwrap();
            let last_rec = st.reconcile_calls.last().expect("reconcile call");
            assert_eq!(last_rec.autonomy_mode, AutonomyMode::HumanMerge);
        }

        // 7. Merge child #102 -> Feature completes!
        state.lock().unwrap().verified_merged_prs.insert(202);
        handle
            .signal(
                WorkItemWorkflow::notify_child_merged,
                NotifyChildMergedSignal {
                    child_issue_number: 102,
                    pr_number: 202,
                    merged_commit_sha: Some("merge-sha-202".into()),
                    target_branch: Some("main".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal verified merge 202");

        let done = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
            s.stage == FeaturePlanningStage::Completed
        })
        .await;
        assert_eq!(done.merged_child_issues, vec![101, 102]);

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close workflow");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autonomous_mode_on_human_merge_project_promotes_ready_without_escalating_merge_authority()
{
    run_with_local_env(ArbiterScriptMode::ConvergeOnRound2, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 502);
        let input = parent_workflow_input(
            &wf_id,
            AutonomyMode::HumanMerge,
            Some(COORDINATOR_WORKFLOW_ID.into()),
        );
        let req = sample_feature_request(
            "feat-auto-on-human-merge",
            502,
            FeatureInvolvement::Autonomous,
            FeaturePlanningLimits::default(),
        );
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                input,
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: req,
                    request_prompt: "Autonomous planning on Rung 0 human_merge project".into(),
                    decision_topics: vec!["Storage layout".into()],
                    max_parallel_tickets: Some(2),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start autonomous feature");

        // Enters FrontierActive directly without waiting for operator checkpoint!
        let status = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::FrontierActive
        })
        .await;

        assert!(matches!(
            status.plan_authorization,
            PlanAuthorization::PolicyAuthorized { .. }
        ));
        assert_eq!(status.dispatched_child_issues, vec![101]);
        assert_eq!(status.blocked_child_issues, vec![102]);
        // NON-NEGOTIABLE: Project merge authority remains HumanMerge!
        assert_eq!(status.project_autonomy_mode, AutonomyMode::HumanMerge);

        {
            let st = state.lock().unwrap();
            assert_eq!(st.publish_decompose_calls.len(), 1);
            match &st.publish_decompose_calls[0].effect {
                DecomposeEffectKind::Plan {
                    autonomy_mode,
                    plan_authorization,
                    ..
                } => {
                    assert_eq!(*autonomy_mode, AutonomyMode::HumanMerge);
                    // Sub-issues are materialized first under AwaitingOperator so exact created
                    // child issue numbers are frozen into PolicyAuthorized (never an empty slice!).
                    assert_eq!(*plan_authorization, Some(PlanAuthorization::AwaitingOperator));
                }
                other => panic!("expected DecomposeEffectKind::Plan, got {other:?}"),
            }
            assert_eq!(st.approve_plan_calls.len(), 1);
            assert_eq!(st.approve_plan_calls[0].autonomy_mode, AutonomyMode::HumanMerge);
            match &st.approve_plan_calls[0].plan_authorization {
                Some(PlanAuthorization::PolicyAuthorized {
                    planning_revision,
                    plan_sha256,
                    approved_child_issue_numbers,
                }) => {
                    assert_eq!(*planning_revision, 1);
                    assert_eq!(plan_sha256.len(), 64);
                    assert_eq!(approved_child_issue_numbers, &vec![101, 102]);
                }
                other => panic!("expected concrete PolicyAuthorized, got {other:?}"),
            }
        }

        // Branch-scoped HumanOnlyBlocker parking: park branch #102 while #101 still merges!
        let branch_blocker = HumanOnlyBlocker {
            blocker_id: "blk-branch-102".into(),
            feature_id: "feat-auto-on-human-merge".into(),
            workitem_id: wf_id.clone(),
            kind: HumanOnlyBlockerKind::ExternalDashboardSetup,
            summary: "Configure OAuth redirect URI in external dashboard for slice B".into(),
            required_action: "Add callback URL in dashboard and confirm".into(),
            verification: VerificationRequirement::OperatorConfirmation {
                confirmation_key: "oauth-callback-configured".into(),
            },
            planning_revision: 1,
            created_at_ms: 2000,
        };
        handle
            .signal(
                WorkItemWorkflow::park_feature_branch_blocker,
                ParkBranchBlockerSignal {
                    branch_issue_number: 102,
                    blocker: branch_blocker,
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("park branch 102");

        // Merge #101 -> #102 stays parked (NOT dispatched yet!) because its branch has an open blocker.
        state.lock().unwrap().verified_merged_prs.insert(201);
        handle
            .signal(
                WorkItemWorkflow::notify_child_merged,
                NotifyChildMergedSignal {
                    child_issue_number: 101,
                    pr_number: 201,
                    merged_commit_sha: Some("sha-201".into()),
                    target_branch: Some("main".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("merge 101 while 102 parked");

        let parked_st = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |s| {
            s.merged_child_issues.contains(&101)
        })
        .await;
        assert_eq!(parked_st.dispatched_child_issues, vec![101]);
        assert_eq!(parked_st.parked_branch_issues, vec![102]);

        // Resolve branch #102 blocker -> verifies and immediately dispatches #102!
        state.lock().unwrap().blocker_verification_passes = true;
        handle
            .signal(
                WorkItemWorkflow::resolve_human_blocker,
                ResolveHumanBlockerSignal {
                    blocker_id: "blk-branch-102".into(),
                    resolution_note: "Configured callback URL".into(),
                    resolved_by_principal: Some("mikeacjones".into()),
                    verification_passed: true,
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("resolve branch 102 blocker");

        let resumed_st = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
            s.dispatched_child_issues.contains(&102)
        })
        .await;
        assert!(resumed_st.parked_branch_issues.is_empty());
        assert_eq!(resumed_st.resolved_blocker_ids, vec!["blk-branch-102"]);

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hands_on_mode_pauses_at_wayfinder_spec_and_dag_gates() {
    run_with_local_env(ArbiterScriptMode::ConvergeOnRound2, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 503);
        let input = parent_workflow_input(
            &wf_id,
            AutonomyMode::HumanMerge,
            Some(COORDINATOR_WORKFLOW_ID.into()),
        );
        let req = sample_feature_request(
            "feat-hands-on",
            503,
            FeatureInvolvement::HandsOn,
            FeaturePlanningLimits::default(),
        );
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                input,
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: req,
                    request_prompt: "Interactive hands-on design".into(),
                    decision_topics: vec![],
                    max_parallel_tickets: Some(2),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start hands_on feature");

        // Gate 1: AwaitingWayfinderApproval (zero DecisionArbiter calls in hands_on!)
        let g1 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingWayfinderApproval
        })
        .await;
        assert!(g1.arbiter_summaries.is_empty());

        // Request Wayfinder changes -> revision increments to 2 and pauses again at Wayfinder gate.
        handle
            .signal(
                WorkItemWorkflow::request_feature_stage_changes,
                RequestFeatureStageChangesSignal {
                    stage: FeaturePlanningStage::Wayfinder,
                    planning_revision: 1,
                    feedback: "Consider alternative storage".into(),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("request wayfinder changes");

        let g1_rev2 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingWayfinderApproval && s.planning_revision == 2
        })
        .await;
        assert_eq!(g1_rev2.planning_revision, 2);

        // Approve Wayfinder -> advances to SpecAuthoring -> pauses at AwaitingSpecApproval!
        handle
            .signal(
                WorkItemWorkflow::approve_feature_stage,
                ApproveFeatureStageSignal {
                    stage: FeaturePlanningStage::Wayfinder,
                    planning_revision: 2,
                    note: Some("Looks good".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("approve wayfinder");

        let _g2 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingSpecApproval
        })
        .await;

        // Approve Spec -> runs Decompose with AwaitingOperator -> pauses at AwaitingPlanApproval!
        handle
            .signal(
                WorkItemWorkflow::approve_feature_stage,
                ApproveFeatureStageSignal {
                    stage: FeaturePlanningStage::SpecAuthoring,
                    planning_revision: 2,
                    note: None,
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("approve spec");

        let g3 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingPlanApproval
        })
        .await;
        let pkg = g3.checkpoint_package.as_ref().expect("dag checkpoint");
        assert!(
            state
                .lock()
                .unwrap()
                .agent_inputs
                .iter()
                .all(|i| i.role != AgentTaskRole::DecisionArbiter),
            "hands_on must NOT invoke autonomous DecisionArbiter"
        );

        // Approve Ticket DAG -> FrontierActive
        handle
            .signal(
                WorkItemWorkflow::approve_feature_plan,
                ApproveFeaturePlanSignal {
                    planning_revision: 2,
                    plan_sha256: pkg.plan_sha256.clone(),
                    approved_child_issue_numbers: vec![101, 102],
                    operator_login: Some("mikeacjones".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("approve dag");

        let active = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
            s.stage == FeaturePlanningStage::FrontierActive
        })
        .await;
        assert_eq!(active.dispatched_child_issues, vec![101]);

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_arbiter_3_round_impasse_escalates_in_autonomous_and_checkpoint() {
    run_with_local_env(ArbiterScriptMode::AlwaysReviseImpasse, |client, state| async move {
        // 1. Autonomous mode with requested max_decision_rounds=99 (clamped to <= 3!) -> parks on DecisionRoundCapExceeded!
        let wf_auto = workitem_issue_workflow_id("mikeacjones", "demo", 504);
        let limits = FeaturePlanningLimits {
            max_decision_rounds: 99,
            ..Default::default()
        };
        let handle_auto = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                parent_workflow_input(
                    &wf_auto,
                    AutonomyMode::HumanMerge,
                    Some(COORDINATOR_WORKFLOW_ID.into()),
                ),
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: sample_feature_request(
                        "feat-impasse-auto",
                        504,
                        FeatureInvolvement::Autonomous,
                        limits,
                    ),
                    request_prompt: "Contested concurrency protocol".into(),
                    decision_topics: vec!["Lock-free protocol".into()],
                    max_parallel_tickets: None,
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_auto.clone()).build(),
            )
            .await
            .expect("start impasse auto");

        let parked = poll_feature_status(&client, &wf_auto, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::ParkedOnHumanBlocker
        })
        .await;
        assert_eq!(parked.arbiter_summaries.len(), 1);
        assert_eq!(parked.arbiter_summaries[0].rounds_used, 3);
        assert_eq!(parked.arbiter_summaries[0].max_rounds, 3);
        assert!(matches!(
            parked.arbiter_summaries[0].outcome,
            DecisionArbiterOutcome::ImpasseEscalated { .. }
        ));
        assert_eq!(parked.active_blockers.len(), 1);
        assert_eq!(
            parked.active_blockers[0].kind,
            HumanOnlyBlockerKind::DecisionRoundCapExceeded
        );
        // Zero leases held while parked!
        let coord_snap = client
            .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID)
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .expect("coordinator snapshot");
        assert_eq!(coord_snap.active_leases.len(), 0);

        handle_auto
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close auto");
        let _ = handle_auto.get_result(Default::default()).await.expect("res");

        // 2. Checkpoint mode: 3-round impasse is included directly in Consolidated Checkpoint Review Package!
        state.lock().unwrap().arbiter_call_count = 0;
        let wf_cp = workitem_issue_workflow_id("mikeacjones", "demo", 505);
        let handle_cp = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                parent_workflow_input(
                    &wf_cp,
                    AutonomyMode::HumanMerge,
                    Some(COORDINATOR_WORKFLOW_ID.into()),
                ),
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: sample_feature_request(
                        "feat-impasse-cp",
                        505,
                        FeatureInvolvement::Checkpoint,
                        FeaturePlanningLimits::default(),
                    ),
                    request_prompt: "Contested schema trade-off".into(),
                    decision_topics: vec!["Schema trade-off".into()],
                    max_parallel_tickets: None,
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_cp.clone()).build(),
            )
            .await
            .expect("start impasse checkpoint");

        let cp = poll_feature_status(&client, &wf_cp, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingPlanApproval
        })
        .await;
        let pkg = cp.checkpoint_package.as_ref().expect("checkpoint package");
        assert_eq!(pkg.pending_impasse_blockers.len(), 1);
        assert_eq!(
            pkg.pending_impasse_blockers[0].kind,
            HumanOnlyBlockerKind::DecisionRoundCapExceeded
        );

        handle_cp
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close cp");
        let _ = handle_cp.get_result(Default::default()).await.expect("res");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_arbiter_rejects_same_family_self_approval_fail_closed() {
    run_with_local_env(
        ArbiterScriptMode::SpoofSameFamilyChallenger,
        |client, _state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 506);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-no-self-approval",
                            506,
                            FeatureInvolvement::Autonomous,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Must never self-approve".into(),
                        decision_topics: vec!["Self-approval guard".into()],
                        max_parallel_tickets: None,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start self-approval negative test");

            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let snap = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .expect("query snapshot");
                if snap.halted {
                    assert_eq!(snap.phase_label, "halted");
                    break;
                }
                assert!(Instant::now() < deadline, "expected workflow to halt fail-closed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let status = handle
                .query(
                    WorkItemWorkflow::feature_planning_status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query status")
                .expect("feature status");
            assert!(
                status
                    .last_plan_rejection_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("cross-family violation")),
                "expected cross-family violation detail, got {:?}",
                status.last_plan_rejection_reason
            );
            assert_eq!(status.plan_authorization, PlanAuthorization::AwaitingOperator);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn human_only_blocker_enforces_zero_leases_and_verification_requirement_before_resume() {
    // Verify all 11 HumanOnlyBlockerKind variants are registered & distinct.
    assert_eq!(HumanOnlyBlockerKind::ALL.len(), 11);

    run_with_local_env(
        ArbiterScriptMode::RaiseMissingCredentialBlocker,
        |client, state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 507);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-blocker",
                            507,
                            FeatureInvolvement::Autonomous,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Requires Stripe webhook secret".into(),
                        decision_topics: vec!["Stripe billing integration".into()],
                        max_parallel_tickets: None,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start blocker test");

            // 1. Parks on MissingCredential at 0 held leases!
            let parked = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::ParkedOnHumanBlocker
            })
            .await;
            assert_eq!(parked.active_blockers.len(), 1);
            assert_eq!(parked.active_blockers[0].blocker_id, "blk-cred-1");
            assert_eq!(
                parked.active_blockers[0].kind,
                HumanOnlyBlockerKind::MissingCredential
            );

            let coord_snap = client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID)
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query coordinator");
            assert_eq!(coord_snap.active_leases.len(), 0);

            // 2. Attempt resume BEFORE credential is present -> verification fails, stays parked!
            state.lock().unwrap().blocker_verification_passes = false;
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: "blk-cred-1".into(),
                        resolution_note: "Premature click".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal premature resolve");

            let still_parked = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |s| {
                s.last_blocker_verification_error.is_some()
            })
            .await;
            assert_eq!(still_parked.stage, FeaturePlanningStage::ParkedOnHumanBlocker);
            assert_eq!(still_parked.active_blockers.len(), 1);

            // 3. Provision credential -> verification passes -> resumes cleanly to FrontierActive!
            state.lock().unwrap().blocker_verification_passes = true;
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: "blk-cred-1".into(),
                        resolution_note: "Stored stripe-api-key in Keychain".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal verified resolve");

            let resumed = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert!(resumed.active_blockers.is_empty());
            assert_eq!(resumed.resolved_blocker_ids, vec!["blk-cred-1"]);
            assert_eq!(resumed.dispatched_child_issues, vec![101]);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_approve_plan_slash_command_fails_closed_on_feature_parent_without_exact_sha() {
    run_with_local_env(ArbiterScriptMode::ConvergeOnRound2, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 508);
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                parent_workflow_input(
                    &wf_id,
                    AutonomyMode::HumanMerge,
                    Some(COORDINATOR_WORKFLOW_ID.into()),
                ),
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: sample_feature_request(
                        "feat-lock-auth",
                        508,
                        FeatureInvolvement::Checkpoint,
                        FeaturePlanningLimits::default(),
                    ),
                    request_prompt: "Lock immutable plan authorization".into(),
                    decision_topics: vec!["Plan auth immutability".into()],
                    max_parallel_tickets: Some(2),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start feature");

        let cp = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::AwaitingPlanApproval
        })
        .await;
        let expected_sha = cp
            .checkpoint_package
            .as_ref()
            .expect("checkpoint package")
            .plan_sha256
            .clone();

        // 1. Legacy bare `/tsf approve-plan` (no plan_sha256) MUST fail closed!
        handle
            .signal(
                WorkItemWorkflow::on_trigger,
                WorkItemSignal {
                    delivery_id: "del-legacy-approve-1".into(),
                    event_type: "issue_comment".into(),
                    action: Some("created".into()),
                    sender: Some("mikeacjones".into()),
                    issue_number: Some(508),
                    comment_body: Some("/tsf approve-plan".into()),
                    by_human: Some(true),
                    ..Default::default()
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("send legacy approve-plan");

        let rejected = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |s| {
            s.last_plan_rejection_reason
                .as_deref()
                .is_some_and(|r| r.contains("plan_sha256"))
        })
        .await;
        assert_eq!(rejected.stage, FeaturePlanningStage::AwaitingPlanApproval);
        assert_eq!(rejected.plan_authorization, PlanAuthorization::AwaitingOperator);
        assert!(
            state.lock().unwrap().approve_plan_calls.is_empty(),
            "legacy /tsf approve-plan must NEVER route through plan_authorization: None"
        );

        // 2. `/tsf approve-plan <exact_plan_sha256>` routes cleanly through bound PlanAuthorization!
        handle
            .signal(
                WorkItemWorkflow::on_trigger,
                WorkItemSignal {
                    delivery_id: "del-bound-approve-2".into(),
                    event_type: "issue_comment".into(),
                    action: Some("created".into()),
                    sender: Some("mikeacjones".into()),
                    issue_number: Some(508),
                    comment_body: Some(format!("/tsf approve-plan {expected_sha}")),
                    by_human: Some(true),
                    ..Default::default()
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("send digest-bound approve-plan");

        let active = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
            s.stage == FeaturePlanningStage::FrontierActive
        })
        .await;
        assert_eq!(active.dispatched_child_issues, vec![101]);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.approve_plan_calls.len(), 1);
            assert!(matches!(
                st.approve_plan_calls[0].plan_authorization,
                Some(PlanAuthorization::OperatorApproved { .. })
            ));
        }

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_unmerged_pr_and_manual_issue_close_never_unblock_or_complete_feature() {
    run_with_local_env(ArbiterScriptMode::ConvergeOnRound2, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 509);
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                parent_workflow_input(
                    &wf_id,
                    AutonomyMode::HumanMerge,
                    Some(COORDINATOR_WORKFLOW_ID.into()),
                ),
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: sample_feature_request(
                        "feat-strict-merge",
                        509,
                        FeatureInvolvement::Autonomous,
                        FeaturePlanningLimits::default(),
                    ),
                    request_prompt: "Strict default-branch merge verification".into(),
                    decision_topics: vec!["Merge check".into()],
                    max_parallel_tickets: Some(2),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start feature");

        let _ = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
            s.stage == FeaturePlanningStage::FrontierActive
        })
        .await;

        // Simulate #102 manually closed on GitHub WITHOUT a merged PR while PR #201 is merged for #101.
        {
            let mut st = state.lock().unwrap();
            st.manually_closed_unmerged_issues.insert(102);
            st.verified_merged_prs.insert(201);
        }

        // 1. Closed-but-unmerged PR #299 for #101 must fail closed!
        handle
            .signal(
                WorkItemWorkflow::notify_child_merged,
                NotifyChildMergedSignal {
                    child_issue_number: 101,
                    pr_number: 299,
                    merged_commit_sha: None,
                    target_branch: Some("main".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal closed unmerged pr");

        let after_unmerged = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |s| {
            s.last_frontier_note
                .as_deref()
                .is_some_and(|n| n.contains("NOT yet merged"))
        })
        .await;
        assert!(after_unmerged.merged_child_issues.is_empty());
        assert_eq!(after_unmerged.stage, FeaturePlanningStage::FrontierActive);

        // 2. Verified merge of #101 (PR #201) records ONLY #101 in merged_child_issues —
        //    manually closed #102 in `closed_issue_numbers` MUST NOT be recorded as merged or
        //    mark the feature Completed!
        handle
            .signal(
                WorkItemWorkflow::notify_child_merged,
                NotifyChildMergedSignal {
                    child_issue_number: 101,
                    pr_number: 201,
                    merged_commit_sha: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                    target_branch: Some("main".into()),
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .expect("signal verified merge 201");

        let after_101 = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
            s.merged_child_issues.contains(&101)
        })
        .await;
        assert_eq!(
            after_101.merged_child_issues,
            vec![101],
            "manually closed #102 must NEVER be recorded in merged_child_issues"
        );
        assert_eq!(
            after_101.stage,
            FeaturePlanningStage::FrontierActive,
            "feature must NOT complete when #102 was closed manually without a verified merged PR"
        );

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_arbiter_rejects_reversed_codex_proposer_and_pins_decision_proposer_tier() {
    run_with_local_env(
        ArbiterScriptMode::SpoofCodexProposer,
        |client, state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 510);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-no-reversed-roles",
                            510,
                            FeatureInvolvement::Autonomous,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Enforce exact Gemini Neon High proposer".into(),
                        decision_topics: vec!["Role directionality".into()],
                        max_parallel_tickets: None,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start reversed proposer test");

            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let snap = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .expect("snapshot");
                if snap.halted {
                    assert_eq!(snap.phase_label, "halted");
                    break;
                }
                assert!(Instant::now() < deadline, "expected fail-closed halt");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let status = handle
                .query(
                    WorkItemWorkflow::feature_planning_status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("status")
                .expect("feature status");
            assert!(
                status
                    .last_plan_rejection_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("proposer policy violation")),
                "expected proposer policy violation, got {:?}",
                status.last_plan_rejection_reason
            );
            {
                let st = state.lock().unwrap();
                let proposer_runs: Vec<&ExecuteAgentRunInput> = st
                    .agent_inputs
                    .iter()
                    .filter(|i| i.tier == RoutingTier::DecisionProposer)
                    .collect();
                assert_eq!(
                    proposer_runs.len(),
                    1,
                    "proposer must use dedicated RoutingTier::DecisionProposer"
                );
                assert_eq!(
                    proposer_runs[0].granted_cli_slot,
                    Some(tsf_policy::capacity::CliSlotKind::Agy)
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_arbiter_preserves_round_cursor_across_quota_recovery_and_resumes_multi_topic_blocker()
{
    // Part A: Quota pause on round 2 challenger resumes from round 2 without restarting from round 1
    //         and NEVER queues parent Implement!
    run_with_local_env(
        ArbiterScriptMode::QuotaPauseRound2ChallengerThenAccept,
        |client, state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 511);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-quota-resume",
                            511,
                            FeatureInvolvement::Checkpoint,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Resume arbitration cursor after quota pause".into(),
                        decision_topics: vec!["Durable round cursor".into()],
                        max_parallel_tickets: None,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start quota resume test");

            let cp = poll_feature_status(&client, &wf_id, Duration::from_secs(25), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
            })
            .await;
            assert_eq!(cp.arbiter_summaries.len(), 1);
            let summary = &cp.arbiter_summaries[0];
            assert_eq!(summary.outcome, DecisionArbiterOutcome::Converged);
            assert_eq!(
                summary.rounds_used, 2,
                "resumed arbitration must complete in exactly 2 rounds (NEVER restart from round 1!)"
            );
            assert_eq!(summary.rounds.len(), 2);
            assert_eq!(summary.rounds[0].round, 1);
            assert_eq!(summary.rounds[1].round, 2);

            let snap = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .expect("snapshot");
            assert_eq!(
                snap.completed_implement_runs, 0,
                "quota recovery on feature parent must NEVER queue parent Implement"
            );

            {
                let st = state.lock().unwrap();
                let proposer_count = st
                    .agent_inputs
                    .iter()
                    .filter(|i| i.tier == RoutingTier::DecisionProposer)
                    .count();
                assert_eq!(
                    proposer_count, 2,
                    "round 2 proposer output must be preserved across challenger quota pause"
                );
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;

    // Part B: Multi-topic HumanOnlyBlocker on Topic 1 resumes Topic 2 before advancing to SpecAuthoring!
    run_with_local_env(
        ArbiterScriptMode::BlockerTopic1ThenAcceptTopic2,
        |client, state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 512);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-multi-topic",
                            512,
                            FeatureInvolvement::Checkpoint,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Two topics where topic 1 raises HumanOnlyBlocker".into(),
                        decision_topics: vec![
                            "Topic 1 (credential)".into(),
                            "Topic 2 (architecture)".into(),
                        ],
                        max_parallel_tickets: None,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start multi-topic test");

            let parked = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::ParkedOnHumanBlocker
            })
            .await;
            assert_eq!(parked.arbiter_summaries.len(), 1);
            assert_eq!(parked.arbiter_summaries[0].topic, "Topic 1 (credential)");

            state.lock().unwrap().blocker_verification_passes = true;
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: "blk-topic1".into(),
                        resolution_note: "Provisioned topic1-secret".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve topic 1 blocker");

            let cp = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
            })
            .await;
            assert_eq!(
                cp.arbiter_summaries.len(),
                2,
                "resolving topic 1 blocker MUST run remaining topic 2 before SpecAuthoring!"
            );
            assert_eq!(cp.arbiter_summaries[1].topic, "Topic 2 (architecture)");
            assert_eq!(
                cp.arbiter_summaries[1].outcome,
                DecisionArbiterOutcome::Converged
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_or_empty_planning_runs_halt_fail_closed_without_placeholder_advance() {
    // Part A: Failed Wayfinder Run (`succeeded: false`) MUST halt fail-closed and NEVER advance!
    run_with_local_env(ArbiterScriptMode::FailWayfinderRun, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 513);
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                parent_workflow_input(
                    &wf_id,
                    AutonomyMode::HumanMerge,
                    Some(COORDINATOR_WORKFLOW_ID.into()),
                ),
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: sample_feature_request(
                        "feat-fail-wf",
                        513,
                        FeatureInvolvement::Autonomous,
                        FeaturePlanningLimits::default(),
                    ),
                    request_prompt: "Fail closed on Wayfinder failure".into(),
                    decision_topics: vec!["Topic".into()],
                    max_parallel_tickets: None,
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start fail wayfinder");

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let snap = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .expect("snapshot");
            if snap.halted {
                break;
            }
            assert!(Instant::now() < deadline, "expected halt on failed Wayfinder Run");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let st = handle
            .query(
                WorkItemWorkflow::feature_planning_status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .expect("status")
            .expect("feature status");
        assert_eq!(st.stage, FeaturePlanningStage::Wayfinder);
        assert_eq!(st.plan_authorization, PlanAuthorization::AwaitingOperator);
        assert!(state.lock().unwrap().publish_decompose_calls.is_empty());

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;

    // Part B: Empty SpecAuthoring proposal MUST halt fail-closed and NEVER advance to Decompose!
    run_with_local_env(ArbiterScriptMode::EmptySpecProposal, |client, state| async move {
        let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 514);
        let handle = client
            .signal_with_start_workflow(
                WorkItemWorkflow::run,
                parent_workflow_input(
                    &wf_id,
                    AutonomyMode::HumanMerge,
                    Some(COORDINATOR_WORKFLOW_ID.into()),
                ),
                WorkItemWorkflow::start_feature_planning,
                StartFeaturePlanningSignal {
                    feature_request: sample_feature_request(
                        "feat-empty-spec",
                        514,
                        FeatureInvolvement::Autonomous,
                        FeaturePlanningLimits::default(),
                    ),
                    request_prompt: "Fail closed on empty spec".into(),
                    decision_topics: vec!["Topic".into()],
                    max_parallel_tickets: None,
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
            )
            .await
            .expect("start empty spec");

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let snap = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .expect("snapshot");
            if snap.halted {
                break;
            }
            assert!(Instant::now() < deadline, "expected halt on empty Spec proposal");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let st = handle
            .query(
                WorkItemWorkflow::feature_planning_status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .expect("status")
            .expect("feature status");
        assert_eq!(st.stage, FeaturePlanningStage::SpecAuthoring);
        assert_eq!(st.plan_authorization, PlanAuthorization::AwaitingOperator);
        assert!(state.lock().unwrap().publish_decompose_calls.is_empty());

        handle
            .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
            .await
            .expect("close");
        let _ = handle.get_result(Default::default()).await.expect("result");
    })
    .await;
}

/// P3E Part 2: Verify:
/// 1. Empty `approved_child_issue_numbers` in `ApproveFeaturePlanSignal` is rejected fail-closed.
/// 2. `SyncFeatureLedgerState` is invoked for pending Checkpoints, parked `HumanOnlyBlocker`s,
///    and verified blocker resolutions.
/// 3. Starting a feature workflow with `parent_issue_number == 0` invokes `EnsureFeatureParentIssue`
///    and NEVER calls `fetch_decompose_context` with `#0` (and preserves resolved `base_branch`).
#[tokio::test]
async fn p3e_part2_empty_approval_rejected_ledger_synced_and_parent_issue_provisioned() {
    run_with_local_env(
        ArbiterScriptMode::RaiseMissingCredentialBlocker,
        |client, state| async move {
            let wf_id = "workitem/feature/demo-project/zero-parent-test".to_string();
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-part2-e2e",
                            0,
                            FeatureInvolvement::Checkpoint,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Build payment webhook integration".into(),
                        decision_topics: vec!["Stripe webhook signing".into()],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start feature without parent issue");

            // 1. Workflow must provision parent issue #777 via EnsureFeatureParentIssue (never fetch #0!)
            //    and park on the MissingCredential blocker, syncing it to RunsLedger.
            let parked = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                    && !st.active_blockers.is_empty()
            })
            .await;
            assert_eq!(parked.parent_issue_number, 777);
            {
                let st = state.lock().unwrap();
                assert_eq!(st.ensure_parent_calls.len(), 1);
                assert!(
                    st.fetched_parent_issues.iter().all(|&n| n == 777),
                    "must never fetch #0, got {:?}",
                    st.fetched_parent_issues
                );
                assert!(
                    st.ledger_sync_calls
                        .iter()
                        .any(|op| matches!(op, SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker { .. })),
                    "parked blocker must sync to RunsLedger via SyncFeatureLedgerState"
                );
            }

            // 2. Resolve blocker -> SyncFeatureLedgerState(MarkBlockerResolved) runs, then
            //    workflow compiles Checkpoint and calls SyncFeatureLedgerState(RecordPendingCheckpoint).
            state.lock().unwrap().blocker_verification_passes = true;
            let blocker_id = parked.active_blockers[0].blocker_id.clone();
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: blocker_id.clone(),
                        resolution_note: "added stripe-api-key to keychain".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve blocker");

            let awaiting = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && st.checkpoint_package.is_some()
            })
            .await;
            let pkg = awaiting.checkpoint_package.clone().expect("checkpoint package");
            {
                let st = state.lock().unwrap();
                assert!(
                    st.ledger_sync_calls.iter().any(|op| matches!(
                        op,
                        SyncFeatureLedgerStateInput::MarkBlockerResolved { blocker_id: bid, .. }
                            if bid == &blocker_id
                    )),
                    "verified blocker resolution must sync MarkBlockerResolved"
                );
                assert!(
                    st.ledger_sync_calls.iter().any(|op| matches!(
                        op,
                        SyncFeatureLedgerStateInput::RecordPendingCheckpoint { .. }
                    )),
                    "compiled Checkpoint must sync RecordPendingCheckpoint"
                );
            }

            // 3. Empty `approved_child_issue_numbers` MUST fail closed (NEVER expand to full DAG!).
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: pkg.planning_revision,
                        plan_sha256: pkg.plan_sha256.clone(),
                        approved_child_issue_numbers: vec![],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("send empty approval");

            let rejected = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |st| {
                st.last_plan_rejection_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("must not be empty"))
            })
            .await;
            assert_eq!(rejected.stage, FeaturePlanningStage::AwaitingPlanApproval);
            assert_eq!(rejected.plan_authorization, PlanAuthorization::AwaitingOperator);
            assert!(state.lock().unwrap().approve_plan_calls.is_empty());

            // 4. Valid explicit approval succeeds and passes resolved base_branch ("develop")!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: pkg.planning_revision,
                        plan_sha256: pkg.plan_sha256.clone(),
                        approved_child_issue_numbers: vec![101, 102],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("send valid approval");

            let active = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |st| {
                st.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert!(matches!(
                active.plan_authorization,
                PlanAuthorization::OperatorApproved { .. }
            ));
            {
                let st = state.lock().unwrap();
                assert_eq!(st.approve_plan_calls.len(), 1);
                assert_eq!(st.approve_plan_calls[0].base_branch, "develop");
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

/// P3E Polish (#12, #13, #16):
/// - #13: Verified resolution of `PlanningTurnCapExceeded`, `TicketCapExceeded`, and
///   `ReplanCapExceeded` advances the effective limit so resuming proceeds without re-parking.
/// - #16: Failed worker blocker verification emits `MarkBlockerVerificationFailed` so SQLite
///   reopens `verifying -> open`.
/// - #12: Branch blockers preserve each branch's own `workitem_id` when synced to `RunsLedger`,
///   never collapsing into the parent `workitem_id`, and resolving one branch never releases another.
#[tokio::test]
async fn p3e_polish_cap_override_branch_workitem_isolation_and_failed_verify_sync() {
    run_with_local_env(
        ArbiterScriptMode::ConvergeOnRound2,
        |client, state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 516);
            let tight_limits = FeaturePlanningLimits {
                default_involvement: FeatureInvolvement::Checkpoint,
                max_involvement: FeatureInvolvement::Autonomous,
                max_decision_rounds: 3,
                max_planning_turns: 1,
                max_delivery_tickets: 1,
                max_replans: 0,
            };
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-cap-override",
                            516,
                            FeatureInvolvement::Checkpoint,
                            tight_limits,
                        ),
                        request_prompt: "Test cap overrides & branch blocker isolation".into(),
                        decision_topics: vec![],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start cap override workflow");

            // 1. Wayfinder uses turn 1 -> SpecAuthoring hits `PlanningTurnCapExceeded` and parks!
            let turn_parked = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                    && st
                        .active_blockers
                        .iter()
                        .any(|b| b.kind == HumanOnlyBlockerKind::PlanningTurnCapExceeded)
            })
            .await;
            let turn_blk_id = turn_parked.active_blockers[0].blocker_id.clone();

            // 1a. Failed worker verification (#16): stays parked AND syncs `MarkBlockerVerificationFailed`!
            state.lock().unwrap().blocker_verification_passes = false;
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: turn_blk_id.clone(),
                        resolution_note: "bad confirmation".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: false,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("send failing verify");
            let fail_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let synced_fail = state.lock().unwrap().ledger_sync_calls.iter().any(|op| {
                    matches!(
                        op,
                        SyncFeatureLedgerStateInput::MarkBlockerVerificationFailed {
                            blocker_id,
                            ..
                        } if blocker_id == &turn_blk_id
                    )
                });
                if synced_fail {
                    break;
                }
                assert!(
                    Instant::now() < fail_deadline,
                    "expected MarkBlockerVerificationFailed ledger sync on failed verification"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // 1b. Verified resolution of `PlanningTurnCapExceeded` advances `max_planning_turns` ->
            //     SpecAuthoring runs -> Decompose proposes 2 tickets (> max_delivery_tickets=1) ->
            //     parks on `TicketCapExceeded` (NOT re-parking on `PlanningTurnCapExceeded`!)
            state.lock().unwrap().blocker_verification_passes = true;
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: turn_blk_id,
                        resolution_note: "override turn cap".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve turn cap");

            let ticket_parked =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                        && st
                            .active_blockers
                            .iter()
                            .any(|b| b.kind == HumanOnlyBlockerKind::TicketCapExceeded)
                })
                .await;
            let ticket_blk_id = ticket_parked.active_blockers[0].blocker_id.clone();

            // 2. Verified resolution of `TicketCapExceeded` advances `max_delivery_tickets` ->
            //    Decompose succeeds cleanly and compiles Checkpoint (`AwaitingPlanApproval`)!
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: ticket_blk_id,
                        resolution_note: "override ticket cap".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve ticket cap");

            let awaiting_r1 =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::AwaitingPlanApproval
                        && st.planning_revision == 1
                        && st.checkpoint_package.is_some()
                })
                .await;

            // 3. Request plan changes with `max_replans == 0` -> parks on `ReplanCapExceeded`!
            handle
                .signal(
                    WorkItemWorkflow::request_feature_plan_changes,
                    RequestFeaturePlanChangesSignal {
                        planning_revision: awaiting_r1.planning_revision,
                        feedback: "Refine ticket split".into(),
                        decision_id: None,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("request replan hitting cap");

            let replan_parked =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                        && st
                            .active_blockers
                            .iter()
                            .any(|b| b.kind == HumanOnlyBlockerKind::ReplanCapExceeded)
                })
                .await;
            let replan_blk_id = replan_parked.active_blockers[0].blocker_id.clone();

            // Resolve `ReplanCapExceeded` -> advances `max_replans` -> returns to AwaitingPlanApproval!
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: replan_blk_id,
                        resolution_note: "override replan cap".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve replan cap");

            let resumed_awaiting =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::AwaitingPlanApproval
                        && st.active_blockers.is_empty()
                })
                .await;
            assert_eq!(resumed_awaiting.planning_revision, 1);

            // Retry `request_feature_plan_changes` -> MUST now succeed and produce rev 2!
            handle
                .signal(
                    WorkItemWorkflow::request_feature_plan_changes,
                    RequestFeaturePlanChangesSignal {
                        planning_revision: 1,
                        feedback: "Refine ticket split (approved override)".into(),
                        decision_id: None,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("request replan after override");

            let awaiting_r2 =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::AwaitingPlanApproval
                        && st.planning_revision == 2
                        && st.checkpoint_package.is_some()
                })
                .await;
            let pkg_r2 = awaiting_r2.checkpoint_package.clone().expect("rev 2 pkg");

            // Approve rev 2 -> FrontierActive!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: 2,
                        plan_sha256: pkg_r2.plan_sha256,
                        approved_child_issue_numbers: vec![101, 102],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("approve rev 2");
            let _ = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::FrontierActive
            })
            .await;

            // 4. #12: Park TWO distinct branches (`101` and `102`) with identical kind/summary/action
            //    and verify each branch's own `workitem_id` is preserved in `SyncFeatureLedgerState`
            //    and resolving branch `101` does NOT unpark branch `102`!
            let wi_101 = workitem_issue_workflow_id("mikeacjones", "demo", 101);
            let wi_102 = workitem_issue_workflow_id("mikeacjones", "demo", 102);
            for (issue_num, wi, bid) in [
                (101u64, wi_101.clone(), "blk-branch-101"),
                (102u64, wi_102.clone(), "blk-branch-102"),
            ] {
                handle
                    .signal(
                        WorkItemWorkflow::park_feature_branch_blocker,
                        ParkBranchBlockerSignal {
                            branch_issue_number: issue_num,
                            blocker: HumanOnlyBlocker {
                                blocker_id: bid.into(),
                                feature_id: "feat-cap-override".into(),
                                workitem_id: wi,
                                kind: HumanOnlyBlockerKind::MissingCredential,
                                summary: "Missing deploy secret".into(),
                                required_action: "Add deploy secret".into(),
                                verification: VerificationRequirement::CredentialPresent {
                                    account: "deploy-secret".into(),
                                },
                                planning_revision: 2,
                                created_at_ms: 2000,
                            },
                        },
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .expect("park branch blocker");
            }

            let sync_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let calls = state.lock().unwrap().ledger_sync_calls.clone();
                let synced_101 = calls.iter().any(|op| {
                    matches!(
                        op,
                        SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker { workitem_id, .. }
                            if workitem_id == &wi_101
                    )
                });
                let synced_102 = calls.iter().any(|op| {
                    matches!(
                        op,
                        SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker { workitem_id, .. }
                            if workitem_id == &wi_102
                    )
                });
                if synced_101 && synced_102 {
                    break;
                }
                assert!(
                    Instant::now() < sync_deadline,
                    "both branch blockers must sync preserving their distinct branch workitem_ids"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Resolve ONLY branch 101 -> branch 102 must remain parked!
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: "blk-branch-101".into(),
                        resolution_note: "resolved 101".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve branch 101");

            let after_101 = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |st| {
                st.active_blockers.len() == 1
            })
            .await;
            assert_eq!(after_101.active_blockers[0].blocker_id, "blk-branch-102");
            assert_eq!(after_101.parked_branch_issues, vec![102]);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

/// Finding #12 (CRITICAL SECURITY — §8.1 Anti-Escalation Invariant):
/// - An agent (`DecisionArbiter`) supplying a `PlanningTurnCapExceeded` blocker carrying a
///   passing `CommandProbe` MUST be rejected fail-closed and NEVER increase `max_planning_turns`.
/// - Resolving `TicketCapExceeded` MUST advance ONLY `max_delivery_tickets` and NEVER silently
///   bump `max_planning_turns`.
#[tokio::test]
async fn p3e_security_agent_supplied_cap_blocker_with_command_probe_cannot_increase_max_planning_turns()
{
    run_with_local_env(
        ArbiterScriptMode::SpoofCapOverrideWithCommandProbe,
        |client, state| async move {
            state.lock().unwrap().blocker_verification_passes = true;
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 520);
            let tight_limits = FeaturePlanningLimits {
                default_involvement: FeatureInvolvement::Checkpoint,
                max_involvement: FeatureInvolvement::Autonomous,
                max_decision_rounds: 3,
                max_planning_turns: 4,
                max_delivery_tickets: 10,
                max_replans: 1,
            };
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-anti-escalation",
                            520,
                            FeatureInvolvement::Checkpoint,
                            tight_limits,
                        ),
                        request_prompt: "Test agent-supplied cap-escalation rejection".into(),
                        decision_topics: vec!["Cap escalation attempt".into()],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start anti-escalation workflow");

            // Workflow MUST halt fail-closed on the spoofed agent blocker — NEVER park & relax caps!
            let deadline = Instant::now() + Duration::from_secs(20);
            let snap = loop {
                let s = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .expect("query snapshot");
                if s.halted {
                    break s;
                }
                assert!(
                    Instant::now() < deadline,
                    "expected fail-closed halt when DecisionArbiter emits PlanningTurnCapExceeded + CommandProbe"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(snap.last_fault_code, Some(FaultCode::SchemaProposalInvalid));
            let fp_st = handle
                .query(
                    WorkItemWorkflow::feature_planning_status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query feature status")
                .expect("feature active");
            assert!(fp_st.active_blockers.is_empty());
            assert!(
                fp_st
                    .last_plan_rejection_reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("OperatorConfirmation"),
                "rejection reason should cite OperatorConfirmation anti-escalation: {:?}",
                fp_st.last_plan_rejection_reason
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;

    // Part B: Verify resolving `TicketCapExceeded` advances ONLY `max_delivery_tickets` and
    // NEVER silently bumps `max_planning_turns`!
    run_with_local_env(
        ArbiterScriptMode::ConvergeOnRound2,
        |client, state| async move {
            state.lock().unwrap().blocker_verification_passes = true;
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 521);
            let tight_limits = FeaturePlanningLimits {
                default_involvement: FeatureInvolvement::Checkpoint,
                max_involvement: FeatureInvolvement::Autonomous,
                max_decision_rounds: 3,
                max_planning_turns: 4,
                max_delivery_tickets: 1,
                max_replans: 0,
            };
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-no-silent-turn-bump",
                            521,
                            FeatureInvolvement::Checkpoint,
                            tight_limits,
                        ),
                        request_prompt: "TicketCapExceeded must never bump max_planning_turns"
                            .into(),
                        decision_topics: vec![],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start tight ticket-cap workflow");

            let ticket_parked =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                        && st
                            .active_blockers
                            .iter()
                            .any(|b| b.kind == HumanOnlyBlockerKind::TicketCapExceeded)
                })
                .await;
            assert_eq!(ticket_parked.planning_turns_used, 4);
            let ticket_blk_id = ticket_parked.active_blockers[0].blocker_id.clone();

            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    ResolveHumanBlockerSignal {
                        blocker_id: ticket_blk_id,
                        resolution_note: "cap_override:ticket_cap_exceeded:rev-1".into(),
                        resolved_by_principal: Some("mikeacjones".into()),
                        verification_passed: true,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("resolve ticket cap");

            // Because TicketCapExceeded did NOT silently bump `max_planning_turns`, retrying
            // Decompose MUST hit `PlanningTurnCapExceeded` instead of silently bypassing turn cap!
            let turn_parked =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                        && st
                            .active_blockers
                            .iter()
                            .any(|b| b.kind == HumanOnlyBlockerKind::PlanningTurnCapExceeded)
                })
                .await;
            assert_eq!(turn_parked.planning_turns_used, 4);

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

/// Finding #13 (CRITICAL):
/// A premature `approve_feature_stage(Spec)` signal sent while `SpecAuthoring` is still running
/// MUST be rejected immediately (NOT queued!) and MUST NOT auto-advance into `Decompose` once
/// `SpecAuthoring` completes.
#[tokio::test]
async fn p3e_hands_on_rejects_premature_spec_stage_approval_during_spec_authoring() {
    run_with_local_env(
        ArbiterScriptMode::ConvergeOnRound2,
        |client, state| async move {
            state.lock().unwrap().spec_authoring_delay_ms = 600;
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 522);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-premature-stage",
                            522,
                            FeatureInvolvement::HandsOn,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "HandsOn premature stage approval guard".into(),
                        decision_topics: vec![],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start hands_on workflow");

            // 1. Wait for Wayfinder to complete -> AwaitingWayfinderApproval, then approve Wayfinder.
            let _ = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::AwaitingWayfinderApproval
            })
            .await;

            // Premature Spec approval while still in AwaitingWayfinderApproval -> rejected!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_stage,
                    ApproveFeatureStageSignal {
                        stage: FeaturePlanningStage::SpecAuthoring,
                        planning_revision: 1,
                        note: Some("too early".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("send premature spec approval");
            let early_rej = poll_feature_status(&client, &wf_id, Duration::from_secs(10), |st| {
                st.last_plan_rejection_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("premature_stage_approval"))
            })
            .await;
            assert_eq!(early_rej.stage, FeaturePlanningStage::AwaitingWayfinderApproval);

            // Approve Wayfinder -> enters SpecAuthoring (which sleeps 600ms).
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_stage,
                    ApproveFeatureStageSignal {
                        stage: FeaturePlanningStage::Wayfinder,
                        planning_revision: 1,
                        note: Some("wayfinder ok".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("approve wayfinder");

            // Wait until SpecAuthoring child run is actively in flight!
            let start_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if state.lock().unwrap().spec_authoring_started {
                    break;
                }
                assert!(Instant::now() < start_deadline, "SpecAuthoring should start");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            // Send premature `approve_feature_stage(Spec)` WHILE SpecAuthoring is still running!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_stage,
                    ApproveFeatureStageSignal {
                        stage: FeaturePlanningStage::SpecAuthoring,
                        planning_revision: 1,
                        note: Some("premature during SpecAuthoring".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("send premature spec approval during SpecAuthoring");

            // Once SpecAuthoring finishes, workflow MUST stop in `AwaitingSpecApproval` (NOT
            // auto-advance to Decompose or AwaitingPlanApproval!) and record rejection reason!
            let awaiting_spec =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::AwaitingSpecApproval
                })
                .await;
            assert!(
                awaiting_spec
                    .last_plan_rejection_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("premature_stage_approval")),
                "expected premature_stage_approval rejection, got {:?}",
                awaiting_spec.last_plan_rejection_reason
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
            let still_awaiting = handle
                .query(
                    WorkItemWorkflow::feature_planning_status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query status")
                .expect("active");
            assert_eq!(still_awaiting.stage, FeaturePlanningStage::AwaitingSpecApproval);
            assert!(state.lock().unwrap().publish_decompose_calls.is_empty());

            // Legitimate `approve_feature_stage(Spec)` AFTER entering AwaitingSpecApproval advances cleanly!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_stage,
                    ApproveFeatureStageSignal {
                        stage: FeaturePlanningStage::SpecAuthoring,
                        planning_revision: 1,
                        note: Some("spec reviewed and approved".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("approve spec after completion");

            let awaiting_plan =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::AwaitingPlanApproval
                })
                .await;
            assert!(awaiting_plan.checkpoint_package.is_some());

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

/// Finding #4:
/// When an upgraded legacy authorized feature lacks frozen snapshot files during
/// `ReconcileFeatureFrontier` (`failure_code == "legacy_plan_snapshot_missing"`), the workflow
/// MUST NOT bypass integrity checks AND MUST NOT deadlock — it transitions cleanly to
/// `AwaitingPlanApproval` with a clear `last_plan_rejection_reason`, syncs `RecordPendingCheckpoint`,
/// and resumes cleanly once the operator re-approves (capturing `RecordApprovedPlanSnapshot` and
/// re-reconciling the deferred child merge).
#[tokio::test]
async fn p3e_legacy_missing_snapshot_parks_for_reauth_and_resumes_after_reapproval() {
    run_with_local_env(
        ArbiterScriptMode::ConvergeOnRound2,
        |client, state| async move {
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 523);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-legacy-reauth",
                            523,
                            FeatureInvolvement::Autonomous,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Legacy snapshot missing reauthorization test".into(),
                        decision_topics: vec![],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start legacy reauth workflow");

            let _ = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::FrontierActive
            })
            .await;

            // Simulate upgraded legacy feature lacking frozen snapshot files on child #101 merge!
            {
                let mut st = state.lock().unwrap();
                st.verified_merged_prs.insert(301);
                st.fail_next_reconcile_legacy_snapshot_missing = true;
            }
            handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 101,
                        pr_number: 301,
                        merged_commit_sha: Some("sha301".into()),
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("notify child 101 merged");

            // Workflow MUST transition cleanly to AwaitingPlanApproval with reauth reason & checkpoint!
            let parked_reauth =
                poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                    st.stage == FeaturePlanningStage::AwaitingPlanApproval
                        && st.plan_authorization == PlanAuthorization::AwaitingOperator
                })
                .await;
            assert_eq!(
                parked_reauth.last_plan_rejection_reason.as_deref(),
                Some(
                    "Legacy authorized plan lacks frozen DAG snapshot; re-approve consolidated checkpoint to capture immutable snapshot before resuming frontier promotion"
                )
            );
            let pkg = parked_reauth
                .checkpoint_package
                .clone()
                .expect("reauth checkpoint package synthesized");
            // #18: Reconstructed reauthorization checkpoint MUST preserve full VerificationContract entries!
            assert_eq!(pkg.verification_contracts.len(), 2);
            assert!(
                pkg.verification_contracts
                    .iter()
                    .all(|c| c.verification_contract.is_some()),
                "reauth checkpoint must preserve full verification_contract entries instead of None"
            );
            assert!(
                state.lock().unwrap().ledger_sync_calls.iter().any(|op| {
                    matches!(
                        op,
                        SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                            capture_parent_dag_snapshot: true,
                            ..
                        }
                    )
                }),
                "legacy snapshot missing must sync RecordPendingCheckpoint with pre-approval DAG snapshot capture"
            );

            // #8: A SECOND `ChildPrMerged` arriving WHILE in `AwaitingPlanApproval` reauthorization
            // MUST NOT be popped and discarded — BOTH #101 and #102 must reconcile after re-approval!
            state.lock().unwrap().verified_merged_prs.insert(302);
            handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 102,
                        pr_number: 302,
                        merged_commit_sha: Some("sha302".into()),
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("notify child 102 merged during reauth");
            tokio::time::sleep(Duration::from_millis(200)).await;

            // Operator explicitly re-approves consolidated checkpoint -> captures immutable
            // snapshot (`RecordApprovedPlanSnapshot`), re-runs `ApproveDecomposePlan`, and
            // re-reconciles BOTH deferred #101 AND queued #102 to complete the feature!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: pkg.planning_revision,
                        plan_sha256: pkg.plan_sha256,
                        approved_child_issue_numbers: vec![101, 102],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("re-approve checkpoint");

            let resumed = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::Completed
                    && st.merged_child_issues.contains(&101)
                    && st.merged_child_issues.contains(&102)
            })
            .await;
            assert!(matches!(
                resumed.plan_authorization,
                PlanAuthorization::OperatorApproved { .. }
            ));
            assert!(
                state.lock().unwrap().ledger_sync_calls.iter().any(|op| {
                    matches!(
                        op,
                        SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                            plan_authorization_state: Some(s),
                            ..
                        } if s == "operator_approved"
                    )
                }),
                "re-approval must capture immutable RecordApprovedPlanSnapshot before resuming"
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

/// Findings #14 & #17:
/// - #17: Compiled `CheckpointReviewPackage` includes full per-child `verification_contracts`
///   (verifications/checks & behavioral criteria) AND populated `assumptions_and_risks` (from
///   arbiter objections + spec assumptions/risks, never hardcoded empty!).
/// - #14: `park_feature_branch_blocker` syncs `RecordHumanOnlyBlocker` to `RunsLedger` FIRST,
///   adopts the canonical `ledger_blocker_id`, and THEN atomically inserts into `active_blockers`
///   and `parked_branch_issues`.
#[tokio::test]
async fn p3e_sync_before_park_branch_blocker_and_complete_checkpoint_contracts_and_risks() {
    run_with_local_env(
        ArbiterScriptMode::ConvergeOnRound2,
        |client, state| async move {
            state.lock().unwrap().rewrite_ledger_blocker_id_prefix = Some("ledger-".into());
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 524);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-complete-cp-sync-park",
                            524,
                            FeatureInvolvement::Checkpoint,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "Complete checkpoint contracts, risks, and sync-before-park"
                            .into(),
                        decision_topics: vec!["Replay safety".into()],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start checkpoint workflow");

            let awaiting = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && st.checkpoint_package.is_some()
            })
            .await;
            let pkg = awaiting.checkpoint_package.clone().expect("checkpoint pkg");

            // #17: Full VerificationContract contents AND populated assumptions_and_risks!
            assert_eq!(pkg.verification_contracts.len(), 2);
            for vc_entry in &pkg.verification_contracts {
                let vc = vc_entry
                    .verification_contract
                    .as_ref()
                    .expect("actual VerificationContract must be attached");
                assert!(!vc.verifications.is_empty());
                assert!(!vc.behavioral_criteria.is_empty());
            }
            assert!(
                !pkg.assumptions_and_risks.is_empty(),
                "assumptions_and_risks must be populated from arbiter/spec instead of hardcoded vec![]"
            );
            assert!(
                pkg.assumptions_and_risks
                    .iter()
                    .any(|r| r.contains("replay_safety") || r.contains("legacy webhook")),
                "unexpected assumptions_and_risks: {:?}",
                pkg.assumptions_and_risks
            );

            // Approve plan -> FrontierActive, then park branch #102 blocker and verify canonical
            // `ledger-blk-raw-102` ID was adopted from SyncFeatureLedgerState BEFORE parking!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: pkg.planning_revision,
                        plan_sha256: pkg.plan_sha256,
                        approved_child_issue_numbers: vec![101, 102],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("approve plan");
            let _ = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |st| {
                st.stage == FeaturePlanningStage::FrontierActive
            })
            .await;

            handle
                .signal(
                    WorkItemWorkflow::park_feature_branch_blocker,
                    ParkBranchBlockerSignal {
                        branch_issue_number: 102,
                        blocker: HumanOnlyBlocker {
                            blocker_id: "blk-raw-102".into(),
                            feature_id: "feat-complete-cp-sync-park".into(),
                            workitem_id: workitem_issue_workflow_id("mikeacjones", "demo", 102),
                            kind: HumanOnlyBlockerKind::MissingCredential,
                            summary: "Need deploy token".into(),
                            required_action: "Add deploy token".into(),
                            verification: VerificationRequirement::CredentialPresent {
                                account: "deploy-tok".into(),
                            },
                            planning_revision: 1,
                            created_at_ms: 2000,
                        },
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("park branch 102");

            let parked = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |st| {
                !st.active_blockers.is_empty() && st.parked_branch_issues == vec![102]
            })
            .await;
            assert_eq!(
                parked.active_blockers[0].blocker_id, "ledger-blk-raw-102",
                "branch blocker must adopt canonical ledger_blocker_id from sync-before-park"
            );

            // #15: If SyncFeatureLedgerState(RecordHumanOnlyBlocker) returns `synced: false`,
            // the workflow MUST NOT silently park a branch with a phantom unresolvable blocker!
            state.lock().unwrap().fail_next_blocker_sync_unsynced = true;
            handle
                .signal(
                    WorkItemWorkflow::park_feature_branch_blocker,
                    ParkBranchBlockerSignal {
                        branch_issue_number: 101,
                        blocker: HumanOnlyBlocker {
                            blocker_id: "blk-unsynced-101".into(),
                            feature_id: "feat-complete-cp-sync-park".into(),
                            workitem_id: workitem_issue_workflow_id("mikeacjones", "demo", 101),
                            kind: HumanOnlyBlockerKind::MissingCredential,
                            summary: "Phantom unsynced blocker".into(),
                            required_action: "Should not park".into(),
                            verification: VerificationRequirement::CredentialPresent {
                                account: "phantom-tok".into(),
                            },
                            planning_revision: 1,
                            created_at_ms: 2001,
                        },
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("send unsynced branch blocker");
            let after_unsynced =
                poll_feature_status(&client, &wf_id, Duration::from_secs(15), |st| {
                    st.last_blocker_verification_error
                        .as_deref()
                        .is_some_and(|e| e.contains("blk-unsynced-101"))
                })
                .await;
            assert!(
                !after_unsynced.parked_branch_issues.contains(&101),
                "branch #101 must NOT be parked when RecordHumanOnlyBlocker returned synced: false"
            );
            assert!(
                !after_unsynced
                    .active_blockers
                    .iter()
                    .any(|b| b.blocker_id == "blk-unsynced-101"),
                "unsynced phantom blocker must NOT enter active_blockers"
            );

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}

/// Findings #6 & #7:
/// When `ApproveDecomposePlan` returns `failure_code == "legacy_plan_snapshot_missing"`, the
/// workflow transitions cleanly into `AwaitingPlanApproval`, calls `RecordPendingCheckpoint`
/// with `capture_parent_dag_snapshot: true`, adopts the refreshed pre-approval `plan_sha256`
/// committing to frozen child body hashes (plus full VerificationContracts #18), and resumes
/// cleanly into `FrontierActive` once the operator approves the refreshed `plan_sha256`!
#[tokio::test]
async fn p3e_approve_decompose_plan_legacy_missing_snapshot_reauthorizes_with_body_hashes() {
    run_with_local_env(
        ArbiterScriptMode::ConvergeOnRound2,
        |client, state| async move {
            {
                let mut st = state.lock().unwrap();
                st.fail_next_approve_legacy_snapshot_missing = true;
                st.simulate_reauth_snapshot_refresh = true;
            }
            let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 525);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    parent_workflow_input(
                        &wf_id,
                        AutonomyMode::HumanMerge,
                        Some(COORDINATOR_WORKFLOW_ID.into()),
                    ),
                    WorkItemWorkflow::start_feature_planning,
                    StartFeaturePlanningSignal {
                        feature_request: sample_feature_request(
                            "feat-approve-legacy-reauth",
                            525,
                            FeatureInvolvement::Autonomous,
                            FeaturePlanningLimits::default(),
                        ),
                        request_prompt: "ApproveDecomposePlan legacy snapshot missing reauth".into(),
                        decision_topics: vec![],
                        max_parallel_tickets: Some(2),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .expect("start approve legacy reauth workflow");

            // ApproveDecomposePlan returned `legacy_plan_snapshot_missing` -> workflow parks
            // cleanly in `AwaitingPlanApproval` with refreshed pre-approval checkpoint package!
            let awaiting = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && st.plan_authorization == PlanAuthorization::AwaitingOperator
                    && st
                        .checkpoint_package
                        .as_ref()
                        .is_some_and(|p| p.spec_summary_md.contains("body_sha256=mock-body-101"))
            })
            .await;
            let pkg = awaiting
                .checkpoint_package
                .clone()
                .expect("refreshed pre-approval checkpoint package");
            assert_eq!(pkg.verification_contracts.len(), 2);
            assert!(
                pkg.verification_contracts
                    .iter()
                    .all(|c| c.verification_contract.is_some()),
                "reauth checkpoint after ApproveDecomposePlan missing snapshot must retain VerificationContracts"
            );

            // Operator approves the refreshed `plan_sha256` -> resumes into FrontierActive!
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    ApproveFeaturePlanSignal {
                        planning_revision: pkg.planning_revision,
                        plan_sha256: pkg.plan_sha256,
                        approved_child_issue_numbers: vec![101, 102],
                        operator_login: Some("mikeacjones".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("approve refreshed reauth plan");

            let resumed = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |st| {
                st.stage == FeaturePlanningStage::FrontierActive
                    && matches!(st.plan_authorization, PlanAuthorization::OperatorApproved { .. })
            })
            .await;
            assert!(resumed.dispatched_child_issues.contains(&101));

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .expect("close");
            let _ = handle.get_result(Default::default()).await.expect("result");
        },
    )
    .await;
}
