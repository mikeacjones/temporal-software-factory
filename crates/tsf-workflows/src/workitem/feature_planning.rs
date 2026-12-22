//! Extended parent `WorkItemWorkflow` Feature Planning state machine, cross-model
//! `DecisionArbiter` round orchestrator (Gemini Neon High ↔ Codex Astra 6.3 High, `<= 3` rounds),
//! zero-lease `HumanOnlyBlocker` branch parking, decoupled `PlanAuthorization`, and parent-owned
//! frontier reconciliation on verified default-branch merges (Spec §8.1–§8.7, ADR-0019).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_workflow::{ActivityOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::contract::VerificationContract;
use tsf_policy::decompose::build_decompose_system_prompt;
use tsf_policy::fault::FaultCode;
use tsf_policy::feature::{
    CheckpointReviewPackage, CheckpointTicketContract, CheckpointTicketNode,
    DecisionArbiterOutcome, DecisionArbiterRoundRecord, DecisionArbiterSummary, DecisionObjection,
    DecisionVerdict, FeatureInvolvement, FeaturePlanningStage, FeatureRequest, HumanOnlyBlocker,
    HumanOnlyBlockerKind, PlanAuthorization, build_cap_exceeded_blocker,
    build_decision_challenger_prompts, build_decision_proposer_prompts, build_impasse_blocker,
    clamp_decision_rounds, compute_feature_plan_sha256, validate_arbiter_challenger_identity,
    validate_arbiter_cross_family, validate_arbiter_proposer_identity,
};
use tsf_policy::harness::{
    ModelFamily, RoutingPolicyVersion, RoutingTier, preferred_cli_slot_for_policy,
};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::review::infer_coding_model_family;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ApproveDecomposePlanInput, BrokerContextSnapshot, DecomposeEffectKind,
    EnsureFeatureParentIssueInput, EnsureFeatureParentIssueOutput, ExecuteAgentRunOutput,
    FetchDecomposeContextInput, LEGACY_PLAN_SNAPSHOT_MISSING_CODE, OrchestratorActivities,
    PublishDecomposeEffectsInput, ReconcileFeatureFrontierInput, ReconcileFeatureFrontierOutput,
    SyncFeatureLedgerStateInput, SyncFeatureLedgerStateOutput, VerifyHumanBlockerInput,
    VerifyHumanBlockerOutput,
};
use crate::run::{
    CODEX_ASTRA_HIGH_ROUTING_PATCH, NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH, RunAgentTaskInput,
};

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::decompose::{approve_decompose_plan, fetch_decompose_context, publish_decompose_effects};
use super::{
    WorkItemWorkflow, WorkItemWorkflowInput, allocate_deterministic_run_id,
    deterministic_workflow_time_ms,
};

/// Temporal patch ID guarding the Phase 3 Feature Involvement planning state machine inside
/// [`WorkItemWorkflow`] so legacy non-feature workflow histories replay 100% deterministically.
pub const FEATURE_INVOLVEMENT_PATCH: &str = "feature-involvement-v1";

/// Temporal patch ID guarding two-step autonomous plan publication (`PublishDecomposeEffects`
/// followed by `ApproveDecomposePlan` with concrete `approved_child_issue_numbers`) so existing
/// `feature-involvement-v1` autonomous histories replay cleanly without emitting markers on
/// non-feature or non-autonomous histories.
pub const FEATURE_AUTONOMOUS_APPROVE_V2_PATCH: &str = "feature-autonomous-approve-v2";

/// Temporal patch ID guarding `SyncFeatureLedgerState` activity calls syncing checkpoints,
/// active `HumanOnlyBlocker`s, resolved blockers, and frozen plan snapshots into `RunsLedger`.
pub const FEATURE_LEDGER_SYNC_PATCH: &str = "feature-ledger-sync-v1";

/// Temporal patch ID guarding `EnsureFeatureParentIssue` activity provisioning when a feature
/// workflow starts with `parent_issue_number == 0`.
pub const FEATURE_PARENT_ISSUE_PROVISION_PATCH: &str = "feature-parent-issue-provision-v1";

/// Temporal patch ID guarding `SyncFeatureLedgerState(MarkBlockerVerificationFailed)` when
/// authoritative worker-side blocker verification fails so prior histories replay cleanly.
pub const FEATURE_BLOCKER_VERIFY_FAILED_SYNC_PATCH: &str =
    "feature-blocker-verify-failed-sync-v1";

/// Temporal patch ID guarding host-owned planning-limit advancement when a system-issued cap
/// blocker (`PlanningTurnCapExceeded`, `DecisionRoundCapExceeded`, `TicketCapExceeded`,
/// `ReplanCapExceeded`) is verified-resolved, evaluated strictly on verified cap-blocker
/// resolution so pre-patch resolved-cap histories replay their exact original command sequence.
pub const FEATURE_CAP_OVERRIDE_ADVANCE_PATCH: &str = "feature-cap-override-advance-v1";

/// Temporal patch ID guarding pending-checkpoint sync when an upgraded legacy authorized feature
/// lacks frozen plan/DAG snapshot files during `ReconcileFeatureFrontier` and transitions cleanly
/// to `AwaitingPlanApproval` for explicit operator reauthorization.
pub const FEATURE_LEGACY_REAUTH_SYNC_PATCH: &str = "feature-legacy-reauth-sync-v1";

/// Temporal patch ID guarding `SyncFeatureLedgerState(RecordFeatureStage)` when `HandsOn`
/// planning workflows enter or leave `AwaitingWayfinderApproval` / `AwaitingSpecApproval` so HTTP
/// `POST /api/v1/features/{id}/approve-stage` rejects premature approvals with `409 Conflict`.
pub const FEATURE_STAGE_LEDGER_SYNC_PATCH: &str = "feature-stage-ledger-sync-v1";

/// Signal payload starting Feature Request planning on an extended parent `WorkItemWorkflow`
/// (Spec §8.1–§8.3, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartFeaturePlanningSignal {
    pub feature_request: FeatureRequest,
    #[serde(default)]
    pub request_prompt: String,
    #[serde(default)]
    pub decision_topics: Vec<String>,
    #[serde(default)]
    pub max_parallel_tickets: Option<u32>,
}

/// Operator stage-approval signal used in `FeatureInvolvement::HandsOn` (Wayfinder -> Spec -> DAG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveFeatureStageSignal {
    pub stage: FeaturePlanningStage,
    pub planning_revision: u64,
    #[serde(default)]
    pub note: Option<String>,
}

/// Operator stage-feedback signal used in `FeatureInvolvement::HandsOn` to revise Wayfinder or Spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFeatureStageChangesSignal {
    pub stage: FeaturePlanningStage,
    pub planning_revision: u64,
    pub feedback: String,
}

/// Cryptographically bound operator plan approval signal (`(planning_revision, plan_sha256)`)
/// used in `FeatureInvolvement::Checkpoint` and `FeatureInvolvement::HandsOn` (Spec §8.3, §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveFeaturePlanSignal {
    pub planning_revision: u64,
    pub plan_sha256: String,
    #[serde(default)]
    pub approved_child_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub operator_login: Option<String>,
}

/// Operator feedback signal requesting re-planning from the Consolidated Checkpoint Review Package
/// (bounded by `FeaturePlanningLimits::max_replans`, Spec §8.1, §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFeaturePlanChangesSignal {
    pub planning_revision: u64,
    pub feedback: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
}

/// Signal sent when an operator completes the required action for a parked `HumanOnlyBlocker`
/// (Spec §8.5). The workflow deterministically verifies the blocker's `VerificationRequirement`
/// before resuming!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveHumanBlockerSignal {
    pub blocker_id: String,
    #[serde(default)]
    pub resolution_note: String,
    #[serde(default)]
    pub resolved_by_principal: Option<String>,
    #[serde(default)]
    pub verification_passed: bool,
}

/// Signal parking a single delivery child branch on a typed `HumanOnlyBlocker` while keeping
/// independent DAG branches running at zero idle lease cost (Spec §8.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkBranchBlockerSignal {
    pub branch_issue_number: u64,
    pub blocker: HumanOnlyBlocker,
}

/// Signal delivered to the parent Feature `WorkItemWorkflow` when a child ticket PR merges,
/// triggering verified default-branch merge checking and frontier reconciliation (Spec §8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyChildMergedSignal {
    pub child_issue_number: u64,
    pub pr_number: u64,
    #[serde(default)]
    pub merged_commit_sha: Option<String>,
    #[serde(default)]
    pub target_branch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingStageDecision {
    pub stage: FeaturePlanningStage,
    pub planning_revision: u64,
    pub approved: bool,
    #[serde(default)]
    pub feedback: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedBranchBlocker {
    pub branch_issue_number: u64,
    pub blocker_id: String,
}

/// Durable in-progress proposer output for the active `DecisionArbiter` round so quota
/// exhaustion during challenger cross-examination resumes directly at the challenger step
/// without restarting from round 1 or exceeding `max_rounds` (Spec §8.4, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingArbiterProposal {
    pub round: u32,
    pub proposer_model: String,
    pub proposer_family: ModelFamily,
    pub proposal_summary: String,
}

/// Durable Feature Planning state tracked inside [`WorkItemWorkflow`] and preserved across
/// proactive `Continue-As-New` (Spec §8.1–§8.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeaturePlanningState {
    pub feature_request: FeatureRequest,
    #[serde(default)]
    pub request_prompt: String,
    #[serde(default)]
    pub decision_topics: Vec<String>,
    #[serde(default)]
    pub max_parallel_tickets: Option<u32>,
    pub stage: FeaturePlanningStage,
    #[serde(default)]
    pub resume_stage_after_blocker: Option<FeaturePlanningStage>,
    pub planning_revision: u64,
    #[serde(default)]
    pub planning_turns_used: u32,
    #[serde(default)]
    pub replan_count: u32,
    pub plan_authorization: PlanAuthorization,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub context_packet_md: String,
    #[serde(default)]
    pub wayfinder_decisions: Vec<String>,
    #[serde(default)]
    pub arbiter_summaries: Vec<DecisionArbiterSummary>,
    /// Durable cursor into `decision_topics` preserved across quota pauses & human blockers.
    #[serde(default)]
    pub active_topic_index: usize,
    /// Current 1-based round for `decision_topics[active_topic_index]` (`0` = not yet started).
    #[serde(default)]
    pub active_topic_round: u32,
    /// Completed round audit records for `decision_topics[active_topic_index]`.
    #[serde(default)]
    pub active_topic_history: Vec<DecisionArbiterRoundRecord>,
    /// Latest challenger objections carried into the next round of `decision_topics[active_topic_index]`.
    #[serde(default)]
    pub active_topic_prior_objections: Vec<DecisionObjection>,
    /// Pending proposer output awaiting challenger verdict for `active_topic_round`.
    #[serde(default)]
    pub active_topic_pending_proposal: Option<PendingArbiterProposal>,
    #[serde(default)]
    pub pending_impasse_blockers: Vec<HumanOnlyBlocker>,
    #[serde(default)]
    pub spec_summary_md: String,
    #[serde(default)]
    pub ticket_dag: Vec<CheckpointTicketNode>,
    #[serde(default)]
    pub current_plan_sha256: Option<String>,
    #[serde(default)]
    pub checkpoint_package: Option<CheckpointReviewPackage>,
    #[serde(default)]
    pub operator_feedback_history: Vec<String>,
    #[serde(default)]
    pub active_blockers: Vec<HumanOnlyBlocker>,
    #[serde(default)]
    pub parked_branches: Vec<ParkedBranchBlocker>,
    #[serde(default)]
    pub resolved_blocker_ids: Vec<String>,
    #[serde(default)]
    pub last_blocker_verification_error: Option<String>,
    #[serde(default)]
    pub last_plan_rejection_reason: Option<String>,
    #[serde(default)]
    pub last_frontier_note: Option<String>,
    #[serde(default)]
    pub dispatched_child_issues: Vec<u64>,
    #[serde(default)]
    pub merged_child_issues: Vec<u64>,
    #[serde(default)]
    pub blocked_child_issues: Vec<u64>,
    // Queued operator/child signals drained by the workflow loop
    #[serde(default)]
    pub(crate) pending_stage_decisions: Vec<PendingStageDecision>,
    #[serde(default)]
    pub(crate) pending_plan_approvals: Vec<ApproveFeaturePlanSignal>,
    #[serde(default)]
    pub(crate) pending_plan_change_requests: Vec<RequestFeaturePlanChangesSignal>,
    #[serde(default)]
    pub(crate) pending_blocker_resolutions: Vec<ResolveHumanBlockerSignal>,
    #[serde(default)]
    pub(crate) pending_child_merges: Vec<NotifyChildMergedSignal>,
    #[serde(default)]
    pub(crate) pending_frontier_reconcile: bool,
    /// Branch-scoped blocker park requests queued by `park_feature_branch_blocker` awaiting
    /// durable `RunsLedger` synchronization BEFORE parking in `active_blockers`/`parked_branches`.
    #[serde(default)]
    pub(crate) pending_branch_blocker_signals: Vec<ParkBranchBlockerSignal>,
    /// Legacy carried-state queue of blockers awaiting `RunsLedger` sync (retained for replay compat).
    #[serde(default)]
    pub(crate) pending_ledger_blocker_syncs: Vec<HumanOnlyBlocker>,
    /// Canonical `blocker_id`s of host-issued cap-exceeded blockers (`PlanningTurnCapExceeded`,
    /// `DecisionRoundCapExceeded`, `TicketCapExceeded`, `ReplanCapExceeded`); ONLY resolving a
    /// blocker in this host-owned set with a valid `cap_override:` `OperatorConfirmation` can
    /// advance its single corresponding planning limit (Spec §8.1 anti-escalation invariant).
    #[serde(default)]
    pub(crate) system_cap_override_blocker_ids: Vec<String>,
    /// Set when an upgraded legacy authorized feature lacks frozen plan/DAG snapshot files during
    /// `ReconcileFeatureFrontier` and parks in `AwaitingPlanApproval` awaiting explicit operator
    /// reauthorization to capture immutable snapshots before resuming frontier promotion.
    #[serde(default)]
    pub(crate) needs_legacy_snapshot_reauth: bool,
    /// Triggering child merge signal deferred while an upgraded legacy feature completes snapshot
    /// reauthorization in `AwaitingPlanApproval`, re-queued once the operator re-approves.
    #[serde(default)]
    pub(crate) deferred_reauth_merge: Option<NotifyChildMergedSignal>,
    /// All child PR merge notifications deferred while `plan_authorization == AwaitingOperator`
    /// (deduplicated by `child_issue_number`), replayed onto frontier reconciliation on approval (#8).
    #[serde(default)]
    pub(crate) deferred_child_pr_merges: Vec<NotifyChildMergedSignal>,
    /// Retained per-child `VerificationContract` entries captured during `Decompose` so
    /// reconstructed reauthorization checkpoints preserve full contracts instead of `None` (#18).
    #[serde(default)]
    pub(crate) last_checkpoint_verification_contracts: Vec<CheckpointTicketContract>,
    /// Primary repository default branch resolved when provisioning a parent issue dynamically.
    #[serde(default)]
    pub resolved_base_branch: Option<String>,
    /// Last ticket count proposed by `Decompose` when `TicketCapExceeded` parked the workflow,
    /// used to advance `max_delivery_tickets` on verified operator override (Spec §8.5).
    #[serde(default)]
    pub(crate) last_observed_ticket_count: u32,
    /// Replay-safe durable set of `RequestFeaturePlanChangesSignal::decision_id`s already
    /// processed by the workflow (either applied as a replan or parked on `ReplanCapExceeded`)
    /// so duplicate HTTP retries after an ambiguous 503 are ignored idempotently without
    /// consuming `replan_count`, parking duplicate blockers, or invalidating subsequent approvals.
    #[serde(default)]
    pub processed_plan_change_decision_ids: Vec<String>,
}

impl FeaturePlanningState {
    /// Initialize a new durable Feature Planning state, enforcing host-owned ceiling clamping
    /// (`involvement <= limits.max_involvement`, anti-escalation invariant, Spec §8.1).
    pub fn from_start_signal(sig: StartFeaturePlanningSignal) -> Self {
        let mut req = sig.feature_request;
        req.involvement = req.involvement.clamp_to_max(req.limits.max_involvement);
        req.limits.max_decision_rounds = clamp_decision_rounds(req.limits.max_decision_rounds);
        let planning_revision = req.planning_revision.max(1);
        req.planning_revision = planning_revision;
        let decision_topics = if sig.decision_topics.is_empty() {
            let topic = if sig.request_prompt.trim().is_empty() {
                format!("Architecture & Spec for feature '{}'", req.feature_id)
            } else {
                sig.request_prompt.trim().to_string()
            };
            vec![topic]
        } else {
            sig.decision_topics
        };
        Self {
            feature_request: req,
            request_prompt: sig.request_prompt,
            decision_topics,
            max_parallel_tickets: sig.max_parallel_tickets,
            stage: FeaturePlanningStage::Wayfinder,
            resume_stage_after_blocker: None,
            planning_revision,
            planning_turns_used: 0,
            replan_count: 0,
            plan_authorization: PlanAuthorization::AwaitingOperator,
            base_sha: None,
            context_packet_md: String::new(),
            wayfinder_decisions: Vec::new(),
            arbiter_summaries: Vec::new(),
            active_topic_index: 0,
            active_topic_round: 0,
            active_topic_history: Vec::new(),
            active_topic_prior_objections: Vec::new(),
            active_topic_pending_proposal: None,
            pending_impasse_blockers: Vec::new(),
            spec_summary_md: String::new(),
            ticket_dag: Vec::new(),
            current_plan_sha256: None,
            checkpoint_package: None,
            operator_feedback_history: Vec::new(),
            active_blockers: Vec::new(),
            parked_branches: Vec::new(),
            resolved_blocker_ids: Vec::new(),
            last_blocker_verification_error: None,
            last_plan_rejection_reason: None,
            last_frontier_note: None,
            dispatched_child_issues: Vec::new(),
            merged_child_issues: Vec::new(),
            blocked_child_issues: Vec::new(),
            pending_stage_decisions: Vec::new(),
            pending_plan_approvals: Vec::new(),
            pending_plan_change_requests: Vec::new(),
            pending_blocker_resolutions: Vec::new(),
            pending_child_merges: Vec::new(),
            pending_frontier_reconcile: false,
            pending_branch_blocker_signals: Vec::new(),
            pending_ledger_blocker_syncs: Vec::new(),
            system_cap_override_blocker_ids: Vec::new(),
            needs_legacy_snapshot_reauth: false,
            deferred_reauth_merge: None,
            deferred_child_pr_merges: Vec::new(),
            last_checkpoint_verification_contracts: Vec::new(),
            resolved_base_branch: None,
            last_observed_ticket_count: 0,
            processed_plan_change_decision_ids: Vec::new(),
        }
    }

    /// Return `true` when the Feature Planning state machine has active work or queued signals
    /// to process immediately without waiting.
    pub fn has_pending_work(&self) -> bool {
        let plan_authorized = !matches!(self.plan_authorization, PlanAuthorization::AwaitingOperator);
        if !self.pending_branch_blocker_signals.is_empty()
            || !self.pending_ledger_blocker_syncs.is_empty()
            || !self.pending_blocker_resolutions.is_empty()
            || (plan_authorized
                && (!self.pending_child_merges.is_empty() || self.pending_frontier_reconcile))
            || !self.pending_stage_decisions.is_empty()
            || !self.pending_plan_approvals.is_empty()
            || !self.pending_plan_change_requests.is_empty()
        {
            return true;
        }
        matches!(
            self.stage,
            FeaturePlanningStage::Wayfinder
                | FeaturePlanningStage::DecisionArbitration
                | FeaturePlanningStage::SpecAuthoring
                | FeaturePlanningStage::Decompose
        )
    }

    pub fn parked_branch_issue_numbers(&self) -> Vec<u64> {
        self.parked_branches
            .iter()
            .map(|p| p.branch_issue_number)
            .collect()
    }

    pub fn to_status(&self, project_autonomy_mode: AutonomyMode) -> FeaturePlanningStatus {
        FeaturePlanningStatus {
            feature_id: self.feature_request.feature_id.clone(),
            parent_issue_number: self.feature_request.parent_issue_number,
            involvement: self.feature_request.involvement,
            planning_revision: self.planning_revision,
            planning_turns_used: self.planning_turns_used,
            replan_count: self.replan_count,
            stage: self.stage,
            plan_authorization: self.plan_authorization.clone(),
            project_autonomy_mode,
            arbiter_summaries: self.arbiter_summaries.clone(),
            checkpoint_package: self.checkpoint_package.clone(),
            active_blockers: self.active_blockers.clone(),
            resolved_blocker_ids: self.resolved_blocker_ids.clone(),
            last_blocker_verification_error: self.last_blocker_verification_error.clone(),
            last_plan_rejection_reason: self.last_plan_rejection_reason.clone(),
            last_frontier_note: self.last_frontier_note.clone(),
            dispatched_child_issues: self.dispatched_child_issues.clone(),
            merged_child_issues: self.merged_child_issues.clone(),
            blocked_child_issues: self.blocked_child_issues.clone(),
            parked_branch_issues: self.parked_branch_issue_numbers(),
        }
    }
}

/// Queryable snapshot returned by `WorkItemWorkflow::feature_planning_status` (`#[query]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeaturePlanningStatus {
    pub feature_id: String,
    pub parent_issue_number: u64,
    pub involvement: FeatureInvolvement,
    pub planning_revision: u64,
    pub planning_turns_used: u32,
    pub replan_count: u32,
    pub stage: FeaturePlanningStage,
    pub plan_authorization: PlanAuthorization,
    pub project_autonomy_mode: AutonomyMode,
    #[serde(default)]
    pub arbiter_summaries: Vec<DecisionArbiterSummary>,
    #[serde(default)]
    pub checkpoint_package: Option<CheckpointReviewPackage>,
    #[serde(default)]
    pub active_blockers: Vec<HumanOnlyBlocker>,
    #[serde(default)]
    pub resolved_blocker_ids: Vec<String>,
    #[serde(default)]
    pub last_blocker_verification_error: Option<String>,
    #[serde(default)]
    pub last_plan_rejection_reason: Option<String>,
    #[serde(default)]
    pub last_frontier_note: Option<String>,
    #[serde(default)]
    pub dispatched_child_issues: Vec<u64>,
    #[serde(default)]
    pub merged_child_issues: Vec<u64>,
    #[serde(default)]
    pub blocked_child_issues: Vec<u64>,
    #[serde(default)]
    pub parked_branch_issues: Vec<u64>,
}

/// Outcome returned by [`run_decision_arbiter_rounds`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArbiterRoundsOutcome {
    Completed(Box<DecisionArbiterSummary>),
    QuotaPaused { resets_at_ms: Option<u64> },
    PolicyViolation(String),
    Cancelled,
}

async fn verify_human_blocker_activity(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: VerifyHumanBlockerInput,
) -> WorkflowResult<VerifyHumanBlockerOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::verify_human_blocker, req, opts)
        .await?;
    Ok(res)
}

async fn reconcile_feature_frontier_activity(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: ReconcileFeatureFrontierInput,
) -> WorkflowResult<ReconcileFeatureFrontierOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::reconcile_feature_frontier, req, opts)
        .await?;
    Ok(res)
}

async fn sync_feature_ledger_state_activity(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: SyncFeatureLedgerStateInput,
) -> WorkflowResult<SyncFeatureLedgerStateOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::sync_feature_ledger_state, req, opts)
        .await?;
    Ok(res)
}

async fn ensure_feature_parent_issue_activity(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: EnsureFeatureParentIssueInput,
) -> WorkflowResult<EnsureFeatureParentIssueOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(
            OrchestratorActivities::ensure_feature_parent_issue,
            req,
            opts,
        )
        .await?;
    Ok(res)
}

async fn maybe_sync_feature_ledger_state(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: SyncFeatureLedgerStateInput,
) -> WorkflowResult<Option<SyncFeatureLedgerStateOutput>> {
    if !ctx.patched(FEATURE_LEDGER_SYNC_PATCH) {
        return Ok(None);
    }
    let out = sync_feature_ledger_state_activity(ctx, req).await?;
    Ok(Some(out))
}

async fn sync_recorded_blocker_to_ledger(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    feature_id: String,
    fallback_workitem_id: String,
    planning_revision: u64,
    blocker: HumanOnlyBlocker,
) -> WorkflowResult<()> {
    let original_id = blocker.blocker_id.clone();
    let effective_workitem_id = if blocker.workitem_id.trim().is_empty() {
        fallback_workitem_id
    } else {
        blocker.workitem_id.clone()
    };
    if let Some(out) = maybe_sync_feature_ledger_state(
        ctx,
        SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
            feature_id,
            workitem_id: effective_workitem_id,
            planning_revision,
            blocker,
        },
    )
    .await?
        && let Some(ledger_id) = out
            .ledger_blocker_id
            .filter(|id| !id.trim().is_empty() && id != &original_id)
    {
        ctx.state_mut(|s| {
            if let Some(fp) = &mut s.feature_planning {
                for b in &mut fp.active_blockers {
                    if b.blocker_id == original_id {
                        b.blocker_id = ledger_id.clone();
                    }
                }
                for p in &mut fp.parked_branches {
                    if p.blocker_id == original_id {
                        p.blocker_id = ledger_id.clone();
                    }
                }
            }
        });
    }
    Ok(())
}

/// Sync a newly raised `HumanOnlyBlocker` into `RunsLedger` FIRST, apply any canonical
/// `ledger_blocker_id`, and THEN atomically transition `FeaturePlanningState` to
/// `ParkedOnHumanBlocker` so queries never observe a parked blocker before its ledger sync completes.
async fn sync_and_park_human_blocker(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    fallback_workitem_id: String,
    feature_id: String,
    planning_revision: u64,
    mut blocker: HumanOnlyBlocker,
    resume_stage: FeaturePlanningStage,
    is_system_cap_override: bool,
) -> WorkflowResult<()> {
    let effective_workitem_id = if blocker.workitem_id.trim().is_empty() {
        fallback_workitem_id
    } else {
        blocker.workitem_id.clone()
    };
    if let Some(out) = maybe_sync_feature_ledger_state(
        ctx,
        SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
            feature_id,
            workitem_id: effective_workitem_id,
            planning_revision,
            blocker: blocker.clone(),
        },
    )
    .await?
    {
        if !out.synced {
            ctx.state_mut(|s| {
                if let Some(fp) = &mut s.feature_planning {
                    fp.last_blocker_verification_error = Some(format!(
                        "failed to sync human-only blocker '{}' to RunsLedger: {}",
                        blocker.blocker_id, out.detail
                    ));
                }
            });
            return Ok(());
        }
        if let Some(ledger_id) = out.ledger_blocker_id.filter(|id| !id.trim().is_empty()) {
            blocker.blocker_id = ledger_id;
        }
    }
    ctx.state_mut(|s| {
        if let Some(fp) = &mut s.feature_planning {
            let canonical_id = blocker.blocker_id.clone();
            if !fp
                .active_blockers
                .iter()
                .any(|b| b.blocker_id == canonical_id)
            {
                fp.active_blockers.push(blocker);
            }
            if is_system_cap_override
                && !fp.system_cap_override_blocker_ids.contains(&canonical_id)
            {
                fp.system_cap_override_blocker_ids.push(canonical_id);
            }
            fp.resume_stage_after_blocker = Some(resume_stage);
            fp.stage = FeaturePlanningStage::ParkedOnHumanBlocker;
            s.phase_label = "feature_parked_human_blocker".into();
        }
    });
    Ok(())
}

/// Execute bounded cross-model `DecisionArbiter` proposal/challenge rounds (`1..=max_rounds`,
/// strictly capped at `<= 3`) between Gemini Neon High (primary proposer) and Codex Astra 6.3 High
/// (`AgentTaskRole::DecisionArbiter` independent cross-family challenger) under `NeonAstraHighV2`
/// (Spec §8.4, ADR-0019).
///
/// Guarantees:
/// - Separate atomic child `RunWorkflow`s for every proposal and every cross-examination.
/// - Exact non-reversible model identities under `NeonAstraHighV2` (Gemini Neon High proposer ->
///   Codex Astra 6.3 High challenger; zero Codex fallback for proposer; zero Claude; zero self-approval).
/// - Never auto-accepts on challenger outage or quota exhaustion.
/// - Persists per-round progress into `FeaturePlanningState` when `persist_in_workflow_state` is `true`
///   so quota pauses resume at `(active_topic_index, active_topic_round)` without restarting from round 1
///   or exceeding `max_rounds` (`<= 3`).
/// - Escalates impasses cleanly at `max_rounds` (`<= 3`) as a typed `DecisionRoundCapExceeded` `HumanOnlyBlocker`.
#[allow(clippy::too_many_arguments)]
pub async fn run_decision_arbiter_rounds(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    feature_id: &str,
    topic: &str,
    context_md: &str,
    base_sha: &str,
    planning_revision: u64,
    max_rounds: u32,
) -> WorkflowResult<ArbiterRoundsOutcome> {
    run_decision_arbiter_rounds_internal(
        ctx,
        input,
        feature_id,
        topic,
        context_md,
        base_sha,
        planning_revision,
        max_rounds,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_decision_arbiter_rounds_internal(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    feature_id: &str,
    topic: &str,
    context_md: &str,
    base_sha: &str,
    planning_revision: u64,
    max_rounds: u32,
    persist_in_workflow_state: bool,
) -> WorkflowResult<ArbiterRoundsOutcome> {
    let capped_max_rounds = clamp_decision_rounds(max_rounds);
    let routing_policy = if ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH) {
        if ctx.patched(NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH) {
            RoutingPolicyVersion::NeonClaudeOpus56MediumV3
        } else {
            RoutingPolicyVersion::NeonAstraHighV2
        }
    } else {
        RoutingPolicyVersion::CodexAstraMediumV1
    };

    let (start_round, mut prior_objections, mut rounds, mut pending_proposal) =
        if persist_in_workflow_state {
            ctx.state(|s| {
                if let Some(fp) = &s.feature_planning {
                    (
                        fp.active_topic_round.max(1),
                        fp.active_topic_prior_objections.clone(),
                        fp.active_topic_history.clone(),
                        fp.active_topic_pending_proposal.clone(),
                    )
                } else {
                    (1, Vec::new(), Vec::new(), None)
                }
            })
        } else {
            (1, Vec::new(), Vec::new(), None)
        };

    let mut last_proposer_model = rounds
        .last()
        .map(|r| r.proposer_model.clone())
        .unwrap_or_else(|| "gemini-4-neon-high".to_string());
    let mut last_challenger_model = rounds
        .last()
        .map(|r| r.challenger_model.clone())
        .unwrap_or_else(|| match routing_policy {
            RoutingPolicyVersion::NeonClaudeOpus56MediumV3 => "claude-opus-5-6".to_string(),
            _ => "gpt-6.3-astra".to_string(),
        });

    for round in start_round..=capped_max_rounds {
        if persist_in_workflow_state {
            ctx.state_mut(|s| {
                if let Some(fp) = &mut s.feature_planning {
                    fp.active_topic_round = round;
                }
            });
        }

        // Step A: Primary proposer Run (strictly pinned to Gemini Neon High under `NeonAstraHighV2`,
        // zero Codex fallback!). Reuse pending proposal if we previously paused on challenger quota.
        let (proposer_family, proposal_summary) =
            if let Some(pending) = pending_proposal.as_ref().filter(|p| p.round == round) {
                last_proposer_model = pending.proposer_model.clone();
                (pending.proposer_family, pending.proposal_summary.clone())
            } else {
                let (prop_sys, prop_user) = build_decision_proposer_prompts(
                    &input.owner,
                    &input.repo,
                    feature_id,
                    topic,
                    context_md,
                    round,
                    capped_max_rounds,
                    &prior_objections,
                );
                let proposer_tier = RoutingTier::DecisionProposer;
                let proposer_task = RunAgentTaskInput {
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    git_host: None,
                    role: AgentTaskRole::Wayfinder,
                    tier: proposer_tier,
                    base_sha: base_sha.to_string(),
                    head_sha: None,
                    system_prompt: prop_sys,
                    prompt: prop_user.clone(),
                    context_markdown: Some(prop_user),
                    pool: input.default_pool,
                    timeout_minutes: None,
                    extra_refspecs: Vec::new(),
                    checkout_target: None,
                    immutable_globs: Vec::new(),
                    max_screenshots: None,
                    agy_in_flight: 0,
                    claude_in_flight: 0,
                    cli_slot: Some(preferred_cli_slot_for_policy(proposer_tier, routing_policy)),
                    broker_context: Box::new(BrokerContextSnapshot::default()),
                    priority: LeasePriority::P3,
                    max_project_workitems: input.max_project_workitems,
                    verification_contract: None,
                    contract_sha256: None,
                    autonomy_mode: input.autonomy_mode,
                    resolved_plan: None,
                };

                let proposer_out = match execute_child_agent_run(
                    ctx,
                    input,
                    proposer_task,
                    ActiveChildRun::Coding,
                    "workitem closed while DecisionArbiter proposer running",
                )
                .await?
                {
                    ChildAgentResult::Completed(out) => *out,
                    ChildAgentResult::Cancelled => return Ok(ArbiterRoundsOutcome::Cancelled),
                };

                if !proposer_out.succeeded {
                    if proposer_out.fault_code == Some(FaultCode::QuotaExhausted) {
                        return Ok(ArbiterRoundsOutcome::QuotaPaused {
                            resets_at_ms: proposer_out.quota_exhausted_reset_ms,
                        });
                    }
                    return Ok(ArbiterRoundsOutcome::PolicyViolation(
                        proposer_out.error_detail.unwrap_or_else(|| {
                            format!("DecisionArbiter proposer round {round} failed")
                        }),
                    ));
                }

                let proposer_family = proposer_out.observed_model_family.unwrap_or_else(|| {
                    infer_coding_model_family(proposer_out.harness, proposer_out.model.as_deref())
                });
                if let Err(err) = validate_arbiter_proposer_identity(
                    proposer_out.harness,
                    proposer_out.model.as_deref(),
                    proposer_family,
                    routing_policy,
                ) {
                    return Ok(ArbiterRoundsOutcome::PolicyViolation(err));
                }
                last_proposer_model = proposer_out
                    .model
                    .clone()
                    .unwrap_or_else(|| "gemini-4-neon-high".into());

                let proposal_summary = match proposer_out.proposal.as_ref() {
                    Some(RunProposal::WayfinderTurn(turn))
                        if !turn.markdown_body.trim().is_empty() =>
                    {
                        turn.markdown_body.clone()
                    }
                    Some(other) => {
                        return Ok(ArbiterRoundsOutcome::PolicyViolation(format!(
                            "DecisionArbiter proposer round {round} returned disallowed proposal variant '{}'",
                            other.variant_name()
                        )));
                    }
                    None => {
                        return Ok(ArbiterRoundsOutcome::PolicyViolation(format!(
                            "DecisionArbiter proposer round {round} exited without submitting a non-empty WayfinderTurn proposal"
                        )));
                    }
                };

                let saved = PendingArbiterProposal {
                    round,
                    proposer_model: last_proposer_model.clone(),
                    proposer_family,
                    proposal_summary: proposal_summary.clone(),
                };
                if persist_in_workflow_state {
                    ctx.state_mut(|s| {
                        if let Some(fp) = &mut s.feature_planning {
                            fp.active_topic_pending_proposal = Some(saved);
                        }
                    });
                }
                (proposer_family, proposal_summary)
            };

        // Step B: Cross-family challenger Run (`AgentTaskRole::DecisionArbiter` -> Codex Astra 6.3 High).
        let challenger_tier = RoutingTier::CrossFamilyBrake {
            coded_by: proposer_family,
            heavy_origin: true,
        };
        let (chal_sys, chal_user) = build_decision_challenger_prompts(
            &input.owner,
            &input.repo,
            feature_id,
            topic,
            &last_proposer_model,
            &proposal_summary,
            context_md,
            round,
            capped_max_rounds,
        );
        let challenger_task = RunAgentTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            git_host: None,
            role: AgentTaskRole::DecisionArbiter,
            tier: challenger_tier,
            base_sha: base_sha.to_string(),
            head_sha: None,
            system_prompt: chal_sys,
            prompt: chal_user.clone(),
            context_markdown: Some(chal_user),
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            checkout_target: None,
            immutable_globs: Vec::new(),
            max_screenshots: None,
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot_for_policy(
                challenger_tier,
                routing_policy,
            )),
            broker_context: Box::new(BrokerContextSnapshot::default()),
            priority: LeasePriority::P3,
            max_project_workitems: input.max_project_workitems,
            verification_contract: None,
            contract_sha256: None,
            autonomy_mode: input.autonomy_mode,
            resolved_plan: None,
        };

        let challenger_out = match execute_child_agent_run(
            ctx,
            input,
            challenger_task,
            ActiveChildRun::Coding,
            "workitem closed while DecisionArbiter challenger running",
        )
        .await?
        {
            ChildAgentResult::Completed(out) => *out,
            ChildAgentResult::Cancelled => return Ok(ArbiterRoundsOutcome::Cancelled),
        };

        if !challenger_out.succeeded {
            if challenger_out.fault_code == Some(FaultCode::QuotaExhausted) {
                // ADR-0019: opposite-provider outage NEVER triggers auto-accept!
                return Ok(ArbiterRoundsOutcome::QuotaPaused {
                    resets_at_ms: challenger_out.quota_exhausted_reset_ms,
                });
            }
            return Ok(ArbiterRoundsOutcome::PolicyViolation(
                challenger_out
                    .error_detail
                    .unwrap_or_else(|| format!("DecisionArbiter challenger round {round} failed")),
            ));
        }

        let challenger_family = challenger_out.observed_model_family.unwrap_or_else(|| {
            infer_coding_model_family(challenger_out.harness, challenger_out.model.as_deref())
        });
        if let Err(err) =
            validate_arbiter_cross_family(proposer_family, challenger_family, routing_policy)
                .and_then(|()| {
                    validate_arbiter_challenger_identity(
                        challenger_out.harness,
                        challenger_out.model.as_deref(),
                        challenger_family,
                        routing_policy,
                    )
                })
        {
            return Ok(ArbiterRoundsOutcome::PolicyViolation(err));
        }
        last_challenger_model = challenger_out
            .model
            .clone()
            .unwrap_or_else(|| "gpt-6.3-astra".into());

        let verdict_prop = match challenger_out.proposal {
            Some(RunProposal::DecisionVerdict(vp)) => vp,
            Some(other) => {
                return Ok(ArbiterRoundsOutcome::PolicyViolation(format!(
                    "DecisionArbiter returned disallowed proposal variant '{}'",
                    other.variant_name()
                )));
            }
            None => {
                return Ok(ArbiterRoundsOutcome::PolicyViolation(
                    "DecisionArbiter exited without submitting DecisionVerdict".into(),
                ));
            }
        };
        if verdict_prop.summary.trim().is_empty() {
            return Ok(ArbiterRoundsOutcome::PolicyViolation(
                "DecisionArbiter returned empty DecisionVerdictProposal.summary".into(),
            ));
        }

        let record = DecisionArbiterRoundRecord {
            round,
            proposer_model: last_proposer_model.clone(),
            proposer_family,
            challenger_model: last_challenger_model.clone(),
            challenger_family,
            proposal_summary: proposal_summary.clone(),
            verdict: verdict_prop.verdict.clone(),
            verdict_summary: verdict_prop.summary.clone(),
            evidence: verdict_prop.evidence.clone(),
        };
        rounds.push(record.clone());
        pending_proposal = None;
        if persist_in_workflow_state {
            ctx.state_mut(|s| {
                if let Some(fp) = &mut s.feature_planning {
                    fp.active_topic_history.push(record);
                    fp.active_topic_pending_proposal = None;
                }
            });
        }

        match verdict_prop.verdict {
            DecisionVerdict::Accept => {
                let transcript_summary = render_arbiter_transcript(topic, &rounds, "converged");
                return Ok(ArbiterRoundsOutcome::Completed(Box::new(
                    DecisionArbiterSummary {
                        topic: topic.to_string(),
                        rounds_used: rounds.len() as u32,
                        max_rounds: capped_max_rounds,
                        proposer_model: last_proposer_model,
                        challenger_model: last_challenger_model,
                        outcome: DecisionArbiterOutcome::Converged,
                        transcript_summary,
                        rounds,
                    },
                )));
            }
            DecisionVerdict::HumanOnlyBlocker { blocker } => {
                if let Err(errs) = blocker.validate() {
                    return Ok(ArbiterRoundsOutcome::PolicyViolation(format!(
                        "DecisionArbiter emitted invalid HumanOnlyBlocker: {}",
                        errs.join("; ")
                    )));
                }
                // §8.1 Anti-escalation invariant: cap-exceeded blocker kinds are strictly
                // host-owned ceilings and may NEVER be emitted by an agent to relax limits.
                if blocker.kind.is_cap_exceeded() {
                    return Ok(ArbiterRoundsOutcome::PolicyViolation(format!(
                        "DecisionArbiter may not emit host-owned cap-exceeded blocker kind '{}' (Spec §8.1 anti-escalation invariant)",
                        blocker.kind.as_str()
                    )));
                }
                let transcript_summary =
                    render_arbiter_transcript(topic, &rounds, "human_only_blocker");
                return Ok(ArbiterRoundsOutcome::Completed(Box::new(
                    DecisionArbiterSummary {
                        topic: topic.to_string(),
                        rounds_used: rounds.len() as u32,
                        max_rounds: capped_max_rounds,
                        proposer_model: last_proposer_model,
                        challenger_model: last_challenger_model,
                        outcome: DecisionArbiterOutcome::HumanBlockerRaised { blocker },
                        transcript_summary,
                        rounds,
                    },
                )));
            }
            DecisionVerdict::Revise { objections } => {
                if objections.is_empty() {
                    return Ok(ArbiterRoundsOutcome::PolicyViolation(
                        "DecisionVerdict::Revise requires at least one concrete DecisionObjection"
                            .into(),
                    ));
                }
                prior_objections = objections.clone();
                if persist_in_workflow_state {
                    ctx.state_mut(|s| {
                        if let Some(fp) = &mut s.feature_planning {
                            fp.active_topic_prior_objections = objections;
                            fp.active_topic_round = round.saturating_add(1);
                        }
                    });
                }
            }
        }
    }

    // Strict cap reached without convergence -> escalate cleanly as `DecisionRoundCapExceeded`.
    let now_ms = deterministic_workflow_time_ms(ctx) as i64;
    let run_id = allocate_deterministic_run_id(ctx);
    let rounds_used = (rounds.len() as u32).min(capped_max_rounds);
    let blocker = build_impasse_blocker(
        format!("blk-impasse-{run_id}"),
        feature_id.to_string(),
        input.workitem_id.clone(),
        topic,
        rounds_used,
        &prior_objections,
        planning_revision,
        now_ms,
    );
    let transcript_summary = render_arbiter_transcript(topic, &rounds, "impasse_escalated");
    Ok(ArbiterRoundsOutcome::Completed(Box::new(
        DecisionArbiterSummary {
            topic: topic.to_string(),
            rounds_used,
            max_rounds: capped_max_rounds,
            proposer_model: last_proposer_model,
            challenger_model: last_challenger_model,
            outcome: DecisionArbiterOutcome::ImpasseEscalated { blocker },
            transcript_summary,
            rounds,
        },
    )))
}

fn render_arbiter_transcript(
    topic: &str,
    rounds: &[DecisionArbiterRoundRecord],
    status: &str,
) -> String {
    let mut parts = Vec::with_capacity(rounds.len() + 1);
    parts.push(format!(
        "DecisionArbiter('{topic}'): {status} after {} round(s)",
        rounds.len()
    ));
    for r in rounds {
        let verdict_tag = match &r.verdict {
            DecisionVerdict::Accept => "accept".to_string(),
            DecisionVerdict::Revise { objections } => {
                format!("revise({} objection(s))", objections.len())
            }
            DecisionVerdict::HumanOnlyBlocker { blocker } => {
                format!("human_only_blocker({})", blocker.kind.as_str())
            }
        };
        parts.push(format!(
            "R{}: {} ({:?}) -> {} ({:?}) [{}]: {}",
            r.round,
            r.proposer_model,
            r.proposer_family,
            r.challenger_model,
            r.challenger_family,
            verdict_tag,
            r.verdict_summary
        ));
    }
    parts.join(" | ")
}

fn push_unique_child_merge(
    queue: &mut Vec<NotifyChildMergedSignal>,
    sig: NotifyChildMergedSignal,
) {
    if let Some(existing) = queue
        .iter_mut()
        .find(|m| m.child_issue_number == sig.child_issue_number)
    {
        *existing = sig;
    } else {
        queue.push(sig);
    }
}

/// Build or refresh a consolidated `CheckpointReviewPackage` for legacy snapshot reauthorization,
/// preserving retained full `VerificationContract` entries (#18), deferring any triggering merge
/// without losing concurrent merges (#8), and syncing `RecordPendingCheckpoint` with pre-approval
/// `FrozenParentDagSnapshot` capture BEFORE operator approval (#6, #7).
async fn enter_legacy_snapshot_reauthorization(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    deferred_merge: Option<NotifyChildMergedSignal>,
) -> WorkflowResult<()> {
    let reauth_checkpoint_to_sync = ctx.state_mut(|s| {
        let fp = s.feature_planning.as_mut()?;
        // Advance `planning_revision` whenever entering reauthorization so any updated
        // contracts/dependencies carry a strictly newer revision per Spec §8.6 (#2).
        fp.planning_revision = fp.planning_revision.saturating_add(1);
        fp.feature_request.planning_revision = fp.planning_revision;
        let plan_sha = compute_feature_plan_sha256(
            fp.planning_revision,
            &fp.spec_summary_md,
            &fp.ticket_dag,
        );
        fp.current_plan_sha256 = Some(plan_sha.clone());
        fp.plan_authorization = PlanAuthorization::AwaitingOperator;
        fp.needs_legacy_snapshot_reauth = true;
        if let Some(prev) = fp.deferred_reauth_merge.take() {
            push_unique_child_merge(&mut fp.deferred_child_pr_merges, prev);
        }
        if let Some(m) = deferred_merge {
            push_unique_child_merge(&mut fp.deferred_child_pr_merges, m);
        }
        fp.last_plan_rejection_reason = Some(
            "Legacy authorized plan lacks frozen DAG snapshot; re-approve consolidated checkpoint to capture immutable snapshot before resuming frontier promotion"
                .into(),
        );

        let retained_by_issue: BTreeMap<u64, &CheckpointTicketContract> = fp
            .last_checkpoint_verification_contracts
            .iter()
            .map(|c| (c.issue_number, c))
            .collect();
        let retained_by_slug: BTreeMap<&str, &CheckpointTicketContract> = fp
            .last_checkpoint_verification_contracts
            .iter()
            .map(|c| (c.node_slug.as_str(), c))
            .collect();
        let build_contracts = |dag: &[CheckpointTicketNode]| -> Vec<CheckpointTicketContract> {
            dag.iter()
                .map(|n| {
                    let retained = retained_by_issue
                        .get(&n.issue_number)
                        .copied()
                        .or_else(|| retained_by_slug.get(n.node_slug.as_str()).copied());
                    CheckpointTicketContract {
                        node_slug: n.node_slug.clone(),
                        issue_number: n.issue_number,
                        title: n.title.clone(),
                        contract_sha256: n.contract_sha256.clone(),
                        blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
                        verification_contract: retained
                            .and_then(|c| c.verification_contract.clone()),
                    }
                })
                .collect()
        };

        let pkg = if let Some(existing) = &mut fp.checkpoint_package {
            existing.planning_revision = fp.planning_revision;
            existing.plan_authorization = PlanAuthorization::AwaitingOperator;
            existing.plan_sha256 = plan_sha;
            if existing.verification_contracts.is_empty()
                || existing
                    .verification_contracts
                    .iter()
                    .any(|c| c.verification_contract.is_none())
            {
                let refreshed = build_contracts(&fp.ticket_dag);
                if !refreshed.is_empty() {
                    let existing_by_num: BTreeMap<u64, VerificationContract> = existing
                        .verification_contracts
                        .iter()
                        .filter_map(|c| {
                            c.verification_contract
                                .clone()
                                .map(|vc| (c.issue_number, vc))
                        })
                        .collect();
                    existing.verification_contracts = refreshed
                        .into_iter()
                        .map(|mut c| {
                            if c.verification_contract.is_none() {
                                c.verification_contract =
                                    existing_by_num.get(&c.issue_number).cloned();
                            }
                            c
                        })
                        .collect();
                }
            }
            existing.clone()
        } else {
            let risks = collect_checkpoint_assumptions_and_risks(
                &fp.spec_summary_md,
                &fp.wayfinder_decisions,
                &fp.arbiter_summaries,
                &fp.pending_impasse_blockers,
                None,
            );
            let built = CheckpointReviewPackage {
                feature_id: fp.feature_request.feature_id.clone(),
                planning_revision: fp.planning_revision,
                plan_sha256: plan_sha,
                spec_summary_md: fp.spec_summary_md.clone(),
                wayfinder_decisions: fp.wayfinder_decisions.clone(),
                arbiter_summaries: fp.arbiter_summaries.clone(),
                ticket_dag: fp.ticket_dag.clone(),
                verification_contracts: build_contracts(&fp.ticket_dag),
                setup_prerequisites: fp
                    .active_blockers
                    .iter()
                    .map(|b| format!("{}: {}", b.kind.as_str(), b.required_action))
                    .collect(),
                assumptions_and_risks: risks,
                limits: fp.feature_request.limits.clone(),
                plan_authorization: PlanAuthorization::AwaitingOperator,
                pending_impasse_blockers: fp.pending_impasse_blockers.clone(),
            };
            fp.checkpoint_package = Some(built.clone());
            built
        };
        fp.stage = FeaturePlanningStage::AwaitingPlanApproval;
        s.phase_label = "feature_awaiting_plan_approval".into();
        Some((
            fp.feature_request.feature_id.clone(),
            fp.feature_request.parent_issue_number,
            fp.planning_revision,
            pkg,
        ))
    });

    if let Some((feature_id, parent_issue_number, planning_revision, pkg)) =
        reauth_checkpoint_to_sync
        && ctx.patched(FEATURE_LEGACY_REAUTH_SYNC_PATCH)
    {
        let sync_out = sync_feature_ledger_state_activity(
            ctx,
            SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                feature_id,
                planning_revision,
                package: Box::new(pkg),
                owner: Some(input.owner.clone()),
                repo: Some(input.repo.clone()),
                parent_issue_number,
                capture_parent_dag_snapshot: true,
            },
        )
        .await?;
        if let Some(updated_pkg) = sync_out.updated_checkpoint_package {
            ctx.state_mut(|s| {
                if let Some(fp) = &mut s.feature_planning {
                    fp.spec_summary_md = updated_pkg.spec_summary_md.clone();
                    fp.ticket_dag = updated_pkg.ticket_dag.clone();
                    fp.current_plan_sha256 = Some(updated_pkg.plan_sha256.clone());
                    if !updated_pkg.verification_contracts.is_empty() {
                        fp.last_checkpoint_verification_contracts =
                            updated_pkg.verification_contracts.clone();
                    }
                    fp.checkpoint_package = Some(*updated_pkg);
                }
            });
        }
    }
    Ok(())
}

/// Advance one step of the extended parent `WorkItemWorkflow` Feature Planning state machine
/// (Spec §8.1–§8.7, ADR-0019).
///
/// Replay safety: callers MUST short-circuit `s.feature_planning.is_some()` BEFORE calling this
/// function so legacy non-feature workflow histories never record `FEATURE_INVOLVEMENT_PATCH`.
pub(crate) async fn advance_feature_planning_step(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
) -> WorkflowResult<bool> {
    if !ctx.patched(FEATURE_INVOLVEMENT_PATCH) {
        return Ok(false);
    }

    // 0a. Sync-before-park for branch-scoped `HumanOnlyBlocker`s queued by
    //     `park_feature_branch_blocker`: run `SyncFeatureLedgerState(RecordHumanOnlyBlocker)`
    //     FIRST (applying canonical `ledger_blocker_id`) and THEN atomically insert into
    //     `active_blockers` and `parked_branches`.
    if let Some((feature_id, planning_revision, branch_sig)) = ctx.state_mut(|s| {
        s.feature_planning.as_mut().and_then(|fp| {
            (!fp.pending_branch_blocker_signals.is_empty()).then(|| {
                (
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    fp.pending_branch_blocker_signals.remove(0),
                )
            })
        })
    }) {
        let mut blocker = branch_sig.blocker;
        let branch_issue_number = branch_sig.branch_issue_number;
        let effective_workitem_id = if blocker.workitem_id.trim().is_empty() {
            input.workitem_id.clone()
        } else {
            blocker.workitem_id.clone()
        };
        if let Some(out) = maybe_sync_feature_ledger_state(
            ctx,
            SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id,
                workitem_id: effective_workitem_id,
                planning_revision,
                blocker: blocker.clone(),
            },
        )
        .await?
        {
            if !out.synced {
                ctx.state_mut(|s| {
                    if let Some(fp) = &mut s.feature_planning {
                        fp.last_blocker_verification_error = Some(format!(
                            "failed to sync branch blocker '{}' to RunsLedger: {}",
                            blocker.blocker_id, out.detail
                        ));
                    }
                });
                return Ok(true);
            }
            if let Some(ledger_id) = out.ledger_blocker_id.filter(|id| !id.trim().is_empty()) {
                blocker.blocker_id = ledger_id;
            }
        }
        ctx.state_mut(|s| {
            if let Some(fp) = &mut s.feature_planning {
                let blocker_id = blocker.blocker_id.clone();
                if !fp.active_blockers.iter().any(|b| b.blocker_id == blocker_id) {
                    fp.active_blockers.push(blocker);
                }
                if !fp.parked_branches.iter().any(|p| {
                    p.branch_issue_number == branch_issue_number && p.blocker_id == blocker_id
                }) {
                    fp.parked_branches.push(ParkedBranchBlocker {
                        branch_issue_number,
                        blocker_id,
                    });
                }
            }
        });
        return Ok(true);
    }

    // 0b. Drain any legacy carried-state blockers queued in `pending_ledger_blocker_syncs`.
    if let Some((feature_id, planning_revision, blocker)) = ctx.state_mut(|s| {
        s.feature_planning.as_mut().and_then(|fp| {
            (!fp.pending_ledger_blocker_syncs.is_empty()).then(|| {
                (
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    fp.pending_ledger_blocker_syncs.remove(0),
                )
            })
        })
    }) {
        sync_recorded_blocker_to_ledger(
            ctx,
            feature_id,
            input.workitem_id.clone(),
            planning_revision,
            blocker,
        )
        .await?;
        return Ok(true);
    }

    // 1. Drain `resolve_human_blocker` signals and verify `VerificationRequirement` before resuming.
    if let Some(res_sig) = ctx.state_mut(|s| {
        s.feature_planning
            .as_mut()
            .and_then(|fp| (!fp.pending_blocker_resolutions.is_empty()).then(|| fp.pending_blocker_resolutions.remove(0)))
    }) {
        let target_info = ctx.state(|s| {
            s.feature_planning.as_ref().and_then(|fp| {
                fp.active_blockers
                    .iter()
                    .find(|b| b.blocker_id == res_sig.blocker_id)
                    .cloned()
                    .map(|b| {
                        let is_system_cap =
                            fp.system_cap_override_blocker_ids.contains(&b.blocker_id);
                        (b, is_system_cap)
                    })
            })
        });
        let Some((blocker, is_system_cap_blocker)) = target_info else {
            ctx.state_mut(|s| {
                if let Some(fp) = &mut s.feature_planning {
                    fp.last_blocker_verification_error = Some(format!(
                        "unknown or already-resolved blocker_id '{}'",
                        res_sig.blocker_id
                    ));
                }
            });
            return Ok(true);
        };

        let resolved_blocker_kind = blocker.kind;
        let has_cap_override_confirmation = blocker.is_authorized_cap_override();
        let res_sig_verification_passed = res_sig.verification_passed;
        let resolved_by_non_empty = res_sig
            .resolved_by_principal
            .as_deref()
            .map(str::trim)
            .is_some_and(|p| !p.is_empty());
        let resolution_note_for_sync = res_sig.resolution_note.clone();
        let resolved_by_for_sync = res_sig.resolved_by_principal.clone();
        let verify_out = verify_human_blocker_activity(
            ctx,
            VerifyHumanBlockerInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                requirement: blocker.verification.clone(),
                blocker: blocker.clone(),
                resolution_note: res_sig.resolution_note,
                resolved_by_principal: res_sig.resolved_by_principal,
                operator_confirmation_passed: res_sig.verification_passed,
            },
        )
        .await?;

        // Replay gate (#2) + Anti-escalation invariant (#12): evaluate
        // `FEATURE_CAP_OVERRIDE_ADVANCE_PATCH` strictly when a host-issued cap-exceeded blocker
        // carrying a `cap_override:` `OperatorConfirmation` is verified-resolved by a non-empty
        // operator principal so pre-patch resolved-cap histories replay cleanly and agent-supplied
        // blockers can NEVER relax host-owned planning limits!
        let eligible_for_cap_override = verify_out.verified
            && is_system_cap_blocker
            && has_cap_override_confirmation
            && res_sig_verification_passed
            && resolved_by_non_empty;
        let allow_cap_advance =
            eligible_for_cap_override && ctx.patched(FEATURE_CAP_OVERRIDE_ADVANCE_PATCH);

        let verify_sync_outcome = ctx.state_mut(|s| {
            let Some(fp) = &mut s.feature_planning else {
                return None;
            };
            if verify_out.verified {
                fp.active_blockers
                    .retain(|b| b.blocker_id != verify_out.blocker_id);
                fp.system_cap_override_blocker_ids
                    .retain(|id| id != &verify_out.blocker_id);
                if !fp.resolved_blocker_ids.contains(&verify_out.blocker_id) {
                    fp.resolved_blocker_ids.push(verify_out.blocker_id.clone());
                }
                fp.last_blocker_verification_error = None;
                // Advance strictly the SINGLE effective safety cap matching `resolved_blocker_kind`
                // ONLY on verified host-issued `cap_override:` operator confirmation (Spec §8.1, §8.5).
                // NEVER silently bump `max_planning_turns` when resolving `TicketCapExceeded` or
                // `ReplanCapExceeded`!
                if allow_cap_advance {
                    match resolved_blocker_kind {
                        HumanOnlyBlockerKind::PlanningTurnCapExceeded => {
                            fp.feature_request.limits.max_planning_turns = fp
                                .feature_request
                                .limits
                                .max_planning_turns
                                .max(fp.planning_turns_used)
                                .saturating_add(10);
                        }
                        HumanOnlyBlockerKind::TicketCapExceeded => {
                            let target = fp.last_observed_ticket_count.max(
                                fp.feature_request
                                    .limits
                                    .max_delivery_tickets
                                    .saturating_add(1),
                            );
                            fp.feature_request.limits.max_delivery_tickets =
                                fp.feature_request.limits.max_delivery_tickets.max(target);
                        }
                        HumanOnlyBlockerKind::ReplanCapExceeded => {
                            fp.feature_request.limits.max_replans = fp
                                .feature_request
                                .limits
                                .max_replans
                                .max(fp.replan_count)
                                .saturating_add(1);
                        }
                        HumanOnlyBlockerKind::DecisionRoundCapExceeded => {
                            fp.feature_request.limits.max_decision_rounds = fp
                                .feature_request
                                .limits
                                .max_decision_rounds
                                .saturating_add(1);
                            if !resolution_note_for_sync.trim().is_empty() {
                                fp.operator_feedback_history
                                    .push(resolution_note_for_sync.clone());
                            }
                        }
                        _ => {}
                    }
                }
                let was_branch_parked = fp
                    .parked_branches
                    .iter()
                    .any(|p| p.blocker_id == verify_out.blocker_id);
                fp.parked_branches
                    .retain(|p| p.blocker_id != verify_out.blocker_id);
                if was_branch_parked && fp.stage == FeaturePlanningStage::FrontierActive {
                    fp.pending_frontier_reconcile = true;
                }
                if fp.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                    && fp.active_blockers.is_empty()
                {
                    let next = fp
                        .resume_stage_after_blocker
                        .take()
                        .unwrap_or(FeaturePlanningStage::SpecAuthoring);
                    fp.stage = next;
                    s.phase_label = format!("feature_{}", next.as_str());
                }
                Some((
                    true,
                    fp.feature_request.feature_id.clone(),
                    verify_out.blocker_id.clone(),
                    if resolution_note_for_sync.trim().is_empty() {
                        verify_out.detail.clone()
                    } else {
                        resolution_note_for_sync
                    },
                ))
            } else {
                // Keep parked at 0 leases when VerificationRequirement check fails!
                fp.last_blocker_verification_error = Some(verify_out.detail.clone());
                Some((
                    false,
                    fp.feature_request.feature_id.clone(),
                    verify_out.blocker_id.clone(),
                    verify_out.detail,
                ))
            }
        });
        if let Some((verified, feature_id, blocker_id, detail)) = verify_sync_outcome {
            if verified {
                let _ = maybe_sync_feature_ledger_state(
                    ctx,
                    SyncFeatureLedgerStateInput::MarkBlockerResolved {
                        feature_id,
                        blocker_id,
                        resolved_by_principal: resolved_by_for_sync,
                        resolution_note: detail,
                    },
                )
                .await?;
            } else if ctx.patched(FEATURE_BLOCKER_VERIFY_FAILED_SYNC_PATCH) {
                let _ = maybe_sync_feature_ledger_state(
                    ctx,
                    SyncFeatureLedgerStateInput::MarkBlockerVerificationFailed {
                        feature_id,
                        blocker_id,
                        reason: detail,
                    },
                )
                .await?;
            }
        }
        return Ok(true);
    }

    // 2. Drain `notify_child_merged` or branch-unpark frontier reconciliations (even when
    //    another independent branch is parked on a branch-scoped `HumanOnlyBlocker`!).
    //    #8: NEVER pop and discard incoming `pending_child_merges` while `plan_authorization` is
    //    `PlanAuthorization::AwaitingOperator` (e.g. during legacy snapshot reauthorization)!
    let next_merge = ctx.state_mut(|s| {
        s.feature_planning.as_mut().and_then(|fp| {
            if matches!(fp.plan_authorization, PlanAuthorization::AwaitingOperator) {
                return None;
            }
            if !fp.pending_child_merges.is_empty() {
                Some(Some(fp.pending_child_merges.remove(0)))
            } else if fp.pending_frontier_reconcile {
                fp.pending_frontier_reconcile = false;
                Some(None)
            } else {
                None
            }
        })
    });
    if let Some(merge_opt) = next_merge {
        let req_opt = ctx.state(|s| {
            let fp = s.feature_planning.as_ref()?;
            if matches!(fp.plan_authorization, PlanAuthorization::AwaitingOperator) {
                return None;
            }
            Some((
                fp.feature_request.parent_issue_number,
                fp.plan_authorization.clone(),
                fp.dispatched_child_issues.clone(),
                fp.parked_branch_issue_numbers(),
                fp.merged_child_issues.clone(),
                fp.max_parallel_tickets.or(Some(input.max_project_workitems)),
                s.operator_login.clone(),
                fp.resolved_base_branch
                    .clone()
                    .unwrap_or_else(|| input.base_branch.clone()),
            ))
        });

        if let Some((
            parent_issue_number,
            plan_auth,
            already_dispatched,
            parked_branches,
            verified_merged,
            max_parallel,
            operator_login,
            effective_base_branch,
        )) = req_opt
        {
            let run_id = allocate_deterministic_run_id(ctx);
            let out = reconcile_feature_frontier_activity(
                ctx,
                ReconcileFeatureFrontierInput {
                    run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    parent_issue_number,
                    merged_child_issue_number: merge_opt.as_ref().map(|m| m.child_issue_number),
                    merged_pr_number: merge_opt.as_ref().map(|m| m.pr_number),
                    merged_commit_sha: merge_opt
                        .as_ref()
                        .and_then(|m| m.merged_commit_sha.clone()),
                    plan_authorization: plan_auth,
                    // NON-NEGOTIABLE (ADR-0019): every child WorkItemWorkflow inherits Project's
                    // REAL `AutonomyMode` — autonomous planning grants ZERO merge authority!
                    autonomy_mode: input.autonomy_mode,
                    max_project_workitems: input.max_project_workitems,
                    max_parallel_tickets: max_parallel,
                    default_pool: input.default_pool,
                    base_branch: effective_base_branch,
                    branch_prefix: input.branch_prefix.clone(),
                    operator_login,
                    already_dispatched_issue_numbers: already_dispatched,
                    parked_branch_issue_numbers: parked_branches,
                    verified_merged_issue_numbers: verified_merged,
                },
            )
            .await?;

            let legacy_snapshot_missing = !out.merge_verified
                && (out.failure_code.as_deref() == Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE)
                    || out
                        .verification_detail
                        .as_deref()
                        .is_some_and(|d| d.contains(LEGACY_PLAN_SNAPSHOT_MISSING_CODE)));

            let trigger_legacy_reauth = ctx.state_mut(|s| {
                let Some(fp) = &mut s.feature_planning else {
                    return false;
                };
                fp.last_frontier_note = out.verification_detail.clone();
                if out.merge_verified {
                    // NON-NEGOTIABLE (Spec §8.3, Finding #12): ONLY record child issues explicitly
                    // verified merged onto the default branch — NEVER record arbitrary closed sub-issues!
                    for verified_num in &out.verified_merged_child_issues {
                        if !fp.merged_child_issues.contains(verified_num) {
                            fp.merged_child_issues.push(*verified_num);
                        }
                    }
                    for started in &out.started_frontier_issue_numbers {
                        if !fp.dispatched_child_issues.contains(started) {
                            fp.dispatched_child_issues.push(*started);
                        }
                    }
                    fp.blocked_child_issues = out.blocked_issue_numbers.clone();

                    let approved_all: Vec<u64> = match &fp.plan_authorization {
                        PlanAuthorization::OperatorApproved {
                            approved_child_issue_numbers,
                            ..
                        }
                        | PlanAuthorization::PolicyAuthorized {
                            approved_child_issue_numbers,
                            ..
                        } => approved_child_issue_numbers.clone(),
                        PlanAuthorization::AwaitingOperator => Vec::new(),
                    };
                    if !approved_all.is_empty()
                        && fp.active_blockers.is_empty()
                        && approved_all
                            .iter()
                            .all(|n| fp.merged_child_issues.contains(n))
                    {
                        fp.stage = FeaturePlanningStage::Completed;
                        s.phase_label = "feature_completed".into();
                    }
                    false
                } else {
                    legacy_snapshot_missing
                }
            });

            if trigger_legacy_reauth {
                enter_legacy_snapshot_reauthorization(ctx, input, merge_opt).await?;
            }
        }
        return Ok(true);
    }

    // 3. Drain `hands_on` stage approvals / change requests (`Wayfinder`, `SpecAuthoring`).
    if let Some(stage_dec) = ctx.state_mut(|s| {
        s.feature_planning.as_mut().and_then(|fp| {
            (!fp.pending_stage_decisions.is_empty()).then(|| fp.pending_stage_decisions.remove(0))
        })
    }) {
        let stage_to_sync = ctx.state_mut(|s| {
            let fp = s.feature_planning.as_mut()?;
            if stage_dec.planning_revision != fp.planning_revision {
                fp.last_plan_rejection_reason = Some(format!(
                    "stale stage decision revision {} (current {})",
                    stage_dec.planning_revision, fp.planning_revision
                ));
                return None;
            }
            let prev_stage = fp.stage;
            if stage_dec.approved {
                match (fp.stage, stage_dec.stage) {
                    (
                        FeaturePlanningStage::AwaitingWayfinderApproval,
                        FeaturePlanningStage::Wayfinder
                        | FeaturePlanningStage::AwaitingWayfinderApproval,
                    ) if !fp.wayfinder_decisions.is_empty() => {
                        fp.stage = FeaturePlanningStage::SpecAuthoring;
                        fp.last_plan_rejection_reason = None;
                        s.phase_label = "feature_spec_authoring".into();
                    }
                    (
                        FeaturePlanningStage::AwaitingSpecApproval,
                        FeaturePlanningStage::SpecAuthoring
                        | FeaturePlanningStage::AwaitingSpecApproval,
                    ) if !fp.spec_summary_md.trim().is_empty() => {
                        fp.stage = FeaturePlanningStage::Decompose;
                        fp.last_plan_rejection_reason = None;
                        s.phase_label = "feature_decompose".into();
                    }
                    _ => {
                        fp.last_plan_rejection_reason = Some(format!(
                            "premature_stage_approval: cannot approve stage '{}' while workflow is in stage '{}'",
                            stage_dec.stage.as_str(),
                            fp.stage.as_str()
                        ));
                    }
                }
            } else {
                fp.planning_revision = fp.planning_revision.saturating_add(1);
                fp.feature_request.planning_revision = fp.planning_revision;
                if let Some(fb) = stage_dec.feedback {
                    fp.operator_feedback_history.push(fb);
                }
                match fp.stage {
                    FeaturePlanningStage::AwaitingWayfinderApproval => {
                        fp.stage = FeaturePlanningStage::Wayfinder;
                        s.phase_label = "feature_wayfinder".into();
                    }
                    FeaturePlanningStage::AwaitingSpecApproval => {
                        fp.stage = FeaturePlanningStage::SpecAuthoring;
                        s.phase_label = "feature_spec_authoring".into();
                    }
                    _ => {}
                }
            }
            (fp.stage != prev_stage).then(|| {
                (
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    fp.stage.as_str().to_string(),
                )
            })
        });
        if let Some((feature_id, planning_revision, stage)) = stage_to_sync
            && ctx.patched(FEATURE_STAGE_LEDGER_SYNC_PATCH)
        {
            let _ = maybe_sync_feature_ledger_state(
                ctx,
                SyncFeatureLedgerStateInput::RecordFeatureStage {
                    feature_id,
                    planning_revision,
                    stage,
                },
            )
            .await?;
        }
        return Ok(true);
    }

    // 4. Drain `request_feature_plan_changes` (re-plan with feedback, enforcing `max_replans`).
    if let Some(change_req) = ctx.state_mut(|s| {
        s.feature_planning.as_mut().and_then(|fp| {
            (!fp.pending_plan_change_requests.is_empty())
                .then(|| fp.pending_plan_change_requests.remove(0))
        })
    }) {
        let decision_id = change_req
            .decision_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref did) = decision_id {
            let already_processed = ctx.state(|s| {
                s.feature_planning.as_ref().is_some_and(|fp| {
                    fp.processed_plan_change_decision_ids
                        .iter()
                        .any(|seen| seen == did)
                })
            });
            if already_processed {
                return Ok(true);
            }
        }
        let now_ms = deterministic_workflow_time_ms(ctx) as i64;
        let run_id = allocate_deterministic_run_id(ctx);
        let parked_cap_blocker = ctx.state_mut(|s| {
            let fp = s.feature_planning.as_mut()?;
            if change_req.planning_revision != fp.planning_revision {
                fp.last_plan_rejection_reason = Some(format!(
                    "stale replan request revision {} (current {})",
                    change_req.planning_revision, fp.planning_revision
                ));
                return None;
            }
            if let Some(did) = decision_id {
                const MAX_PROCESSED_DECISION_IDS: usize = 128;
                if fp.processed_plan_change_decision_ids.len() >= MAX_PROCESSED_DECISION_IDS {
                    let excess = fp.processed_plan_change_decision_ids.len() + 1
                        - MAX_PROCESSED_DECISION_IDS;
                    fp.processed_plan_change_decision_ids.drain(0..excess);
                }
                fp.processed_plan_change_decision_ids.push(did);
            }
            if fp.replan_count >= fp.feature_request.limits.max_replans {
                let blocker = build_cap_exceeded_blocker(
                    format!("blk-replan-cap-{run_id}"),
                    fp.feature_request.feature_id.clone(),
                    input.workitem_id.clone(),
                    HumanOnlyBlockerKind::ReplanCapExceeded,
                    format!(
                        "Feature '{}' reached max_replans={} ceiling",
                        fp.feature_request.feature_id, fp.feature_request.limits.max_replans
                    ),
                    "Approve a replan cap override or finalize the current plan via TSFConsole or CLI."
                        .into(),
                    fp.planning_revision,
                    now_ms,
                );
                return Some((
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    blocker,
                ));
            }

            fp.replan_count = fp.replan_count.saturating_add(1);
            fp.planning_revision = fp.planning_revision.saturating_add(1);
            fp.feature_request.planning_revision = fp.planning_revision;
            fp.plan_authorization = PlanAuthorization::AwaitingOperator;
            fp.checkpoint_package = None;
            fp.current_plan_sha256 = None;
            fp.needs_legacy_snapshot_reauth = false;
            fp.deferred_reauth_merge = None;
            fp.deferred_child_pr_merges.clear();
            fp.last_plan_rejection_reason = None;
            fp.operator_feedback_history.push(change_req.feedback);
            fp.stage = FeaturePlanningStage::SpecAuthoring;
            s.phase_label = "feature_replanning_spec".into();
            None
        });
        if let Some((feature_id, planning_revision, blocker)) = parked_cap_blocker {
            sync_and_park_human_blocker(
                ctx,
                input.workitem_id.clone(),
                feature_id,
                planning_revision,
                blocker,
                FeaturePlanningStage::AwaitingPlanApproval,
                true,
            )
            .await?;
        }
        return Ok(true);
    }

    // 5. Drain `approve_feature_plan` (cryptographically bound to `(planning_revision, plan_sha256)`).
    if let Some(approval) = ctx.state_mut(|s| {
        s.feature_planning.as_mut().and_then(|fp| {
            (!fp.pending_plan_approvals.is_empty()).then(|| fp.pending_plan_approvals.remove(0))
        })
    }) {
        let verified_auth = ctx.state_mut(|s| {
            let fp = s.feature_planning.as_mut()?;
            if fp.stage != FeaturePlanningStage::AwaitingPlanApproval {
                fp.last_plan_rejection_reason = Some(format!(
                    "approve_feature_plan ignored in stage '{}'",
                    fp.stage.as_str()
                ));
                return None;
            }
            let expected_sha = fp.current_plan_sha256.as_deref().unwrap_or("");
            if approval.planning_revision != fp.planning_revision {
                fp.last_plan_rejection_reason = Some(format!(
                    "planning_revision mismatch: expected {}, got {}",
                    fp.planning_revision, approval.planning_revision
                ));
                return None;
            }
            if expected_sha.is_empty() || approval.plan_sha256 != expected_sha {
                fp.last_plan_rejection_reason = Some(format!(
                    "plan_sha256 mismatch: expected '{}', got '{}'",
                    expected_sha, approval.plan_sha256
                ));
                return None;
            }
            // Fail closed (Spec §8.3, ADR-0019, Finding #3): NEVER reconstruct broad
            // authorization of every DAG child from an empty `approved_child_issue_numbers`!
            if approval.approved_child_issue_numbers.is_empty() {
                fp.last_plan_rejection_reason = Some(
                    "approve_feature_plan rejected: approved_child_issue_numbers must not be empty"
                        .into(),
                );
                return None;
            }
            let dag_numbers: BTreeSet<u64> = fp.ticket_dag.iter().map(|n| n.issue_number).collect();
            let mut approved_children =
                Vec::with_capacity(approval.approved_child_issue_numbers.len());
            let mut seen = BTreeSet::new();
            for &n in &approval.approved_child_issue_numbers {
                if !dag_numbers.contains(&n) {
                    fp.last_plan_rejection_reason = Some(format!(
                        "approved_child_issue_numbers contains unknown child #{n}"
                    ));
                    return None;
                }
                if seen.insert(n) {
                    approved_children.push(n);
                }
            }
            let auth = PlanAuthorization::OperatorApproved {
                planning_revision: fp.planning_revision,
                plan_sha256: expected_sha.to_string(),
                approved_child_issue_numbers: approved_children,
            };
            fp.plan_authorization = auth.clone();
            if let Some(pkg) = &mut fp.checkpoint_package {
                pkg.plan_authorization = auth.clone();
            }
            fp.last_plan_rejection_reason = None;
            let legacy_reauth_snapshot = fp.needs_legacy_snapshot_reauth.then(|| {
                (
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    expected_sha.to_string(),
                    fp.spec_summary_md.clone(),
                    fp.ticket_dag.clone(),
                )
            });
            Some((
                fp.feature_request.parent_issue_number,
                auth,
                fp.max_parallel_tickets.or(Some(input.max_project_workitems)),
                fp.dispatched_child_issues.clone(),
                fp.parked_branch_issue_numbers(),
                fp.merged_child_issues.clone(),
                fp.resolved_base_branch
                    .clone()
                    .unwrap_or_else(|| input.base_branch.clone()),
                approval
                    .operator_login
                    .unwrap_or_else(|| s.operator_login.clone()),
                legacy_reauth_snapshot,
            ))
        });

        if let Some((
            parent_issue_number,
            auth,
            max_parallel_tickets,
            already_dispatched,
            parked_branches,
            verified_merged,
            effective_base_branch,
            operator_login,
            legacy_reauth_snapshot,
        )) = verified_auth
        {
            if let Some((feature_id, planning_revision, plan_sha256, spec_summary_md, ticket_dag)) =
                legacy_reauth_snapshot
            {
                let _ = sync_feature_ledger_state_activity(
                    ctx,
                    SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                        feature_id,
                        workitem_id: input.workitem_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        planning_revision,
                        plan_sha256,
                        spec_summary_md,
                        ticket_dag,
                        plan_authorization_state: Some("operator_approved".into()),
                    },
                )
                .await?;
            }
            let run_id = allocate_deterministic_run_id(ctx);
            let out = approve_decompose_plan(
                ctx,
                ApproveDecomposePlanInput {
                    run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    parent_issue_number,
                    // NON-NEGOTIABLE: preserve Project's real `autonomy_mode`!
                    autonomy_mode: input.autonomy_mode,
                    max_project_workitems: input.max_project_workitems,
                    default_pool: input.default_pool,
                    base_branch: effective_base_branch,
                    branch_prefix: input.branch_prefix.clone(),
                    operator_login,
                    plan_authorization: Some(auth),
                    max_parallel_tickets,
                    already_dispatched_issue_numbers: already_dispatched,
                    parked_branch_issue_numbers: parked_branches,
                    verified_merged_issue_numbers: verified_merged,
                },
            )
            .await?;

            if out.failure_code.as_deref() == Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE) {
                enter_legacy_snapshot_reauthorization(ctx, input, None).await?;
                return Ok(true);
            }

            ctx.state_mut(|s| {
                let Some(fp) = &mut s.feature_planning else {
                    return;
                };
                fp.needs_legacy_snapshot_reauth = false;
                let mut replayed = Vec::new();
                if let Some(deferred) = fp.deferred_reauth_merge.take() {
                    push_unique_child_merge(&mut replayed, deferred);
                }
                for deferred in std::mem::take(&mut fp.deferred_child_pr_merges) {
                    push_unique_child_merge(&mut replayed, deferred);
                }
                for queued in std::mem::take(&mut fp.pending_child_merges) {
                    push_unique_child_merge(&mut replayed, queued);
                }
                fp.pending_child_merges = replayed;
                for num in &out.started_frontier_issue_numbers {
                    if !fp.dispatched_child_issues.contains(num) {
                        fp.dispatched_child_issues.push(*num);
                    }
                }
                fp.blocked_child_issues = out.blocked_issue_numbers.clone();
                if !out.promoted_issue_numbers.is_empty() {
                    s.decomposed_child_issues = out.promoted_issue_numbers;
                }
                fp.stage = FeaturePlanningStage::FrontierActive;
                s.phase_label = "feature_frontier_active".into();
            });
        }
        return Ok(true);
    }

    // 6. Execute active planning stage (`Wayfinder` -> `DecisionArbitration` -> `SpecAuthoring` -> `Decompose`).
    let stage = ctx.state(|s| {
        s.feature_planning
            .as_ref()
            .map(|fp| fp.stage)
            .unwrap_or(FeaturePlanningStage::Inactive)
    });

    match stage {
        FeaturePlanningStage::Wayfinder => {
            execute_feature_wayfinder_stage(ctx, input).await?;
            Ok(true)
        }
        FeaturePlanningStage::DecisionArbitration => {
            execute_feature_arbiter_stage(ctx, input).await?;
            Ok(true)
        }
        FeaturePlanningStage::SpecAuthoring => {
            execute_feature_spec_stage(ctx, input).await?;
            Ok(true)
        }
        FeaturePlanningStage::Decompose => {
            execute_feature_decompose_stage(ctx, input).await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

async fn check_and_increment_planning_turn(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    resume_stage: FeaturePlanningStage,
) -> WorkflowResult<bool> {
    let now_ms = deterministic_workflow_time_ms(ctx) as i64;
    let exceeded = ctx.state(|s| {
        s.feature_planning
            .as_ref()
            .is_some_and(|fp| fp.planning_turns_used >= fp.feature_request.limits.max_planning_turns)
    });
    if exceeded {
        let run_id = allocate_deterministic_run_id(ctx);
        let created = ctx.state(|s| {
            let fp = s.feature_planning.as_ref()?;
            let blocker = build_cap_exceeded_blocker(
                format!("blk-turn-cap-{run_id}"),
                fp.feature_request.feature_id.clone(),
                input.workitem_id.clone(),
                HumanOnlyBlockerKind::PlanningTurnCapExceeded,
                format!(
                    "Feature '{}' reached max_planning_turns={} ceiling",
                    fp.feature_request.feature_id,
                    fp.feature_request.limits.max_planning_turns
                ),
                "Approve a planning turn cap override via TSFConsole or CLI.".into(),
                fp.planning_revision,
                now_ms,
            );
            Some((
                fp.feature_request.feature_id.clone(),
                fp.planning_revision,
                blocker,
            ))
        });
        if let Some((feature_id, planning_revision, blocker)) = created {
            sync_and_park_human_blocker(
                ctx,
                input.workitem_id.clone(),
                feature_id,
                planning_revision,
                blocker,
                resume_stage,
                true,
            )
            .await?;
        }
        return Ok(false);
    }
    ctx.state_mut(|s| {
        if let Some(fp) = &mut s.feature_planning {
            fp.planning_turns_used = fp.planning_turns_used.saturating_add(1);
        }
    });
    Ok(true)
}

async fn ensure_feature_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
) -> WorkflowResult<Option<(u64, String, String)>> {
    let existing = ctx.state(|s| {
        s.feature_planning.as_ref().and_then(|fp| {
            fp.base_sha.clone().map(|sha| {
                (
                    fp.feature_request.parent_issue_number,
                    sha,
                    fp.context_packet_md.clone(),
                )
            })
        })
    });
    if let Some(tuple) = existing {
        return Ok(Some(tuple));
    }
    let (mut parent_issue_number, feature_id, request_prompt, mut effective_base_branch) =
        ctx.state(|s| {
            s.feature_planning
                .as_ref()
                .map(|fp| {
                    (
                        fp.feature_request.parent_issue_number,
                        fp.feature_request.feature_id.clone(),
                        fp.request_prompt.clone(),
                        fp.resolved_base_branch
                            .clone()
                            .unwrap_or_else(|| input.base_branch.clone()),
                    )
                })
                .unwrap_or_else(|| (0, String::new(), String::new(), input.base_branch.clone()))
        });
    if parent_issue_number == 0 && ctx.patched(FEATURE_PARENT_ISSUE_PROVISION_PATCH) {
        let provisioned = ensure_feature_parent_issue_activity(
            ctx,
            EnsureFeatureParentIssueInput {
                feature_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                request_prompt,
            },
        )
        .await?;
        if provisioned.parent_issue_number == 0 {
            halt_feature_planning_invalid_proposal(
                ctx,
                "ParentIssueProvision",
                "ensure_feature_parent_issue returned parent_issue_number == 0; refusing to fetch GitHub issue #0".into(),
            );
            return Ok(None);
        }
        parent_issue_number = provisioned.parent_issue_number;
        if let Some(branch) = provisioned
            .base_branch
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty())
        {
            effective_base_branch = branch.to_string();
        }
        ctx.state_mut(|s| {
            s.last_issue_number = Some(parent_issue_number);
            if let Some(fp) = &mut s.feature_planning {
                fp.feature_request.parent_issue_number = parent_issue_number;
                fp.resolved_base_branch = Some(effective_base_branch.clone());
            }
        });
    }
    let fetched = fetch_decompose_context(
        ctx,
        FetchDecomposeContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            parent_issue_number,
            base_branch: effective_base_branch,
        },
    )
    .await?;
    ctx.state_mut(|s| {
        s.last_issue_number = Some(parent_issue_number);
        s.last_base_sha = Some(fetched.base_sha.clone());
        s.issue_body_sha256 = Some(fetched.issue_body_sha256.clone());
        if let Some(fp) = &mut s.feature_planning {
            fp.base_sha = Some(fetched.base_sha.clone());
            fp.context_packet_md = fetched.prompt_packet_md.clone();
        }
    });
    Ok(Some((
        parent_issue_number,
        fetched.base_sha,
        fetched.prompt_packet_md,
    )))
}

fn pause_or_halt_on_feature_quota(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    stage_label: &str,
    resets_at_ms: Option<u64>,
    refund_planning_turn: bool,
) {
    let now_ms = deterministic_workflow_time_ms(ctx);
    let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
    match evaluate_quota_pause(now_ms, resets_at_ms, max_wait_ms) {
        QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
            ctx.state_mut(|s| {
                s.phase_label = "paused_quota".into();
                s.quota_resume_at_ms = Some(resume_at_ms);
                s.last_fault_code = Some(FaultCode::QuotaExhausted);
                if refund_planning_turn && let Some(fp) = &mut s.feature_planning {
                    fp.planning_turns_used = fp.planning_turns_used.saturating_sub(1);
                }
            });
        }
        QuotaPauseDecision::EscalateNeedsHuman { reason } => {
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.quota_resume_at_ms = None;
                s.last_fault_code = Some(FaultCode::QuotaExhausted);
                if let Some(fp) = &mut s.feature_planning {
                    fp.last_plan_rejection_reason =
                        Some(format!("{stage_label} quota exhausted: {reason}"));
                }
            });
        }
    }
}

fn handle_feature_planning_run_failure(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    stage_label: &str,
    out: &ExecuteAgentRunOutput,
    refund_planning_turn_on_quota: bool,
) {
    if out.fault_code == Some(FaultCode::QuotaExhausted) {
        pause_or_halt_on_feature_quota(
            ctx,
            input,
            stage_label,
            out.quota_exhausted_reset_ms,
            refund_planning_turn_on_quota,
        );
        return;
    }
    let fault_code = out.fault_code.unwrap_or(FaultCode::SchemaProposalInvalid);
    let detail = out
        .error_detail
        .clone()
        .unwrap_or_else(|| format!("{stage_label} planning Run failed ({})", fault_code.as_str()));
    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
        if let Some(fp) = &mut s.feature_planning {
            fp.last_plan_rejection_reason = Some(detail);
        }
    });
}

fn halt_feature_planning_invalid_proposal(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    stage_label: &str,
    detail: String,
) {
    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(FaultCode::SchemaProposalInvalid);
        if let Some(fp) = &mut s.feature_planning {
            fp.last_plan_rejection_reason = Some(format!("{stage_label} failed closed: {detail}"));
        }
    });
}

async fn execute_feature_wayfinder_stage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
) -> WorkflowResult<()> {
    if !check_and_increment_planning_turn(ctx, input, FeaturePlanningStage::Wayfinder).await? {
        return Ok(());
    }
    let Some((parent_issue_number, base_sha, context_md)) =
        ensure_feature_context(ctx, input).await?
    else {
        return Ok(());
    };
    let (feature_id, request_prompt, involvement, feedback) = ctx.state(|s| {
        let fp = s.feature_planning.as_ref().expect("feature_planning active");
        (
            fp.feature_request.feature_id.clone(),
            fp.request_prompt.clone(),
            fp.feature_request.involvement,
            fp.operator_feedback_history.clone(),
        )
    });
    ctx.state_mut(|s| {
        s.phase_label = "feature_wayfinder".into();
    });

    let routing_policy = if ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH) {
        if ctx.patched(NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH) {
            RoutingPolicyVersion::NeonClaudeOpus56MediumV3
        } else {
            RoutingPolicyVersion::NeonAstraHighV2
        }
    } else {
        RoutingPolicyVersion::CodexAstraMediumV1
    };
    let feedback_section = if feedback.is_empty() {
        String::new()
    } else {
        format!("\n\n## Operator Feedback\n- {}", feedback.join("\n- "))
    };
    let prompt = format!(
        "Wayfinder research & map for Feature Request '{feature_id}' (parent #{parent_issue_number}):\n\
         {request_prompt}{feedback_section}\n\n{context_md}"
    );
    let tier = RoutingTier::Heavy;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Wayfinder,
        tier,
        base_sha,
        head_sha: None,
        system_prompt: format!(
            "Execute Wayfinder map & research planning for Feature Request '{feature_id}' in {}/{} (parent #{parent_issue_number}). Submit WayfinderTurn.",
            input.owner, input.repo
        ),
        prompt: prompt.clone(),
        context_markdown: Some(prompt),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot_for_policy(tier, routing_policy)),
        broker_context: Box::new(BrokerContextSnapshot::default()),
        priority: LeasePriority::P3,
        max_project_workitems: input.max_project_workitems,
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    let out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Feature Wayfinder running",
    )
    .await?
    {
        ChildAgentResult::Completed(o) => *o,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if !out.succeeded {
        handle_feature_planning_run_failure(ctx, input, "Wayfinder", &out, true);
        return Ok(());
    }

    let decision_summary = match out.proposal {
        Some(RunProposal::WayfinderTurn(turn)) if !turn.markdown_body.trim().is_empty() => {
            turn.markdown_body
        }
        Some(other) => {
            halt_feature_planning_invalid_proposal(
                ctx,
                "Wayfinder",
                format!(
                    "disallowed or empty proposal variant '{}'",
                    other.variant_name()
                ),
            );
            return Ok(());
        }
        None => {
            halt_feature_planning_invalid_proposal(
                ctx,
                "Wayfinder",
                "exited without submitting a non-empty WayfinderTurn proposal".into(),
            );
            return Ok(());
        }
    };

    let hands_on_stage_sync = ctx.state_mut(|s| {
        s.completed_wayfinder_runs = s.completed_wayfinder_runs.saturating_add(1);
        let fp = s.feature_planning.as_mut()?;
        fp.wayfinder_decisions.push(decision_summary);
        match involvement {
            FeatureInvolvement::HandsOn => {
                fp.stage = FeaturePlanningStage::AwaitingWayfinderApproval;
                s.phase_label = "feature_awaiting_wayfinder_approval".into();
                Some((
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    FeaturePlanningStage::AwaitingWayfinderApproval
                        .as_str()
                        .to_string(),
                ))
            }
            FeatureInvolvement::Checkpoint | FeatureInvolvement::Autonomous => {
                fp.stage = FeaturePlanningStage::DecisionArbitration;
                s.phase_label = "feature_decision_arbitration".into();
                None
            }
        }
    });
    if let Some((feature_id, planning_revision, stage)) = hands_on_stage_sync
        && ctx.patched(FEATURE_STAGE_LEDGER_SYNC_PATCH)
    {
        let _ = maybe_sync_feature_ledger_state(
            ctx,
            SyncFeatureLedgerStateInput::RecordFeatureStage {
                feature_id,
                planning_revision,
                stage,
            },
        )
        .await?;
    }
    Ok(())
}

async fn execute_feature_arbiter_stage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
) -> WorkflowResult<()> {
    let Some((_, base_sha, context_md)) = ensure_feature_context(ctx, input).await? else {
        return Ok(());
    };
    let (feature_id, topics, max_rounds, involvement, planning_revision) = ctx.state(|s| {
        let fp = s.feature_planning.as_ref().expect("feature_planning active");
        (
            fp.feature_request.feature_id.clone(),
            fp.decision_topics.clone(),
            fp.feature_request.limits.max_decision_rounds,
            fp.feature_request.involvement,
            fp.planning_revision,
        )
    });
    ctx.state_mut(|s| {
        s.phase_label = "feature_decision_arbitration".into();
    });

    loop {
        let (topic_idx, resuming_topic) = ctx.state(|s| {
            let fp = s.feature_planning.as_ref().expect("feature_planning active");
            (fp.active_topic_index, fp.active_topic_round > 0)
        });
        if topic_idx >= topics.len() {
            break;
        }
        let topic = &topics[topic_idx];

        // Charge planning turn only when entering a fresh topic (not when resuming mid-topic after quota pause).
        if !resuming_topic
            && !check_and_increment_planning_turn(
                ctx,
                input,
                FeaturePlanningStage::DecisionArbitration,
            )
            .await?
        {
            return Ok(());
        }

        match run_decision_arbiter_rounds_internal(
            ctx,
            input,
            &feature_id,
            topic,
            &context_md,
            &base_sha,
            planning_revision,
            max_rounds,
            true,
        )
        .await?
        {
            ArbiterRoundsOutcome::Cancelled => return Ok(()),
            ArbiterRoundsOutcome::QuotaPaused { resets_at_ms } => {
                // Preserve exact `(active_topic_index, active_topic_round, active_topic_history,
                // active_topic_pending_proposal)` in `FeaturePlanningState`!
                pause_or_halt_on_feature_quota(
                    ctx,
                    input,
                    "DecisionArbitration",
                    resets_at_ms,
                    false,
                );
                return Ok(());
            }
            ArbiterRoundsOutcome::PolicyViolation(reason) => {
                ctx.state_mut(|s| {
                    s.halted = true;
                    s.phase_label = "halted".into();
                    s.last_fault_code = Some(FaultCode::SchemaProposalInvalid);
                    if let Some(fp) = &mut s.feature_planning {
                        fp.last_plan_rejection_reason = Some(reason);
                    }
                });
                return Ok(());
            }
            ArbiterRoundsOutcome::Completed(summary) => {
                let summary = *summary;
                let outcome = summary.outcome.clone();
                let next_topic_idx = topic_idx.saturating_add(1);
                let has_more_topics = next_topic_idx < topics.len();
                let resume_stage = if has_more_topics {
                    FeaturePlanningStage::DecisionArbitration
                } else {
                    FeaturePlanningStage::SpecAuthoring
                };

                ctx.state_mut(|s| {
                    if let Some(fp) = &mut s.feature_planning {
                        fp.arbiter_summaries.push(summary);
                        fp.active_topic_index = next_topic_idx;
                        fp.active_topic_round = 0;
                        fp.active_topic_history.clear();
                        fp.active_topic_prior_objections.clear();
                        fp.active_topic_pending_proposal = None;
                    }
                });

                match outcome {
                    DecisionArbiterOutcome::Converged => {}
                    DecisionArbiterOutcome::HumanBlockerRaised { blocker } => {
                        sync_and_park_human_blocker(
                            ctx,
                            input.workitem_id.clone(),
                            feature_id.clone(),
                            planning_revision,
                            blocker,
                            resume_stage,
                            false,
                        )
                        .await?;
                        return Ok(());
                    }
                    DecisionArbiterOutcome::ImpasseEscalated { blocker } => {
                        if involvement == FeatureInvolvement::Autonomous {
                            sync_and_park_human_blocker(
                                ctx,
                                input.workitem_id.clone(),
                                feature_id.clone(),
                                planning_revision,
                                blocker,
                                resume_stage,
                                true,
                            )
                            .await?;
                            return Ok(());
                        } else {
                            // In `checkpoint` mode, include the impasse directly in the
                            // Consolidated Checkpoint Review Package for human adjudication!
                            ctx.state_mut(|s| {
                                if let Some(fp) = &mut s.feature_planning {
                                    fp.pending_impasse_blockers.push(blocker);
                                }
                            });
                        }
                    }
                }
            }
        }
    }

    ctx.state_mut(|s| {
        if let Some(fp) = &mut s.feature_planning {
            fp.stage = FeaturePlanningStage::SpecAuthoring;
            s.phase_label = "feature_spec_authoring".into();
        }
    });
    Ok(())
}

async fn execute_feature_spec_stage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
) -> WorkflowResult<()> {
    if !check_and_increment_planning_turn(ctx, input, FeaturePlanningStage::SpecAuthoring).await? {
        return Ok(());
    }
    let Some((parent_issue_number, base_sha, context_md)) =
        ensure_feature_context(ctx, input).await?
    else {
        return Ok(());
    };
    let (feature_id, planning_revision, involvement, decisions, arbiter_notes, feedback) =
        ctx.state(|s| {
            let fp = s.feature_planning.as_ref().expect("feature_planning active");
            (
                fp.feature_request.feature_id.clone(),
                fp.planning_revision,
                fp.feature_request.involvement,
                fp.wayfinder_decisions.clone(),
                fp.arbiter_summaries
                    .iter()
                    .map(|a| a.transcript_summary.clone())
                    .collect::<Vec<_>>(),
                fp.operator_feedback_history.clone(),
            )
        });
    ctx.state_mut(|s| {
        s.phase_label = "feature_spec_authoring".into();
    });

    let routing_policy = if ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH) {
        if ctx.patched(NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH) {
            RoutingPolicyVersion::NeonClaudeOpus56MediumV3
        } else {
            RoutingPolicyVersion::NeonAstraHighV2
        }
    } else {
        RoutingPolicyVersion::CodexAstraMediumV1
    };
    let mut prompt = format!(
        "Author versioned specification (rev {planning_revision}) for Feature Request '{feature_id}' (parent #{parent_issue_number}).\n\n\
         ## Wayfinder Decisions\n{}\n\n\
         ## Cross-Model Arbiter Summaries\n{}\n",
        decisions.join("\n- "),
        arbiter_notes.join("\n- "),
    );
    if !feedback.is_empty() {
        prompt.push_str(&format!(
            "\n## Operator Feedback (Must Incorporate)\n- {}\n",
            feedback.join("\n- ")
        ));
    }
    prompt.push_str(&format!("\n## Base Context\n{context_md}"));

    let tier = RoutingTier::Heavy;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Wayfinder,
        tier,
        base_sha,
        head_sha: None,
        system_prompt: format!(
            "Author the versioned Feature Spec (rev {planning_revision}) for '{feature_id}' in {}/{}. Submit WayfinderTurn.",
            input.owner, input.repo
        ),
        prompt: prompt.clone(),
        context_markdown: Some(prompt),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot_for_policy(tier, routing_policy)),
        broker_context: Box::new(BrokerContextSnapshot::default()),
        priority: LeasePriority::P3,
        max_project_workitems: input.max_project_workitems,
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    let out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Feature Spec authoring running",
    )
    .await?
    {
        ChildAgentResult::Completed(o) => *o,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if !out.succeeded {
        handle_feature_planning_run_failure(ctx, input, "SpecAuthoring", &out, true);
        return Ok(());
    }

    let spec_md = match out.proposal {
        Some(RunProposal::WayfinderTurn(turn)) if !turn.markdown_body.trim().is_empty() => {
            turn.markdown_body
        }
        Some(other) => {
            halt_feature_planning_invalid_proposal(
                ctx,
                "SpecAuthoring",
                format!(
                    "disallowed or empty proposal variant '{}'",
                    other.variant_name()
                ),
            );
            return Ok(());
        }
        None => {
            halt_feature_planning_invalid_proposal(
                ctx,
                "SpecAuthoring",
                "exited without submitting a non-empty WayfinderTurn specification".into(),
            );
            return Ok(());
        }
    };

    let hands_on_stage_sync = ctx.state_mut(|s| {
        let fp = s.feature_planning.as_mut()?;
        fp.spec_summary_md = spec_md;
        match involvement {
            FeatureInvolvement::HandsOn => {
                fp.stage = FeaturePlanningStage::AwaitingSpecApproval;
                s.phase_label = "feature_awaiting_spec_approval".into();
                Some((
                    fp.feature_request.feature_id.clone(),
                    fp.planning_revision,
                    FeaturePlanningStage::AwaitingSpecApproval
                        .as_str()
                        .to_string(),
                ))
            }
            FeatureInvolvement::Checkpoint | FeatureInvolvement::Autonomous => {
                fp.stage = FeaturePlanningStage::Decompose;
                s.phase_label = "feature_decompose".into();
                None
            }
        }
    });
    if let Some((feature_id, planning_revision, stage)) = hands_on_stage_sync
        && ctx.patched(FEATURE_STAGE_LEDGER_SYNC_PATCH)
    {
        let _ = maybe_sync_feature_ledger_state(
            ctx,
            SyncFeatureLedgerStateInput::RecordFeatureStage {
                feature_id,
                planning_revision,
                stage,
            },
        )
        .await?;
    }
    Ok(())
}

async fn execute_feature_decompose_stage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
) -> WorkflowResult<()> {
    if !check_and_increment_planning_turn(ctx, input, FeaturePlanningStage::Decompose).await? {
        return Ok(());
    }
    let Some((parent_issue_number, base_sha, context_md)) =
        ensure_feature_context(ctx, input).await?
    else {
        return Ok(());
    };
    let (
        feature_id,
        planning_revision,
        involvement,
        limits,
        spec_summary_md,
        operator_login,
        epoch_id,
        prompt_rev,
        issue_body_sha256,
        max_parallel_tickets,
        already_dispatched,
        parked_branches,
        verified_merged,
        effective_base_branch,
    ) = ctx.state(|s| {
        let fp = s.feature_planning.as_ref().expect("feature_planning active");
        (
            fp.feature_request.feature_id.clone(),
            fp.planning_revision,
            fp.feature_request.involvement,
            fp.feature_request.limits.clone(),
            fp.spec_summary_md.clone(),
            s.operator_login.clone(),
            s.epoch_id,
            s.prompt_rev,
            s.issue_body_sha256.clone().unwrap_or_default(),
            fp.max_parallel_tickets.or(Some(input.max_project_workitems)),
            fp.dispatched_child_issues.clone(),
            fp.parked_branch_issue_numbers(),
            fp.merged_child_issues.clone(),
            fp.resolved_base_branch
                .clone()
                .unwrap_or_else(|| input.base_branch.clone()),
        )
    });
    ctx.state_mut(|s| {
        s.phase_label = "feature_decompose".into();
    });

    let routing_policy = if ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH) {
        if ctx.patched(NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH) {
            RoutingPolicyVersion::NeonClaudeOpus56MediumV3
        } else {
            RoutingPolicyVersion::NeonAstraHighV2
        }
    } else {
        RoutingPolicyVersion::CodexAstraMediumV1
    };
    let system_prompt = build_decompose_system_prompt(
        &input.owner,
        &input.repo,
        parent_issue_number,
        &base_sha,
    );
    let user_prompt = format!(
        "Decompose Feature Request '{feature_id}' (parent #{parent_issue_number}, rev {planning_revision}) into <= {} vertical-slice tickets.\n\n\
         ## Versioned Specification\n{spec_summary_md}\n\n\
         ## Context\n{context_md}",
        limits.max_delivery_tickets
    );
    let tier = RoutingTier::Heavy;
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Decompose,
        tier,
        base_sha,
        head_sha: None,
        system_prompt,
        prompt: user_prompt.clone(),
        context_markdown: Some(user_prompt),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs: Vec::new(),
        checkout_target: None,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot_for_policy(tier, routing_policy)),
        broker_context: Box::new(BrokerContextSnapshot::default()),
        priority: LeasePriority::P3,
        max_project_workitems: input.max_project_workitems,
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    let agent_out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Feature Decompose running",
    )
    .await?
    {
        ChildAgentResult::Completed(o) => *o,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if !agent_out.succeeded {
        handle_feature_planning_run_failure(ctx, input, "Decompose", &agent_out, true);
        return Ok(());
    }

    let plan = match agent_out.proposal {
        Some(RunProposal::DecomposePlan(p)) if !p.children.is_empty() => p,
        Some(other) => {
            halt_feature_planning_invalid_proposal(
                ctx,
                "Decompose",
                format!(
                    "disallowed or empty proposal variant '{}'",
                    other.variant_name()
                ),
            );
            return Ok(());
        }
        None => {
            halt_feature_planning_invalid_proposal(
                ctx,
                "Decompose",
                "exited without submitting a non-empty DecomposePlan".into(),
            );
            return Ok(());
        }
    };

    // Enforce `FeaturePlanningLimits::max_delivery_tickets` safety ceiling (Spec §8.1, §8.5).
    if plan.children.len() > limits.max_delivery_tickets as usize {
        let observed_tickets = plan.children.len().min(u32::MAX as usize) as u32;
        ctx.state_mut(|s| {
            if let Some(fp) = &mut s.feature_planning {
                fp.last_observed_ticket_count = observed_tickets;
            }
        });
        let now_ms = deterministic_workflow_time_ms(ctx) as i64;
        let run_id = allocate_deterministic_run_id(ctx);
        let blocker = build_cap_exceeded_blocker(
            format!("blk-ticket-cap-{run_id}"),
            feature_id.clone(),
            input.workitem_id.clone(),
            HumanOnlyBlockerKind::TicketCapExceeded,
            format!(
                "DecomposePlan proposed {} tickets exceeding max_delivery_tickets={}",
                plan.children.len(),
                limits.max_delivery_tickets
            ),
            "Approve ticket cap override or narrow Feature Request scope via TSFConsole or CLI."
                .into(),
            planning_revision,
            now_ms,
        );
        sync_and_park_human_blocker(
            ctx,
            input.workitem_id.clone(),
            feature_id,
            planning_revision,
            blocker,
            FeaturePlanningStage::Decompose,
            true,
        )
        .await?;
        return Ok(());
    }

    // Extract per-child VerificationContracts & rationale before moving `plan` into
    // `PublishDecomposeEffectsInput` so Level 2 Consolidated Checkpoints include full contracts
    // and planning risks/assumptions (Spec §8.6, Finding #17).
    let contracts_by_slug: BTreeMap<String, VerificationContract> = plan
        .children
        .iter()
        .filter_map(|child| child.contract.clone().map(|c| (child.id.clone(), c)))
        .collect();
    let plan_rationale_md = plan.rationale_md.clone();

    // Replay gate (#1): evaluate `FEATURE_AUTONOMOUS_APPROVE_V2_PATCH` in its exact `d3fef61`
    // position (BEFORE `PublishDecomposeEffects`, strictly inside `Autonomous`) so BOTH
    // `20406fa` (no marker -> skips `RecordApprovedPlanSnapshot`, emits `ApproveDecomposePlan`)
    // AND `d3fef61` (marker before `PublishDecomposeEffects` -> emits `RecordApprovedPlanSnapshot`
    // + `ApproveDecomposePlan`) replay 100% deterministically!
    let autonomous_v2_patched = involvement == FeatureInvolvement::Autonomous
        && ctx.patched(FEATURE_AUTONOMOUS_APPROVE_V2_PATCH);

    // Step 1: Materialize all sub-issues & `blocked_by` edges as `tsf:proposed` (`AwaitingOperator`)
    // FIRST so every child receives its concrete GitHub issue number before we freeze an immutable
    // `PlanAuthorization` bound to `(planning_revision, plan_sha256, approved_child_issue_numbers)`.
    // Both `20406fa` and patched v2 runs pass `PlanAuthorization::AwaitingOperator` here!
    let pub_out = publish_decompose_effects(
        ctx,
        PublishDecomposeEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            parent_issue_number,
            epoch_id,
            pool: input.default_pool,
            harness: agent_out.harness,
            model: agent_out.model.clone(),
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage.clone(),
            effect: DecomposeEffectKind::Plan {
                plan,
                // NON-NEGOTIABLE: preserve Project's real `autonomy_mode`!
                autonomy_mode: input.autonomy_mode,
                max_project_workitems: input.max_project_workitems,
                default_pool: input.default_pool,
                base_branch: effective_base_branch.clone(),
                branch_prefix: input.branch_prefix.clone(),
                operator_login: operator_login.clone(),
                prompt_rev,
                issue_body_sha256,
                plan_authorization: Some(PlanAuthorization::AwaitingOperator),
            },
        },
    )
    .await?;

    if let Some(fc) = pub_out.fault_code {
        ctx.state_mut(|s| {
            s.halted = true;
            s.phase_label = "halted".into();
            s.last_fault_code = Some(fc);
            if let Some(fp) = &mut s.feature_planning {
                fp.last_plan_rejection_reason = pub_out.fault_detail.clone();
            }
        });
        return Ok(());
    }

    let ticket_dag: Vec<CheckpointTicketNode> = pub_out
        .reconciled_nodes
        .iter()
        .map(|n| CheckpointTicketNode {
            node_slug: n.node_slug.clone(),
            issue_number: n.issue_number,
            title: n.title.clone(),
            blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
            contract_sha256: n.contract_sha256.clone(),
        })
        .collect();
    let child_issue_numbers: Vec<u64> = ticket_dag.iter().map(|n| n.issue_number).collect();
    if child_issue_numbers.is_empty() {
        halt_feature_planning_invalid_proposal(
            ctx,
            "Decompose",
            "publish_decompose_effects reconciled zero child issues".into(),
        );
        return Ok(());
    }
    let blocked_children: Vec<u64> = ticket_dag
        .iter()
        .filter(|n| !n.blocked_by_issue_numbers.is_empty())
        .map(|n| n.issue_number)
        .collect();
    // Bind the frozen parent DAG snapshot's `live_dag_sha256` directly into `spec_summary_md`
    // BEFORE computing `plan_sha256` so initial plans cryptographically commit to every child
    // issue body hash just like reauthorization plans (Spec §8.3, #1).
    let spec_summary_md = if let Some(dag_sha) = pub_out
        .live_dag_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        const START_MARKER: &str = "<!-- tsf-frozen-dag-snapshot:start -->";
        const END_MARKER: &str = "<!-- tsf-frozen-dag-snapshot:end -->";
        // Strip ALL existing/smuggled snapshot marker pairs AND any stray marker tokens before
        // appending the single canonical digest block (#1).
        let mut stripped = spec_summary_md.clone();
        loop {
            if let Some(start) = stripped.find(START_MARKER) {
                let search_from = start + START_MARKER.len();
                if let Some(rel_end) = stripped[search_from..].find(END_MARKER) {
                    let end = search_from + rel_end + END_MARKER.len();
                    let before = stripped[..start].trim_end();
                    let after = stripped[end..].trim_start();
                    stripped = if before.is_empty() {
                        after.to_string()
                    } else if after.is_empty() {
                        before.to_string()
                    } else {
                        format!("{before}\n\n{after}")
                    };
                    continue;
                }
            }
            break;
        }
        let base_spec = stripped
            .replace(START_MARKER, "")
            .replace(END_MARKER, "")
            .trim()
            .to_string();
        let digest_block = format!(
            "{START_MARKER}\n### Frozen Live DAG Snapshot\n- live_dag_sha256: `{dag_sha}`\n{END_MARKER}"
        );
        let bound = if base_spec.is_empty() {
            digest_block
        } else {
            format!("{base_spec}\n\n{digest_block}")
        };
        ctx.state_mut(|s| {
            if let Some(fp) = &mut s.feature_planning {
                fp.spec_summary_md = bound.clone();
            }
        });
        bound
    } else {
        spec_summary_md
    };
    let plan_sha256 = compute_feature_plan_sha256(planning_revision, &spec_summary_md, &ticket_dag);
    let verification_contracts: Vec<CheckpointTicketContract> = ticket_dag
        .iter()
        .map(|n| CheckpointTicketContract {
            node_slug: n.node_slug.clone(),
            issue_number: n.issue_number,
            title: n.title.clone(),
            contract_sha256: n.contract_sha256.clone(),
            blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
            verification_contract: contracts_by_slug.get(&n.node_slug).cloned(),
        })
        .collect();

    match involvement {
        FeatureInvolvement::Autonomous => {
            let policy_auth = PlanAuthorization::PolicyAuthorized {
                planning_revision,
                plan_sha256: plan_sha256.clone(),
                approved_child_issue_numbers: child_issue_numbers.clone(),
            };
            // Guard `RecordApprovedPlanSnapshot` with `autonomous_v2_patched` (evaluated BEFORE
            // `PublishDecomposeEffects` to match `d3fef61`), while ALWAYS emitting
            // `ApproveDecomposePlan(PolicyAuthorized)` afterward (matching both `20406fa` & `d3fef61`).
            if autonomous_v2_patched {
                let _ = maybe_sync_feature_ledger_state(
                    ctx,
                    SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                        feature_id: feature_id.clone(),
                        workitem_id: input.workitem_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        parent_issue_number,
                        planning_revision,
                        plan_sha256: plan_sha256.clone(),
                        spec_summary_md: spec_summary_md.clone(),
                        ticket_dag: ticket_dag.clone(),
                        plan_authorization_state: Some("policy_authorized".into()),
                    },
                )
                .await?;
            }

            // Step 2 (Autonomous — both `20406fa` replay and v2): Promote strictly the unblocked
            // frontier via `approve_decompose_plan` with concrete `approved_child_issue_numbers`,
            // preserving Project `autonomy_mode`.
            let approve_run_id = allocate_deterministic_run_id(ctx);
            let approve_out = approve_decompose_plan(
                ctx,
                ApproveDecomposePlanInput {
                    run_id: approve_run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    parent_issue_number,
                    // NON-NEGOTIABLE: preserve Project's real `autonomy_mode`!
                    autonomy_mode: input.autonomy_mode,
                    max_project_workitems: input.max_project_workitems,
                    default_pool: input.default_pool,
                    base_branch: effective_base_branch,
                    branch_prefix: input.branch_prefix.clone(),
                    operator_login,
                    plan_authorization: Some(policy_auth.clone()),
                    max_parallel_tickets,
                    already_dispatched_issue_numbers: already_dispatched,
                    parked_branch_issue_numbers: parked_branches,
                    verified_merged_issue_numbers: verified_merged,
                },
            )
            .await?;

            if approve_out.failure_code.as_deref() == Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE) {
                ctx.state_mut(|s| {
                    s.completed_decompose_runs = s.completed_decompose_runs.saturating_add(1);
                    s.decomposed_child_issues = child_issue_numbers;
                    if let Some(fp) = &mut s.feature_planning {
                        fp.ticket_dag = ticket_dag;
                        fp.last_checkpoint_verification_contracts = verification_contracts;
                        fp.current_plan_sha256 = Some(plan_sha256);
                        fp.blocked_child_issues = blocked_children;
                    }
                });
                enter_legacy_snapshot_reauthorization(ctx, input, None).await?;
                return Ok(());
            }

            ctx.state_mut(|s| {
                s.completed_decompose_runs = s.completed_decompose_runs.saturating_add(1);
                s.decomposed_child_issues = child_issue_numbers;
                let Some(fp) = &mut s.feature_planning else {
                    return;
                };
                fp.ticket_dag = ticket_dag;
                fp.last_checkpoint_verification_contracts = verification_contracts;
                fp.current_plan_sha256 = Some(plan_sha256);
                fp.plan_authorization = policy_auth;
                for started in &approve_out.started_frontier_issue_numbers {
                    if !fp.dispatched_child_issues.contains(started) {
                        fp.dispatched_child_issues.push(*started);
                    }
                }
                fp.blocked_child_issues = if approve_out.blocked_issue_numbers.is_empty() {
                    blocked_children
                } else {
                    approve_out.blocked_issue_numbers
                };
                fp.stage = FeaturePlanningStage::FrontierActive;
                s.phase_label = "feature_frontier_active".into();
            });
        }
        FeatureInvolvement::Checkpoint | FeatureInvolvement::HandsOn => {
            let compiled_pkg = ctx.state_mut(|s| {
                s.completed_decompose_runs = s.completed_decompose_runs.saturating_add(1);
                s.decomposed_child_issues = child_issue_numbers;
                let fp = s.feature_planning.as_mut()?;
                fp.ticket_dag = ticket_dag.clone();
                fp.last_checkpoint_verification_contracts = verification_contracts.clone();
                fp.current_plan_sha256 = Some(plan_sha256.clone());
                fp.blocked_child_issues = blocked_children;
                fp.plan_authorization = PlanAuthorization::AwaitingOperator;
                let assumptions_and_risks = collect_checkpoint_assumptions_and_risks(
                    &fp.spec_summary_md,
                    &fp.wayfinder_decisions,
                    &fp.arbiter_summaries,
                    &fp.pending_impasse_blockers,
                    plan_rationale_md.as_deref(),
                );
                let pkg = CheckpointReviewPackage {
                    feature_id: fp.feature_request.feature_id.clone(),
                    planning_revision,
                    plan_sha256: plan_sha256.clone(),
                    spec_summary_md: fp.spec_summary_md.clone(),
                    wayfinder_decisions: fp.wayfinder_decisions.clone(),
                    arbiter_summaries: fp.arbiter_summaries.clone(),
                    ticket_dag: ticket_dag.clone(),
                    verification_contracts,
                    setup_prerequisites: fp
                        .active_blockers
                        .iter()
                        .map(|b| format!("{}: {}", b.kind.as_str(), b.required_action))
                        .collect(),
                    assumptions_and_risks,
                    limits: fp.feature_request.limits.clone(),
                    plan_authorization: PlanAuthorization::AwaitingOperator,
                    pending_impasse_blockers: fp.pending_impasse_blockers.clone(),
                };
                fp.checkpoint_package = Some(pkg.clone());
                fp.stage = FeaturePlanningStage::AwaitingPlanApproval;
                s.phase_label = "feature_awaiting_plan_approval".into();
                Some(pkg)
            });
            if let Some(pkg) = compiled_pkg {
                let _ = maybe_sync_feature_ledger_state(
                    ctx,
                    SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                        feature_id,
                        planning_revision,
                        package: Box::new(pkg),
                        owner: Some(input.owner.clone()),
                        repo: Some(input.repo.clone()),
                        parent_issue_number,
                        capture_parent_dag_snapshot: false,
                    },
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Deterministically collect planning assumptions, unresolved risks, and cross-model arbiter
/// objections/impasses for a Level 2 Consolidated Checkpoint Review Package (Spec §8.6).
fn collect_checkpoint_assumptions_and_risks(
    spec_summary_md: &str,
    wayfinder_decisions: &[String],
    arbiter_summaries: &[DecisionArbiterSummary],
    pending_impasse_blockers: &[HumanOnlyBlocker],
    plan_rationale_md: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |item: String| {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && !out.contains(&trimmed) {
            out.push(trimmed);
        }
    };

    for summary in arbiter_summaries {
        match &summary.outcome {
            DecisionArbiterOutcome::ImpasseEscalated { blocker } => {
                push_unique(format!(
                    "Unresolved arbiter impasse on '{}': {}",
                    summary.topic, blocker.summary
                ));
            }
            DecisionArbiterOutcome::HumanBlockerRaised { blocker } => {
                push_unique(format!(
                    "Arbiter human-only prerequisite on '{}': {}",
                    summary.topic, blocker.summary
                ));
            }
            DecisionArbiterOutcome::Converged => {}
        }
        for round in &summary.rounds {
            if let DecisionVerdict::Revise { objections } = &round.verdict {
                for obj in objections {
                    push_unique(format!(
                        "Arbiter risk/assumption [{}] ({}): {} (resolution: {})",
                        obj.id, obj.category, obj.summary, obj.required_resolution
                    ));
                }
            }
        }
    }

    for imp in pending_impasse_blockers {
        push_unique(format!("Pending impasse [{}]: {}", imp.blocker_id, imp.summary));
    }

    let extract_md_risks = |md: &str, push: &mut dyn FnMut(String)| {
        let mut in_risk_section = false;
        for raw_line in md.lines() {
            let line = raw_line.trim();
            if line.starts_with('#') {
                let lower = line.to_ascii_lowercase();
                in_risk_section = lower.contains("assumption")
                    || lower.contains("risk")
                    || lower.contains("caveat")
                    || lower.contains("open question");
                continue;
            }
            if line.is_empty() {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            let stripped = line
                .trim_start_matches(['-', '*', '•'])
                .trim();
            let stripped_lower = stripped.to_ascii_lowercase();
            if in_risk_section
                || stripped_lower.starts_with("risk:")
                || stripped_lower.starts_with("assumption:")
                || stripped_lower.starts_with("caveat:")
                || lower.starts_with("risk:")
                || lower.starts_with("assumption:")
            {
                push(stripped.to_string());
            }
        }
    };

    extract_md_risks(spec_summary_md, &mut push_unique);
    for wf in wayfinder_decisions {
        extract_md_risks(wf, &mut push_unique);
    }
    if let Some(rationale) = plan_rationale_md {
        extract_md_risks(rationale, &mut push_unique);
    }

    out
}
