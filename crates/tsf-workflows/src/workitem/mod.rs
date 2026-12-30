//! Kind-polymorphic parent `WorkItemWorkflow` (`workitem/<owner>/<repo>/issue/<n>`
//! and `workitem/<owner>/<repo>/pr/<m>`) coordinating serialized child `RunWorkflow`
//! executions (`run/<ulid>`), superseded-SHA cancellation (`< 1s`), six-gate
//! deterministic pre-fix failure triage for the `Check` Brake, `8h` human-review
//! stall timer, and proactive `Continue-As-New` (ADR-0003, Spec §1.2, §2.1, §2.3).

mod adversarial;
mod agent_lifecycle;
mod automerge;
pub(crate) mod check;
pub mod climb;
mod decompose;
pub mod explore;
pub mod feature_planning;
mod implement;
pub mod inception;
mod mailbox;
pub mod public_release;
pub mod release_steward;
pub mod retro;
mod review;
mod rework;
pub mod scout;
pub mod upstream_watch;
mod wayfinder;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::common::error::IncomingError;
use temporalio_workflow::{
    ActivityExecutionError, ContinueAsNewOptions, SyncWorkflowContext, WorkflowContext,
    WorkflowContextView, WorkflowResult,
};
use tsf_policy::adversarial::adversarial_idempotency_key;
use tsf_policy::capacity::DEFAULT_MAX_PROJECT_WORKITEMS;
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::contract::VerificationContract;
use tsf_policy::explore::ExploreTriggerMode;
use tsf_policy::fault::{CheckRunConclusion, FaultCode, PROJECT_DISABLED_ERROR_TYPE};
use tsf_policy::feature::{FeatureInvolvement, FeaturePlanningStage};
use tsf_policy::harness::{ModelFamily, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{ChangeKind, ReviewFinding};
use tsf_policy::review::review_idempotency_key;
use tsf_policy::wayfinder::WayfinderTicketMode;
use tsf_policy::workitem::{
    BlockerCloseReason, DEFAULT_OPERATOR_LOGIN, DEFAULT_STALL_WAKING_HOURS, WorkItemKind,
};

use crate::WorkflowTimingConfig;
use crate::activities::{
    ImplementEffectKind, PerfEvidenceSnapshot, PublishImplementEffectsInput,
    PublishReviewEffectsInput, ReviewEffectKind, ReworkTriggerSpec,
};
use crate::select::{RaceOutcome, race_biased};

use adversarial::{run_adversarial_stage1_task, run_adversarial_stage2_task, run_skip_verify_task};
use agent_lifecycle::ActiveChildRun;
use automerge::run_autonomous_merge_task;
use check::run_check_with_six_gate_triage;
use climb::run_climb_issue_task;
use decompose::{run_approve_plan_task, run_decompose_task};
use explore::run_explore_task;
pub use feature_planning::{
    ApproveFeaturePlanSignal, ApproveFeatureStageSignal, ArbiterRoundsOutcome,
    FEATURE_AUTONOMOUS_APPROVE_V2_PATCH, FEATURE_BLOCKER_VERIFY_FAILED_SYNC_PATCH,
    FEATURE_CAP_OVERRIDE_ADVANCE_PATCH, FEATURE_INVOLVEMENT_PATCH, FEATURE_LEDGER_SYNC_PATCH,
    FEATURE_LEGACY_REAUTH_SYNC_PATCH, FEATURE_PARENT_ISSUE_PROVISION_PATCH, FeaturePlanningState,
    FeaturePlanningStatus, NotifyChildMergedSignal, ParkBranchBlockerSignal,
    RequestFeaturePlanChangesSignal, RequestFeatureStageChangesSignal, ResolveHumanBlockerSignal,
    StartFeaturePlanningSignal, run_decision_arbiter_rounds,
};
use feature_planning::{PendingStageDecision, advance_feature_planning_step};
use implement::{publish_implement_effects, run_implement_task};
pub use inception::{InceptionSnapshot, InceptionWorkflowSpec, PickInceptionSlugSignal};
use review::{
    compute_review_stall_deadline_ms, publish_review_effects, run_automated_review_task,
    run_skip_review_task,
};
use rework::run_rework_task;
pub use tsf_policy::inception::workitem_inception_workflow_id;
pub use wayfinder::PendingWayfinder;
use wayfinder::run_wayfinder_task;

/// Canonical Workflow ID helpers (`workitem/<owner>/<repo>/issue/<n>` and `/pr/<m>`),
/// defined once in `tsf_policy::webhook` and re-exported here.
pub use tsf_policy::webhook::{workitem_issue_workflow_id, workitem_pr_workflow_id};

/// Proactive `Continue-As-New` history length threshold (Spec §1.2: `>= 500` events).
pub const DEFAULT_CONTINUE_AS_NEW_EVENTS: u32 = 500;

/// Maximum automated `Rework` attempts permitted in a single epoch before halting at
/// `PolicyStop:ReworkCapReached` (`#33`, Spec §2.1 #4, §2.3).
pub const MAX_REWORK_ATTEMPTS_PER_EPOCH: u8 = 3;

/// Maximum automated `Rework` attempts permitted in a single epoch under
/// `AutonomyMode::AutonomousSquash`, adding one dedicated Final Autonomous Arbiter
/// escalation pass (`[models].rework_escalation`, ADR-0027) before halting.
pub const MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH: u8 = 4;

/// Raised defect rework cap under `AutonomyMode::AutonomousSquash` gated by
/// [`REWORK_BUDGET_V2_PATCH`] (`"rework-budget-v2"`).
pub const MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH_V2: u8 = 6;

/// Maximum optional `JudgementCallArbiter` polish rework attempts permitted in a single
/// epoch under [`REWORK_BUDGET_V2_PATCH`] (tracked separately from defect rework budget).
pub const MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH: u8 = 2;

/// ADR-0008 replay patch ID gating rework budget accounting v2:
/// - Optional `JudgementCallArbiter` polish reworks (`blocking_count == 0`) are tracked in
///   `polish_rework_attempts_in_epoch` (max 2) instead of consuming `rework_attempts_in_epoch`,
/// - Conflict/rebase-only reworks check only `conflict_rework_attempts_in_epoch` (never blocked
///   by `rework_attempts_in_epoch`),
/// - Raises the `autonomous_squash` defect rework cap from `4` to `6`.
pub const REWORK_BUDGET_V2_PATCH: &str = "rework-budget-v2";

const fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// ADR-0008 replay patch ID gating ADR-0027 autonomous Stage-2 convergence:
/// - Suppresses pre-brake `Simplify` while a PR is actively in rework or recovering from Stage-2,
/// - Promotes thrashing / final-attempt reworks to `RoutingTier::Heavy` (`[models].rework_escalation`),
/// - Grants a dedicated `4th` Final Autonomous Arbiter rework slot under `autonomous_squash`.
pub(crate) const FIX_REWORK_ESCALATION_CONVERGENCE_PATCH: &str =
    "fix-rework-escalation-convergence-v1";

/// ADR-0008 replay patch ID gating Fix #70: never run post-review `Simplify`/`Optimize` polish
/// when parallel Stage-2 `AdversarialVerify` has failed or has not yet passed on `head_sha`,
/// when `pending_rework`/`halted` is set, or (for `Simplify`) when the PR is actively recovering
/// in rework (`rework_attempts_in_epoch > 0`).
pub(crate) const FIX_SKIP_POST_REVIEW_POLISH_ON_ADV_BLOCK_OR_REWORK_PATCH: &str =
    "fix-skip-post-review-polish-on-adv-block-or-rework-v1";

/// ADR-0008 replay patch ID gating ADR-0029 fast read-only `DesignStepBack` architectural triage
/// before coding `Rework` on Stage-2 `AdversarialFailed` or thrashing/drifting `ReviewChangesRequested`.
pub(crate) const ADR_0029_DESIGN_STEP_BACK_PATCH: &str = "adr-0029-design-step-back-v1";

/// ADR-0008 replay patch ID gating ADR-0029 in-context pre-commit deepen & simplify (skipping
/// redundant standalone cold `Simplify` containers on routine PRs).
pub(crate) const ADR_0029_IN_CONTEXT_SIMPLIFY_PATCH: &str = "adr-0029-in-context-simplify-v1";

/// Maximum automated pre-merge base-conflict resolution `Rework` attempts per epoch (`#33`).
pub const MAX_CONFLICT_REWORK_PER_EPOCH: u8 = 1;

/// Maximum post-review `Simplify` passes that produce new commits in a single epoch (`#86`).
pub const MAX_SIMPLIFY_PASSES_PER_EPOCH: u8 = 1;

/// Maximum `JudgementCallArbiter`-triggered polish reworks permitted in a single epoch (`#99`).
pub const MAX_ARBITER_REWORKS_PER_EPOCH: u8 = 1;

/// ADR-0008 replay patch ID gating provider-qualified companion Review and Adversarial
/// idempotency keys (`reviewed_keys` / `adversarial_verified_keys`) so existing histories
/// with unqualified companion keys continue matching identically during replay (`P4H`).
pub(crate) const P4H_PROVIDER_QUALIFIED_REVIEW_KEYS_PATCH: &str =
    "p4h-provider-qualified-review-keys-v1";

/// ADR-0008 replay patch ID gating provider-qualified supersession cancellation for
/// active `AutomatedReview` and `AdversarialVerify` child runs (`P4H`).
pub(crate) const P4H_PROVIDER_QUALIFIED_CANCEL_PATCH: &str =
    "p4h-provider-qualified-cancel-v1";

/// ADR-0008 replay patch ID gating provider-qualified multi-companion downstream queues
/// (`pending_companion_reviews`, `pending_companion_adversarials`,
/// `pending_companion_adversarial_stage2`, `pending_companion_skip_reviews`,
/// `pending_companion_skip_verifies`) and quota-pause queue suspension so `f776baa`
/// single-slot histories replay with identical command sequences (`P4H`).
pub(crate) const P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH: &str =
    "p4h-companion-downstream-queues-v1";

/// ADR-0008 replay patch ID gating deduplication of redundant `issues.labeled (tsf:ready)`
/// creation-burst webhooks arriving during pre-code `Explore` and clearing stale
/// `pending_implement` when `Explore` halts on fault.
pub(crate) const P4H_DEDUPE_READY_BURST_AND_EXPLORE_HALT_PATCH: &str =
    "p4h-dedupe-ready-burst-and-explore-halt-v1";

/// ADR-0008 replay patch ID gating clean `paused_project` suspension when an activity fails
/// closed with `ProjectDisabled` (`enabled = false` in `projects.toml`) so pausing a Project
/// never terminates active `WorkItemWorkflow` executions with `WorkflowExecutionFailed`.
pub(crate) const P4H_PROJECT_PAUSE_SUSPEND_PATCH: &str = "p4h-project-pause-suspend-v1";

/// ADR-0008 replay patch ID gating quiet parking of `tsf:decompose` child issues under
/// `tsf:intake` (never burning automatic `Explore` runs on unapproved/blocked child slices)
/// and updating `phase_label` from `"running_explore"` when `execute_explore_core`
/// short-circuits on an existing trusted `VerificationContract`.
pub(crate) const P4H_PARK_DECOMPOSE_INTAKE_AND_EXPLORE_PHASE_PATCH: &str =
    "p4h-park-decompose-intake-and-explore-phase-v1";

/// ADR-0008 replay patch ID gating ledger recording (`publish_implement_effects` with quiet
/// `ImplementEffectKind::Fault`) on retried `Rework` and `FreshRunnerRetryOnce` coding attempts
/// so failed/timed-out attempts never vanish from `runs-ledger.db`, token accounting, or leave
/// dangling `discoveries.source_run_ulid` references.
pub(crate) const P4H_RECORD_CODING_RETRY_LEDGER_PATCH: &str = "p4h-record-coding-retry-ledger-v1";

/// ADR-0008 replay patch ID gating first-class external CI verification (`inspect_external_ci`)
/// before Draft-to-Ready human review handoff (`human_merge`) or autonomous merge
/// (`autonomous_squash`) so a PR with pending or red external CI is never marked ready or merged.
pub(crate) const P4I_EXTERNAL_CI_GATE_PATCH: &str = "p4i-external-ci-gate-v1";

pub(crate) fn is_project_disabled_activity_error(err: &ActivityExecutionError) -> bool {
    let mut current = err.cause();
    while let Some(incoming) = current {
        if let IncomingError::Application(app_err) = incoming {
            if app_err.type_name() == Some(PROJECT_DISABLED_ERROR_TYPE) {
                return true;
            }
            let msg = app_err.to_string();
            if msg.contains("is disabled")
                && (msg.contains("projects.toml") || msg.contains("enabled = false"))
            {
                return true;
            }
        }
        current = incoming.cause();
    }
    false
}

/// Suspend in-place while the parent Project is paused (`project_paused == true`).
/// Returns `Ok(false)` if the Work item closed while suspended.
pub(crate) async fn wait_while_project_paused(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
) -> WorkflowResult<bool> {
    if ctx.state(|s| s.project_paused && !s.closed) {
        ctx.wait_condition(|s| !s.project_paused || s.closed).await?;
    }
    Ok(!ctx.state(|s| s.closed))
}

macro_rules! execute_project_guarded_activity {
    ($ctx:expr, $activity:path, $req:expr, $opts:expr) => {{
        let __req = $req;
        let __opts = $opts;
        loop {
            if $ctx.state(|s| s.project_paused && !s.closed) {
                let _ = $ctx.wait_condition(|s| !s.project_paused || s.closed).await;
            }
            match $ctx
                .execute_activity($activity, __req.clone(), __opts.clone())
                .await
            {
                Ok(val) => break Ok(val),
                Err(err)
                    if crate::workitem::is_project_disabled_activity_error(&err)
                        && $ctx.patched(crate::workitem::P4H_PROJECT_PAUSE_SUSPEND_PATCH) =>
                {
                    $ctx.state_mut(|s| {
                        s.project_paused = true;
                        if s.phase_label != "paused_project" {
                            s.pre_project_pause_phase_label = Some(s.phase_label.clone());
                        }
                        s.phase_label = "paused_project".into();
                    });
                    if $ctx
                        .wait_condition(|s| !s.project_paused || s.closed)
                        .await
                        .is_err()
                        || $ctx.state(|s| s.closed)
                    {
                        break Err(err);
                    }
                }
                Err(err) => break Err(err),
            }
        }
    }};
}
pub(crate) use execute_project_guarded_activity;

/// Initialization input for `WorkItemWorkflow` (used with `signal_with_start_workflow`
/// and preserved across proactive `Continue-As-New`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkItemWorkflowInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub kind: WorkItemKind,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
    /// When `Some("coordinator/mac-studio")` (or `enable_check_execution == true`),
    /// PR push & Check `rerequested` triggers actively run `Check` Brake child `RunWorkflow`s.
    #[serde(default)]
    pub coordinator_workflow_id: Option<String>,
    #[serde(default)]
    pub enable_check_execution: bool,
    /// When `true` (set by production `TemporalTriggerClient` or tests), `tsf:ready` Delivery
    /// triggers actively run `FetchWorkItemContext` -> `ExecuteAgentRun(Implement)` ->
    /// `PublishImplementEffects` -> automatic fresh-Runner `Check`.
    #[serde(default)]
    pub enable_implement_execution: bool,
    /// When `true` (set by production `TemporalTriggerClient` and `#33` tests), `CheckFailed`,
    /// blocking `AutomatedReview` verdicts, human `changes_requested` reviews, `/tsf rework`,
    /// and pre-merge base conflicts actively run epoch-bounded `FetchReworkContext` ->
    /// `ExecuteAgentRun(Rework)` -> `PublishImplementEffects`.
    #[serde(default)]
    pub enable_rework_execution: bool,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default = "default_runner_pool")]
    pub default_pool: RunnerPool,
    #[serde(default = "default_max_project_workitems")]
    pub max_project_workitems: u32,
    #[serde(default = "default_operator_login")]
    pub operator_login: String,
    #[serde(default = "default_base_branch")]
    pub base_branch: String,
    #[serde(default = "default_branch_prefix")]
    pub branch_prefix: String,
    /// Optional event-count threshold overriding [`DEFAULT_CONTINUE_AS_NEW_EVENTS`] (for tests).
    #[serde(default)]
    pub continue_as_new_event_threshold: Option<u32>,
    /// Lossless workflow state carried across proactive `Continue-As-New` boundaries.
    #[serde(default)]
    pub carried_state: Option<WorkItemCarryOverState>,
    /// Optional greenfield Project inception specification (`WorkItemKind::Inception`, #35).
    #[serde(default)]
    pub inception: Option<InceptionWorkflowSpec>,
    /// When `true` (set by production `TemporalTriggerClient` and `#47` tests), `tsf:explore`,
    /// `/tsf explore`, `tsf:intake` triage, and pre-code `VerificationContract` synthesis on
    /// prose `tsf:ready` tickets actively run `FetchExploreContext` -> `ExecuteAgentRun(Explore)`
    /// -> `PublishExploreEffects`.
    #[serde(default)]
    pub enable_explore_execution: bool,
    /// Mirrors `ProjectEntry::explore_auto_ready` (default `false`): only when `true` may
    /// automatic `Explore` on `tsf:intake` promote `tsf:intake` -> `tsf:ready`.
    #[serde(default)]
    pub explore_auto_ready: bool,
}

const fn default_autonomy_mode() -> AutonomyMode {
    AutonomyMode::HumanMerge
}

const fn default_runner_pool() -> RunnerPool {
    RunnerPool::LinuxStandard
}

const fn default_max_project_workitems() -> u32 {
    DEFAULT_MAX_PROJECT_WORKITEMS
}

fn default_operator_login() -> String {
    DEFAULT_OPERATOR_LOGIN.into()
}

fn default_base_branch() -> String {
    "main".into()
}

fn default_branch_prefix() -> String {
    "tsf/".into()
}

/// Serializable state preserved across proactive `Continue-As-New` in [`WorkItemWorkflow`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkItemCarryOverState {
    #[serde(default)]
    pub mailbox: Vec<WorkItemSignal>,
    #[serde(default)]
    pub received_signals: u64,
    #[serde(default)]
    pub last_delivery_id: Option<String>,
    #[serde(default)]
    pub active_head_sha: Option<String>,
    #[serde(default)]
    pub last_base_sha: Option<String>,
    #[serde(default)]
    pub last_pr_number: Option<u64>,
    #[serde(default)]
    pub last_issue_number: Option<u64>,
    #[serde(default)]
    pub last_check_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub last_fault_code: Option<FaultCode>,
    #[serde(default)]
    pub completed_check_runs: u64,
    #[serde(default)]
    pub cancelled_check_runs: u64,
    #[serde(default)]
    pub halted: bool,
    #[serde(default)]
    pub epoch_id: u32,
    #[serde(default)]
    pub rework_attempts_in_epoch: u8,
    #[serde(default)]
    pub consecutive_runner_faults: u8,
    #[serde(default)]
    pub seen_signatures_in_epoch: BTreeSet<String>,
    #[serde(default)]
    pub pending_check: Option<PendingCheck>,
    #[serde(default)]
    pub phase_label: String,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub open_blockers: u32,
    #[serde(default)]
    pub prompt_rev: u32,
    #[serde(default)]
    pub issue_body_sha256: Option<String>,
    #[serde(default)]
    pub completed_implement_runs: u64,
    #[serde(default)]
    pub pending_implement: Option<u64>,
    #[serde(default)]
    pub awaiting_clarification: bool,
    #[serde(default)]
    pub pending_clarification_resumed: Option<u64>,
    #[serde(default)]
    pub pending_rejected_clarification: Option<RejectedClarificationNotice>,
    #[serde(default)]
    pub quota_resume_at_ms: Option<u64>,
    #[serde(default)]
    pub last_auto_checked_sha: Option<String>,
    #[serde(default)]
    pub stall_deadline_ms: Option<u64>,
    #[serde(default)]
    pub stall_reminded: bool,
    #[serde(default)]
    pub stall_reminders_sent: u32,
    #[serde(default)]
    pub continue_as_new_count: u32,
    #[serde(default)]
    pub pr_is_draft: bool,
    #[serde(default)]
    pub has_tsf_review_label: bool,
    #[serde(default)]
    pub last_coding_family: Option<ModelFamily>,
    #[serde(default)]
    pub reviewed_keys: BTreeSet<String>,
    #[serde(default)]
    pub pending_review: Option<PendingReview>,
    #[serde(default)]
    pub pending_skip_review: Option<PendingSkipReview>,
    #[serde(default)]
    pub pending_pr_rework: Option<PendingPrRework>,
    #[serde(default)]
    pub quota_resume_review: Option<PendingReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arbiter_only_resume_sha: Option<String>,
    #[serde(default)]
    pub last_review_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub last_review_blocking_count: u32,
    #[serde(default)]
    pub last_review_findings: Vec<ReviewFinding>,
    #[serde(default)]
    pub completed_review_runs: u64,
    #[serde(default)]
    pub cancelled_review_runs: u64,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub project_paused: bool,
    #[serde(default)]
    pub completed_rework_runs: u64,
    #[serde(default)]
    pub cancelled_rework_runs: u64,
    #[serde(default)]
    pub conflict_rework_attempts_in_epoch: u8,
    #[serde(default)]
    pub last_failed_check: Option<FailedCheckContext>,
    #[serde(default)]
    pub pending_rework: Option<PendingRework>,
    #[serde(default)]
    pub quota_resume_rework: Option<PendingRework>,
    #[serde(default)]
    pub last_halted_rework: Option<PendingRework>,
    #[serde(default)]
    pub pending_lifecycle_effects: Vec<PendingLifecycleEffect>,
    #[serde(default)]
    pub companion_repos: BTreeMap<String, CompanionWorkItemState>,
    #[serde(default)]
    pub pending_companion_checks: Vec<PendingCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_companion_reviews: Vec<PendingReview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_companion_adversarials: Vec<PendingAdversarial>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_companion_adversarial_stage2: Vec<PendingAdversarial>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_companion_skip_reviews: Vec<PendingSkipReview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_companion_skip_verifies: Vec<PendingSkipVerify>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub last_proposed_change_kind: Option<ChangeKind>,
    #[serde(default)]
    pub force_human_merge: bool,
    #[serde(default)]
    pub adversarial_enabled: bool,
    #[serde(default)]
    pub adversarial_verified_keys: BTreeSet<String>,
    #[serde(default)]
    pub pending_adversarial: Option<PendingAdversarial>,
    #[serde(default)]
    pub pending_skip_verify: Option<PendingSkipVerify>,
    #[serde(default)]
    pub last_adversarial_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub completed_adversarial_runs: u64,
    #[serde(default)]
    pub cancelled_adversarial_runs: u64,
    #[serde(default)]
    pub has_tsf_ready_label: bool,
    #[serde(default)]
    pub pending_explore: Option<PendingExplore>,
    #[serde(default)]
    pub quota_resume_explore: Option<PendingExplore>,
    #[serde(default)]
    pub last_explored_body_sha256: Option<String>,
    #[serde(default)]
    pub completed_explore_runs: u64,
    #[serde(default)]
    pub cancelled_explore_runs: u64,
    #[serde(default)]
    pub pending_decompose: Option<u64>,
    #[serde(default)]
    pub pending_approve_plan: Option<u64>,
    #[serde(default)]
    pub quota_resume_decompose: Option<u64>,
    #[serde(default)]
    pub last_halted_decompose: bool,
    #[serde(default)]
    pub completed_decompose_runs: u64,
    #[serde(default)]
    pub decomposed_child_issues: Vec<u64>,
    #[serde(default)]
    pub pending_adversarial_stage2: Option<PendingAdversarial>,
    #[serde(default)]
    pub quota_resume_adversarial_stage2: Option<PendingAdversarial>,
    #[serde(default)]
    pub pending_automerge: Option<PendingAutonomousMerge>,
    #[serde(default)]
    pub pending_external_ci_gate: Option<PendingExternalCiGate>,
    #[serde(default)]
    pub merged_commit_sha: Option<String>,
    #[serde(default)]
    pub pending_climb: Option<PendingClimb>,
    #[serde(default)]
    pub active_climb_name: Option<String>,
    #[serde(default)]
    pub active_climb_hypothesis: Option<String>,
    #[serde(default)]
    pub active_climb_changed_paths: Vec<String>,
    #[serde(default)]
    pub wayfinder_mode: Option<WayfinderTicketMode>,
    #[serde(default)]
    pub pending_wayfinder: Option<PendingWayfinder>,
    #[serde(default)]
    pub awaiting_wayfinder_reply: bool,
    #[serde(default)]
    pub quota_resume_wayfinder: Option<PendingWayfinder>,
    #[serde(default)]
    pub last_halted_wayfinder: Option<PendingWayfinder>,
    #[serde(default)]
    pub completed_wayfinder_runs: u64,
    #[serde(default)]
    pub wayfinder_spawned_issues: Vec<u64>,
    #[serde(default)]
    pub wayfinder_research_branch: Option<String>,
    #[serde(default)]
    pub wayfinder_ready_for_decompose: bool,
    #[serde(default)]
    pub wayfinder_auto_decompose: bool,
    #[serde(default)]
    pub last_wayfinder_initial_sha: Option<String>,
    #[serde(default)]
    pub simplify_passes_this_epoch: u8,
    #[serde(default)]
    pub simplified_keys: BTreeSet<String>,
    #[serde(default)]
    pub completed_simplify_runs: u64,
    #[serde(default)]
    pub arbiter_reworks_in_epoch: u8,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub polish_rework_attempts_in_epoch: u8,
    #[serde(default)]
    pub last_green_check_sha: Option<String>,
    #[serde(default)]
    pub last_green_check_contract_sha256: Option<String>,
    #[serde(default)]
    pub polish_attempted_this_epoch: bool,
    #[serde(default)]
    pub optimized_keys: BTreeSet<String>,
    #[serde(default)]
    pub last_perf_evidence: Option<PerfEvidenceSnapshot>,
    #[serde(default)]
    pub last_green_check_base_sha: Option<String>,
    #[serde(default)]
    pub last_green_check_perf_sha: Option<String>,
    #[serde(default)]
    pub last_green_check_toolchain_fp: Option<String>,
    /// Phase 3 Feature Request planning state (`Spec §8.1–§8.7`, `ADR-0019`).
    #[serde(default)]
    pub feature_planning: Option<FeaturePlanningState>,
    /// Single-use clean host rebase carry-forward eligibility state (Fix #50).
    #[serde(default)]
    pub clean_rebase_carry_forward: Option<CleanRebaseCarryForwardState>,
    /// Pre-brake `Simplify` pass queued after first green `Check` (Fix #52).
    #[serde(default)]
    pub pending_simplify: Option<PendingSimplify>,
}

/// Queued pre-brake `Simplify` pass executed after `Check` passes and before heavy Stage-2
/// `AdversarialVerify` / `AutomatedReview` Brakes so clean PRs pay the Brake cost once (Fix #52).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSimplify {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
}

/// Single-use carry-forward proof attached when a zero-token host clean rebase produces a
/// byte-for-byte identical PR diff with disjoint paths against an advanced base branch (Fix #50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRebaseCarryForwardState {
    pub target_head_sha: String,
    pub prior_head_sha: String,
    pub new_base_sha: String,
    pub identical_diff_sha256: String,
    pub epoch_id: u32,
}

/// Per-companion-repository PR and SHA state tracked inside a multi-repo primary
/// `workitem/<owner>/<primary>/issue/<n>` workflow (`#34`, Spec §2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionWorkItemState {
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub active_head_sha: Option<String>,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub last_auto_checked_sha: Option<String>,
    #[serde(default)]
    pub pr_is_draft: bool,
}

/// Trigger envelope delivered into `WorkItemWorkflow::on_trigger` by `tsf ingress` or CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemSignal {
    pub delivery_id: String,
    pub event_type: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub sender: Option<String>,
    #[serde(default)]
    pub payload_summary: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub head_branch: Option<String>,
    #[serde(default)]
    pub is_draft: Option<bool>,
    #[serde(default)]
    pub check_name: Option<String>,
    #[serde(default)]
    pub by_human: Option<bool>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub has_tsf_ready_label: Option<bool>,
    #[serde(default)]
    pub issue_body_sha256: Option<String>,
    #[serde(default)]
    pub comment_body: Option<String>,
    #[serde(default)]
    pub close_reason: Option<BlockerCloseReason>,
    #[serde(default)]
    pub blocker_issue_number: Option<u64>,
    #[serde(default)]
    pub remaining_open_blockers: Option<u32>,
    #[serde(default)]
    pub mergeable: Option<bool>,
    #[serde(default)]
    pub review_id: Option<u64>,
    #[serde(default)]
    pub review_state: Option<String>,
    #[serde(default)]
    pub review_body: Option<String>,
    /// Source repository owner (`<owner>`) when a multi-repo `companion_working` webhook routes
    /// into the project's primary `workitem/<owner>/<primary>/issue/<n>` workflow (`#34`).
    #[serde(default)]
    pub source_owner: Option<String>,
    /// Source repository name (`<repo>`) when a multi-repo `companion_working` webhook routes
    /// into the project's primary `workitem/<owner>/<primary>/issue/<n>` workflow (`#34`).
    #[serde(default)]
    pub source_repo: Option<String>,
    /// Source Git host identifier (`"github"`, `"forgejo_local"`, etc.) when a multi-repo
    /// `companion_working` webhook routes into the project's primary workflow (`P4H`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_git_host: Option<String>,
    /// Optional delivery receipt timestamp (`ms` since Unix epoch) forwarded by `WebhookProcessor`.
    #[serde(default)]
    pub received_at_ms: Option<i64>,
    #[serde(default)]
    pub has_tsf_explore_label: Option<bool>,
    #[serde(default)]
    pub has_tsf_intake_label: Option<bool>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    /// True when the issue carries `tsf:decompose` (`issues.{opened,reopened,labeled}`, `#49`).
    #[serde(default)]
    pub has_tsf_decompose_label: Option<bool>,
    /// Parsed `<name>` when an issue carries `tsf:climb:<name>` or a PR belongs to `tsf/climb-<name>-*` (`#51`).
    #[serde(default)]
    pub climb_name: Option<String>,
    /// Hypothesis extracted from `<!-- tsf-climb: ... -->` on a climb PR webhook (`#51`).
    #[serde(default)]
    pub climb_hypothesis: Option<String>,
    /// Candidate changed paths extracted from `<!-- tsf-climb: ... -->` on a climb PR webhook (`#51`).
    #[serde(default)]
    pub climb_changed_paths: Vec<String>,
    /// Active `wayfinder:{map,grilling,research}` ticket classification (`#48`).
    #[serde(default)]
    pub wayfinder_mode: Option<WayfinderTicketMode>,
}

/// Queryable snapshot of a `WorkItemWorkflow`'s mailbox, active Check Brake state, and lifecycle status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemWorkflowSnapshot {
    pub workitem_id: String,
    pub kind: WorkItemKind,
    pub received_signals: u64,
    pub last_delivery_id: Option<String>,
    pub closed: bool,
    #[serde(default)]
    pub active_head_sha: Option<String>,
    #[serde(default)]
    pub last_check_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub last_fault_code: Option<FaultCode>,
    #[serde(default)]
    pub completed_check_runs: u64,
    #[serde(default)]
    pub cancelled_check_runs: u64,
    #[serde(default)]
    pub halted: bool,
    #[serde(default)]
    pub epoch_id: u32,
    #[serde(default)]
    pub rework_attempts_in_epoch: u8,
    #[serde(default)]
    pub phase_label: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub open_blockers: u32,
    #[serde(default)]
    pub prompt_rev: u32,
    #[serde(default)]
    pub issue_body_sha256: Option<String>,
    #[serde(default)]
    pub completed_implement_runs: u64,
    #[serde(default)]
    pub awaiting_clarification: bool,
    #[serde(default)]
    pub quota_resume_at_ms: Option<u64>,
    #[serde(default)]
    pub stall_deadline_ms: Option<u64>,
    #[serde(default)]
    pub stall_reminders_sent: u32,
    #[serde(default)]
    pub continue_as_new_count: u32,
    #[serde(default)]
    pub last_review_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub last_review_blocking_count: u32,
    #[serde(default)]
    pub completed_review_runs: u64,
    #[serde(default)]
    pub cancelled_review_runs: u64,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub project_paused: bool,
    #[serde(default)]
    pub completed_rework_runs: u64,
    #[serde(default)]
    pub cancelled_rework_runs: u64,
    #[serde(default)]
    pub inception: Option<InceptionSnapshot>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub force_human_merge: bool,
    #[serde(default)]
    pub last_adversarial_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub completed_adversarial_runs: u64,
    #[serde(default)]
    pub cancelled_adversarial_runs: u64,
    #[serde(default)]
    pub completed_explore_runs: u64,
    #[serde(default)]
    pub cancelled_explore_runs: u64,
    #[serde(default)]
    pub completed_decompose_runs: u64,
    #[serde(default)]
    pub decomposed_child_issues: Vec<u64>,
    #[serde(default)]
    pub merged_commit_sha: Option<String>,
    #[serde(default)]
    pub active_climb_name: Option<String>,
    #[serde(default)]
    pub wayfinder_mode: Option<WayfinderTicketMode>,
    #[serde(default)]
    pub completed_wayfinder_runs: u64,
    #[serde(default)]
    pub wayfinder_spawned_issues: Vec<u64>,
    #[serde(default)]
    pub wayfinder_research_branch: Option<String>,
    #[serde(default)]
    pub wayfinder_ready_for_decompose: bool,
    #[serde(default)]
    pub wayfinder_auto_decompose: bool,
    #[serde(default)]
    pub simplify_passes_this_epoch: u8,
    #[serde(default)]
    pub completed_simplify_runs: u64,
    #[serde(default)]
    pub arbiter_reworks_in_epoch: u8,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub polish_rework_attempts_in_epoch: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCheck {
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub target_owner: Option<String>,
    #[serde(default)]
    pub target_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_git_host: Option<String>,
    /// When `true` (e.g. queued by `/tsf retry`), re-hydrate the latest operator
    /// `<!-- tsf-verification-contract ... -->` override from GitHub issue comments before
    /// launching the child `Check` Run (`#78`).
    #[serde(default)]
    pub refresh_verification_contract: bool,
}

impl PendingCheck {
    pub(crate) fn is_companion(&self, primary_owner: &str, primary_repo: &str) -> bool {
        if self.target_git_host.is_some() {
            return true;
        }
        let owner = self.target_owner.as_deref().unwrap_or(primary_owner);
        let repo = self.target_repo.as_deref().unwrap_or(primary_repo);
        !owner.eq_ignore_ascii_case(primary_owner) || !repo.eq_ignore_ascii_case(primary_repo)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReview {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub target_owner: Option<String>,
    #[serde(default)]
    pub target_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_git_host: Option<String>,
}

impl PendingReview {
    pub(crate) fn is_companion(&self, primary_owner: &str, primary_repo: &str) -> bool {
        if self.target_git_host.is_some() {
            return true;
        }
        let owner = self.target_owner.as_deref().unwrap_or(primary_owner);
        let repo = self.target_repo.as_deref().unwrap_or(primary_repo);
        !owner.eq_ignore_ascii_case(primary_owner) || !repo.eq_ignore_ascii_case(primary_repo)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSkipReview {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub reason: String,
    #[serde(default)]
    pub target_owner: Option<String>,
    #[serde(default)]
    pub target_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_git_host: Option<String>,
}

impl PendingSkipReview {
    pub(crate) fn is_companion(&self, primary_owner: &str, primary_repo: &str) -> bool {
        if self.target_git_host.is_some() {
            return true;
        }
        let owner = self.target_owner.as_deref().unwrap_or(primary_owner);
        let repo = self.target_repo.as_deref().unwrap_or(primary_repo);
        !owner.eq_ignore_ascii_case(primary_owner) || !repo.eq_ignore_ascii_case(primary_repo)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAdversarial {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub target_owner: Option<String>,
    #[serde(default)]
    pub target_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_git_host: Option<String>,
}

impl PendingAdversarial {
    pub(crate) fn is_companion(&self, primary_owner: &str, primary_repo: &str) -> bool {
        if self.target_git_host.is_some() {
            return true;
        }
        let owner = self.target_owner.as_deref().unwrap_or(primary_owner);
        let repo = self.target_repo.as_deref().unwrap_or(primary_repo);
        !owner.eq_ignore_ascii_case(primary_owner) || !repo.eq_ignore_ascii_case(primary_repo)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingExplore {
    pub issue_number: u64,
    pub mode: ExploreTriggerMode,
    #[serde(default)]
    pub proceed_to_implement_if_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSkipVerify {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub reason: String,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub target_owner: Option<String>,
    #[serde(default)]
    pub target_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_git_host: Option<String>,
}

impl PendingSkipVerify {
    pub(crate) fn is_companion(&self, primary_owner: &str, primary_repo: &str) -> bool {
        if self.target_git_host.is_some() {
            return true;
        }
        let owner = self.target_owner.as_deref().unwrap_or(primary_owner);
        let repo = self.target_repo.as_deref().unwrap_or(primary_repo);
        !owner.eq_ignore_ascii_case(primary_owner) || !repo.eq_ignore_ascii_case(primary_repo)
    }
}

/// Handoff target once all external CI checks on a PR's `head_sha` turn green.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExternalCiHandoffMode {
    HumanReview {
        #[serde(default)]
        summary_note: Option<String>,
    },
    AutonomousMerge,
}

/// Queued external CI verification gate guarding Draft-to-Ready handoff and autonomous merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingExternalCiGate {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub handoff_mode: ExternalCiHandoffMode,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub next_poll_at_ms: u64,
    #[serde(default)]
    pub status_comment_posted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAutonomousMerge {
    pub pr_number: u64,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
}

pub(crate) fn scoped_adversarial_idempotency_key_with_host(
    target_git_host: Option<&str>,
    target_owner: Option<&str>,
    target_repo: Option<&str>,
    primary_owner: &str,
    primary_repo: &str,
    pr_number: u64,
    head_sha: &str,
) -> String {
    let owner = target_owner.unwrap_or(primary_owner);
    let repo = target_repo.unwrap_or(primary_repo);
    if let Some(host) = target_git_host.map(str::trim).filter(|s| !s.is_empty()) {
        return format!(
            "{host}:{owner}/{repo}:{}",
            adversarial_idempotency_key(pr_number, head_sha)
        );
    }
    if owner.eq_ignore_ascii_case(primary_owner) && repo.eq_ignore_ascii_case(primary_repo) {
        adversarial_idempotency_key(pr_number, head_sha)
    } else {
        format!(
            "{owner}/{repo}:{}",
            adversarial_idempotency_key(pr_number, head_sha)
        )
    }
}

pub(crate) fn scoped_review_idempotency_key(
    target_owner: Option<&str>,
    target_repo: Option<&str>,
    primary_owner: &str,
    primary_repo: &str,
    pr_number: u64,
    head_sha: &str,
) -> String {
    scoped_review_idempotency_key_with_host(
        None,
        target_owner,
        target_repo,
        primary_owner,
        primary_repo,
        pr_number,
        head_sha,
    )
}

pub(crate) fn scoped_review_idempotency_key_with_host(
    target_git_host: Option<&str>,
    target_owner: Option<&str>,
    target_repo: Option<&str>,
    primary_owner: &str,
    primary_repo: &str,
    pr_number: u64,
    head_sha: &str,
) -> String {
    let owner = target_owner.unwrap_or(primary_owner);
    let repo = target_repo.unwrap_or(primary_repo);
    if let Some(host) = target_git_host.map(str::trim).filter(|s| !s.is_empty()) {
        return format!(
            "{host}:{owner}/{repo}:{}",
            review_idempotency_key(pr_number, head_sha)
        );
    }
    if owner.eq_ignore_ascii_case(primary_owner) && repo.eq_ignore_ascii_case(primary_repo) {
        review_idempotency_key(pr_number, head_sha)
    } else {
        format!(
            "{owner}/{repo}:{}",
            review_idempotency_key(pr_number, head_sha)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPrRework {
    pub pr_number: u64,
    #[serde(default)]
    pub instructions: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedCheckContext {
    pub check_run_id: String,
    pub failing_step: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRework {
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub trigger: ReworkTriggerSpec,
    pub attempt_in_epoch: u8,
    pub max_attempts_in_epoch: u8,
    #[serde(default)]
    pub allow_force_with_lease_rebase: bool,
    #[serde(default)]
    pub rework_mode: tsf_policy::rework::ReworkMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingLifecycleEffect {
    ReworkCapReached {
        issue_number: u64,
        #[serde(default)]
        pr_number: Option<u64>,
        triggering_fault: FaultCode,
        attempts: u8,
        max_attempts: u8,
    },
    OperatorPaused {
        issue_number: u64,
        #[serde(default)]
        pr_number: Option<u64>,
    },
    ClearLabels {
        issue_number: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pr_number: Option<u64>,
        labels: Vec<String>,
        #[serde(default)]
        status_message: Option<String>,
    },
    BlockerClosedEscalation {
        issue_number: u64,
        blocker_issue_number: u64,
        reason: BlockerCloseReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingClimb {
    pub issue_number: u64,
    pub climb_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedClarificationNotice {
    pub issue_number: u64,
    pub expected_prompt_rev: u32,
    #[serde(default)]
    pub observed_prompt_rev: Option<u32>,
    pub reason: String,
}

/// Single-writer parent Work item workflow (`orchestrator` queue, `AutoUpgrade`).
#[workflow]
#[derive(Default)]
pub struct WorkItemWorkflow {
    pub(crate) workitem_id: String,
    pub(crate) primary_owner: String,
    pub(crate) primary_repo: String,
    pub(crate) kind: Option<WorkItemKind>,
    pub(crate) autonomy_mode: Option<AutonomyMode>,
    pub(crate) operator_login: String,
    pub(crate) mailbox: Vec<WorkItemSignal>,
    pub(crate) received_signals: u64,
    pub(crate) last_delivery_id: Option<String>,
    pub(crate) closed: bool,
    pub(crate) active_head_sha: Option<String>,
    pub(crate) last_base_sha: Option<String>,
    pub(crate) last_pr_number: Option<u64>,
    pub(crate) last_issue_number: Option<u64>,
    pub(crate) last_check_conclusion: Option<CheckRunConclusion>,
    pub(crate) last_fault_code: Option<FaultCode>,
    pub(crate) completed_check_runs: u64,
    pub(crate) cancelled_check_runs: u64,
    pub(crate) halted: bool,
    pub(crate) epoch_id: u32,
    pub(crate) rework_attempts_in_epoch: u8,
    pub(crate) consecutive_runner_faults: u8,
    pub(crate) seen_signatures_in_epoch: BTreeSet<String>,
    pub(crate) pending_check: Option<PendingCheck>,
    // Implement lifecycle state
    pub(crate) phase_label: String,
    pub(crate) branch_name: Option<String>,
    pub(crate) open_blockers: u32,
    pub(crate) prompt_rev: u32,
    pub(crate) issue_body_sha256: Option<String>,
    pub(crate) completed_implement_runs: u64,
    pub(crate) pending_implement: Option<u64>,
    pub(crate) awaiting_clarification: bool,
    pub(crate) pending_clarification_resumed: Option<u64>,
    pub(crate) pending_rejected_clarification: Option<RejectedClarificationNotice>,
    pub(crate) quota_resume_at_ms: Option<u64>,
    pub(crate) last_auto_checked_sha: Option<String>,
    pub(crate) stall_deadline_ms: Option<u64>,
    pub(crate) stall_reminded: bool,
    pub(crate) stall_reminders_sent: u32,
    pub(crate) continue_as_new_count: u32,
    // Cold AutomatedReview & standalone pr-review lifecycle state (#32)
    pub(crate) pr_is_draft: bool,
    pub(crate) has_tsf_review_label: bool,
    pub(crate) last_coding_family: Option<ModelFamily>,
    pub(crate) reviewed_keys: BTreeSet<String>,
    pub(crate) pending_review: Option<PendingReview>,
    pub(crate) pending_skip_review: Option<PendingSkipReview>,
    pub(crate) pending_pr_rework: Option<PendingPrRework>,
    pub(crate) quota_resume_review: Option<PendingReview>,
    pub(crate) arbiter_only_resume_sha: Option<String>,
    pub(crate) last_review_conclusion: Option<CheckRunConclusion>,
    pub(crate) last_review_blocking_count: u32,
    pub(crate) last_review_findings: Vec<ReviewFinding>,
    pub(crate) completed_review_runs: u64,
    pub(crate) cancelled_review_runs: u64,
    // Epoch-bounded Rework, operator pause, & conflict state (#33)
    pub(crate) paused: bool,
    pub(crate) project_paused: bool,
    pub(crate) pre_project_pause_phase_label: Option<String>,
    pub(crate) completed_rework_runs: u64,
    pub(crate) cancelled_rework_runs: u64,
    pub(crate) conflict_rework_attempts_in_epoch: u8,
    pub(crate) last_failed_check: Option<FailedCheckContext>,
    pub(crate) pending_rework: Option<PendingRework>,
    pub(crate) quota_resume_rework: Option<PendingRework>,
    pub(crate) last_halted_rework: Option<PendingRework>,
    pub(crate) pending_lifecycle_effects: Vec<PendingLifecycleEffect>,
    pub(crate) companion_repos: BTreeMap<String, CompanionWorkItemState>,
    pub(crate) pending_companion_checks: Vec<PendingCheck>,
    pub(crate) pending_companion_reviews: Vec<PendingReview>,
    pub(crate) pending_companion_adversarials: Vec<PendingAdversarial>,
    pub(crate) pending_companion_adversarial_stage2: Vec<PendingAdversarial>,
    pub(crate) pending_companion_skip_reviews: Vec<PendingSkipReview>,
    pub(crate) pending_companion_skip_verifies: Vec<PendingSkipVerify>,
    pub(crate) inception_state: Option<InceptionSnapshot>,
    // VerificationContract & Stage-1 Adversarial verification lifecycle state (#46)
    pub(crate) verification_contract: Option<VerificationContract>,
    pub(crate) contract_sha256: Option<String>,
    pub(crate) last_proposed_change_kind: Option<ChangeKind>,
    pub(crate) force_human_merge: bool,
    pub(crate) adversarial_enabled: bool,
    pub(crate) adversarial_verified_keys: BTreeSet<String>,
    pub(crate) pending_adversarial: Option<PendingAdversarial>,
    pub(crate) pending_skip_verify: Option<PendingSkipVerify>,
    pub(crate) last_adversarial_conclusion: Option<CheckRunConclusion>,
    pub(crate) completed_adversarial_runs: u64,
    pub(crate) cancelled_adversarial_runs: u64,
    // Read-only Explore & pre-code VerificationContract synthesis lifecycle state (#47)
    pub(crate) explore_enabled: bool,
    pub(crate) has_tsf_ready_label: bool,
    pub(crate) pending_explore: Option<PendingExplore>,
    pub(crate) quota_resume_explore: Option<PendingExplore>,
    pub(crate) last_explored_body_sha256: Option<String>,
    pub(crate) completed_explore_runs: u64,
    pub(crate) cancelled_explore_runs: u64,
    // Decompose DAG planner & `/tsf approve-plan` lifecycle state (#49)
    pub(crate) pending_decompose: Option<u64>,
    pub(crate) pending_approve_plan: Option<u64>,
    pub(crate) quota_resume_decompose: Option<u64>,
    pub(crate) last_halted_decompose: bool,
    pub(crate) completed_decompose_runs: u64,
    pub(crate) decomposed_child_issues: Vec<u64>,
    // Stage-2 cold Adversarial verification & Rung-3 `autonomous_squash` state (#52)
    pub(crate) pending_adversarial_stage2: Option<PendingAdversarial>,
    pub(crate) quota_resume_adversarial_stage2: Option<PendingAdversarial>,
    pub(crate) pending_automerge: Option<PendingAutonomousMerge>,
    pub(crate) pending_external_ci_gate: Option<PendingExternalCiGate>,
    pub(crate) merged_commit_sha: Option<String>,
    // Hill-Climbing Ratchet lifecycle state (#51)
    pub(crate) pending_climb: Option<PendingClimb>,
    pub(crate) active_climb_name: Option<String>,
    pub(crate) active_climb_hypothesis: Option<String>,
    pub(crate) active_climb_changed_paths: Vec<String>,
    // Stateless per-turn Wayfinder planning & parallel AFK research lifecycle state (#48)
    pub(crate) wayfinder_mode: Option<WayfinderTicketMode>,
    pub(crate) pending_wayfinder: Option<PendingWayfinder>,
    pub(crate) awaiting_wayfinder_reply: bool,
    pub(crate) quota_resume_wayfinder: Option<PendingWayfinder>,
    pub(crate) last_halted_wayfinder: Option<PendingWayfinder>,
    pub(crate) completed_wayfinder_runs: u64,
    pub(crate) wayfinder_spawned_issues: Vec<u64>,
    pub(crate) wayfinder_research_branch: Option<String>,
    pub(crate) wayfinder_ready_for_decompose: bool,
    pub(crate) wayfinder_auto_decompose: bool,
    pub(crate) last_wayfinder_initial_sha: Option<String>,
    // Post-review Simplify loop state (#86)
    pub(crate) simplify_passes_this_epoch: u8,
    pub(crate) simplified_keys: BTreeSet<String>,
    pub(crate) completed_simplify_runs: u64,
    // Judgement-call arbiter polish-rework cap (#99) and green-check skip cache (#98)
    pub(crate) arbiter_reworks_in_epoch: u8,
    pub(crate) polish_rework_attempts_in_epoch: u8,
    pub(crate) last_green_check_sha: Option<String>,
    pub(crate) last_green_check_contract_sha256: Option<String>,
    // Track 2: Per-PR [[perf_guards]] & shared Optimize/Simplify polish slot (Spec §3.3, §3.4)
    pub(crate) polish_attempted_this_epoch: bool,
    pub(crate) optimized_keys: BTreeSet<String>,
    pub(crate) last_perf_evidence: Option<PerfEvidenceSnapshot>,
    pub(crate) last_green_check_base_sha: Option<String>,
    pub(crate) last_green_check_perf_sha: Option<String>,
    pub(crate) last_green_check_toolchain_fp: Option<String>,
    pub(crate) clean_rebase_carry_forward: Option<CleanRebaseCarryForwardState>,
    pub(crate) pending_simplify: Option<PendingSimplify>,
    // Phase 3 Feature Request planning, cross-model DecisionArbiter, HumanOnlyBlocker & frontier state (ADR-0019)
    pub(crate) feature_planning: Option<FeaturePlanningState>,
}

#[allow(clippy::disallowed_types)]
pub(crate) fn deterministic_workflow_time_ms(ctx: &WorkflowContext<WorkItemWorkflow>) -> u64 {
    ctx.workflow_time()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn allocate_deterministic_run_id(ctx: &mut WorkflowContext<WorkItemWorkflow>) -> RunId {
    let now_ms = deterministic_workflow_time_ms(ctx);
    let entropy_hi = u128::from(ctx.random::<u64>());
    let entropy_lo = u128::from(ctx.random::<u64>());
    let random_80 = ((entropy_hi << 16) | (entropy_lo & 0xFFFF)) & ((1u128 << 80) - 1);
    RunId::from_parts(now_ms, random_80)
}

impl WorkItemWorkflow {
    fn restore_carried_state(&mut self, carried: WorkItemCarryOverState) {
        // Prepend carried mailbox items ahead of any new signals already buffered during start.
        if !carried.mailbox.is_empty() {
            let mut merged = carried.mailbox;
            merged.append(&mut self.mailbox);
            self.mailbox = merged;
        }
        self.received_signals = self
            .received_signals
            .saturating_add(carried.received_signals);
        if self.last_delivery_id.is_none() {
            self.last_delivery_id = carried.last_delivery_id;
        }
        self.active_head_sha = carried.active_head_sha;
        self.last_base_sha = carried.last_base_sha;
        self.last_pr_number = carried.last_pr_number;
        self.last_issue_number = carried.last_issue_number;
        self.last_check_conclusion = carried.last_check_conclusion;
        self.last_fault_code = carried.last_fault_code;
        self.completed_check_runs = carried.completed_check_runs;
        self.cancelled_check_runs = carried.cancelled_check_runs;
        self.halted = carried.halted;
        self.epoch_id = carried.epoch_id;
        self.rework_attempts_in_epoch = carried.rework_attempts_in_epoch;
        self.consecutive_runner_faults = carried.consecutive_runner_faults;
        self.seen_signatures_in_epoch = carried.seen_signatures_in_epoch;
        self.pending_check = carried.pending_check;
        self.phase_label = carried.phase_label;
        self.branch_name = carried.branch_name;
        self.open_blockers = carried.open_blockers;
        self.prompt_rev = carried.prompt_rev;
        self.issue_body_sha256 = carried.issue_body_sha256;
        self.completed_implement_runs = carried.completed_implement_runs;
        self.pending_implement = carried.pending_implement;
        self.awaiting_clarification = carried.awaiting_clarification;
        self.pending_clarification_resumed = carried.pending_clarification_resumed;
        self.pending_rejected_clarification = carried.pending_rejected_clarification;
        self.quota_resume_at_ms = carried.quota_resume_at_ms;
        self.last_auto_checked_sha = carried.last_auto_checked_sha;
        self.stall_deadline_ms = carried.stall_deadline_ms;
        self.stall_reminded = carried.stall_reminded;
        self.stall_reminders_sent = carried.stall_reminders_sent;
        self.continue_as_new_count = carried.continue_as_new_count;
        self.pr_is_draft = carried.pr_is_draft;
        self.has_tsf_review_label = carried.has_tsf_review_label;
        self.last_coding_family = carried.last_coding_family;
        self.reviewed_keys = carried.reviewed_keys;
        self.pending_review = carried.pending_review;
        self.pending_skip_review = carried.pending_skip_review;
        self.pending_pr_rework = carried.pending_pr_rework;
        self.quota_resume_review = carried.quota_resume_review;
        self.arbiter_only_resume_sha = carried.arbiter_only_resume_sha;
        self.last_review_conclusion = carried.last_review_conclusion;
        self.last_review_blocking_count = carried.last_review_blocking_count;
        self.last_review_findings = carried.last_review_findings;
        self.completed_review_runs = carried.completed_review_runs;
        self.cancelled_review_runs = carried.cancelled_review_runs;
        self.paused = carried.paused;
        self.project_paused = carried.project_paused;
        self.completed_rework_runs = carried.completed_rework_runs;
        self.cancelled_rework_runs = carried.cancelled_rework_runs;
        self.conflict_rework_attempts_in_epoch = carried.conflict_rework_attempts_in_epoch;
        self.last_failed_check = carried.last_failed_check;
        self.pending_rework = carried.pending_rework;
        self.quota_resume_rework = carried.quota_resume_rework;
        self.last_halted_rework = carried.last_halted_rework;
        self.pending_lifecycle_effects = carried.pending_lifecycle_effects;
        self.companion_repos = carried.companion_repos;
        self.pending_companion_checks = carried.pending_companion_checks;
        self.pending_companion_reviews = carried.pending_companion_reviews;
        self.pending_companion_adversarials = carried.pending_companion_adversarials;
        self.pending_companion_adversarial_stage2 = carried.pending_companion_adversarial_stage2;
        self.pending_companion_skip_reviews = carried.pending_companion_skip_reviews;
        self.pending_companion_skip_verifies = carried.pending_companion_skip_verifies;
        self.verification_contract = carried.verification_contract;
        self.contract_sha256 = carried.contract_sha256;
        self.last_proposed_change_kind = carried.last_proposed_change_kind;
        self.force_human_merge = carried.force_human_merge;
        self.adversarial_enabled = carried.adversarial_enabled;
        self.adversarial_verified_keys = carried.adversarial_verified_keys;
        self.pending_adversarial = carried.pending_adversarial;
        self.pending_skip_verify = carried.pending_skip_verify;
        self.last_adversarial_conclusion = carried.last_adversarial_conclusion;
        self.completed_adversarial_runs = carried.completed_adversarial_runs;
        self.cancelled_adversarial_runs = carried.cancelled_adversarial_runs;
        self.has_tsf_ready_label = carried.has_tsf_ready_label;
        self.pending_explore = carried.pending_explore;
        self.quota_resume_explore = carried.quota_resume_explore;
        self.last_explored_body_sha256 = carried.last_explored_body_sha256;
        self.completed_explore_runs = carried.completed_explore_runs;
        self.cancelled_explore_runs = carried.cancelled_explore_runs;
        self.pending_decompose = carried.pending_decompose;
        self.pending_approve_plan = carried.pending_approve_plan;
        self.quota_resume_decompose = carried.quota_resume_decompose;
        self.last_halted_decompose = carried.last_halted_decompose;
        self.completed_decompose_runs = carried.completed_decompose_runs;
        self.decomposed_child_issues = carried.decomposed_child_issues;
        self.pending_adversarial_stage2 = carried.pending_adversarial_stage2;
        self.quota_resume_adversarial_stage2 = carried.quota_resume_adversarial_stage2;
        self.pending_automerge = carried.pending_automerge;
        self.pending_external_ci_gate = carried.pending_external_ci_gate;
        self.merged_commit_sha = carried.merged_commit_sha;
        self.pending_climb = carried.pending_climb;
        self.active_climb_name = carried.active_climb_name;
        self.active_climb_hypothesis = carried.active_climb_hypothesis;
        self.active_climb_changed_paths = carried.active_climb_changed_paths;
        self.wayfinder_mode = carried.wayfinder_mode;
        self.pending_wayfinder = carried.pending_wayfinder;
        self.awaiting_wayfinder_reply = carried.awaiting_wayfinder_reply;
        self.quota_resume_wayfinder = carried.quota_resume_wayfinder;
        self.last_halted_wayfinder = carried.last_halted_wayfinder;
        self.completed_wayfinder_runs = carried.completed_wayfinder_runs;
        self.wayfinder_spawned_issues = carried.wayfinder_spawned_issues;
        self.wayfinder_research_branch = carried.wayfinder_research_branch;
        self.wayfinder_ready_for_decompose = carried.wayfinder_ready_for_decompose;
        self.wayfinder_auto_decompose = carried.wayfinder_auto_decompose;
        self.last_wayfinder_initial_sha = carried.last_wayfinder_initial_sha;
        self.simplify_passes_this_epoch = carried.simplify_passes_this_epoch;
        self.simplified_keys = carried.simplified_keys;
        self.completed_simplify_runs = carried.completed_simplify_runs;
        self.arbiter_reworks_in_epoch = carried.arbiter_reworks_in_epoch;
        self.polish_rework_attempts_in_epoch = carried.polish_rework_attempts_in_epoch;
        self.last_green_check_sha = carried.last_green_check_sha;
        self.last_green_check_contract_sha256 = carried.last_green_check_contract_sha256;
        self.polish_attempted_this_epoch = carried.polish_attempted_this_epoch;
        self.optimized_keys = carried.optimized_keys;
        self.last_perf_evidence = carried.last_perf_evidence;
        self.last_green_check_base_sha = carried.last_green_check_base_sha;
        self.last_green_check_perf_sha = carried.last_green_check_perf_sha;
        self.last_green_check_toolchain_fp = carried.last_green_check_toolchain_fp;
        self.clean_rebase_carry_forward = carried.clean_rebase_carry_forward;
        self.pending_simplify = carried.pending_simplify;
        if self.feature_planning.is_none() {
            self.feature_planning = carried.feature_planning;
        }
    }

    fn export_carried_state(&self) -> WorkItemCarryOverState {
        WorkItemCarryOverState {
            mailbox: self.mailbox.clone(),
            received_signals: self.received_signals,
            last_delivery_id: self.last_delivery_id.clone(),
            active_head_sha: self.active_head_sha.clone(),
            last_base_sha: self.last_base_sha.clone(),
            last_pr_number: self.last_pr_number,
            last_issue_number: self.last_issue_number,
            last_check_conclusion: self.last_check_conclusion,
            last_fault_code: self.last_fault_code,
            completed_check_runs: self.completed_check_runs,
            cancelled_check_runs: self.cancelled_check_runs,
            halted: self.halted,
            epoch_id: self.epoch_id,
            rework_attempts_in_epoch: self.rework_attempts_in_epoch,
            consecutive_runner_faults: self.consecutive_runner_faults,
            seen_signatures_in_epoch: self.seen_signatures_in_epoch.clone(),
            pending_check: self.pending_check.clone(),
            phase_label: self.phase_label.clone(),
            branch_name: self.branch_name.clone(),
            open_blockers: self.open_blockers,
            prompt_rev: self.prompt_rev,
            issue_body_sha256: self.issue_body_sha256.clone(),
            completed_implement_runs: self.completed_implement_runs,
            pending_implement: self.pending_implement,
            awaiting_clarification: self.awaiting_clarification,
            pending_clarification_resumed: self.pending_clarification_resumed,
            pending_rejected_clarification: self.pending_rejected_clarification.clone(),
            quota_resume_at_ms: self.quota_resume_at_ms,
            last_auto_checked_sha: self.last_auto_checked_sha.clone(),
            stall_deadline_ms: self.stall_deadline_ms,
            stall_reminded: self.stall_reminded,
            stall_reminders_sent: self.stall_reminders_sent,
            continue_as_new_count: self.continue_as_new_count.saturating_add(1),
            pr_is_draft: self.pr_is_draft,
            has_tsf_review_label: self.has_tsf_review_label,
            last_coding_family: self.last_coding_family,
            reviewed_keys: self.reviewed_keys.clone(),
            pending_review: self.pending_review.clone(),
            pending_skip_review: self.pending_skip_review.clone(),
            pending_pr_rework: self.pending_pr_rework.clone(),
            quota_resume_review: self.quota_resume_review.clone(),
            arbiter_only_resume_sha: self.arbiter_only_resume_sha.clone(),
            last_review_conclusion: self.last_review_conclusion,
            last_review_blocking_count: self.last_review_blocking_count,
            last_review_findings: self.last_review_findings.clone(),
            completed_review_runs: self.completed_review_runs,
            cancelled_review_runs: self.cancelled_review_runs,
            paused: self.paused,
            project_paused: self.project_paused,
            completed_rework_runs: self.completed_rework_runs,
            cancelled_rework_runs: self.cancelled_rework_runs,
            conflict_rework_attempts_in_epoch: self.conflict_rework_attempts_in_epoch,
            last_failed_check: self.last_failed_check.clone(),
            pending_rework: self.pending_rework.clone(),
            quota_resume_rework: self.quota_resume_rework.clone(),
            last_halted_rework: self.last_halted_rework.clone(),
            pending_lifecycle_effects: self.pending_lifecycle_effects.clone(),
            companion_repos: self.companion_repos.clone(),
            pending_companion_checks: self.pending_companion_checks.clone(),
            pending_companion_reviews: self.pending_companion_reviews.clone(),
            pending_companion_adversarials: self.pending_companion_adversarials.clone(),
            pending_companion_adversarial_stage2: self.pending_companion_adversarial_stage2.clone(),
            pending_companion_skip_reviews: self.pending_companion_skip_reviews.clone(),
            pending_companion_skip_verifies: self.pending_companion_skip_verifies.clone(),
            verification_contract: self.verification_contract.clone(),
            contract_sha256: self.contract_sha256.clone(),
            last_proposed_change_kind: self.last_proposed_change_kind,
            force_human_merge: self.force_human_merge,
            adversarial_enabled: self.adversarial_enabled,
            adversarial_verified_keys: self.adversarial_verified_keys.clone(),
            pending_adversarial: self.pending_adversarial.clone(),
            pending_skip_verify: self.pending_skip_verify.clone(),
            last_adversarial_conclusion: self.last_adversarial_conclusion,
            completed_adversarial_runs: self.completed_adversarial_runs,
            cancelled_adversarial_runs: self.cancelled_adversarial_runs,
            has_tsf_ready_label: self.has_tsf_ready_label,
            pending_explore: self.pending_explore.clone(),
            quota_resume_explore: self.quota_resume_explore.clone(),
            last_explored_body_sha256: self.last_explored_body_sha256.clone(),
            completed_explore_runs: self.completed_explore_runs,
            cancelled_explore_runs: self.cancelled_explore_runs,
            pending_decompose: self.pending_decompose,
            pending_approve_plan: self.pending_approve_plan,
            quota_resume_decompose: self.quota_resume_decompose,
            last_halted_decompose: self.last_halted_decompose,
            completed_decompose_runs: self.completed_decompose_runs,
            decomposed_child_issues: self.decomposed_child_issues.clone(),
            pending_adversarial_stage2: self.pending_adversarial_stage2.clone(),
            quota_resume_adversarial_stage2: self.quota_resume_adversarial_stage2.clone(),
            pending_automerge: self.pending_automerge.clone(),
            pending_external_ci_gate: self.pending_external_ci_gate.clone(),
            merged_commit_sha: self.merged_commit_sha.clone(),
            pending_climb: self.pending_climb.clone(),
            active_climb_name: self.active_climb_name.clone(),
            active_climb_hypothesis: self.active_climb_hypothesis.clone(),
            active_climb_changed_paths: self.active_climb_changed_paths.clone(),
            wayfinder_mode: self.wayfinder_mode,
            pending_wayfinder: self.pending_wayfinder.clone(),
            awaiting_wayfinder_reply: self.awaiting_wayfinder_reply,
            quota_resume_wayfinder: self.quota_resume_wayfinder.clone(),
            last_halted_wayfinder: self.last_halted_wayfinder.clone(),
            completed_wayfinder_runs: self.completed_wayfinder_runs,
            wayfinder_spawned_issues: self.wayfinder_spawned_issues.clone(),
            wayfinder_research_branch: self.wayfinder_research_branch.clone(),
            wayfinder_ready_for_decompose: self.wayfinder_ready_for_decompose,
            wayfinder_auto_decompose: self.wayfinder_auto_decompose,
            last_wayfinder_initial_sha: self.last_wayfinder_initial_sha.clone(),
            simplify_passes_this_epoch: self.simplify_passes_this_epoch,
            simplified_keys: self.simplified_keys.clone(),
            completed_simplify_runs: self.completed_simplify_runs,
            arbiter_reworks_in_epoch: self.arbiter_reworks_in_epoch,
            polish_rework_attempts_in_epoch: self.polish_rework_attempts_in_epoch,
            last_green_check_sha: self.last_green_check_sha.clone(),
            last_green_check_contract_sha256: self.last_green_check_contract_sha256.clone(),
            polish_attempted_this_epoch: self.polish_attempted_this_epoch,
            optimized_keys: self.optimized_keys.clone(),
            last_perf_evidence: self.last_perf_evidence.clone(),
            last_green_check_base_sha: self.last_green_check_base_sha.clone(),
            last_green_check_perf_sha: self.last_green_check_perf_sha.clone(),
            last_green_check_toolchain_fp: self.last_green_check_toolchain_fp.clone(),
            feature_planning: self.feature_planning.clone(),
            clean_rebase_carry_forward: self.clean_rebase_carry_forward.clone(),
            pending_simplify: self.pending_simplify.clone(),
        }
    }

    pub(crate) fn enqueue_companion_check(&mut self, check: PendingCheck) {
        if let Some(existing) = self.pending_companion_checks.iter_mut().find(|c| {
            companion_target_matches(
                c.target_git_host.as_deref(),
                c.target_owner.as_deref(),
                c.target_repo.as_deref(),
                check.target_git_host.as_deref(),
                check.target_owner.as_deref(),
                check.target_repo.as_deref(),
            )
        }) {
            *existing = check;
            return;
        }
        // Replay-compatible wildcard reconciliation for legacy unqualified (`target_git_host: None`)
        // entries: matches `(None, Some(_))` or `(Some(_), None)` on the same `(owner, repo)`
        // identically to pre-P4H / `ff248e0` while keeping distinct `Some(a) != Some(b)` isolated!
        let incoming_has_host = check
            .target_git_host
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let compat_indices: Vec<usize> = self
            .pending_companion_checks
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let existing_has_host = c
                    .target_git_host
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                (!existing_has_host || !incoming_has_host)
                    && companion_target_matches_compat(
                        c.target_git_host.as_deref(),
                        c.target_owner.as_deref(),
                        c.target_repo.as_deref(),
                        check.target_git_host.as_deref(),
                        check.target_owner.as_deref(),
                        check.target_repo.as_deref(),
                    )
            })
            .map(|(i, _)| i)
            .collect();
        if compat_indices.len() == 1 {
            self.pending_companion_checks[compat_indices[0]] = check;
        } else {
            self.pending_companion_checks.push(check);
        }
    }

    pub(crate) fn primary_git_host(&self) -> String {
        let segs: Vec<&str> = self.workitem_id.split('/').collect();
        if matches!(
            segs.as_slice(),
            ["workitem", "v2", "pr", _, _, _] | ["workitem", "v2", "ticket", _, _, _, _]
        ) && let Ok(id) = tsf_policy::identity::WorkItemIdentity::from_workflow_id(&self.workitem_id)
        {
            return id.repository().git_host.as_str().to_string();
        }
        "github".to_string()
    }

    pub(crate) fn effective_target_host(&self, host: Option<&str>) -> String {
        host.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.primary_git_host())
    }

    pub(crate) fn target_identity_matches(
        &self,
        a_host: Option<&str>,
        a_owner: Option<&str>,
        a_repo: Option<&str>,
        b_host: Option<&str>,
        b_owner: Option<&str>,
        b_repo: Option<&str>,
    ) -> bool {
        let ao = a_owner.unwrap_or(&self.primary_owner);
        let ar = a_repo.unwrap_or(&self.primary_repo);
        let bo = b_owner.unwrap_or(&self.primary_owner);
        let br = b_repo.unwrap_or(&self.primary_repo);
        ao.eq_ignore_ascii_case(bo)
            && ar.eq_ignore_ascii_case(br)
            && self.effective_target_host(a_host) == self.effective_target_host(b_host)
    }

    pub(crate) fn mailbox_has_companion_signals(&self) -> bool {
        self.mailbox.iter().any(|sig| {
            sig.source_owner.is_some() || sig.source_repo.is_some() || sig.source_git_host.is_some()
        })
    }

    pub(crate) fn mailbox_needs_companion_downstream_queues(&self) -> bool {
        self.mailbox_has_companion_signals()
            || !self.pending_companion_checks.is_empty()
            || !self.pending_companion_reviews.is_empty()
            || !self.pending_companion_adversarials.is_empty()
            || !self.pending_companion_adversarial_stage2.is_empty()
    }

    /// Clear verification queues for `/tsf pause` (matches `f776baa` pause semantics plus
    /// newly introduced companion downstream queues, which are empty on `f776baa` replay).
    pub(crate) fn clear_pending_verification_for_pause(&mut self) {
        self.pending_check = None;
        self.pending_simplify = None;
        self.pending_companion_checks.clear();
        self.pending_adversarial = None;
        self.pending_companion_adversarials.clear();
        self.pending_adversarial_stage2 = None;
        self.pending_companion_adversarial_stage2.clear();
        self.pending_automerge = None;
        self.pending_external_ci_gate = None;
        self.pending_review = None;
        self.pending_companion_reviews.clear();
    }

    /// Clear verification queues for `/tsf rework`, human `changes_requested`, and conflict
    /// rework. Gated by `companion_downstream_queues` so `f776baa` replay preserves
    /// `pending_companion_checks` identically.
    pub(crate) fn clear_pending_verification_for_rework(
        &mut self,
        companion_downstream_queues: bool,
    ) {
        self.pending_check = None;
        self.pending_simplify = None;
        self.pending_adversarial = None;
        self.pending_adversarial_stage2 = None;
        self.pending_automerge = None;
        self.pending_external_ci_gate = None;
        self.pending_review = None;
        if companion_downstream_queues {
            self.pending_companion_checks.clear();
            self.pending_companion_adversarials.clear();
            self.pending_companion_adversarial_stage2.clear();
            self.pending_companion_reviews.clear();
        }
    }

    /// Clear verification queues for issue-body / verification-contract edit reworks.
    /// Gated by `companion_downstream_queues` so `f776baa` replay preserves exact legacy fields.
    pub(crate) fn clear_pending_verification_for_edit_rework(
        &mut self,
        companion_downstream_queues: bool,
    ) {
        self.pending_check = None;
        self.pending_simplify = None;
        self.pending_adversarial = None;
        self.pending_review = None;
        if companion_downstream_queues {
            self.pending_companion_checks.clear();
            self.pending_adversarial_stage2 = None;
            self.pending_automerge = None;
            self.pending_external_ci_gate = None;
            self.pending_companion_adversarials.clear();
            self.pending_companion_adversarial_stage2.clear();
            self.pending_companion_reviews.clear();
        }
    }

    /// Return `true` when a quota-paused Review or Stage-2 task at `saved_head_sha` has been
    /// superseded by a newer revision on the same repository (either in `companion_repos` /
    /// `active_head_sha` or already queued for verification), so restoring it would overwrite
    /// or re-run stale verification (`P4H` Round-23 P2-1).
    pub(crate) fn is_saved_verification_superseded(
        &self,
        target_git_host: Option<&str>,
        target_owner: Option<&str>,
        target_repo: Option<&str>,
        saved_head_sha: &str,
        is_stage2: bool,
    ) -> bool {
        let is_companion = target_git_host.is_some()
            || target_owner.is_some_and(|o| !o.eq_ignore_ascii_case(&self.primary_owner))
            || target_repo.is_some_and(|r| !r.eq_ignore_ascii_case(&self.primary_repo));
        if is_companion {
            let eff_owner = target_owner.unwrap_or(&self.primary_owner);
            let eff_repo = target_repo.unwrap_or(&self.primary_repo);
            if let Some(comp) = self.get_companion_repo(target_git_host, eff_owner, eff_repo)
                && comp
                    .active_head_sha
                    .as_deref()
                    .is_some_and(|cur| !cur.is_empty() && cur != saved_head_sha)
            {
                return true;
            }
        } else if self
            .active_head_sha
            .as_deref()
            .is_some_and(|cur| !cur.is_empty() && cur != saved_head_sha)
        {
            return true;
        }
        let target_matches = |h: Option<&str>, o: Option<&str>, r: Option<&str>| {
            self.target_identity_matches(h, o, r, target_git_host, target_owner, target_repo)
        };
        if self.pending_check.as_ref().is_some_and(|c| {
            target_matches(
                c.target_git_host.as_deref(),
                c.target_owner.as_deref(),
                c.target_repo.as_deref(),
            ) && c.head_sha != saved_head_sha
        }) || self.pending_companion_checks.iter().any(|c| {
            target_matches(
                c.target_git_host.as_deref(),
                c.target_owner.as_deref(),
                c.target_repo.as_deref(),
            ) && c.head_sha != saved_head_sha
        }) {
            return true;
        }
        if is_stage2 {
            self.pending_adversarial_stage2.as_ref().is_some_and(|a| {
                target_matches(
                    a.target_git_host.as_deref(),
                    a.target_owner.as_deref(),
                    a.target_repo.as_deref(),
                )
            }) || self.pending_companion_adversarial_stage2.iter().any(|a| {
                target_matches(
                    a.target_git_host.as_deref(),
                    a.target_owner.as_deref(),
                    a.target_repo.as_deref(),
                )
            })
        } else {
            self.pending_review.as_ref().is_some_and(|r| {
                target_matches(
                    r.target_git_host.as_deref(),
                    r.target_owner.as_deref(),
                    r.target_repo.as_deref(),
                )
            }) || self.pending_companion_reviews.iter().any(|r| {
                target_matches(
                    r.target_git_host.as_deref(),
                    r.target_owner.as_deref(),
                    r.target_repo.as_deref(),
                )
            })
        }
    }

    pub(crate) fn enqueue_pending_review(&mut self, rev: PendingReview, companion_queues: bool) {
        if !companion_queues || !rev.is_companion(&self.primary_owner, &self.primary_repo) {
            self.pending_review = Some(rev);
            return;
        }
        if let Some(existing) = self.pending_companion_reviews.iter_mut().find(|r| {
            companion_target_matches(
                r.target_git_host.as_deref(),
                r.target_owner.as_deref(),
                r.target_repo.as_deref(),
                rev.target_git_host.as_deref(),
                rev.target_owner.as_deref(),
                rev.target_repo.as_deref(),
            )
        }) {
            *existing = rev;
        } else {
            self.pending_companion_reviews.push(rev);
        }
    }

    pub(crate) fn enqueue_pending_adversarial(
        &mut self,
        adv: PendingAdversarial,
        companion_queues: bool,
    ) {
        if !companion_queues || !adv.is_companion(&self.primary_owner, &self.primary_repo) {
            self.pending_adversarial = Some(adv);
            return;
        }
        if let Some(existing) = self.pending_companion_adversarials.iter_mut().find(|a| {
            companion_target_matches(
                a.target_git_host.as_deref(),
                a.target_owner.as_deref(),
                a.target_repo.as_deref(),
                adv.target_git_host.as_deref(),
                adv.target_owner.as_deref(),
                adv.target_repo.as_deref(),
            )
        }) {
            *existing = adv;
        } else {
            self.pending_companion_adversarials.push(adv);
        }
    }

    pub(crate) fn enqueue_pending_adversarial_stage2(
        &mut self,
        adv: PendingAdversarial,
        companion_queues: bool,
    ) {
        if !companion_queues || !adv.is_companion(&self.primary_owner, &self.primary_repo) {
            self.pending_adversarial_stage2 = Some(adv);
            return;
        }
        if let Some(existing) = self
            .pending_companion_adversarial_stage2
            .iter_mut()
            .find(|a| {
                companion_target_matches(
                    a.target_git_host.as_deref(),
                    a.target_owner.as_deref(),
                    a.target_repo.as_deref(),
                    adv.target_git_host.as_deref(),
                    adv.target_owner.as_deref(),
                    adv.target_repo.as_deref(),
                )
            })
        {
            *existing = adv;
        } else {
            self.pending_companion_adversarial_stage2.push(adv);
        }
    }

    pub(crate) fn enqueue_pending_skip_review(
        &mut self,
        skip: PendingSkipReview,
        companion_queues: bool,
    ) {
        if !companion_queues || !skip.is_companion(&self.primary_owner, &self.primary_repo) {
            self.pending_skip_review = Some(skip);
            return;
        }
        if let Some(existing) = self.pending_companion_skip_reviews.iter_mut().find(|s| {
            companion_target_matches(
                s.target_git_host.as_deref(),
                s.target_owner.as_deref(),
                s.target_repo.as_deref(),
                skip.target_git_host.as_deref(),
                skip.target_owner.as_deref(),
                skip.target_repo.as_deref(),
            )
        }) {
            *existing = skip;
        } else {
            self.pending_companion_skip_reviews.push(skip);
        }
    }

    pub(crate) fn enqueue_pending_skip_verify(
        &mut self,
        skip: PendingSkipVerify,
        companion_queues: bool,
    ) {
        if !companion_queues || !skip.is_companion(&self.primary_owner, &self.primary_repo) {
            self.pending_skip_verify = Some(skip);
            return;
        }
        if let Some(existing) = self.pending_companion_skip_verifies.iter_mut().find(|s| {
            companion_target_matches(
                s.target_git_host.as_deref(),
                s.target_owner.as_deref(),
                s.target_repo.as_deref(),
                skip.target_git_host.as_deref(),
                skip.target_owner.as_deref(),
                skip.target_repo.as_deref(),
            )
        }) {
            *existing = skip;
        } else {
            self.pending_companion_skip_verifies.push(skip);
        }
    }

    pub(crate) fn resolve_companion_state_key(
        &self,
        git_host: Option<&str>,
        owner: &str,
        repo: &str,
    ) -> String {
        let bare = format!("{owner}/{repo}");
        if let Some(host) = git_host.map(str::trim).filter(|s| !s.is_empty()) {
            let qualified = format!("{host}:{owner}/{repo}");
            if self.companion_repos.contains_key(&qualified) {
                return qualified;
            }
            if let Some(legacy) = self.companion_repos.get(&bare)
                && legacy.git_host.as_deref().is_none_or(|h| h == host)
            {
                return bare;
            }
            qualified
        } else {
            if self.companion_repos.contains_key(&bare) {
                return bare;
            }
            let matching: Vec<&String> = self
                .companion_repos
                .iter()
                .filter(|(_, state)| {
                    state.owner.eq_ignore_ascii_case(owner)
                        && state.repo.eq_ignore_ascii_case(repo)
                })
                .map(|(k, _)| k)
                .collect();
            if matching.len() == 1 {
                matching[0].clone()
            } else {
                bare
            }
        }
    }

    pub(crate) fn get_companion_repo(
        &self,
        git_host: Option<&str>,
        owner: &str,
        repo: &str,
    ) -> Option<&CompanionWorkItemState> {
        let key = self.resolve_companion_state_key(git_host, owner, repo);
        self.companion_repos.get(&key)
    }
}

pub(crate) fn companion_target_matches(
    a_host: Option<&str>,
    a_owner: Option<&str>,
    a_repo: Option<&str>,
    b_host: Option<&str>,
    b_owner: Option<&str>,
    b_repo: Option<&str>,
) -> bool {
    let owners_match = match (a_owner, b_owner) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    let repos_match = match (a_repo, b_repo) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    let hosts_match = match (
        a_host.map(str::trim).filter(|s| !s.is_empty()),
        b_host.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => a == b,
        (None, None) => true,
        _ => false,
    };
    owners_match && repos_match && hosts_match
}

pub(crate) fn companion_target_matches_compat(
    a_host: Option<&str>,
    a_owner: Option<&str>,
    a_repo: Option<&str>,
    b_host: Option<&str>,
    b_owner: Option<&str>,
    b_repo: Option<&str>,
) -> bool {
    let owners_match = match (a_owner, b_owner) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    let repos_match = match (a_repo, b_repo) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    let hosts_match = match (
        a_host.map(str::trim).filter(|s| !s.is_empty()),
        b_host.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => a == b,
        // Legacy unqualified (`None`) matches any host for the same `(owner, repo)` so
        // pre-upgrade `ff248e0` and `3456406` histories BOTH replay identically while
        // distinct `Some(a) != Some(b)` stay strictly isolated!
        (None, _) | (_, None) => true,
    };
    owners_match && repos_match && hosts_match
}

impl WorkItemWorkflow {

    fn snapshot_state(&self, fallback_kind: WorkItemKind) -> WorkItemWorkflowSnapshot {
        let phase_label = if self.phase_label.is_empty() {
            if self.closed {
                "completed".into()
            } else if self.halted {
                "halted".into()
            } else {
                "idle".into()
            }
        } else {
            self.phase_label.clone()
        };
        WorkItemWorkflowSnapshot {
            workitem_id: self.workitem_id.clone(),
            kind: self.kind.unwrap_or(fallback_kind),
            received_signals: self.received_signals,
            last_delivery_id: self.last_delivery_id.clone(),
            closed: self.closed,
            active_head_sha: self.active_head_sha.clone(),
            last_check_conclusion: self.last_check_conclusion,
            last_fault_code: self.last_fault_code,
            completed_check_runs: self.completed_check_runs,
            cancelled_check_runs: self.cancelled_check_runs,
            halted: self.halted,
            epoch_id: self.epoch_id,
            rework_attempts_in_epoch: self.rework_attempts_in_epoch,
            phase_label,
            pr_number: self.last_pr_number,
            branch_name: self.branch_name.clone(),
            open_blockers: self.open_blockers,
            prompt_rev: self.prompt_rev,
            issue_body_sha256: self.issue_body_sha256.clone(),
            completed_implement_runs: self.completed_implement_runs,
            awaiting_clarification: self.awaiting_clarification,
            quota_resume_at_ms: self.quota_resume_at_ms,
            stall_deadline_ms: self.stall_deadline_ms,
            stall_reminders_sent: self.stall_reminders_sent,
            continue_as_new_count: self.continue_as_new_count,
            last_review_conclusion: self.last_review_conclusion,
            last_review_blocking_count: self.last_review_blocking_count,
            completed_review_runs: self.completed_review_runs,
            cancelled_review_runs: self.cancelled_review_runs,
            paused: self.paused,
            project_paused: self.project_paused,
            completed_rework_runs: self.completed_rework_runs,
            cancelled_rework_runs: self.cancelled_rework_runs,
            inception: self.inception_state.clone(),
            contract_sha256: self.contract_sha256.clone(),
            force_human_merge: self.force_human_merge,
            last_adversarial_conclusion: self.last_adversarial_conclusion,
            completed_adversarial_runs: self.completed_adversarial_runs,
            cancelled_adversarial_runs: self.cancelled_adversarial_runs,
            completed_explore_runs: self.completed_explore_runs,
            cancelled_explore_runs: self.cancelled_explore_runs,
            completed_decompose_runs: self.completed_decompose_runs,
            decomposed_child_issues: self.decomposed_child_issues.clone(),
            merged_commit_sha: self.merged_commit_sha.clone(),
            active_climb_name: self.active_climb_name.clone(),
            wayfinder_mode: self.wayfinder_mode,
            completed_wayfinder_runs: self.completed_wayfinder_runs,
            wayfinder_spawned_issues: self.wayfinder_spawned_issues.clone(),
            wayfinder_research_branch: self.wayfinder_research_branch.clone(),
            wayfinder_ready_for_decompose: self.wayfinder_ready_for_decompose,
            wayfinder_auto_decompose: self.wayfinder_auto_decompose,
            simplify_passes_this_epoch: self.simplify_passes_this_epoch,
            completed_simplify_runs: self.completed_simplify_runs,
            arbiter_reworks_in_epoch: self.arbiter_reworks_in_epoch,
            polish_rework_attempts_in_epoch: self.polish_rework_attempts_in_epoch,
        }
    }
}

#[workflow_methods]
impl WorkItemWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: WorkItemWorkflowInput,
    ) -> WorkflowResult<WorkItemWorkflowSnapshot> {
        if input.kind == WorkItemKind::Inception {
            return inception::run_inception(ctx, input).await;
        }
        if input.kind == WorkItemKind::PublicRelease {
            return public_release::run_public_release_workitem(ctx, input).await;
        }

        let initial_kind = input.kind;
        let checks_enabled =
            input.enable_check_execution || input.coordinator_workflow_id.is_some();
        let implement_enabled = input.enable_implement_execution;
        let rework_enabled = input.enable_rework_execution;
        let can_threshold = input
            .continue_as_new_event_threshold
            .unwrap_or(DEFAULT_CONTINUE_AS_NEW_EVENTS)
            .max(1);

        ctx.state_mut(|s| {
            s.workitem_id = input.workitem_id.clone();
            s.primary_owner = input.owner.clone();
            s.primary_repo = input.repo.clone();
            s.kind = Some(initial_kind);
            s.autonomy_mode = Some(input.autonomy_mode);
            s.explore_enabled = input.enable_explore_execution;
            s.pr_is_draft = initial_kind.is_ticket_workitem();
            s.operator_login = if input.operator_login.is_empty() {
                DEFAULT_OPERATOR_LOGIN.into()
            } else {
                input.operator_login.clone()
            };
            if let Some(carried) = input.carried_state.clone() {
                s.restore_carried_state(carried);
            }
            if s.epoch_id == 0 {
                s.epoch_id = 1;
            }
            if s.phase_label.is_empty() {
                s.phase_label = "idle".into();
            }
        });

        loop {
            // Proactive `Continue-As-New` at a clean quiescent boundary (zero active child Runs)
            // when history reaches >= 500 events (or configured threshold) or server suggests it (Spec §1.2).
            let should_can = !ctx.state(|s| s.closed)
                && (ctx.history_length() >= can_threshold || ctx.continue_as_new_suggested());
            if should_can {
                let carried = ctx.state(Self::export_carried_state);
                let mut next_input = input.clone();
                next_input.carried_state = Some(carried);
                return Err(ctx
                    .continue_as_new(next_input, ContinueAsNewOptions::default())
                    .unwrap_err());
            }

            if !wait_while_project_paused(ctx).await? {
                break;
            }

            let has_immediate_work = ctx.state(Self::has_immediate_work);

            if !has_immediate_work {
                if let Some(stall_deadline_ms) = ctx.state(|s| s.stall_deadline_ms) {
                    let now_ms = deterministic_workflow_time_ms(ctx);
                    let wait_ms = stall_deadline_ms.saturating_sub(now_ms);
                    let timer_fut = ctx.timer(Duration::from_millis(wait_ms));
                    let wakeup_fut = ctx.wait_condition(Self::has_immediate_work);

                    if matches!(
                        race_biased(timer_fut, wakeup_fut).await,
                        RaceOutcome::First(_)
                    ) {
                        let (issue_num, pr_number, head_sha, base_sha, operator_login, epoch_id) =
                            ctx.state_mut(|s| {
                                s.stall_deadline_ms = None;
                                s.stall_reminded = true;
                                s.stall_reminders_sent = s.stall_reminders_sent.saturating_add(1);
                                (
                                    s.resolve_issue_number(None).unwrap_or(0),
                                    s.resolve_pr_number(None),
                                    s.active_head_sha.clone(),
                                    s.last_base_sha.clone(),
                                    s.operator_login.clone(),
                                    s.epoch_id,
                                )
                            });
                        if implement_enabled {
                            let run_id = allocate_deterministic_run_id(ctx);
                            if issue_num > 0 {
                                publish_implement_effects(
                                    ctx,
                                    PublishImplementEffectsInput {
                                        run_id,
                                        workitem_id: input.workitem_id.clone(),
                                        project_id: input.project_id.clone(),
                                        owner: input.owner.clone(),
                                        repo: input.repo.clone(),
                                        issue_number: issue_num,
                                        epoch_id,
                                        pool: input.default_pool,
                                        task_role: None,
                                        harness: None,
                                        model: None,
                                        duration_ms: 0,
                                        started_at_ms: 0,
                                        finished_at_ms: 0,
                                        usage: UsageStats::default(),
                                        effect: ImplementEffectKind::StallReminder {
                                            pr_number,
                                            head_sha,
                                            operator_login,
                                            stall_secs: input.timing.stall_deadline_secs,
                                        },
                                    },
                                )
                                .await?;
                            } else if let Some(pr_num) = pr_number {
                                publish_review_effects(
                                    ctx,
                                    PublishReviewEffectsInput {
                                        run_id,
                                        workitem_id: input.workitem_id.clone(),
                                        project_id: input.project_id.clone(),
                                        owner: input.owner.clone(),
                                        repo: input.repo.clone(),
                                        git_host: None,
                                        kind: initial_kind,
                                        pr_number: pr_num,
                                        issue_number: None,
                                        head_sha: head_sha.unwrap_or_default(),
                                        base_sha: base_sha.unwrap_or_default(),
                                        epoch_id,
                                        pool: input.default_pool,
                                        harness: None,
                                        model: None,
                                        duration_ms: 0,
                                        started_at_ms: 0,
                                        finished_at_ms: 0,
                                        usage: UsageStats::default(),
                                        effect: ReviewEffectKind::StallReminder {
                                            operator_login,
                                            waking_hours: DEFAULT_STALL_WAKING_HOURS,
                                        },
                                    },
                                )
                                .await?;
                            }
                        }
                        continue;
                    }
                } else {
                    ctx.wait_condition(Self::has_immediate_work).await?;
                }
            }

            let mailbox_companion_queues =
                ctx.state(|s| s.mailbox_needs_companion_downstream_queues())
                    && ctx.patched(P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
            let mailbox_rework_budget_v2 =
                ctx.state(|s| s.mailbox_has_conflict_rework_signal(rework_enabled))
                    && ctx.patched(REWORK_BUDGET_V2_PATCH);
            let epoch_before_mailbox = ctx.state(|s| s.epoch_id);
            ctx.state_mut(|s| {
                s.process_mailbox_with_rework_opts_v3(
                    checks_enabled,
                    implement_enabled,
                    rework_enabled,
                    ActiveChildRun::None,
                    true,
                    mailbox_companion_queues,
                    false,
                    mailbox_rework_budget_v2,
                );
            });
            // Fix #62b: When a mailbox trigger starts a new epoch (e.g. `/tsf retry` or a fresh
            // human push/review), clear any stale transient `force_human_merge` latch from an
            // earlier epoch while always preserving `force_human_merge = true` for Retro PRs
            // (and allowing `Check` to re-latch it if the current diff still relaxes `.tsf.toml`).
            let should_clear_transient_fhm = ctx.state(|s| {
                s.epoch_id > epoch_before_mailbox
                    && s.force_human_merge
                    && !tsf_policy::readiness::is_retro_branch_or_pr(s.branch_name.as_deref(), None)
            }) && ctx.patched("fix-reset-transient-force-human-merge-v1");
            if should_clear_transient_fhm {
                ctx.state_mut(|s| {
                    s.force_human_merge = false;
                });
            }

            if ctx.state(|s| s.closed) {
                break;
            }

            // 0. Drain queued lifecycle publication effects (`ReworkCapReached`, `OperatorPaused`,
            //    `ClearLabels`, `BlockerClosedEscalation`).
            let lifecycle_effects =
                ctx.state_mut(|s| std::mem::take(&mut s.pending_lifecycle_effects));
            if implement_enabled || rework_enabled {
                for eff in lifecycle_effects {
                    let run_id = allocate_deterministic_run_id(ctx);
                    let (epoch_id, operator_login) =
                        ctx.state(|s| (s.epoch_id, s.operator_login.clone()));
                    let (issue_number, kind) = match eff {
                        PendingLifecycleEffect::ReworkCapReached {
                            issue_number,
                            pr_number,
                            triggering_fault,
                            attempts,
                            max_attempts,
                        } => (
                            issue_number,
                            ImplementEffectKind::ReworkCapReached {
                                pr_number,
                                triggering_fault,
                                attempts,
                                max_attempts,
                                operator_login,
                            },
                        ),
                        PendingLifecycleEffect::OperatorPaused {
                            issue_number,
                            pr_number,
                        } => (
                            issue_number,
                            ImplementEffectKind::OperatorPaused { pr_number },
                        ),
                        PendingLifecycleEffect::ClearLabels {
                            issue_number,
                            pr_number,
                            labels,
                            status_message,
                        } => (
                            issue_number,
                            ImplementEffectKind::ClearLabels {
                                pr_number,
                                labels,
                                status_message,
                            },
                        ),
                        PendingLifecycleEffect::BlockerClosedEscalation {
                            issue_number,
                            blocker_issue_number,
                            reason,
                        } => (
                            issue_number,
                            ImplementEffectKind::BlockerClosedEscalation {
                                blocker_issue_number,
                                reason,
                                operator_login,
                            },
                        ),
                    };
                    publish_implement_effects(
                        ctx,
                        PublishImplementEffectsInput {
                            run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            issue_number,
                            epoch_id,
                            pool: input.default_pool,
                            task_role: None,
                            harness: None,
                            model: None,
                            duration_ms: 0,
                            started_at_ms: 0,
                            finished_at_ms: 0,
                            usage: UsageStats::default(),
                            effect: kind,
                        },
                    )
                    .await?;
                }
            }

            // 1. Emit quiet pinned-comment notice if a stale HITL clarification reply was rejected.
            if let Some(rejected) = ctx.state_mut(|s| s.pending_rejected_clarification.take()) {
                let run_id = allocate_deterministic_run_id(ctx);
                let epoch_id = ctx.state(|s| s.epoch_id);
                publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: rejected.issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: None,
                        harness: None,
                        model: None,
                        duration_ms: 0,
                        started_at_ms: 0,
                        finished_at_ms: 0,
                        usage: UsageStats::default(),
                        effect: ImplementEffectKind::ClarificationReplyRejected {
                            expected_prompt_rev: rejected.expected_prompt_rev,
                            observed_prompt_rev: rejected.observed_prompt_rev,
                            reason: rejected.reason,
                        },
                    },
                )
                .await?;
            }

            // 2. Remove `needs-human` label when a valid clarification reply / ticket edit resumed work.
            if let Some(issue_num) = ctx.state_mut(|s| s.pending_clarification_resumed.take()) {
                let run_id = allocate_deterministic_run_id(ctx);
                let epoch_id = ctx.state(|s| s.epoch_id);
                publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: issue_num,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: None,
                        harness: None,
                        model: None,
                        duration_ms: 0,
                        started_at_ms: 0,
                        finished_at_ms: 0,
                        usage: UsageStats::default(),
                        effect: ImplementEffectKind::ClarificationResumed,
                    },
                )
                .await?;
            }

            // 3. Priority: run Check Brake before AutomatedReview / Implement if a Check is queued.
            let next_check = ctx.state_mut(|s| {
                s.pending_check.take().or_else(|| {
                    if s.pending_companion_checks.is_empty() {
                        None
                    } else {
                        Some(s.pending_companion_checks.remove(0))
                    }
                })
            });
            if let Some(pending) = next_check {
                let checked_target_owner = pending.target_owner.clone();
                let checked_target_repo = pending.target_repo.clone();
                let checked_target_git_host = pending.target_git_host.clone();
                let checked_is_companion = pending.is_companion(&input.owner, &input.repo);
                let checked_pr = pending.pr_number;
                let checked_head_sha = pending.head_sha.clone();
                let checked_base_sha = pending.base_sha.clone();

                let completed_checks_before = ctx.state(|s| s.completed_check_runs);
                ctx.state_mut(|s| {
                    s.phase_label = "running_check".into();
                    s.stall_deadline_ms = None;
                });
                let skipped_redundant_green_check =
                    run_check_with_six_gate_triage(ctx, &input, pending).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                let check_superseded_or_cancelled = ctx.state(|s| {
                    s.completed_check_runs == completed_checks_before
                        || s.pending_rework.is_some()
                        || s.pending_pr_rework.is_some()
                        || s.pending_check.is_some()
                });
                if implement_enabled || rework_enabled {
                    let now_ms = deterministic_workflow_time_ms(ctx);
                    // ADR-0008 `AutoUpgrade` replay safety: `main` v1 scheduled an immediate
                    // `stall_deadline_ms` `ctx.timer` after `Check` passed on `Delivery`, whereas
                    // M5/M6 inserted `AutomatedReview` (`fetch_review_context` -> child `RunWorkflow`
                    // -> `publish_review_effects`) and automated `Rework`.
                    if ctx.patched("m5-post-check-review-and-rework") {
                        let mut skip_downstream_after_cancel = check_superseded_or_cancelled
                            && ctx.patched("fix-cancelled-check-skip-downstream-v1");
                        // Fix #44: Brake-only `/tsf retry` can skip a redundant already-green
                        // `tsf/check` without incrementing `completed_check_runs`; that is NOT a
                        // cancellation, so still enqueue downstream `AdversarialVerify`/`Review`
                        // unless an operator rework/check superseded it in the meantime.
                        if skip_downstream_after_cancel
                            && skipped_redundant_green_check
                            && ctx.state(|s| {
                                s.pending_rework.is_none()
                                    && s.pending_pr_rework.is_none()
                                    && s.pending_check.is_none()
                            })
                            && ctx.patched("fix-skip-redundant-check-enqueue-downstream-v1")
                        {
                            skip_downstream_after_cancel = false;
                        }
                        let p2b_adversarial = ctx.patched("p2b-post-check-adversarial-verify");
                        let p4h_qualified_review_keys =
                            ctx.patched(P4H_PROVIDER_QUALIFIED_REVIEW_KEYS_PATCH);
                        let p4h_companion_downstream_queues =
                            ctx.patched(P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                        let autonomous_wayfinder_docs_pr = initial_kind == WorkItemKind::PrReview
                            && input.autonomy_mode == AutonomyMode::AutonomousSquash
                            && ctx.state(|s| {
                                tsf_policy::readiness::is_wayfinder_docs_branch(
                                    s.branch_name.as_deref(),
                                )
                            })
                            && ctx.patched("fix-autonomous-wayfinder-docs-pr-merge-v1");
                        let mut retry_automerge_candidate: Option<(u64, String, Option<String>)> =
                            None;
                        let mut pre_brake_simplify_candidate: Option<PendingSimplify> = None;
                        let mut check_failed_rework_candidate: Option<FailedCheckContext> = None;
                        ctx.state_mut(|s| {
                            if s.paused || skip_downstream_after_cancel {
                                return;
                            }
                            if s.last_check_conclusion == Some(CheckRunConclusion::Success)
                                && !s.halted
                                && !s.awaiting_clarification
                                && (s.quota_resume_at_ms.is_none()
                                    || (p4h_companion_downstream_queues && checked_is_companion))
                            {
                                let (pr_num, head_sha, base_sha) = if checked_is_companion {
                                    (checked_pr, Some(checked_head_sha), checked_base_sha)
                                } else {
                                    (
                                        s.resolve_pr_number(None),
                                        s.active_head_sha.clone(),
                                        s.last_base_sha.clone(),
                                    )
                                };
                                match initial_kind {
                                    WorkItemKind::Delivery | WorkItemKind::Planning => {
                                        if implement_enabled
                                            && let (Some(pr), Some(sha)) = (pr_num, head_sha)
                                        {
                                            let require_adv = p2b_adversarial
                                                && (s.adversarial_enabled
                                                    || input.autonomy_mode
                                                        == AutonomyMode::AutonomousSquash
                                                    || s.active_climb_name.is_some());
                                            let key_host = p4h_qualified_review_keys
                                                .then_some(checked_target_git_host.as_deref())
                                                .flatten();
                                            let adv_key =
                                                scoped_adversarial_idempotency_key_with_host(
                                                    key_host,
                                                    checked_target_owner.as_deref(),
                                                    checked_target_repo.as_deref(),
                                                    &input.owner,
                                                    &input.repo,
                                                    pr,
                                                    &sha,
                                                );
                                            let already_adv =
                                                s.adversarial_verified_keys.contains(&adv_key);
                                            let rev_key = scoped_review_idempotency_key_with_host(
                                                key_host,
                                                checked_target_owner.as_deref(),
                                                checked_target_repo.as_deref(),
                                                &input.owner,
                                                &input.repo,
                                                pr,
                                                &sha,
                                            );
                                            let already_rev = s.reviewed_keys.contains(&rev_key);
                                            let is_retro = tsf_policy::readiness::is_retro_branch_or_pr(
                                                s.branch_name.as_deref(),
                                                None,
                                            );
                                            let has_eligible_perf_guard = s
                                                .last_perf_evidence
                                                .as_ref()
                                                .is_some_and(|ev| {
                                                    ev.optimize_enabled
                                                        && (ev.head_sha.trim().is_empty()
                                                            || ev.head_sha.trim() == sha)
                                                        && (!ev.eligible_optimize_guards.is_empty()
                                                            || ev
                                                                .results
                                                                .iter()
                                                                .any(|r| r.optimize_eligible))
                                                });
                                            let can_pre_brake_simplify = !checked_is_companion
                                                && input.enable_implement_execution
                                                && input.enable_rework_execution
                                                && !is_retro
                                                && s.active_climb_name.is_none()
                                                && !s.polish_attempted_this_epoch
                                                && !has_eligible_perf_guard
                                                && s.simplify_passes_this_epoch
                                                    < MAX_SIMPLIFY_PASSES_PER_EPOCH
                                                && !s.simplified_keys.contains(&rev_key)
                                                && s.clean_rebase_carry_forward.is_none()
                                                && !already_adv
                                                && !already_rev;
                                            if can_pre_brake_simplify {
                                                pre_brake_simplify_candidate =
                                                    Some(PendingSimplify {
                                                        pr_number: pr,
                                                        head_sha: sha.clone(),
                                                        base_sha: base_sha.clone(),
                                                        issue_number: s.resolve_issue_number(None),
                                                    });
                                            }
                                            if require_adv && !already_adv {
                                                s.enqueue_pending_adversarial(
                                                    PendingAdversarial {
                                                        pr_number: pr,
                                                        head_sha: sha,
                                                        base_sha,
                                                        issue_number: s.resolve_issue_number(None),
                                                        force: false,
                                                        target_owner: checked_target_owner,
                                                        target_repo: checked_target_repo,
                                                        target_git_host: checked_target_git_host,
                                                    },
                                                    p4h_companion_downstream_queues,
                                                );
                                            } else if !already_rev {
                                                s.enqueue_pending_review(
                                                    PendingReview {
                                                        pr_number: pr,
                                                        head_sha: sha,
                                                        base_sha,
                                                        issue_number: s.resolve_issue_number(None),
                                                        force: false,
                                                        target_owner: checked_target_owner,
                                                        target_repo: checked_target_repo,
                                                        target_git_host: checked_target_git_host,
                                                    },
                                                    p4h_companion_downstream_queues,
                                                );
                                            } else if matches!(
                                                s.last_review_conclusion,
                                                Some(
                                                    CheckRunConclusion::Success
                                                        | CheckRunConclusion::Neutral
                                                )
                                            ) {
                                                if input.autonomy_mode == AutonomyMode::HumanMerge
                                                    || s.force_human_merge
                                                {
                                                    s.phase_label = "awaiting_human_review".into();
                                                    s.stall_deadline_ms =
                                                        compute_review_stall_deadline_ms(
                                                            now_ms,
                                                            input.timing.stall_deadline_secs,
                                                        );
                                                    s.stall_reminded = false;
                                                } else if !checked_is_companion
                                                    && s.active_climb_name.is_none()
                                                {
                                                    retry_automerge_candidate =
                                                        Some((pr, sha, base_sha));
                                                }
                                            }
                                        }
                                    }
                                    WorkItemKind::PrReview => {
                                        let should_review = !s.pr_is_draft
                                            || s.has_tsf_review_label
                                            || autonomous_wayfinder_docs_pr;
                                        if implement_enabled
                                            && should_review
                                            && let (Some(pr), Some(sha)) = (pr_num, head_sha)
                                        {
                                            let require_adv = p2b_adversarial
                                                && (s.adversarial_enabled
                                                    || autonomous_wayfinder_docs_pr);
                                            let key_host = p4h_qualified_review_keys
                                                .then_some(checked_target_git_host.as_deref())
                                                .flatten();
                                            let adv_key =
                                                scoped_adversarial_idempotency_key_with_host(
                                                    key_host,
                                                    checked_target_owner.as_deref(),
                                                    checked_target_repo.as_deref(),
                                                    &input.owner,
                                                    &input.repo,
                                                    pr,
                                                    &sha,
                                                );
                                            let already_adv =
                                                s.adversarial_verified_keys.contains(&adv_key);
                                            let rev_key = scoped_review_idempotency_key_with_host(
                                                key_host,
                                                checked_target_owner.as_deref(),
                                                checked_target_repo.as_deref(),
                                                &input.owner,
                                                &input.repo,
                                                pr,
                                                &sha,
                                            );
                                            let already_rev = s.reviewed_keys.contains(&rev_key);
                                            if require_adv && !already_adv {
                                                s.enqueue_pending_adversarial(
                                                    PendingAdversarial {
                                                        pr_number: pr,
                                                        head_sha: sha,
                                                        base_sha,
                                                        issue_number: None,
                                                        force: false,
                                                        target_owner: checked_target_owner,
                                                        target_repo: checked_target_repo,
                                                        target_git_host: checked_target_git_host,
                                                    },
                                                    p4h_companion_downstream_queues,
                                                );
                                            } else if !already_rev {
                                                s.enqueue_pending_review(
                                                    PendingReview {
                                                        pr_number: pr,
                                                        head_sha: sha,
                                                        base_sha,
                                                        issue_number: None,
                                                        force: false,
                                                        target_owner: checked_target_owner,
                                                        target_repo: checked_target_repo,
                                                        target_git_host: checked_target_git_host,
                                                    },
                                                    p4h_companion_downstream_queues,
                                                );
                                            } else if autonomous_wayfinder_docs_pr
                                                && !checked_is_companion
                                                && matches!(
                                                    s.last_review_conclusion,
                                                    Some(
                                                        CheckRunConclusion::Success
                                                            | CheckRunConclusion::Neutral
                                                    )
                                                )
                                            {
                                                retry_automerge_candidate =
                                                    Some((pr, sha, base_sha));
                                            } else {
                                                s.phase_label = "report_only_idle".into();
                                                s.stall_deadline_ms = None;
                                            }
                                        } else {
                                            s.phase_label = "report_only_idle".into();
                                            s.stall_deadline_ms = None;
                                        }
                                    }
                                    WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
                                }
                            } else if rework_enabled
                                && initial_kind.is_ticket_workitem()
                                && !s.halted
                                && !s.awaiting_clarification
                                && s.last_check_conclusion == Some(CheckRunConclusion::Failure)
                                && let Some(failed) = s.last_failed_check.take()
                            {
                                check_failed_rework_candidate = Some(failed);
                            } else if initial_kind == WorkItemKind::PrReview && !s.halted {
                                // Standalone human PRs never auto-wake Rework on Check failure.
                                s.phase_label = "report_only_idle".into();
                                s.stall_deadline_ms = None;
                            }
                        });
                        if let Some(failed) = check_failed_rework_candidate {
                            let escalation_enabled =
                                ctx.patched(FIX_REWORK_ESCALATION_CONVERGENCE_PATCH);
                            let rework_budget_v2 = ctx.patched(REWORK_BUDGET_V2_PATCH);
                            ctx.state_mut(|s| {
                                s.try_wake_automated_rework_v2(
                                    FaultCode::CheckFailed,
                                    ReworkTriggerSpec::CheckFailed {
                                        check_run_id: failed.check_run_id,
                                        failing_step: failed.failing_step,
                                        exit_code: failed.exit_code,
                                        excerpt: failed.excerpt,
                                    },
                                    false,
                                    escalation_enabled,
                                    rework_budget_v2,
                                );
                            });
                        }
                        // Fix #52 & ADR-0027: Run `Simplify` BEFORE the heavy Stage-2
                        // `AdversarialVerify` and `AutomatedReview` Brakes on fresh PRs, but
                        // suppress pre-brake `Simplify` while the PR is actively in rework or
                        // recovering from a Stage-2 rejection so cosmetic refactoring never
                        // perturbs an unconverged PR mid-thrash.
                        let suppress_rework_simplify = ctx.state(|s| {
                            s.rework_attempts_in_epoch > 0
                                || s.last_adversarial_conclusion
                                    == Some(CheckRunConclusion::Failure)
                                || s.last_review_conclusion == Some(CheckRunConclusion::Failure)
                        });
                        if let Some(simp) = pre_brake_simplify_candidate
                            && ctx.patched("fix-pre-brake-simplify-v1")
                            && !ctx.patched(ADR_0029_IN_CONTEXT_SIMPLIFY_PATCH)
                            && !(suppress_rework_simplify
                                && ctx.patched(FIX_REWORK_ESCALATION_CONVERGENCE_PATCH))
                        {
                            ctx.state_mut(|s| {
                                s.pending_adversarial = None;
                                s.pending_review = None;
                                s.pending_simplify = Some(simp);
                            });
                        }
                        // Fix #46: On `/tsf retry` when Check + Adversarial + Review already passed
                        // on `head_sha` under `autonomous_squash` (e.g. after recovering from an
                        // `AutonomyDemoted` pause or transient merge error), re-enter the external
                        // CI gate -> autonomous merge path instead of dropping to `idle`.
                        if let Some((pr, sha, base_sha)) = retry_automerge_candidate
                            && ctx.patched("fix-retry-enqueue-automerge-when-all-brakes-green-v1")
                        {
                            ctx.state_mut(|s| {
                                let eligible =
                                    tsf_policy::readiness::is_eligible_for_autonomous_squash_merge(
                                        &tsf_policy::readiness::AutonomousMergeEligibilityInput {
                                            autonomy_mode: input.autonomy_mode,
                                            kind: input.kind,
                                            force_human_merge: s.force_human_merge,
                                            head_branch: s.branch_name.as_deref(),
                                            pr_body: None,
                                            paused: s.paused,
                                            halted: s.halted,
                                            check_conclusion: s.last_check_conclusion,
                                            adversarial_conclusion: s.last_adversarial_conclusion,
                                            review_conclusion: s.last_review_conclusion,
                                        },
                                    );
                                if eligible {
                                    s.pending_external_ci_gate = Some(PendingExternalCiGate {
                                        pr_number: pr,
                                        head_sha: sha,
                                        base_sha,
                                        issue_number: s.resolve_issue_number(None),
                                        handoff_mode: ExternalCiHandoffMode::AutonomousMerge,
                                        started_at_ms: now_ms,
                                        next_poll_at_ms: now_ms,
                                        status_comment_posted: false,
                                    });
                                    s.phase_label = "awaiting_external_ci".into();
                                    s.stall_deadline_ms = None;
                                }
                            });
                        }
                    } else if implement_enabled && initial_kind.is_ticket_workitem() {
                        ctx.state_mut(|s| {
                            if s.last_check_conclusion == Some(CheckRunConclusion::Success)
                                && !s.halted
                                && !s.awaiting_clarification
                                && s.quota_resume_at_ms.is_none()
                                && input.autonomy_mode == AutonomyMode::HumanMerge
                                && input.timing.stall_deadline_secs > 0
                            {
                                s.phase_label = "awaiting_human_review".into();
                                s.stall_deadline_ms = Some(now_ms.saturating_add(
                                    input.timing.stall_deadline_secs.saturating_mul(1_000),
                                ));
                                s.stall_reminded = false;
                            }
                        });
                    }
                }
                continue;
            }

            // 2.9. Pre-brake `Simplify` pass (`Fix #52`): runs after green `Check` and BEFORE
            //      heavy `AdversarialVerify` / `AutomatedReview` Brakes so clean PRs only verify once.
            if let Some(pending_simp) = ctx.state_mut(|s| s.pending_simplify.take()) {
                review::run_pre_brake_simplify_task(ctx, &input, pending_simp).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 3a. Operator `/tsf skip-verify <reason>` (`human_merge` Projects only, `#46` AC 4)
            //     and Stage-1 `0`-token `Adversarial verification` Brake (`tsf/adversarial-verify`, P1 lease).
            if let Some(skip_adv) = ctx.state_mut(|s| {
                s.pending_skip_verify.take().or_else(|| {
                    if s.pending_companion_skip_verifies.is_empty() {
                        None
                    } else {
                        Some(s.pending_companion_skip_verifies.remove(0))
                    }
                })
            }) {
                run_skip_verify_task(ctx, &input, skip_adv).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }
            if let Some(pending_adv) = ctx.state_mut(|s| {
                s.pending_adversarial.take().or_else(|| {
                    if s.pending_companion_adversarials.is_empty() {
                        None
                    } else {
                        Some(s.pending_companion_adversarials.remove(0))
                    }
                })
            }) {
                run_adversarial_stage1_task(ctx, &input, pending_adv).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }
            let suspend_verification_for_quota = ctx.state(|s| {
                s.quota_resume_at_ms.is_some()
                    && (s.quota_resume_review.is_some()
                        || s.quota_resume_adversarial_stage2.is_some())
            }) && ctx.patched(P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);

            // 3a.5. Parallel Stage-2 `AdversarialVerify` + cold `AutomatedReview` on the exact same
            //       immutable primary `head_sha` (Fix #53) — both are strictly read-only cold audits.
            if let Some((pending_adv_s2, pending_rev)) = ctx.state_mut(|s| {
                if suspend_verification_for_quota {
                    return None;
                }
                let can_parallel = match (&s.pending_adversarial_stage2, &s.pending_review) {
                    (Some(a), Some(r)) => {
                        !a.is_companion(&input.owner, &input.repo)
                            && !r.is_companion(&input.owner, &input.repo)
                            && a.pr_number == r.pr_number
                            && a.head_sha == r.head_sha
                    }
                    _ => false,
                };
                if can_parallel {
                    Some((
                        s.pending_adversarial_stage2.take().unwrap(),
                        s.pending_review.take().unwrap(),
                    ))
                } else {
                    None
                }
            }) {
                let adv_prep =
                    adversarial::prepare_adversarial_stage2_run(ctx, &input, &pending_adv_s2)
                        .await?;
                let rev_prep =
                    review::prepare_automated_review_run(ctx, &input, &pending_rev).await?;
                match (adv_prep, rev_prep) {
                    (Some((prep_adv, task_adv)), Some((prep_rev, task_rev))) => {
                        ctx.state_mut(|s| {
                            s.phase_label = "running_parallel_brakes".into();
                            s.stall_deadline_ms = None;
                        });
                        let (adv_res, rev_res) =
                            agent_lifecycle::execute_parallel_child_agent_runs(
                                ctx,
                                &input,
                                task_adv,
                                task_rev,
                                agent_lifecycle::ActiveChildRun::Adversarial {
                                    owner: &prep_adv.eff_owner,
                                    repo: &prep_adv.eff_repo,
                                    git_host: pending_adv_s2.target_git_host.as_deref(),
                                    head_sha: &prep_adv.stage2_ctx.head_sha,
                                },
                                agent_lifecycle::ActiveChildRun::Review {
                                    owner: &prep_rev.eff_owner,
                                    repo: &prep_rev.eff_repo,
                                    git_host: pending_rev.target_git_host.as_deref(),
                                    head_sha: &prep_rev.context.head_sha,
                                },
                                "Parallel Stage-2 Brakes superseded by newer head_sha, /tsf pause, or workitem closed",
                            )
                            .await?;
                        adversarial::finish_adversarial_stage2_run(
                            ctx,
                            &input,
                            pending_adv_s2,
                            prep_adv,
                            adv_res,
                            true,
                        )
                        .await?;
                        if !ctx.state(|s| s.closed) {
                            review::finish_automated_review_run(
                                ctx,
                                &input,
                                pending_rev,
                                prep_rev,
                                rev_res,
                            )
                            .await?;
                        }
                    }
                    (Some((prep_adv, task_adv)), None) => {
                        let adv_res = agent_lifecycle::execute_child_agent_run(
                            ctx,
                            &input,
                            task_adv,
                            agent_lifecycle::ActiveChildRun::Adversarial {
                                owner: &prep_adv.eff_owner,
                                repo: &prep_adv.eff_repo,
                                git_host: pending_adv_s2.target_git_host.as_deref(),
                                head_sha: &prep_adv.stage2_ctx.head_sha,
                            },
                            "AdversarialVerify Stage-2 superseded by newer head_sha, /tsf pause, or workitem closed",
                        )
                        .await?;
                        adversarial::finish_adversarial_stage2_run(
                            ctx,
                            &input,
                            pending_adv_s2,
                            prep_adv,
                            adv_res,
                            false,
                        )
                        .await?;
                    }
                    (None, Some((prep_rev, task_rev))) => {
                        let rev_res = agent_lifecycle::execute_child_agent_run(
                            ctx,
                            &input,
                            task_rev,
                            agent_lifecycle::ActiveChildRun::Review {
                                owner: &prep_rev.eff_owner,
                                repo: &prep_rev.eff_repo,
                                git_host: pending_rev.target_git_host.as_deref(),
                                head_sha: &prep_rev.context.head_sha,
                            },
                            "AutomatedReview superseded by newer head_sha, /tsf skip-review, /tsf pause, or workitem closed",
                        )
                        .await?;
                        review::finish_automated_review_run(
                            ctx,
                            &input,
                            pending_rev,
                            prep_rev,
                            rev_res,
                        )
                        .await?;
                    }
                    (None, None) => {}
                }
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            if let Some(pending_adv_s2) = ctx.state_mut(|s| {
                if suspend_verification_for_quota {
                    return None;
                }
                s.pending_adversarial_stage2.take().or_else(|| {
                    if s.quota_resume_at_ms.is_some()
                        || s.pending_companion_adversarial_stage2.is_empty()
                    {
                        None
                    } else {
                        Some(s.pending_companion_adversarial_stage2.remove(0))
                    }
                })
            }) {
                run_adversarial_stage2_task(ctx, &input, pending_adv_s2).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 3b. Operator `/tsf skip-review <reason>` (`human_merge` Projects only).
            if let Some(skip) = ctx.state_mut(|s| {
                s.pending_skip_review.take().or_else(|| {
                    if s.pending_companion_skip_reviews.is_empty() {
                        None
                    } else {
                        Some(s.pending_companion_skip_reviews.remove(0))
                    }
                })
            }) {
                run_skip_review_task(ctx, &input, skip).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 3c. Stateless cross-family cold `Automated review` Brake (`tsf/automated-review`, P2 lease).
            if let Some(pending_rev) = ctx.state_mut(|s| {
                if suspend_verification_for_quota {
                    return None;
                }
                s.pending_review.take().or_else(|| {
                    if s.quota_resume_at_ms.is_some() || s.pending_companion_reviews.is_empty() {
                        None
                    } else {
                        Some(s.pending_companion_reviews.remove(0))
                    }
                })
            }) {
                run_automated_review_task(ctx, &input, pending_rev).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 3c.5. External CI gate: verify all non-`tsf/*` repository CI checks on `head_sha`
            //       are green before Draft-to-Ready human handoff or autonomous merge.
            if let Some(ci_gate) = ctx.state(|s| {
                if s.paused || s.halted || s.closed {
                    None
                } else {
                    s.pending_external_ci_gate.clone()
                }
            }) {
                let now_ms = deterministic_workflow_time_ms(ctx);
                if now_ms >= ci_gate.next_poll_at_ms {
                    review::run_external_ci_gate_task(ctx, &input, ci_gate).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                    continue;
                }
                if ctx.state(|s| {
                    s.pending_automerge.is_none()
                        && s.pending_rework.is_none()
                        && s.pending_pr_rework.is_none()
                        && s.pending_implement.is_none()
                        && s.pending_simplify.is_none()
                        && s.pending_explore.is_none()
                        && s.pending_decompose.is_none()
                        && s.pending_approve_plan.is_none()
                        && s.pending_wayfinder.is_none()
                        && s.quota_resume_at_ms.is_none()
                }) {
                    let wait_ms = ci_gate.next_poll_at_ms.saturating_sub(now_ms).max(1);
                    let timer_fut = ctx.timer(Duration::from_millis(wait_ms));
                    let wakeup_fut =
                        ctx.wait_condition(|s| s.closed || s.paused || !s.mailbox.is_empty());
                    let _ = race_biased(timer_fut, wakeup_fut).await;
                    continue;
                }
            }

            // 3d. Synchronous Rung-3 `autonomous_squash` Draft-to-Ready + squash merge (`#52` AC 3).
            if let Some(pending_merge) = ctx.state_mut(|s| s.pending_automerge.take()) {
                run_autonomous_merge_task(ctx, &input, pending_merge).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 4. Zero-slot Temporal quota pause timer (`<= 24h` ceiling, 0 strikes).
            if let Some(resume_at_ms) = ctx.state(|s| s.quota_resume_at_ms)
                && ctx.state(|s| {
                    s.pending_implement.is_none()
                        && s.pending_explore.is_none()
                        && s.pending_decompose.is_none()
                        && s.pending_approve_plan.is_none()
                        && (s.pending_adversarial_stage2.is_none()
                            || suspend_verification_for_quota)
                        && s.pending_wayfinder.is_none()
                        && (s.pending_review.is_none() || suspend_verification_for_quota)
                        && s.pending_automerge.is_none()
                        && s.pending_rework.is_none()
                        && s.pending_pr_rework.is_none()
                })
            {
                let now_ms = deterministic_workflow_time_ms(ctx);
                let wait_ms = resume_at_ms.saturating_sub(now_ms);
                let timer_fut = ctx.timer(Duration::from_millis(wait_ms));
                let wakeup_fut = ctx.wait_condition(|s| s.closed || !s.mailbox.is_empty());

                match race_biased(timer_fut, wakeup_fut).await {
                    RaceOutcome::First(_) => {
                        let p4h_quota_restore = ctx.state(|s| {
                            s.quota_resume_review.is_some()
                                || s.quota_resume_adversarial_stage2.is_some()
                        }) && ctx.patched(P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                        let (issue_num, resume_non_implement) = ctx.state_mut(|s| {
                            s.quota_resume_at_ms = None;
                            let adv_s2 = s.quota_resume_adversarial_stage2.take();
                            let rev = s.quota_resume_review.take();
                            let rw = s.quota_resume_rework.take();
                            let exp = s.quota_resume_explore.take();
                            let dec = s.quota_resume_decompose.take();
                            let wf = s.quota_resume_wayfinder.take();
                            let is_feature_planning = s.feature_planning.is_some();
                            let iss = s.resolve_issue_number(None).unwrap_or(0);
                            let non_impl = adv_s2.is_some()
                                || rev.is_some()
                                || exp.is_some()
                                || dec.is_some()
                                || wf.is_some()
                                || is_feature_planning;
                            if p4h_quota_restore && (adv_s2.is_some() || rev.is_some()) {
                                if let Some(a2) = adv_s2
                                    && !s.is_saved_verification_superseded(
                                        a2.target_git_host.as_deref(),
                                        a2.target_owner.as_deref(),
                                        a2.target_repo.as_deref(),
                                        &a2.head_sha,
                                        true,
                                    )
                                {
                                    if s.pending_adversarial_stage2.is_none() {
                                        s.pending_adversarial_stage2 = Some(a2);
                                    } else {
                                        s.enqueue_pending_adversarial_stage2(a2, true);
                                    }
                                }
                                if let Some(r) = rev
                                    && !s.is_saved_verification_superseded(
                                        r.target_git_host.as_deref(),
                                        r.target_owner.as_deref(),
                                        r.target_repo.as_deref(),
                                        &r.head_sha,
                                        false,
                                    )
                                {
                                    if s.pending_review.is_none() {
                                        s.pending_review = Some(r);
                                    } else {
                                        s.enqueue_pending_review(r, true);
                                    }
                                }
                            } else if let Some(a2) = adv_s2 {
                                s.pending_adversarial_stage2 = Some(a2);
                            } else if let Some(r) = rev {
                                s.pending_review = Some(r);
                            } else if let Some(rework_task) = rw {
                                s.pending_rework = Some(rework_task);
                            } else if let Some(explore_task) = exp {
                                s.pending_explore = Some(explore_task);
                            } else if let Some(wayfinder_task) = wf {
                                s.pending_wayfinder = Some(wayfinder_task);
                            } else if let Some(decompose_iss) = dec {
                                s.pending_decompose = Some(decompose_iss);
                            } else if is_feature_planning {
                                // Resume Feature Planning state machine from its durable stage
                                // and arbitration cursor; NEVER queue parent Implement without
                                // valid PlanAuthorization!
                                if let Some(fp) = &s.feature_planning {
                                    s.phase_label = format!("feature_{}", fp.stage.as_str());
                                }
                            } else if iss > 0 {
                                s.pending_implement = Some(iss);
                            }
                            (iss, non_impl)
                        });
                        if !resume_non_implement && issue_num > 0 {
                            let run_id = allocate_deterministic_run_id(ctx);
                            let epoch_id = ctx.state(|s| s.epoch_id);
                            publish_implement_effects(
                                ctx,
                                PublishImplementEffectsInput {
                                    run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: input.owner.clone(),
                                    repo: input.repo.clone(),
                                    issue_number: issue_num,
                                    epoch_id,
                                    pool: input.default_pool,
                                    task_role: None,
                                    harness: None,
                                    model: None,
                                    duration_ms: 0,
                                    started_at_ms: 0,
                                    finished_at_ms: 0,
                                    usage: UsageStats::default(),
                                    effect: ImplementEffectKind::QuotaResumed,
                                },
                            )
                            .await?;
                        }
                    }
                    RaceOutcome::Second(_) => {
                        let (pre_pending_rev, pre_pending_s2) = ctx.state(|s| {
                            (
                                s.pending_review.clone(),
                                s.pending_adversarial_stage2.clone(),
                            )
                        });
                        let quota_companion_queues =
                            ctx.state(|s| s.mailbox_needs_companion_downstream_queues())
                                && ctx.patched(P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                        let quota_rework_budget_v2 =
                            ctx.state(|s| s.mailbox_has_conflict_rework_signal(rework_enabled))
                                && ctx.patched(REWORK_BUDGET_V2_PATCH);
                        ctx.state_mut(|s| {
                            s.process_mailbox_with_rework_opts_v3(
                                checks_enabled,
                                implement_enabled,
                                rework_enabled,
                                ActiveChildRun::None,
                                true,
                                quota_companion_queues,
                                false,
                                quota_rework_budget_v2,
                            );
                        });
                        if ctx.state(|s| s.closed) {
                            break;
                        }
                        let woke_with_new_work = ctx.state(|s| {
                            let new_primary_rev = s.pending_review.is_some()
                                && (!suspend_verification_for_quota
                                    || s.pending_review != pre_pending_rev);
                            let new_primary_s2 = s.pending_adversarial_stage2.is_some()
                                && (!suspend_verification_for_quota
                                    || s.pending_adversarial_stage2 != pre_pending_s2);
                            s.pending_implement.is_some()
                                || s.pending_explore.is_some()
                                || s.pending_decompose.is_some()
                                || s.pending_approve_plan.is_some()
                                || new_primary_s2
                                || s.pending_wayfinder.is_some()
                                || new_primary_rev
                                || s.pending_rework.is_some()
                                || s.pending_pr_rework.is_some()
                        });
                        if woke_with_new_work {
                            let restore_companion_quota = ctx.state(|s| {
                                s.quota_resume_review.as_ref().is_some_and(|r| {
                                    r.is_companion(&s.primary_owner, &s.primary_repo)
                                }) || s
                                    .quota_resume_adversarial_stage2
                                    .as_ref()
                                    .is_some_and(|a| {
                                        a.is_companion(&s.primary_owner, &s.primary_repo)
                                    })
                            }) && ctx.patched(P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                            let issue_num = ctx
                                .state(|s| {
                                    s.resolve_issue_number(
                                        s.pending_implement
                                            .or(s.pending_decompose)
                                            .or(s.pending_explore.as_ref().map(|e| e.issue_number)),
                                    )
                                })
                                .unwrap_or(0);
                            ctx.state_mut(|s| {
                                let epoch_invalidated = s.pending_implement.is_some()
                                    || s.pending_rework.is_some()
                                    || s.pending_pr_rework.is_some();
                                let saved_s2 = s.quota_resume_adversarial_stage2.take();
                                let saved_rev = s.quota_resume_review.take();
                                s.quota_resume_at_ms = None;
                                s.quota_resume_rework = None;
                                s.quota_resume_explore = None;
                                s.quota_resume_decompose = None;
                                s.quota_resume_wayfinder = None;
                                // P1-2 & P2-1: Only on patched histories, preserve non-superseded
                                // saved companion verification tasks when woken by an unrelated
                                // non-epoch-invalidating primary task (never overwriting newer SHAs).
                                if restore_companion_quota && !epoch_invalidated {
                                    if let Some(a2) = saved_s2
                                        && a2.is_companion(&s.primary_owner, &s.primary_repo)
                                        && !s.is_saved_verification_superseded(
                                            a2.target_git_host.as_deref(),
                                            a2.target_owner.as_deref(),
                                            a2.target_repo.as_deref(),
                                            &a2.head_sha,
                                            true,
                                        )
                                    {
                                        s.enqueue_pending_adversarial_stage2(a2, true);
                                    }
                                    if let Some(r) = saved_rev
                                        && r.is_companion(&s.primary_owner, &s.primary_repo)
                                        && !s.is_saved_verification_superseded(
                                            r.target_git_host.as_deref(),
                                            r.target_owner.as_deref(),
                                            r.target_repo.as_deref(),
                                            &r.head_sha,
                                            false,
                                        )
                                    {
                                        s.enqueue_pending_review(r, true);
                                    }
                                }
                            });
                            if issue_num > 0 && ctx.state(|s| s.feature_planning.is_none()) {
                                let run_id = allocate_deterministic_run_id(ctx);
                                let epoch_id = ctx.state(|s| s.epoch_id);
                                publish_implement_effects(
                                    ctx,
                                    PublishImplementEffectsInput {
                                        run_id,
                                        workitem_id: input.workitem_id.clone(),
                                        project_id: input.project_id.clone(),
                                        owner: input.owner.clone(),
                                        repo: input.repo.clone(),
                                        issue_number: issue_num,
                                        epoch_id,
                                        pool: input.default_pool,
                                        task_role: None,
                                        harness: None,
                                        model: None,
                                        duration_ms: 0,
                                        started_at_ms: 0,
                                        finished_at_ms: 0,
                                        usage: UsageStats::default(),
                                        effect: ImplementEffectKind::QuotaResumed,
                                    },
                                )
                                .await?;
                            }
                        }
                    }
                }
                continue;
            }

            // 4a. Execute serialized read-only `Explore` Task (`tsf:explore`, `/tsf explore`, `tsf:intake`).
            if let Some(pending_exp) = ctx.state_mut(|s| s.pending_explore.take()) {
                ctx.state_mut(|s| s.stall_deadline_ms = None);
                run_explore_task(ctx, &input, pending_exp).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 5. Execute serialized epoch-bounded `Rework` Task (`AgentTaskRole::Rework`, P2 lease).
            if let Some(rework) = ctx.state_mut(|s| s.pending_rework.take()) {
                if !ctx.state(|s| s.paused) {
                    ctx.state_mut(|s| s.stall_deadline_ms = None);
                    run_rework_task(ctx, &input, rework).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                }
                continue;
            }

            // 5a. Backwards-compatible drain of any carried `pending_pr_rework` through unified
            //     `run_rework_task` (`FetchReworkContext` + `PublishImplementEffects`).
            if let Some(pr_rework) = ctx.state_mut(|s| s.pending_pr_rework.take()) {
                if !ctx.state(|s| s.paused) {
                    let unified = ctx.state(|s| {
                        s.build_operator_slash_rework(
                            pr_rework.pr_number,
                            None,
                            pr_rework.instructions,
                        )
                    });
                    ctx.state_mut(|s| s.stall_deadline_ms = None);
                    run_rework_task(ctx, &input, unified).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                }
                continue;
            }

            // 5b. Execute `/tsf approve-plan` frontier batch-promotion (`#49` AC 3).
            if let Some(parent_issue_num) = ctx.state_mut(|s| s.pending_approve_plan.take()) {
                if !ctx.state(|s| s.paused) {
                    ctx.state_mut(|s| s.stall_deadline_ms = None);
                    run_approve_plan_task(ctx, &input, parent_issue_num).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                }
                continue;
            }

            // 5c. Execute serialized `Decompose` Task (`heavy` `--effort high`, P3 lease, `#49` AC 1–3).
            if let Some(parent_issue_num) = ctx.state_mut(|s| s.pending_decompose.take()) {
                if !ctx.state(|s| s.paused) {
                    ctx.state_mut(|s| s.stall_deadline_ms = None);
                    run_decompose_task(ctx, &input, parent_issue_num).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                }
                continue;
            }

            // 5d. Execute serialized stateless `Wayfinder` turn (`heavy` `--effort high`, P3 lease, `#48` AC 1–4).
            if let Some(pending_wf) = ctx.state_mut(|s| s.pending_wayfinder.take()) {
                if !ctx.state(|s| s.paused) {
                    ctx.state_mut(|s| s.stall_deadline_ms = None);
                    run_wayfinder_task(ctx, &input, pending_wf).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                }
                continue;
            }

            // 5e. Execute serialized ticket-triggered `Ratchet` (`tsf:climb:<name>`, P3 lease, `#51`).
            if let Some(pending_climb) = ctx.state_mut(|s| s.pending_climb.take()) {
                if !ctx.state(|s| s.paused) {
                    ctx.state_mut(|s| s.stall_deadline_ms = None);
                    run_climb_issue_task(ctx, &input, pending_climb).await?;
                    if ctx.state(|s| s.closed) {
                        break;
                    }
                }
                continue;
            }

            // 5f. Execute Phase 3 Feature Request planning state machine (short-circuits BEFORE
            //     calling `ctx.patched("feature-involvement-v1")` so legacy non-feature histories
            //     replay 100% identically without recording any extra patch marker!).
            let has_feature_work = ctx.state(|s| {
                !s.paused
                    && !s.halted
                    && s.quota_resume_at_ms.is_none()
                    && s.feature_planning
                        .as_ref()
                        .is_some_and(FeaturePlanningState::has_pending_work)
            });
            if has_feature_work {
                ctx.state_mut(|s| s.stall_deadline_ms = None);
                let _ = advance_feature_planning_step(ctx, &input).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
                continue;
            }

            // 5. Execute serialized `Implement` Task (at most 1 active child `run/<ulid>`).
            if let Some(issue_num) = ctx.state_mut(|s| s.pending_implement.take()) {
                ctx.state_mut(|s| s.stall_deadline_ms = None);
                run_implement_task(ctx, &input, issue_num).await?;
                if ctx.state(|s| s.closed) {
                    break;
                }
            }
        }

        Ok(ctx.state(|s| s.snapshot_state(initial_kind)))
    }

    /// Deliver an incoming GitHub webhook or operator Trigger into the Work item mailbox.
    #[signal(name = "on_trigger")]
    pub fn on_trigger(&mut self, _ctx: &mut SyncWorkflowContext<Self>, signal: WorkItemSignal) {
        self.received_signals = self.received_signals.saturating_add(1);
        self.last_delivery_id = Some(signal.delivery_id.clone());
        self.mailbox.push(signal);
    }

    /// Close and complete the Work item workflow cleanly.
    #[signal(name = "close")]
    pub fn close(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.closed = true;
    }

    /// Select one of the 3 proposed greenfield repository slugs (`"1"`, `"2"`, `"3"`, or exact slug).
    #[signal(name = "pick_inception_slug")]
    pub fn pick_inception_slug(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: PickInceptionSlugSignal,
    ) {
        if let Some(st) = &mut self.inception_state {
            st.pending_choice = Some(signal.choice);
        }
    }

    /// Query the current Work item workflow snapshot.
    #[query(name = "snapshot")]
    pub fn snapshot(&self, _ctx: &WorkflowContextView) -> WorkItemWorkflowSnapshot {
        self.snapshot_state(self.kind.unwrap_or(WorkItemKind::Delivery))
    }

    /// Start Phase 3 Feature Request planning on this parent `WorkItemWorkflow` (Spec §8.1–§8.3).
    /// Idempotent when the same `feature_id` is already active so HTTP retry `signal_with_start`
    /// calls never clobber in-progress feature planning state.
    #[signal(name = "start_feature_planning")]
    pub fn start_feature_planning(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: StartFeaturePlanningSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if self.feature_planning.as_ref().is_some_and(|fp| {
            fp.feature_request.feature_id == signal.feature_request.feature_id
        }) {
            return;
        }
        self.last_issue_number = Some(signal.feature_request.parent_issue_number);
        self.feature_planning = Some(FeaturePlanningState::from_start_signal(signal));
        self.phase_label = "feature_wayfinder".into();
    }

    /// Approve the current `hands_on` planning stage (`Wayfinder` or `SpecAuthoring`).
    /// Strictly rejects premature approvals arriving before the stage artifact has completed
    /// (never queuing approvals while in `Wayfinder` or `SpecAuthoring`).
    #[signal(name = "approve_feature_stage")]
    pub fn approve_feature_stage(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: ApproveFeatureStageSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning {
            if fp.feature_request.involvement != FeatureInvolvement::HandsOn {
                fp.last_plan_rejection_reason = Some(format!(
                    "premature_stage_approval: stage approval is only valid for hands_on involvement (got '{}')",
                    fp.feature_request.involvement.as_str()
                ));
                return;
            }
            if signal.planning_revision != fp.planning_revision {
                fp.last_plan_rejection_reason = Some(format!(
                    "premature_stage_approval: stale planning_revision {} (current {})",
                    signal.planning_revision, fp.planning_revision
                ));
                return;
            }
            let ready = match (fp.stage, signal.stage) {
                (
                    FeaturePlanningStage::AwaitingWayfinderApproval,
                    FeaturePlanningStage::Wayfinder
                    | FeaturePlanningStage::AwaitingWayfinderApproval,
                ) => !fp.wayfinder_decisions.is_empty(),
                (
                    FeaturePlanningStage::AwaitingSpecApproval,
                    FeaturePlanningStage::SpecAuthoring
                    | FeaturePlanningStage::AwaitingSpecApproval,
                ) => !fp.spec_summary_md.trim().is_empty(),
                _ => false,
            };
            if !ready {
                fp.last_plan_rejection_reason = Some(format!(
                    "premature_stage_approval: cannot approve stage '{}' while workflow is in stage '{}'",
                    signal.stage.as_str(),
                    fp.stage.as_str()
                ));
                return;
            }
            fp.pending_stage_decisions.push(PendingStageDecision {
                stage: signal.stage,
                planning_revision: signal.planning_revision,
                approved: true,
                feedback: signal.note,
            });
        }
    }

    /// Request changes on the current `hands_on` planning stage (`Wayfinder` or `SpecAuthoring`).
    #[signal(name = "request_feature_stage_changes")]
    pub fn request_feature_stage_changes(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: RequestFeatureStageChangesSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning {
            if fp.feature_request.involvement != FeatureInvolvement::HandsOn {
                fp.last_plan_rejection_reason = Some(format!(
                    "premature_stage_approval: stage change requests are only valid for hands_on involvement (got '{}')",
                    fp.feature_request.involvement.as_str()
                ));
                return;
            }
            if signal.planning_revision != fp.planning_revision {
                fp.last_plan_rejection_reason = Some(format!(
                    "premature_stage_approval: stale stage change revision {} (current {})",
                    signal.planning_revision, fp.planning_revision
                ));
                return;
            }
            let ready = match (fp.stage, signal.stage) {
                (
                    FeaturePlanningStage::AwaitingWayfinderApproval,
                    FeaturePlanningStage::Wayfinder
                    | FeaturePlanningStage::AwaitingWayfinderApproval,
                ) => !fp.wayfinder_decisions.is_empty(),
                (
                    FeaturePlanningStage::AwaitingSpecApproval,
                    FeaturePlanningStage::SpecAuthoring
                    | FeaturePlanningStage::AwaitingSpecApproval,
                ) => !fp.spec_summary_md.trim().is_empty(),
                _ => false,
            };
            if !ready {
                fp.last_plan_rejection_reason = Some(format!(
                    "premature_stage_approval: cannot request changes for stage '{}' while workflow is in stage '{}'",
                    signal.stage.as_str(),
                    fp.stage.as_str()
                ));
                return;
            }
            fp.pending_stage_decisions.push(PendingStageDecision {
                stage: signal.stage,
                planning_revision: signal.planning_revision,
                approved: false,
                feedback: Some(signal.feedback),
            });
        }
    }

    /// Approve a Feature Request's Consolidated Checkpoint or Ticket DAG bound to `(planning_revision, plan_sha256)`.
    #[signal(name = "approve_feature_plan")]
    pub fn approve_feature_plan(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: ApproveFeaturePlanSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning {
            fp.pending_plan_approvals.push(signal);
        }
    }

    /// Request changes on a Feature Request's Consolidated Checkpoint Review Package (bounded by `max_replans`).
    #[signal(name = "request_feature_plan_changes")]
    pub fn request_feature_plan_changes(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: RequestFeaturePlanChangesSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning {
            fp.pending_plan_change_requests.push(signal);
        }
    }

    /// Deliver an operator resolution for a parked `HumanOnlyBlocker` (verified before resume, Spec §8.5).
    #[signal(name = "resolve_human_blocker")]
    pub fn resolve_human_blocker(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: ResolveHumanBlockerSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning {
            fp.pending_blocker_resolutions.push(signal);
        }
    }

    /// Park a specific delivery child branch on a typed `HumanOnlyBlocker` at zero idle leases
    /// while allowing independent parallel branches to continue (Spec §8.5).
    ///
    /// Sync-before-park: queues the incoming request into `pending_branch_blocker_signals` without
    /// inserting into `active_blockers`/`parked_branches` yet; the workflow loop syncs it durably
    /// into `RunsLedger` FIRST (applying canonical `ledger_blocker_id`) and then parks atomically.
    #[signal(name = "park_feature_branch_blocker")]
    pub fn park_feature_branch_blocker(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: ParkBranchBlockerSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning
            && signal.blocker.validate().is_ok()
        {
            fp.pending_branch_blocker_signals.push(signal);
        }
    }

    /// Notify the parent Feature `WorkItemWorkflow` that a child ticket PR merged, triggering
    /// verified default-branch merge verification and frontier reconciliation (Spec §8.3).
    #[signal(name = "notify_child_merged")]
    pub fn notify_child_merged(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        signal: NotifyChildMergedSignal,
    ) {
        self.received_signals = self.received_signals.saturating_add(1);
        if let Some(fp) = &mut self.feature_planning {
            fp.pending_child_merges.push(signal);
        }
    }

    /// Suspend or resume this Work item when its parent Project is paused/resumed via
    /// `tsf ctl project pause/resume` or the Operator Console. Preserves all pending work
    /// queues and emits zero external tracker writes while the Project has `enabled = false`.
    #[signal(name = "set_project_paused")]
    pub fn set_project_paused(&mut self, _ctx: &mut SyncWorkflowContext<Self>, paused: bool) {
        self.received_signals = self.received_signals.saturating_add(1);
        self.project_paused = paused;
        if paused {
            if self.phase_label != "paused_project" {
                self.pre_project_pause_phase_label = Some(self.phase_label.clone());
            }
            self.phase_label = "paused_project".into();
        } else if self.phase_label == "paused_project" {
            self.phase_label = self
                .pre_project_pause_phase_label
                .take()
                .filter(|prev| !prev.is_empty() && prev != "paused_project")
                .unwrap_or_else(|| {
                    if self.paused {
                        "paused_by_operator".into()
                    } else if self.awaiting_clarification {
                        "awaiting_clarification".into()
                    } else if self.halted {
                        "halted".into()
                    } else {
                        "idle".into()
                    }
                });
        }
    }

    /// Query the current Phase 3 Feature Request planning, checkpoint, blocker, and frontier status.
    #[query(name = "feature_planning_status")]
    pub fn feature_planning_status(
        &self,
        _ctx: &WorkflowContextView,
    ) -> Option<FeaturePlanningStatus> {
        let project_autonomy = self.autonomy_mode.unwrap_or(AutonomyMode::HumanMerge);
        self.feature_planning
            .as_ref()
            .map(|fp| fp.to_status(project_autonomy))
    }
}

impl WorkItemWorkflow {
    fn has_immediate_work(&self) -> bool {
        !self.mailbox.is_empty()
            || !self.pending_lifecycle_effects.is_empty()
            || self.pending_check.is_some()
            || self.pending_simplify.is_some()
            || !self.pending_companion_checks.is_empty()
            || self.pending_adversarial.is_some()
            || !self.pending_companion_adversarials.is_empty()
            || self.pending_adversarial_stage2.is_some()
            || !self.pending_companion_adversarial_stage2.is_empty()
            || self.pending_skip_verify.is_some()
            || !self.pending_companion_skip_verifies.is_empty()
            || self.pending_review.is_some()
            || !self.pending_companion_reviews.is_empty()
            || self.pending_skip_review.is_some()
            || !self.pending_companion_skip_reviews.is_empty()
            || self.pending_automerge.is_some()
            || (!self.paused && !self.halted && self.pending_external_ci_gate.is_some())
            || self.pending_rework.is_some()
            || self.pending_pr_rework.is_some()
            || self.pending_explore.is_some()
            || self.pending_implement.is_some()
            || self.pending_decompose.is_some()
            || self.pending_approve_plan.is_some()
            || self.pending_climb.is_some()
            || self.pending_wayfinder.is_some()
            || self.pending_clarification_resumed.is_some()
            || self.pending_rejected_clarification.is_some()
            || self.quota_resume_at_ms.is_some()
            || (!self.paused
                && !self.halted
                && self.quota_resume_at_ms.is_none()
                && self
                    .feature_planning
                    .as_ref()
                    .is_some_and(FeaturePlanningState::has_pending_work))
            || self.closed
    }
}

pub(super) fn short_sha(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}
