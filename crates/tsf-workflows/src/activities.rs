//! Typed Temporal activity contract definitions (`#[activity_definitions]`).
//!
//! `tsf-activities` binds implementations via `#[activity(definition = ...)]`
//! using the marker structs re-exported from this module (ADR-0010).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use temporalio_macros::activity_definitions;
use tsf_policy::adversarial::{
    AddedSkipFinding, DeletedAssertionFinding, ExpectFailOnBaseResult, RedOnBaseFailureKind,
    Stage2UiRuntimeToolGrant,
};
use tsf_policy::capacity::CliSlotKind;
use tsf_policy::config::{
    AutonomyMode, ClimbDirection, PerfDirection, PerfGuardMode, RepoRole, RunnerPool,
    ScheduledTicketPolicy, UpstreamWatchConfig,
};
use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile, SessionTurnState};
use tsf_policy::contract::VerificationContract;
use tsf_policy::decompose::ReconciledDecomposeNodeSummary;
use tsf_policy::execution_plan::{ResolvedExecutionPlan, RunnerRequirements};
use tsf_policy::explore::ExploreTriggerMode;
use tsf_policy::fault::{CheckRunConclusion, FailureBucket, FaultCode};
use tsf_policy::feature::{
    CheckpointReviewPackage, CheckpointTicketNode, HumanOnlyBlocker, PlanAuthorization,
    VerificationRequirement,
};
use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::inception::{InceptionOwner, InceptionVisibility};
use tsf_policy::mcp::{
    AdversarialProbeProposal, AgentTaskRole, ChangeKind, CodeChangeProposal, DecomposePlanProposal,
    ExploreProposal,
    ReviewFinding, ReviewVerdictProposal, RunProposal, WayfinderTurnProposal,
};
use tsf_policy::perf_guard::PerfGuardVerdict;
use tsf_policy::public_release::PublicIssueDedupeDecision;
use tsf_policy::readiness::RecurringRetroClass;
use tsf_policy::triage::{BaseCheckResult, PreflightFailure, RunnerFailureKind};
use tsf_policy::trigger::{
    BrakePublicationPolicy, BrakePublicationStatus, CheckoutTarget, PublicationReceipt,
};
use tsf_policy::wayfinder::{ReconciledWayfinderChildSummary, WayfinderTicketMode};
use tsf_policy::workitem::{BlockerCloseReason, WorkItemKind};

/// Input to `OrchestratorActivities::publish_run_effects` executed on `orchestrator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRunEffectsInput {
    pub run_id: RunId,
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub runner_outcome: String,
    pub succeeded: bool,
    pub reaped_on_drain: bool,
}

/// Output from `OrchestratorActivities::publish_run_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRunEffectsOutput {
    pub run_id: RunId,
    pub published: bool,
    pub summary: String,
}

/// Input to `RunnerActivities::execute_check_run` (`maximum_attempts = 1` on `runner-linux` / `runner-macos`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteCheckRunInput {
    pub run_id: RunId,
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub is_base_check: bool,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
    #[serde(default)]
    pub extra_refspecs: Vec<String>,
    /// Provider-agnostic checkout target translated into vendor refspecs strictly inside `tsf-adapters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_target: Option<CheckoutTarget>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default)]
    pub climb_name: Option<String>,
    /// Phase 4C immutable admitted execution plan recorded in workflow history before capacity
    /// admission (Spec §3.3, ADR-0021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
    /// Optional `.tsf.toml` v2 Check group name executed atomically by this Run (Spec §3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_group_name: Option<String>,
}

const fn default_linux_standard() -> RunnerPool {
    RunnerPool::LinuxStandard
}

const fn default_autonomy_mode() -> AutonomyMode {
    AutonomyMode::HumanMerge
}

/// Outcome of one `[[checks]]` step inside `ExecuteCheckRun`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStepResult {
    pub name: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
}

/// Free-SSD floor refusal payload when host available space is below `free_ssd_floor_gib` (`80 GiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskFloorRefusal {
    pub available_gib: u64,
    pub floor_gib: u64,
}

/// Clean-room multi-sample `[[climbs]].metric_cmd` measurement captured by `ExecuteCheckRun` (`#51` AC 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClimbCheckMeasurement {
    pub climb_name: String,
    pub direction: ClimbDirection,
    pub min_delta: f64,
    #[serde(default)]
    pub target_score: Option<f64>,
    #[serde(default)]
    pub samples: Vec<f64>,
    pub median_score: f64,
    #[serde(default)]
    pub unit: String,
}

/// Result of evaluating one declarative `[[perf_guards]]` regression check inside clean-room `Check`
/// (Spec §3.1, ADR-0013 amendment).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfGuardResult {
    pub name: String,
    pub direction: PerfDirection,
    pub mode: PerfGuardMode,
    pub baseline_median: f64,
    pub candidate_median: f64,
    pub delta: f64,
    pub rel_delta: f64,
    pub tolerance: f64,
    #[serde(default)]
    pub unit: String,
    pub verdict: PerfGuardVerdict,
    #[serde(default)]
    pub paired: bool,
    #[serde(default)]
    pub baseline_samples: Vec<f64>,
    #[serde(default)]
    pub candidate_samples: Vec<f64>,
    #[serde(default)]
    pub optimize_eligible: bool,
}

/// Replay-safe summary of `[[perf_guards]]` evidence carried across `WorkItemWorkflow` check and
/// post-review polish decisions (Spec §3.3, §3.4).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PerfEvidenceSnapshot {
    #[serde(default)]
    pub base_sha: String,
    #[serde(default)]
    pub head_sha: String,
    #[serde(default)]
    pub perf_config_sha: String,
    #[serde(default)]
    pub harness_tree_sha: String,
    #[serde(default)]
    pub perf_fingerprint: Option<String>,
    #[serde(default)]
    pub results: Vec<PerfGuardResult>,
    #[serde(default)]
    pub optimize_enabled: bool,
    #[serde(default)]
    pub eligible_optimize_guards: Vec<String>,
    #[serde(default)]
    pub optimize_min_gain_rel: Option<f64>,
}

/// Pinned companion repository head SHA that was actually verified during a Check Run (`#129` P1 #7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCompanionRepo {
    pub owner: String,
    pub repo: String,
    pub head_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
}

/// Structured output returned by `RunnerActivities::execute_check_run` for all expected
/// policy, preflight, runner, and check outcomes (ADR-0003).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecuteCheckRunOutput {
    pub run_id: RunId,
    pub passed: bool,
    #[serde(default)]
    pub check_config_sha: String,
    #[serde(default)]
    pub flaky_reruns_allowed: u8,
    #[serde(default)]
    pub failing_step: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub raw_excerpt: String,
    #[serde(default)]
    pub preflight_failure: Option<PreflightFailure>,
    #[serde(default)]
    pub runner_failure: Option<RunnerFailureKind>,
    #[serde(default)]
    pub disk_floor_refused: Option<DiskFloorRefusal>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub step_results: Vec<CheckStepResult>,
    #[serde(default)]
    pub archive_path: Option<String>,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    #[serde(default)]
    pub adversarial_enabled: bool,
    #[serde(default)]
    pub force_human_merge: bool,
    #[serde(default)]
    pub policy_floor_relaxations: Vec<String>,
    #[serde(default)]
    pub forbidden_path_failure: Option<String>,
    #[serde(default)]
    pub climb_measurement: Option<ClimbCheckMeasurement>,
    #[serde(default)]
    pub executed_tests: Option<u64>,
    #[serde(default)]
    pub perf_guard_results: Vec<PerfGuardResult>,
    #[serde(default)]
    pub perf_evidence: Option<PerfEvidenceSnapshot>,
    /// Modified `companion_working` repositories and the exact pinned `head_sha`s verified
    /// during this Check Run so external Brake publication never posts to a moved companion head.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_companions: Vec<VerifiedCompanionRepo>,
    /// Optional `.tsf.toml` v2 Check group name executed by this Run (Spec §3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_group_name: Option<String>,
    /// Bounded failure artifact paths captured when a `.tsf.toml` v2 Check group fails (Spec §3.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_artifact_paths: Vec<String>,
}

/// Input to `RunnerActivities::reap_and_classify_orphan_run` when a Runner activity fails/times out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapOrphanRunInput {
    pub run_id: RunId,
    #[serde(default)]
    pub pool: Option<RunnerPool>,
    #[serde(default)]
    pub error_detail: String,
    /// Optional admitted Phase 4 platform ID so `ReapAndClassifyOrphanRun` dispatches through
    /// the exact `RunnerBackend` (`docker`, `tart_macos`, `tart_linux`, Spec §3.3, §3.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<String>,
}

/// Output from `RunnerActivities::reap_and_classify_orphan_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapOrphanRunOutput {
    pub run_id: RunId,
    pub failure_kind: RunnerFailureKind,
    pub container_removed: bool,
    pub detail: String,
}

/// One paginated context entry forwarded from `FetchWorkitemContext` into `HostMcpBroker`
/// (`get_context`, Spec §1.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerContextItemDto {
    pub id: String,
    pub summary: String,
    #[serde(default)]
    pub unresolved: bool,
}

/// Replay-safe supplemental context snapshot forwarded into `ExecuteAgentRun` so `HostMcpBroker`
/// serves real `issue_comments`, `pr_threads`, `commits`, `pr_prose`, and `check_logs` (Spec §1.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerContextSnapshot {
    #[serde(default)]
    pub issue_comments: Vec<BrokerContextItemDto>,
    #[serde(default)]
    pub pr_threads: Vec<BrokerContextItemDto>,
    #[serde(default)]
    pub commits: Vec<BrokerContextItemDto>,
    #[serde(default)]
    pub pr_prose: Vec<BrokerContextItemDto>,
    #[serde(default)]
    pub check_logs: BTreeMap<String, String>,
    #[serde(default)]
    pub stage2_ui_grant: Stage2UiRuntimeToolGrant,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_judgement_thread_ids: Vec<String>,
}

/// Input to `RunnerActivities::execute_agent_run` (`maximum_attempts = 1` on `runner-linux` / `runner-macos`,
/// Spec §1.5, ADR-0006, ADR-0011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteAgentRunInput {
    pub run_id: RunId,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub role: AgentTaskRole,
    pub tier: RoutingTier,
    pub base_sha: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    pub system_prompt: String,
    pub prompt: String,
    /// Optional bounded `/run/context/workitem.md` Markdown streamed into the Runner guest.
    #[serde(default)]
    pub context_markdown: Option<String>,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
    #[serde(default)]
    pub extra_refspecs: Vec<String>,
    /// Provider-agnostic checkout target translated into vendor refspecs strictly inside `tsf-adapters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_target: Option<CheckoutTarget>,
    #[serde(default)]
    pub immutable_globs: Vec<String>,
    #[serde(default)]
    pub max_screenshots: Option<u32>,
    #[serde(default)]
    pub agy_in_flight: u32,
    #[serde(default)]
    pub claude_in_flight: u32,
    #[serde(default)]
    pub codex_in_flight: u32,
    /// Coordinator-enforced CLI slot granted for this Run (`None` on legacy pre-fix histories).
    #[serde(default)]
    pub granted_cli_slot: Option<CliSlotKind>,
    /// Versioned routing policy resolved in `RunWorkflow` (`LegacyDualCli` on pre-upgrade histories).
    #[serde(default)]
    pub routing_policy_version: tsf_policy::harness::RoutingPolicyVersion,
    /// Pre-loaded Work item context slices served by `HostMcpBroker::{get_context, get_check_log}`.
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    /// Phase 4C immutable admitted execution plan recorded in workflow history before capacity
    /// admission (Spec §3.3, ADR-0021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
}

/// Structured outcome returned by `RunnerActivities::execute_agent_run` after atomically
/// fsyncing `transcript.ndjson.zst`, `hooks.ndjson`, `proposal.json`, `workspace-<repo>.bundle`,
/// and `manifest.json` on the host before destroying the Runner (ADR-0003, ADR-0006).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecuteAgentRunOutput {
    pub run_id: RunId,
    pub succeeded: bool,
    #[serde(default)]
    pub harness: Option<HarnessKind>,
    #[serde(default)]
    pub model: Option<String>,
    /// Actual `ModelFamily` of the candidate that executed (`None` on pre-upgrade histories).
    #[serde(default)]
    pub observed_model_family: Option<tsf_policy::harness::ModelFamily>,
    /// When `Some(slot)`, preflight determined the granted CLI slot lacks headroom while `slot`
    /// has an eligible fallback candidate — `RunWorkflow` exchanges its coordinator lease before
    /// re-invoking `ExecuteAgentRun` (zero LLM tokens spent, `#91`).
    #[serde(default)]
    pub rebind_cli_slot: Option<CliSlotKind>,
    #[serde(default)]
    pub proposal: Option<RunProposal>,
    #[serde(default)]
    pub failure_bucket: Option<FailureBucket>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    #[serde(default)]
    pub error_detail: Option<String>,
    #[serde(default)]
    pub quota_exhausted_reset_ms: Option<u64>,
    #[serde(default)]
    pub runner_failure: Option<RunnerFailureKind>,
    #[serde(default)]
    pub disk_floor_refused: Option<DiskFloorRefusal>,
    #[serde(default)]
    pub bundle_path: Option<String>,
    #[serde(default)]
    pub proposal_path: Option<String>,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub hooks_path: Option<String>,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub staged_artifact_ids: Vec<String>,
    #[serde(default)]
    pub discoveries_recorded: u32,
    #[serde(default)]
    pub num_turns: u32,
    #[serde(default)]
    pub usage: UsageStats,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
}

/// Input to `OrchestratorActivities::lookup_base_check_cache` (Gate 5 `base_check_cache`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupBaseCheckCacheInput {
    pub repo: String,
    pub base_sha: String,
    pub check_config_sha: String,
}

/// Event classification stored in `ci_health` (`pass` | `flake` | `fail` | `refused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiHealthKind {
    Pass,
    Flake,
    Fail,
    Refused,
}

impl CiHealthKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Flake => "flake",
            Self::Fail => "fail",
            Self::Refused => "refused",
        }
    }
}

/// Retryable Orchestrator publication request for a completed/triaged `Check` Brake Run (Spec §2.1 #2, §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishCheckEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub pr_number: Option<u64>,
    pub issue_number: Option<u64>,
    pub head_sha: String,
    pub base_sha: Option<String>,
    pub epoch_id: u32,
    pub pool: RunnerPool,
    pub check_config_sha: String,
    pub is_base_check: bool,
    /// When `true`, posts a fresh `tsf/check` GitHub Check Run (`POST /check-runs`).
    pub publish_github_check: bool,
    pub conclusion: CheckRunConclusion,
    pub ci_health_kind: CiHealthKind,
    pub fault_code: Option<FaultCode>,
    pub failing_step: Option<String>,
    pub failure_sig_hash: Option<String>,
    pub title: String,
    pub summary: String,
    pub excerpt: String,
    pub duration_ms: u64,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    /// Quiet pinned status comment update (never `@mention`s).
    pub pinned_status_message: Option<String>,
    /// Loud escalation comment (includes `@mikeacjones`) when halted on Gate 0/1/2/3/5.
    pub loud_escalation_message: Option<String>,
    /// Labels to apply on the issue/PR (e.g., `needs-human`, `tsf:fault`, `tsf:paused-ops`).
    #[serde(default)]
    pub add_labels: Vec<String>,
    /// Whether to also raise a deduplicated global `tsf:ops` alert + `terminal-notifier`.
    #[serde(default)]
    pub trigger_global_ops: bool,
    /// Executed `[[checks]]` step results so `<project>/ci-health` records per-step outcomes (`#42`).
    #[serde(default)]
    pub step_results: Vec<CheckStepResult>,
    /// Modified `companion_working` repositories and the exact pinned `head_sha`s verified
    /// during this Check Run (`#129` P1 #7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_companions: Vec<VerifiedCompanionRepo>,
}

/// Output from `OrchestratorActivities::publish_check_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishCheckEffectsOutput {
    pub run_id: RunId,
    pub check_run_id: Option<u64>,
    pub ledger_recorded: bool,
    pub base_cache_written: bool,
    pub pinned_comment_id: Option<u64>,
}

/// Phase 4B atomic local persistence input for a completed aggregate Brake result and
/// durable publication intent (`runs-ledger.db`, Spec §2.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistBrakeOutcomeInput {
    pub effects: PublishCheckEffectsInput,
    /// `true` for internal base-comparison Brakes (Gate 5, climb baseline), which MUST remain
    /// `BrakePublicationPolicy::LedgerOnly`.
    #[serde(default)]
    pub is_base_comparison: bool,
    /// Optional explicit repository role override (resolved from `projects.toml` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_role: Option<RepoRole>,
    /// Optional explicit `[projects.ci] publish_base_checks` override (resolved from `projects.toml` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_base_checks_override: Option<bool>,
}

/// Output from `OrchestratorActivities::persist_brake_outcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistBrakeOutcomeOutput {
    pub run_id: RunId,
    pub external_id: String,
    pub policy: BrakePublicationPolicy,
    pub ledger_recorded: bool,
    pub base_cache_written: bool,
    #[serde(default)]
    pub already_published: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PublicationReceipt>,
}

/// Input to independently retryable `OrchestratorActivities::publish_brake` (Spec §2.6).
///
/// Retrying this activity reconciles by deterministic `external_id` via `GitHost::publish_brake`
/// and NEVER re-executes the Runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishBrakeInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub head_sha: String,
    pub external_id: String,
    pub policy: BrakePublicationPolicy,
    pub conclusion: CheckRunConclusion,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub is_base_check: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_status_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loud_escalation_message: Option<String>,
    #[serde(default)]
    pub add_labels: Vec<String>,
    /// Modified `companion_working` repositories and the exact pinned `head_sha`s verified
    /// during this Check Run (`#129` P1 #7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_companions: Vec<VerifiedCompanionRepo>,
}

/// Output from `OrchestratorActivities::publish_brake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishBrakeOutput {
    pub run_id: RunId,
    pub external_id: String,
    pub status: BrakePublicationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PublicationReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_run_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_comment_id: Option<u64>,
}

/// Input to `OrchestratorActivities::record_brake_publication_exhausted` when bounded retries
/// of `publish_brake` exhaust (Spec §2.6): marks `BrakePublicationStatus::Exhausted` in
/// `runs-ledger.db` and surfaces an Attention Inbox / operator alert while preserving the
/// completed local Brake result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordBrakePublicationExhaustedInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub head_sha: String,
    pub external_id: String,
    pub policy: BrakePublicationPolicy,
    pub conclusion: CheckRunConclusion,
    pub error_message: String,
}

/// Output from `OrchestratorActivities::record_brake_publication_exhausted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordBrakePublicationExhaustedOutput {
    pub run_id: RunId,
    pub external_id: String,
    pub status: BrakePublicationStatus,
    pub inbox_event_recorded: bool,
}

/// Input to `OrchestratorActivities::fetch_workitem_context` (`orchestrator` Task Queue, Spec §2.1 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchWorkItemContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
}

fn default_main_branch() -> String {
    "main".into()
}

fn default_tsf_branch_prefix() -> String {
    "tsf/".into()
}

/// Output from `OrchestratorActivities::fetch_workitem_context` containing the open native
/// `blocked_by` count, `<= 32 KiB` bounded prompt packet, and branch/PR lookup metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchWorkItemContextOutput {
    pub issue_number: u64,
    pub issue_title: String,
    pub issue_body_sha256: String,
    pub open_blockers: u32,
    pub base_branch: String,
    pub base_sha: String,
    pub branch_name: String,
    #[serde(default)]
    pub existing_pr_number: Option<u64>,
    #[serde(default)]
    pub existing_head_sha: Option<String>,
    pub prompt_packet_md: String,
    #[serde(default)]
    pub included_discoveries: usize,
    #[serde(default)]
    pub stripped_bot_comments: usize,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
}

/// Tagged mutation payload handled by retryable `OrchestratorActivities::publish_implement_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImplementEffectKind {
    BlockedOnDependencies {
        open_blockers: u32,
    },
    CodeChange {
        proposal: Box<CodeChangeProposal>,
        base_branch: String,
        base_sha: String,
        branch_name: String,
        #[serde(default)]
        expected_remote_tip: Option<String>,
        #[serde(default)]
        bundle_path: Option<String>,
        #[serde(default)]
        proposal_path: Option<String>,
        #[serde(default)]
        staged_artifact_ids: Vec<String>,
        #[serde(default)]
        immutable_globs: Vec<String>,
        #[serde(default)]
        task_role: Option<AgentTaskRole>,
        #[serde(default)]
        pr_number_hint: Option<u64>,
        #[serde(default)]
        allow_force_with_lease_rebase: bool,
        #[serde(default)]
        verification_contract: Option<Box<VerificationContract>>,
        #[serde(default)]
        contract_sha256: Option<String>,
        #[serde(default = "default_autonomy_mode")]
        autonomy_mode: AutonomyMode,
    },
    ReworkCapReached {
        #[serde(default)]
        pr_number: Option<u64>,
        triggering_fault: FaultCode,
        attempts: u8,
        max_attempts: u8,
        operator_login: String,
    },
    OperatorPaused {
        #[serde(default)]
        pr_number: Option<u64>,
    },
    ClearLabels {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pr_number: Option<u64>,
        labels: Vec<String>,
        #[serde(default)]
        status_message: Option<String>,
    },
    BlockerClosedEscalation {
        blocker_issue_number: u64,
        reason: BlockerCloseReason,
        operator_login: String,
    },
    NeedsClarification {
        prompt_rev: u32,
        issue_body_sha256: String,
        question_md: String,
        #[serde(default)]
        options: Vec<String>,
        operator_login: String,
        /// Optional open PR number when `Rework` requests clarification on a linked Issue, so the
        /// PR's pinned status comment mirrors that the PR is parked awaiting clarification.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pr_number: Option<u64>,
    },
    ClarificationReplyRejected {
        expected_prompt_rev: u32,
        observed_prompt_rev: Option<u32>,
        reason: String,
    },
    ClarificationResumed,
    QuotaPaused {
        #[serde(default)]
        resets_at_ms: Option<u64>,
        escalate_needs_human: bool,
        operator_login: String,
        reason: String,
    },
    QuotaResumed,
    StallReminder {
        #[serde(default)]
        pr_number: Option<u64>,
        #[serde(default)]
        head_sha: Option<String>,
        operator_login: String,
        stall_secs: u64,
    },
    Fault {
        fault_code: FaultCode,
        message: String,
        loud_escalation: bool,
        operator_login: String,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
}

/// Input to retryable `OrchestratorActivities::publish_implement_effects` on `orchestrator`
/// (reads host-persisted `runs/<ulid>/{workspace-<repo>.bundle,proposal.json,manifest.json}` so
/// transient GitHub errors retry cleanly without re-running `ExecuteAgentRun`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishImplementEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    pub epoch_id: u32,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub task_role: Option<AgentTaskRole>,
    #[serde(default)]
    pub harness: Option<HarnessKind>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    #[serde(default)]
    pub usage: UsageStats,
    pub effect: ImplementEffectKind,
}

/// Per-repository push & PR metadata produced by `PublishImplementEffects` across
/// `primary` and any modified `companion_working` repositories (`#34`, Spec §2.1 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRepoEffect {
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub is_primary: bool,
    pub pr_number: u64,
    #[serde(default)]
    pub pr_url: Option<String>,
    pub head_sha: String,
    pub base_sha: String,
    pub branch_name: String,
}

/// Output from `OrchestratorActivities::publish_implement_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishImplementEffectsOutput {
    pub run_id: RunId,
    pub published_pr: bool,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub pr_url: Option<String>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    #[serde(default)]
    pub fault_detail: Option<String>,
    /// Populated when `GitPublishError::ParentTipMismatch` detects that a direct human commit
    /// advanced the factory branch while an `Implement` or `Rework` Run was in flight (`#33`).
    #[serde(default)]
    pub observed_remote_head_sha: Option<String>,
    /// Per-repository `(owner, repo, pr_number, head_sha, base_sha)` across all modified working repos.
    #[serde(default)]
    pub published_repos: Vec<PublishedRepoEffect>,
    #[serde(default)]
    pub force_human_merge: bool,
}

/// Input to `MaintenanceActivities::run_hot_backups` (`sched/_factory/hot-backups`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunHotBackupsInput {
    pub state_dir: String,
    /// Optional explicit `YYYY-MM-DD` UTC snapshot date (defaults to host UTC date when `None`).
    #[serde(default)]
    pub date_ymd: Option<String>,
    #[serde(default)]
    pub daily_retention: Option<usize>,
    #[serde(default)]
    pub weekly_retention: Option<usize>,
}

/// Output from `MaintenanceActivities::run_hot_backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunHotBackupsOutput {
    pub date_ymd: String,
    pub snapshot_dir: String,
    pub temporal_db_backed_up: bool,
    pub runs_ledger_db_backed_up: bool,
    pub copied_configs: Vec<String>,
    pub pruned_dirs: Vec<String>,
}

/// Input to `MaintenanceActivities::replay_missed_webhooks` (`sched/_factory/webhook-replay`, ticket #27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMissedWebhooksInput {
    #[serde(default)]
    pub owner_filter: Option<String>,
    #[serde(default = "default_replay_lookback_minutes")]
    pub lookback_minutes: u32,
}

const fn default_replay_lookback_minutes() -> u32 {
    120
}

/// Output from `MaintenanceActivities::replay_missed_webhooks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMissedWebhooksOutput {
    pub scanned: u64,
    pub replayed: u64,
    pub deduplicated: u64,
}

/// Input to `MaintenanceActivities::reconcile_orphan_resources` (`sched/_factory/reconcile-orphans`, ADR-0008).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOrphanResourcesInput {
    #[serde(default)]
    pub grace_window_secs: Option<u64>,
}

/// Output from `MaintenanceActivities::reconcile_orphan_resources`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOrphanResourcesOutput {
    pub reaped_containers: u64,
    pub reaped_tart_vms: u64,
    pub deleted_staging_refs: u64,
    pub reaped_active_dirs: u64,
    pub killed_process_groups: u64,
    pub released_leases: u64,
    #[serde(default)]
    pub reaped_inception_reservations: u64,
    pub skipped_grace_window: u64,
    pub skipped_running: u64,
}

/// Input to `MaintenanceActivities::prune_caches_and_archives` (`sched/_factory/prune-caches`, `#33`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneCachesAndArchivesInput {
    #[serde(default)]
    pub state_dir: Option<String>,
    #[serde(default)]
    pub now_ms: Option<i64>,
    #[serde(default)]
    pub runner_cache_ceiling_bytes: Option<u64>,
    #[serde(default)]
    pub run_archive_ceiling_bytes: Option<u64>,
}

/// Output from `MaintenanceActivities::prune_caches_and_archives`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneCachesAndArchivesOutput {
    pub runner_cache_bytes_before: u64,
    pub runner_cache_bytes_after: u64,
    pub evicted_runner_caches: Vec<String>,
    pub run_archive_bytes_before: u64,
    pub run_archive_bytes_after: u64,
    pub stage1_pruned_runs: u64,
    pub stage2_pruned_runs: u64,
    pub ceiling_evicted_runs: u64,
    pub deleted_artifact_branches: Vec<String>,
    #[serde(default)]
    pub compacted_session_deltas: u64,
    #[serde(default)]
    pub pruned_closed_sessions: u64,
    #[serde(default)]
    pub pruned_unreferenced_proposals: u64,
    #[serde(default)]
    pub pruned_expired_approvals: u64,
}

// --- #33: Epoch-bounded `Rework` context packet contract ---

/// Trigger reason specifying strictly the single active failure packet for `FetchReworkContext` (`#33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReworkTriggerSpec {
    CheckFailed {
        check_run_id: String,
        failing_step: String,
        #[serde(default)]
        exit_code: Option<i32>,
        excerpt: String,
    },
    AutomatedReviewBlocking {
        findings: Vec<ReviewFinding>,
    },
    AdversarialFailed {
        stage: String,
        summary: String,
        #[serde(default)]
        failure_reasons: Vec<String>,
        #[serde(default)]
        excerpt: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        concurrent_review_findings: Vec<ReviewFinding>,
    },
    HumanChangesRequested {
        review_id: u64,
        reviewer: String,
        #[serde(default)]
        summary_body_hint: Option<String>,
    },
    OperatorSlashRework {
        #[serde(default)]
        instructions: Option<String>,
        #[serde(default)]
        active_blocking_findings: Vec<ReviewFinding>,
    },
    BaseMergeConflict {
        #[serde(default)]
        rebase_allowed: bool,
    },
    ExternalCiFailed {
        head_sha: String,
        #[serde(default)]
        failed_checks: Vec<tsf_policy::external_ci::ExternalCiFailureDetail>,
    },
}

/// Input to `OrchestratorActivities::inspect_external_ci` (`orchestrator` Task Queue).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectExternalCiInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default)]
    pub git_host: Option<String>,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub head_sha: String,
    pub operator_login: String,
    #[serde(default)]
    pub update_pinned_status: bool,
}

/// Output from `OrchestratorActivities::inspect_external_ci`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectExternalCiOutput {
    pub evaluation: tsf_policy::external_ci::ExternalCiEvaluation,
    #[serde(default)]
    pub pr_closed: bool,
    #[serde(default)]
    pub observed_head_sha: Option<String>,
}

impl InspectExternalCiOutput {
    pub fn no_external_checks() -> Self {
        Self {
            evaluation: tsf_policy::external_ci::ExternalCiEvaluation::NoExternalChecks,
            pr_closed: false,
            observed_head_sha: None,
        }
    }
}

/// Input to `OrchestratorActivities::fetch_rework_context` (`orchestrator` Task Queue, `#33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReworkContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub kind: WorkItemKind,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub branch_name_hint: Option<String>,
    #[serde(default)]
    pub head_sha_hint: Option<String>,
    #[serde(default)]
    pub base_sha_hint: Option<String>,
    pub epoch_id: u32,
    pub attempt_in_epoch: u8,
    pub max_attempts_in_epoch: u8,
    pub trigger: ReworkTriggerSpec,
    #[serde(default)]
    pub rework_mode: tsf_policy::rework::ReworkMode,
}

/// Output from `OrchestratorActivities::fetch_rework_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReworkContextOutput {
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub pr_title: String,
    pub pr_is_draft: bool,
    pub head_branch: String,
    pub head_sha: String,
    pub base_branch: String,
    pub base_sha: String,
    #[serde(default)]
    pub issue_body_sha256: Option<String>,
    pub prompt_packet_md: String,
    #[serde(default)]
    pub included_prior_attempts: usize,
    #[serde(default)]
    pub included_discoveries: usize,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default)]
    pub thrash_detected: bool,
    #[serde(default)]
    pub included_invariants: usize,
    #[serde(default)]
    pub structural_drift: Option<tsf_policy::rework::StructuralDriftTelemetry>,
}

/// Activity contract executed on disposable Runner workers (`runner-linux`, `runner-macos`).
pub struct RunnerActivities;

#[activity_definitions]
impl RunnerActivities {
    /// Execute a single named step on a Runner (exercised by `UpgradeWorkflow`
    /// golden replay, `RunWorkflow`, and local `WorkflowEnvironment` verification).
    #[activity(name = "run_step")]
    pub fn run_step(input: String) -> String {
        unimplemented!()
    }

    /// Execute a clean-room deterministic `Check` Brake Run on a disposable Runner
    /// (`maximum_attempts = 1`, `15s` heartbeat / `60s` timeout, ADR-0003 & ADR-0005).
    #[activity(name = "execute_check_run")]
    pub fn execute_check_run(input: ExecuteCheckRunInput) -> ExecuteCheckRunOutput {
        unimplemented!()
    }

    /// Execute one headless subscription-CLI Agent Run on a disposable Runner bridged over
    /// zero-port `tsf-mcp-relay` + 5-tool `HostMcpBroker` (`maximum_attempts = 1`, `15s` heartbeat
    /// / `60s` timeout, ADR-0006 & ADR-0011).
    #[activity(name = "execute_agent_run")]
    pub fn execute_agent_run(input: ExecuteAgentRunInput) -> ExecuteAgentRunOutput {
        unimplemented!()
    }

    /// Reap and classify an orphaned disposable Runner after a heartbeat timeout, crash,
    /// or drain-deadline expiration (`RunnerOom` vs `RunnerReaped`, ADR-0008).
    #[activity(name = "reap_and_classify_orphan_run")]
    pub fn reap_and_classify_orphan_run(input: ReapOrphanRunInput) -> ReapOrphanRunOutput {
        unimplemented!()
    }

    /// Execute Stage-1 `0`-token deterministic `Adversarial verification` (`tsf/adversarial-verify`)
    /// on a disposable Runner (`maximum_attempts = 1`, `#46`, Spec §2.1 #6, ADR-0013).
    #[activity(name = "execute_adversarial_stage1_run")]
    pub fn execute_adversarial_stage1_run(
        input: ExecuteAdversarialStage1Input,
    ) -> ExecuteAdversarialStage1Output {
        unimplemented!()
    }
}

// --- #32: Cross-family cold `Automated review` Brake & standalone `pr-review` ---

/// Input to `OrchestratorActivities::fetch_review_context` (`orchestrator` Task Queue).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReviewContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub kind: WorkItemKind,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub head_sha_hint: Option<String>,
    #[serde(default)]
    pub base_sha_hint: Option<String>,
}

/// Output from `OrchestratorActivities::fetch_review_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReviewContextOutput {
    pub pr_number: u64,
    pub pr_node_id: String,
    pub pr_title: String,
    pub pr_state: String,
    pub pr_is_draft: bool,
    #[serde(default)]
    pub has_tsf_review_label: bool,
    pub head_branch: String,
    pub head_sha: String,
    pub base_branch: String,
    pub base_sha: String,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub has_tsf_toml_diff: bool,
    pub prompt_packet_md: String,
    pub broker_context: BrokerContextSnapshot,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
}

/// Variant of retryable `PublishReviewEffects` operation executed on `orchestrator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReviewEffectKind {
    Verdict {
        verdict: ReviewVerdictProposal,
        #[serde(default)]
        handoff_to_human_review: bool,
        operator_login: String,
    },
    /// Deferred Draft-to-Ready human review handoff executed after the cross-model
    /// judgement-call arbiter completes with `AllAccepted` or `NeedsHumanEscalation` (`#83`).
    HandoffToHumanReview {
        operator_login: String,
        #[serde(default)]
        summary_note: Option<String>,
    },
    SkipReviewNeutral {
        reason: String,
        #[serde(default)]
        handoff_to_human_review: bool,
        operator_login: String,
    },
    StallReminder {
        operator_login: String,
        waking_hours: u32,
    },
    QuotaPaused {
        #[serde(default)]
        resets_at_ms: Option<u64>,
        #[serde(default)]
        escalate_needs_human: bool,
        operator_login: String,
        reason: String,
    },
    Fault {
        fault_code: FaultCode,
        message: String,
        #[serde(default)]
        loud_escalation: bool,
        operator_login: String,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
}

/// Input to `OrchestratorActivities::publish_review_effects` (`orchestrator` Task Queue).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishReviewEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub kind: WorkItemKind,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub head_sha: String,
    pub base_sha: String,
    pub epoch_id: u32,
    pub pool: RunnerPool,
    #[serde(default)]
    pub harness: Option<HarnessKind>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    #[serde(default)]
    pub usage: UsageStats,
    pub effect: ReviewEffectKind,
}

/// Output from `OrchestratorActivities::publish_review_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishReviewEffectsOutput {
    pub run_id: RunId,
    #[serde(default)]
    pub check_run_id: Option<u64>,
    #[serde(default)]
    pub conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub review_id: Option<u64>,
    #[serde(default)]
    pub undrafted: bool,
    #[serde(default)]
    pub review_requested: bool,
    #[serde(default)]
    pub merge_conflict: bool,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
}

/// Input to `OrchestratorActivities::fetch_open_review_threads` (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchOpenReviewThreadsInput {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
}

/// Output from `OrchestratorActivities::fetch_open_review_threads` (`#83`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchOpenReviewThreadsOutput {
    #[serde(default)]
    pub judgement_call_threads: Vec<tsf_policy::review::OpenReviewThread>,
    #[serde(default)]
    pub superseded_blocking_threads: Vec<tsf_policy::review::OpenReviewThread>,
    #[serde(default)]
    pub prior_accepted_arbiter_decisions: Vec<tsf_policy::review::PriorArbiterAcceptance>,
}

/// Input to `OrchestratorActivities::apply_judgement_call_dispositions` (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyJudgementCallDispositionsInput {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    pub head_sha: String,
    pub operator_login: String,
    #[serde(default)]
    pub dispositions: Vec<tsf_policy::mcp::JudgementCallDisposition>,
    #[serde(default)]
    pub superseded_blocking_thread_ids: Vec<String>,
}

/// Output from `OrchestratorActivities::apply_judgement_call_dispositions` (`#83`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyJudgementCallDispositionsOutput {
    #[serde(default)]
    pub accepted_resolved: u32,
    #[serde(default)]
    pub rework_replied: u32,
    #[serde(default)]
    pub escalated_replied: u32,
    #[serde(default)]
    pub superseded_blocking_resolved: u32,
}

/// Retryable Orchestrator-side effect publication activities (`orchestrator` Task Queue).
pub struct OrchestratorActivities;

#[activity_definitions]
impl OrchestratorActivities {
    /// Publish Run outcomes, ledger updates, and GitHub mutations after a Runner activity exits.
    #[activity(name = "publish_run_effects")]
    pub fn publish_run_effects(input: PublishRunEffectsInput) -> PublishRunEffectsOutput {
        unimplemented!()
    }

    /// Look up `(repo, base_sha, check_config_sha)` in `runs-ledger.db` `base_check_cache` (Gate 5).
    #[activity(name = "lookup_base_check_cache")]
    pub fn lookup_base_check_cache(input: LookupBaseCheckCacheInput) -> Option<BaseCheckResult> {
        unimplemented!()
    }

    /// Publish live `tsf/check` GitHub Check Runs, `runs`/`ci_health`/`base_check_cache`/`events`
    /// SQLite rows, quiet pinned comments, and loud failure escalations (Spec §2.1 #2, §2.3, §2.4).
    #[activity(name = "publish_check_effects")]
    pub fn publish_check_effects(input: PublishCheckEffectsInput) -> PublishCheckEffectsOutput {
        unimplemented!()
    }

    /// Atomically persist a completed aggregate Brake result and durable publication intent in
    /// `runs-ledger.db` BEFORE any external Git host API call (Phase 4B, Spec §2.6).
    #[activity(name = "persist_brake_outcome")]
    pub fn persist_brake_outcome(input: PersistBrakeOutcomeInput) -> PersistBrakeOutcomeOutput {
        unimplemented!()
    }

    /// Independently retryable external Brake publication via `GitHost::publish_brake`,
    /// reconciling by deterministic `external_id` without ever rerunning the Runner (Phase 4B, Spec §2.6).
    #[activity(name = "publish_brake")]
    pub fn publish_brake(input: PublishBrakeInput) -> PublishBrakeOutput {
        unimplemented!()
    }

    /// Record `BrakePublicationStatus::Exhausted` in `runs-ledger.db` and surface an Attention Inbox
    /// / operator alert while preserving the completed local Brake result (Phase 4B, Spec §2.6).
    #[activity(name = "record_brake_publication_exhausted")]
    pub fn record_brake_publication_exhausted(
        input: RecordBrakePublicationExhaustedInput,
    ) -> RecordBrakePublicationExhaustedOutput {
        unimplemented!()
    }

    /// Fetch ticket spec, human clarifications (bot status stripped), native open `blocked_by`
    /// count, and active `<= 8 KiB` `<project>/discoveries` to build a `<= 32 KiB` prompt packet.
    #[activity(name = "fetch_workitem_context")]
    pub fn fetch_workitem_context(input: FetchWorkItemContextInput) -> FetchWorkItemContextOutput {
        unimplemented!()
    }

    /// Retryable publication of `Implement` Run effects from host-persisted `runs/<ulid>/`
    /// artifacts: host defense-in-depth validation, in-memory SSH commit signing, guarded git
    /// push, `_tsf-artifacts/pr-<m>` upload, silent Draft PR creation, pinned status comment
    /// upsert, `NeedsClarification`/`QuotaExhausted` labels, and `RunsLedger` recording.
    #[activity(name = "publish_implement_effects")]
    pub fn publish_implement_effects(
        input: PublishImplementEffectsInput,
    ) -> PublishImplementEffectsOutput {
        unimplemented!()
    }

    /// Fetch cold-barrier PR + ticket context and compute `.tsf.toml` diff highlights (`#32`).
    #[activity(name = "fetch_review_context")]
    pub fn fetch_review_context(input: FetchReviewContextInput) -> FetchReviewContextOutput {
        unimplemented!()
    }

    /// Retryable publication of cold `Automated review` Brake outcomes (`tsf/automated-review`
    /// Check Run, `event: "COMMENT"` anchored PR review threads, `review-finding@1` ledger
    /// events, and GraphQL `markPullRequestReadyForReview` -> REST `requested_reviewers` handoff).
    #[activity(name = "publish_review_effects")]
    pub fn publish_review_effects(input: PublishReviewEffectsInput) -> PublishReviewEffectsOutput {
        unimplemented!()
    }

    /// Inspect external (non-`tsf/*`) repository CI check runs and commit statuses on a PR's
    /// current `head_sha` before marking ready for review or autonomously merging.
    #[activity(name = "inspect_external_ci")]
    pub fn inspect_external_ci(input: InspectExternalCiInput) -> InspectExternalCiOutput {
        unimplemented!()
    }

    /// Fetch open unresolved review threads on a PR and partition bot `**[Judgement call]**`
    /// threads from superseded bot `**[Blocking]**` threads (`#83`).
    #[activity(name = "fetch_open_review_threads")]
    pub fn fetch_open_review_threads(
        input: FetchOpenReviewThreadsInput,
    ) -> FetchOpenReviewThreadsOutput {
        unimplemented!()
    }

    /// Apply cross-model arbiter dispositions (replies + `resolveReviewThread`) and resolve
    /// superseded bot `**[Blocking]**` threads on a clean review (`#83`).
    #[activity(name = "apply_judgement_call_dispositions")]
    pub fn apply_judgement_call_dispositions(
        input: ApplyJudgementCallDispositionsInput,
    ) -> ApplyJudgementCallDispositionsOutput {
        unimplemented!()
    }

    // --- #33: Epoch-bounded Rework ---
    /// Fetch strictly the active failure packet (failing check log, blocking review findings,
    /// coalesced human `changes_requested` review + inline diff hunks, operator `/tsf rework`
    /// directive, or base merge conflict) plus `<= 3` prior-attempt rollups and `<= 8 KiB`
    /// `<project>/discoveries` (`<= 32 KiB` total).
    #[activity(name = "fetch_rework_context")]
    pub fn fetch_rework_context(input: FetchReworkContextInput) -> FetchReworkContextOutput {
        unimplemented!()
    }

    // --- #35: Greenfield Project Inception ---
    /// Atomically reserve `(owner, slug)` in `projects.toml`, invoke `gh repo create`, push a
    /// `Verified` `mikeacjones`-signed seed commit, reconcile all 3 immutability protections,
    /// initialize the host bare mirror, and open Issue `#1` (`wayfinder:map`) idempotently.
    #[activity(name = "provision_repository")]
    pub fn provision_repository(input: ProvisionRepositoryInput) -> ProvisionRepositoryOutput {
        unimplemented!()
    }

    /// Surface a global operational fault (`tsf:ops` GitHub ticket + macOS `terminal-notifier` +
    /// `ops-fault@1` ledger event) from issue-less workflows such as `Inception` (ADR-0007).
    #[activity(name = "report_ops_fault")]
    pub fn report_ops_fault(input: ReportOpsFaultInput) -> bool {
        unimplemented!()
    }

    // --- #46: Stage-1 0-token Adversarial verification ---
    /// Retryable publication of `Adversarial verification` outcomes (`tsf/adversarial-verify`
    /// GitHub Check Run, `runs` + `runs_fts` + `adversarial-proof@1` ledger events, quiet pinned
    /// status updates, and loud escalations on `ForbiddenPath` / `RunnerOom`, `#46` AC 4).
    #[activity(name = "publish_adversarial_effects")]
    pub fn publish_adversarial_effects(
        input: PublishAdversarialEffectsInput,
    ) -> PublishAdversarialEffectsOutput {
        unimplemented!()
    }

    // --- #45: Fenced Public Companion Intake & Public Release ---
    /// Mirror or append a `<= 1 per 7d` fenced `<untrusted_public_issue>` update from a
    /// `public_release` repository into `primary` (`tsf:intake`) guarded by `ticket_dedupe`.
    #[activity(name = "ingest_public_issue")]
    pub fn ingest_public_issue(input: IngestPublicIssueInput) -> IngestPublicIssueOutput {
        unimplemented!()
    }

    /// Step 1A: Extract `include_paths` from `git archive <vX.Y.Z>` of `primary` while preserving
    /// `public_owned_paths` from `public_release`, staging a local pre-agent commit in the
    /// `public_release` bare mirror with zero bot footprint (`#45` AC 2).
    #[activity(name = "prepare_public_release_tree")]
    pub fn prepare_public_release_tree(
        input: PreparePublicReleaseTreeInput,
    ) -> PreparePublicReleaseTreeOutput {
        unimplemented!()
    }

    /// Step 1B: Unbundle `PublicRelease` doc-update commits, enforce `public_owned_paths`-only
    /// write scope, run fail-closed `forbidden_patterns` leak scanning across staged files,
    /// commit messages, and PR prose (`PolicyStop:LeakScanRefused`), and stage the candidate
    /// tree for clean-room public `Check` (`#45` AC 2).
    #[activity(name = "stage_and_scan_public_release")]
    pub fn stage_and_scan_public_release(
        input: StageAndScanPublicReleaseInput,
    ) -> StageAndScanPublicReleaseOutput {
        unimplemented!()
    }

    /// Step 1C: Author one disconnected `mikeacjones`-SSH-signed commit (zero shared git ancestry
    /// with `primary`), push `release/<vX.Y.Z>` via operator auth, open the `Release X.Y.Z` PR via
    /// host `gh` CLI, and append an actionable `release-gate@1` event (`#45` AC 2 & AC 4).
    #[activity(name = "publish_public_release_pr")]
    pub fn publish_public_release_pr(
        input: PublishPublicReleasePrInput,
    ) -> PublishPublicReleasePrOutput {
        unimplemented!()
    }

    /// Step 2: Push immutable tag `<vX.Y.Z>`, invoke `gh release create <vX.Y.Z>`, and verify
    /// HTTP `200` across every configured `public_pages_urls` endpoint (`#45` AC 3 & AC 4).
    #[activity(name = "finalize_public_release")]
    pub fn finalize_public_release(
        input: FinalizePublicReleaseInput,
    ) -> FinalizePublicReleaseOutput {
        unimplemented!()
    }

    // --- #47: Read-only Explore Task & pre-code VerificationContract synthesis ---
    /// Fetch ticket prose (fencing `<untrusted_public_issue>` spans safely and stripping smuggled
    /// contracts), comments, active `<= 8 KiB` `<project>/discoveries`, and `base_sha` on
    /// `base_branch` for a disposable read-only `Explore` Run (`#47` AC 1 & AC 3).
    #[activity(name = "fetch_explore_context")]
    pub fn fetch_explore_context(input: FetchExploreContextInput) -> FetchExploreContextOutput {
        unimplemented!()
    }

    /// Retryable publication of read-only `Explore` outcomes: idempotent `<!-- tsf-explore-report -->`
    /// + `<!-- tsf-verification-contract -->` comment stamping, `explore_auto_ready`-gated
    /// `tsf:intake` -> `tsf:ready` promotion, `needs-human` application without auto-closing, and
    /// `runs` + `runs_fts` ledger persistence (`#47` AC 1–3).
    #[activity(name = "publish_explore_effects")]
    pub fn publish_explore_effects(
        input: PublishExploreEffectsInput,
    ) -> PublishExploreEffectsOutput {
        unimplemented!()
    }

    // --- #49: Decompose spec-to-sub-issue DAG planner & `/tsf approve-plan` ---
    /// Fetch parent spec ticket, existing sub-issues (`<!-- tsf-decompose -->` slugs),
    /// `GLOSSARY.md` / `docs/adr/` excerpts, and `<project>/discoveries` (`<= 32 KiB`).
    #[activity(name = "fetch_decompose_context")]
    pub fn fetch_decompose_context(
        input: FetchDecomposeContextInput,
    ) -> FetchDecomposeContextOutput {
        unimplemented!()
    }

    /// Idempotently reconcile `1..=25` contract-stamped GitHub Sub-issues (`issue.id`) and
    /// native `blocked_by` edges (`issue.id`) with secondary rate-limit pacing (`#49` AC 2 & AC 3).
    #[activity(name = "publish_decompose_effects")]
    pub fn publish_decompose_effects(
        input: PublishDecomposeEffectsInput,
    ) -> PublishDecomposeEffectsOutput {
        unimplemented!()
    }

    /// Batch-promote `<parent>`'s open `tsf:intake` sub-issues to `tsf:ready` and kick off
    /// unblocked frontier Work items on `/tsf approve-plan` (`#49` AC 3 & AC 4).
    #[activity(name = "approve_decompose_plan")]
    pub fn approve_decompose_plan(input: ApproveDecomposePlanInput) -> ApproveDecomposePlanOutput {
        unimplemented!()
    }

    // --- #48: Stateless per-turn Wayfinder planning & parallel AFK research ---
    /// Fetch Wayfinder ticket (`wayfinder:{map,grilling,research}`), existing sub-issues,
    /// `GLOSSARY.md`, `docs/adr/` summaries, operator/research comments, and `<project>/discoveries` (`<= 32 KiB`).
    #[activity(name = "fetch_wayfinder_context")]
    pub fn fetch_wayfinder_context(
        input: FetchWayfinderContextInput,
    ) -> FetchWayfinderContextOutput {
        unimplemented!()
    }

    /// Retryable publication of one stateless `Wayfinder` turn (`ask_round` frontier questions stamped
    /// with `(prompt_rev, issue_body_sha256)`, `resolve_ticket` `Verified` `GLOSSARY.md`/ADR/spec
    /// commits or `research/<slug>` throwaway branch push, sub-issue spawning & parallel AFK research
    /// kickoff, resolved grilling/research ticket closing, and self-contained destination spec update).
    #[activity(name = "publish_wayfinder_effects")]
    pub fn publish_wayfinder_effects(
        input: PublishWayfinderEffectsInput,
    ) -> PublishWayfinderEffectsOutput {
        unimplemented!()
    }

    // --- #50: Scheduled Scout & 1-in-10 Retro ---
    /// Preflight `projects.toml` (`schedules_enabled`, `max_scheduled_runs_per_day`), load
    /// `scout_cursors`, `<project>/discoveries`, `<project>/ci-health`, `.tsf/scouts/<prompt>.md`,
    /// and open primary tickets to assemble a bounded `<= 32 KiB` `Scout` prompt packet (`#50` AC 2 & AC 3).
    #[activity(name = "fetch_scout_context")]
    pub fn fetch_scout_context(input: FetchScoutContextInput) -> FetchScoutContextOutput {
        unimplemented!()
    }

    /// Retryable publication of scheduled `Scout` outcomes: updates `scout_cursors`, writes zero
    /// GitHub activity on `ScoutReport::Noop`, and enforces 2-layer `ticket_dedupe` + downward
    /// `scheduled_ticket_policy` clamping on `<= 3` contract-stamped tickets (`#50` AC 3).
    #[activity(name = "publish_scout_effects")]
    pub fn publish_scout_effects(input: PublishScoutEffectsInput) -> PublishScoutEffectsOutput {
        unimplemented!()
    }

    // --- ADR-0026 (Fix #68): Scheduled ReleaseSteward ---
    /// Preflight `[release].enabled`, commit delta since latest tag, and project schedule budget
    /// to assemble a bounded read-only `ReleaseSteward` prompt packet.
    #[activity(name = "fetch_release_steward_context")]
    pub fn fetch_release_steward_context(
        input: FetchReleaseStewardContextInput,
    ) -> FetchReleaseStewardContextOutput {
        unimplemented!()
    }

    /// Execute the deterministic 5-stage generic `[release]` pipeline if `ReleaseSteward` proposed
    /// `CutRelease`, or record `NoReleaseNeeded` cleanly in `RunsLedger`.
    #[activity(name = "publish_release_steward_effects")]
    pub fn publish_release_steward_effects(
        input: PublishReleaseStewardEffectsInput,
    ) -> PublishReleaseStewardEffectsOutput {
        unimplemented!()
    }

    /// Preflight single-open-`tsf/retro-*`-PR suppression, daily scheduled-run budget, and
    /// `runs-ledger.db` recurring (`>= 2`) `review-finding@1` / `flake-sighting@1` classes to
    /// assemble a bounded `<= 32 KiB` `Retro` (`heavy` tier) prompt packet (`#50` AC 4).
    #[activity(name = "fetch_retro_context")]
    pub fn fetch_retro_context(input: FetchRetroContextInput) -> FetchRetroContextOutput {
        unimplemented!()
    }

    /// Retryable publication of `Retro` outcomes: validates executable check retirement, sweeps
    /// `base_branch` with newly authored checks, files any `<!-- tsf-retro-latent-ticket -->`
    /// follow-up tickets, advances `retro_watermark_pr_count`, and opens at most one SSH-signed
    /// `tsf/retro-<ulid8>` Draft PR locked to `force_human_merge = true` (`#50` AC 4, ADR-0013).
    #[activity(name = "publish_retro_effects")]
    pub fn publish_retro_effects(input: PublishRetroEffectsInput) -> PublishRetroEffectsOutput {
        unimplemented!()
    }

    // --- #51: Declarative Hill-Climbing ([[climbs]] / Ratchet) ---
    /// Enforce Rung-1 readiness, `immutable_globs` coverage over `.tsf.toml` and `metric_cmd`,
    /// open `tsf/climb-<name>-*` PR suppression, and assemble a `<= 32 KiB` `Ratchet` prompt packet.
    #[activity(name = "fetch_climb_context")]
    pub fn fetch_climb_context(input: FetchClimbContextInput) -> FetchClimbContextOutput {
        unimplemented!()
    }

    /// Retryable publication of `Ratchet` agent outcomes (`ClimbOutcome::Noop` or SSH-signed
    /// `tsf/climb-<name>-<ulid8>` Draft PR for `ClimbOutcome::Candidate`).
    #[activity(name = "publish_climb_effects")]
    pub fn publish_climb_effects(input: PublishClimbEffectsInput) -> PublishClimbEffectsOutput {
        unimplemented!()
    }

    /// Look up cached `score(base_sha)` in `climb_score_cache` keyed by
    /// `(repo, sha, climb_name, check_config_sha)` (`#51` AC 2).
    #[activity(name = "lookup_climb_base_score")]
    pub fn lookup_climb_base_score(
        input: LookupClimbBaseScoreInput,
    ) -> Option<ClimbBaseScoreSnapshot> {
        unimplemented!()
    }

    /// Persist a clean-room `base_sha` `metric_cmd` median into `climb_score_cache` (`#51` AC 2).
    #[activity(name = "record_climb_base_score")]
    pub fn record_climb_base_score(input: RecordClimbBaseScoreInput) -> bool {
        unimplemented!()
    }

    /// Evaluate the directional `>= min_delta` Pareto gate for a `Ratchet` candidate PR:
    /// discards broken/sub-threshold candidates (closes PR + deletes branch + records `dead_end`
    /// `discovery@1` + `climb-result@1`), or publishes `tsf/check` `Success` + `climb-result@1`
    /// so uphill candidates advance to `Adversarial verification` and `Automated review` (`#51` AC 3 & 4).
    #[activity(name = "finalize_climb_check_outcome")]
    pub fn finalize_climb_check_outcome(
        input: FinalizeClimbCheckOutcomeInput,
    ) -> FinalizeClimbCheckOutcomeOutput {
        unimplemented!()
    }

    // --- #52: Stage-2 Cold `Adversarial verification` & Rung-3 `autonomous_squash` ---
    /// Fetch cold context for Stage-2 cross-family `Adversarial verification` (enforcing the
    /// Rust cold read barrier — zero `discoveries`, `ci_health`, `prior_attempts`, `pr_threads`,
    /// or generator PR prose — while resolving `contract.behavioral_criteria` and read-only UI
    /// runtime tool grants) (`#52` AC 1).
    #[activity(name = "fetch_adversarial_stage2_context")]
    pub fn fetch_adversarial_stage2_context(
        input: FetchAdversarialStage2ContextInput,
    ) -> FetchAdversarialStage2ContextOutput {
        unimplemented!()
    }

    /// Execute synchronous Rung-3 `autonomous_squash` PR handoff & squash merge (`GraphQL
    /// markPullRequestReadyForReview` with zero reviewer noise + `PUT .../pulls/{n}/merge`
    /// `merge_method: "squash"`, `sha: head_sha`) (`#52` AC 3).
    #[activity(name = "execute_autonomous_merge")]
    pub fn execute_autonomous_merge(
        input: ExecuteAutonomousMergeInput,
    ) -> ExecuteAutonomousMergeOutput {
        unimplemented!()
    }

    /// Preflight `projects.toml` (`schedules_enabled`, `max_scheduled_runs_per_day`), select the
    /// next open untriaged `tsf:intake` / `tsf:explore` ticket, and assemble a `<= 32 KiB`
    /// read-only `Explore` prompt packet for scheduled `task = "explore"` Runs (Spec §1.4).
    #[activity(name = "fetch_scheduled_explore_target")]
    pub fn fetch_scheduled_explore_target(
        input: FetchScheduledExploreTargetInput,
    ) -> FetchScheduledExploreTargetOutput {
        unimplemented!()
    }

    // --- Track 1: Upstream Release Watchers (Spec §2, ADR-0016) ---
    /// Zero-token host activity polling external release feeds via fixed-allowlist
    /// `UpstreamSourceClient`, atomically updating cursor + outbox and draining pending/assessed rows.
    #[activity(name = "poll_upstream_watch")]
    pub fn poll_upstream_watch(input: PollUpstreamWatchInput) -> PollUpstreamWatchOutput {
        unimplemented!()
    }

    /// Zero-token host activity reserving 1 daily scheduled-run slot, verifying frozen evidence,
    /// resolving `base_sha`, and building the read-only `UpstreamAssess` prompt packet.
    #[activity(name = "fetch_upstream_assess_context")]
    pub fn fetch_upstream_assess_context(
        input: FetchUpstreamAssessContextInput,
    ) -> FetchUpstreamAssessContextOutput {
        unimplemented!()
    }

    /// Persist `runs` + `runs_fts` accounting and validated `verdict_json` (`status = 'assessed'`)
    /// BEFORE any GitHub write (Spec §2.5).
    #[activity(name = "persist_upstream_assessment")]
    pub fn persist_upstream_assessment(
        input: PersistUpstreamAssessmentInput,
    ) -> PersistUpstreamAssessmentOutput {
        unimplemented!()
    }

    /// Retry-safe GitHub publication of a persisted upstream assessment with marker reconciliation,
    /// cross-version open-issue deduplication, and policy-clamped label routing (Spec §2.5).
    #[activity(name = "publish_upstream_assessment")]
    pub fn publish_upstream_assessment(
        input: PublishUpstreamAssessmentInput,
    ) -> PublishUpstreamAssessmentOutput {
        unimplemented!()
    }

    // --- Track 3: Trusted Host-Side iOS Release Staging & SpokenShelf Draft PR (Spec §4, ADR-0015) ---
    /// Prepare private Fastlane metadata + diff-driven Manual QA Test Plan Draft PR via disposable
    /// Runner (`AgentTaskRole::ReleasePrep`, zero Apple certs).
    #[activity(name = "stage_release_metadata")]
    pub fn stage_release_metadata(input: StageReleaseMetadataInput) -> StageReleaseMetadataOutput {
        unimplemented!()
    }

    /// Trusted host-side (`trusted-macos-release` queue) clean archive, manual signing verification,
    /// and TestFlight beta upload (`testFlightInternalTestingOnly = false`, zero App Store submission).
    #[activity(name = "archive_and_upload_testflight")]
    pub fn archive_and_upload_testflight(
        input: ArchiveAndUploadTestFlightInput,
    ) -> ArchiveAndUploadTestFlightOutput {
        unimplemented!()
    }

    /// Single non-blocking App Store Connect build processing status poll executed between bounded
    /// Temporal timers after the `trusted_macos_release` capacity lease has been released (Spec §4.4).
    #[activity(name = "poll_testflight_processing")]
    pub fn poll_testflight_processing(
        input: PollTestFlightProcessingInput,
    ) -> PollTestFlightProcessingOutput {
        unimplemented!()
    }

    /// Upsert `en-US` `betaBuildLocalizations` `"What to Test"` and attach the `VALID` TestFlight
    /// build strictly to verified internal beta groups (`isInternalGroup == true` allowlist).
    #[activity(name = "upsert_testflight_what_to_test")]
    pub fn upsert_testflight_what_to_test(
        input: UpsertTestFlightWhatToTestInput,
    ) -> UpsertTestFlightWhatToTestOutput {
        unimplemented!()
    }

    /// Stage paired sanitized pre-tag `SpokenShelf` Draft PR (`--draft`, CAS `--force-with-lease`,
    /// Layer-1 `asset_copies` + symlink rejection, post-copy Layer-2 leak scan, clean-room `Check`).
    #[activity(name = "stage_spokenshelf_draft_pr")]
    pub fn stage_spokenshelf_draft_pr(
        input: StageSpokenShelfDraftPrInput,
    ) -> StageSpokenShelfDraftPrOutput {
        unimplemented!()
    }

    // --- P3E: Parent-owned Feature Frontier Reconciliation & HumanOnlyBlocker Verification (ADR-0019) ---
    /// Verify a child ticket's PR merged onto the default branch, re-check frozen `PlanAuthorization`
    /// + remaining `blocked_by` edges, promote newly unblocked approved children to `tsf:ready`,
    /// and dispatch child `WorkItemWorkflow`s up to `max_parallel_tickets` while preserving Project `AutonomyMode`.
    #[activity(name = "reconcile_feature_frontier")]
    pub fn reconcile_feature_frontier(
        input: ReconcileFeatureFrontierInput,
    ) -> ReconcileFeatureFrontierOutput {
        unimplemented!()
    }

    /// Deterministically verify a parked `HumanOnlyBlocker`'s [`VerificationRequirement`] before
    /// allowing the parent `WorkItemWorkflow` to resume the affected branch (Spec §8.5).
    #[activity(name = "verify_human_blocker")]
    pub fn verify_human_blocker(input: VerifyHumanBlockerInput) -> VerifyHumanBlockerOutput {
        unimplemented!()
    }

    /// Synchronize Temporal feature checkpoint packages, active `HumanOnlyBlocker`s, resolved
    /// blocker status, and frozen plan snapshots into `RunsLedger` so TSFConsole and workers
    /// stay 100% consistent (Spec §8.5–§8.6, ADR-0019).
    #[activity(name = "sync_feature_ledger_state")]
    pub fn sync_feature_ledger_state(
        input: SyncFeatureLedgerStateInput,
    ) -> SyncFeatureLedgerStateOutput {
        unimplemented!()
    }

    /// Provision a real GitHub parent issue (`tsf:feature`) when a Feature Request workflow starts
    /// with `parent_issue_number == 0`, guaranteeing planning never attempts to fetch issue `#0`.
    #[activity(name = "ensure_feature_parent_issue")]
    pub fn ensure_feature_parent_issue(
        input: EnsureFeatureParentIssueInput,
    ) -> EnsureFeatureParentIssueOutput {
        unimplemented!()
    }

    // --- Phase 3 Spec §2.5: Interactive Session Turn Execution (`InteractiveTurnWorkflow`) ---
    /// Execute one disposable-container interactive console turn under a `CapacityCoordinatorWorkflow`
    /// `P3` lease (`maximum_attempts = 1`, 20m default / 35m max, heartbeat-driven cancellation).
    #[activity(name = "execute_interactive_turn")]
    pub fn execute_interactive_turn(
        input: ExecuteInteractiveTurnInput,
    ) -> ExecuteInteractiveTurnOutput {
        unimplemented!()
    }

    /// Idempotently record `turn.interrupted` in `RunsLedger` when an interactive turn is interrupted
    /// before lease admission or after activity cancellation.
    #[activity(name = "mark_session_turn_interrupted")]
    pub fn mark_session_turn_interrupted(
        input: MarkSessionTurnInterruptedInput,
    ) -> MarkSessionTurnInterruptedOutput {
        unimplemented!()
    }

    /// Idempotently record `turn.failed` in `RunsLedger` and return the session to `idle` when
    /// Temporal capacity admission fails or `ExecuteInteractiveTurn` errors/times out so the
    /// session is never permanently wedged.
    #[activity(name = "mark_session_turn_failed")]
    pub fn mark_session_turn_failed(
        input: MarkSessionTurnFailedInput,
    ) -> MarkSessionTurnFailedOutput {
        unimplemented!()
    }

    // --- Phase 4C: Host-Owned Execution Platform Admission & .tsf.toml v2 Check Groups ---
    /// Resolve pinned repository requirements + verified host capabilities into an immutable
    /// [`ResolvedExecutionPlan`] (plus ordered `.tsf.toml` v2 Check group plans for Checks)
    /// BEFORE requesting capacity from `CapacityCoordinatorWorkflow` (Spec §3.2, §3.3, ADR-0021).
    #[activity(name = "resolve_execution_plan")]
    pub fn resolve_execution_plan(input: ResolveExecutionPlanInput) -> ResolveExecutionPlanOutput {
        unimplemented!()
    }
}

/// Factory maintenance activities executed on `orchestrator` (`hot-backups`, `webhook-replay`, `reconcile-orphans`).
pub struct MaintenanceActivities;

#[activity_definitions]
impl MaintenanceActivities {
    /// Execute SQLite `VACUUM INTO` hot snapshots + config backups + 14d/4w pruning.
    #[activity(name = "run_hot_backups")]
    pub fn run_hot_backups(input: RunHotBackupsInput) -> RunHotBackupsOutput {
        unimplemented!()
    }

    /// Poll missed GitHub App webhook deliveries and dispatch deduplicated triggers (ticket #27).
    #[activity(name = "replay_missed_webhooks")]
    pub fn replay_missed_webhooks(input: ReplayMissedWebhooksInput) -> ReplayMissedWebhooksOutput {
        unimplemented!()
    }

    /// Run a fail-closed, `2m`-graced, Temporal-fenced orphan resource sweep (ADR-0008).
    #[activity(name = "reconcile_orphan_resources")]
    pub fn reconcile_orphan_resources(
        input: ReconcileOrphanResourcesInput,
    ) -> ReconcileOrphanResourcesOutput {
        unimplemented!()
    }

    /// Prune Runner package caches (`<= 40 GiB`, under `active_linux_leases == 0` barrier),
    /// tiered Run archives (`7d`/`30d` + `<= 10 GiB`), and closed-PR `_tsf-artifacts/pr-<m>` branches (`#33`).
    #[activity(name = "prune_caches_and_archives")]
    pub fn prune_caches_and_archives(
        input: PruneCachesAndArchivesInput,
    ) -> PruneCachesAndArchivesOutput {
        unimplemented!()
    }
}

// Re-export generated private marker structs so `tsf-activities` can enforce
// compile-time signature equality via `#[activity(definition = ...)]`.
pub use maintenance_activities::*;
pub use orchestrator_activities::*;
pub use runner_activities::*;

// --- #35: Greenfield Project Inception ---

/// Input to `OrchestratorActivities::provision_repository` (Stage 2 of `workitem/inception/<ulid>`, #35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionRepositoryInput {
    pub inception_id: String,
    pub workitem_id: String,
    pub owner: InceptionOwner,
    pub slug: String,
    pub rationale: String,
    pub visibility: InceptionVisibility,
    pub idea: String,
    #[serde(default)]
    pub pool: RunnerPool,
}

/// Output from `OrchestratorActivities::provision_repository`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionRepositoryOutput {
    pub project_id: String,
    pub owner: InceptionOwner,
    pub slug: String,
    pub repo_url: String,
    pub seed_commit_sha: String,
    pub mirror_path: String,
    pub wayfinder_issue_number: u64,
    pub wayfinder_issue_url: String,
    pub repo_created: bool,
    pub seed_pushed: bool,
    pub issue_created: bool,
}

/// Input to retryable `OrchestratorActivities::report_ops_fault` (ADR-0007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportOpsFaultInput {
    pub fault_code: FaultCode,
    pub summary: String,
    pub detail: String,
    #[serde(default)]
    pub workitem_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<RunId>,
}

// --- #46: Per-Work-item VerificationContract & Stage-1 0-token Adversarial verification ---

/// Input to `RunnerActivities::execute_adversarial_stage1_run` (`maximum_attempts = 1` on
/// `runner-linux` / `runner-macos`, `#46` AC 2 & AC 4, Spec §2.1 #6, ADR-0013).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteAdversarialStage1Input {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub base_sha: String,
    pub head_sha: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
    #[serde(default)]
    pub extra_refspecs: Vec<String>,
    /// Provider-agnostic checkout target translated into vendor refspecs strictly inside `tsf-adapters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_target: Option<CheckoutTarget>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub change_kind_hint: Option<ChangeKind>,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    /// Optional admitted immutable execution plan resolved before capacity admission (Fix #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
}

/// Structured output returned by `RunnerActivities::execute_adversarial_stage1_run` (`#46` AC 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteAdversarialStage1Output {
    pub run_id: RunId,
    pub passed: bool,
    #[serde(default = "default_bugfix_change_kind")]
    pub evaluated_change_kind: ChangeKind,
    #[serde(default)]
    pub untested_exempt: bool,
    #[serde(default)]
    pub base_executed_tests: Option<u64>,
    #[serde(default)]
    pub head_executed_tests: Option<u64>,
    #[serde(default)]
    pub red_on_base_exit_code: Option<i32>,
    #[serde(default)]
    pub red_on_base_classification: Option<RedOnBaseFailureKind>,
    #[serde(default)]
    pub deleted_assertions: Vec<DeletedAssertionFinding>,
    #[serde(default)]
    pub newly_added_skips: Vec<AddedSkipFinding>,
    #[serde(default)]
    pub transplanted_test_paths: Vec<String>,
    #[serde(default)]
    pub expect_fail_on_base_results: Vec<ExpectFailOnBaseResult>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub failure_reasons: Vec<String>,
    #[serde(default)]
    pub raw_excerpt: String,
    #[serde(default)]
    pub force_human_merge: bool,
    #[serde(default)]
    pub policy_floor_relaxations: Vec<String>,
    #[serde(default)]
    pub forbidden_path_failure: Option<String>,
    #[serde(default)]
    pub preflight_failure: Option<PreflightFailure>,
    #[serde(default)]
    pub runner_failure: Option<RunnerFailureKind>,
    #[serde(default)]
    pub disk_floor_refused: Option<DiskFloorRefusal>,
    #[serde(default)]
    pub archive_path: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    /// Set `true` when `[adversarial].enabled == true`, the diff is not `allow_untested_globs`-exempt,
    /// and `probe == "always"` or (`probe == "autonomous_only"` under `autonomous_squash`) (`#52` AC 1).
    #[serde(default)]
    pub stage2_required: bool,
    /// Read-only live UI runtime tool grant (`SimulatorReadOnly` / `PlaywrightReadOnly`) when UI globs
    /// are modified (`#52` AC 1).
    #[serde(default)]
    pub stage2_ui_grant: Stage2UiRuntimeToolGrant,
}

const fn default_bugfix_change_kind() -> ChangeKind {
    ChangeKind::Bugfix
}

/// Variant of retryable `PublishAdversarialEffects` operation executed on `orchestrator`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdversarialEffectKind {
    Stage1Outcome {
        outcome: Box<ExecuteAdversarialStage1Output>,
        conclusion: CheckRunConclusion,
        #[serde(default)]
        fault_code: Option<FaultCode>,
        title: String,
        summary: String,
        #[serde(default)]
        pinned_status_message: Option<String>,
        #[serde(default)]
        loud_escalation_message: Option<String>,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
    SkipVerifyNeutral {
        reason: String,
        actor: String,
        operator_login: String,
    },
    /// Records Stage-1 `adversarial_stage1` run & `adversarial-proof@1` (`stage1_zero_token`) in
    /// `RunsLedger` without creating a premature green GitHub Check Run while Stage-2 is pending (`#52` AC 1).
    Stage1PassedPendingStage2 {
        outcome: Box<ExecuteAdversarialStage1Output>,
        summary: String,
    },
    /// Publishes Stage-2 cross-family cold `Adversarial verification` (`adversarial_verify`)
    /// outcome to `RunsLedger` (`adversarial-proof@1` `stage2_cross_family_probe`) and GitHub
    /// `tsf/adversarial-verify` Check Run (`#52` AC 1).
    Stage2Outcome {
        #[serde(default)]
        proposal: Option<AdversarialProbeProposal>,
        #[serde(default)]
        ui_grant: Stage2UiRuntimeToolGrant,
        #[serde(default)]
        harness: Option<HarnessKind>,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        duration_ms: u64,
        #[serde(default)]
        started_at_ms: i64,
        #[serde(default)]
        finished_at_ms: i64,
        #[serde(default)]
        usage: UsageStats,
        conclusion: CheckRunConclusion,
        #[serde(default)]
        fault_code: Option<FaultCode>,
        title: String,
        summary: String,
        #[serde(default)]
        pinned_status_message: Option<String>,
        #[serde(default)]
        loud_escalation_message: Option<String>,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
    /// Records `QuotaExhausted` auto-pause (`tsf:paused-quota`, 0 strikes) on Stage-2 (`#52` AC 1).
    QuotaPaused {
        #[serde(default)]
        resets_at_ms: Option<u64>,
        #[serde(default)]
        escalate_needs_human: bool,
        operator_login: String,
        reason: String,
    },
}

/// Input to retryable `OrchestratorActivities::publish_adversarial_effects` (`orchestrator` Task Queue).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishAdversarialEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub head_sha: String,
    pub base_sha: String,
    pub epoch_id: u32,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub issue_body_sha256: Option<String>,
    pub effect: AdversarialEffectKind,
}

/// Output from `OrchestratorActivities::publish_adversarial_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishAdversarialEffectsOutput {
    pub run_id: RunId,
    #[serde(default)]
    pub check_run_id: Option<u64>,
    pub ledger_recorded: bool,
    pub event_recorded: bool,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
}

// --- #45: Fenced Public Companion Intake & Public Release ---

/// Input to retryable `OrchestratorActivities::ingest_public_issue` (`#45` AC 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestPublicIssueInput {
    pub workitem_id: String,
    pub project_id: String,
    pub primary_owner: String,
    pub primary_repo: String,
    pub public_owner: String,
    pub public_repo: String,
    pub public_issue_number: u64,
    pub author_login: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub latest_comment: Option<String>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::ingest_public_issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestPublicIssueOutput {
    pub dedupe_key: String,
    pub decision: PublicIssueDedupeDecision,
    #[serde(default)]
    pub primary_issue_number: Option<u64>,
    #[serde(default)]
    pub created_issue: bool,
    #[serde(default)]
    pub appended_supplement: bool,
}

/// Input to `OrchestratorActivities::prepare_public_release_tree` (`#45` AC 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparePublicReleaseTreeInput {
    pub workitem_id: String,
    pub project_id: String,
    pub primary_owner: String,
    pub primary_repo: String,
    pub tag: String,
}

/// Output from `OrchestratorActivities::prepare_public_release_tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparePublicReleaseTreeOutput {
    pub public_owner: String,
    pub public_repo: String,
    pub public_base_branch: String,
    #[serde(default)]
    pub public_base_sha: Option<String>,
    pub primary_tag_sha: String,
    pub pre_agent_sha: String,
    pub primary_pool: RunnerPool,
    pub timeout_minutes: u32,
    #[serde(default)]
    pub public_owned_paths: Vec<String>,
    pub system_prompt: String,
    pub prompt_packet_md: String,
}

/// Input to `OrchestratorActivities::stage_and_scan_public_release` (`#45` AC 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageAndScanPublicReleaseInput {
    pub workitem_id: String,
    pub project_id: String,
    pub public_owner: String,
    pub public_repo: String,
    #[serde(default)]
    pub public_base_sha: Option<String>,
    pub tag: String,
    pub pre_agent_sha: String,
    #[serde(default)]
    pub agent_run_id: Option<RunId>,
    #[serde(default)]
    pub agent_bundle_path: Option<String>,
    #[serde(default)]
    pub proposal: Option<CodeChangeProposal>,
}

/// Output from `OrchestratorActivities::stage_and_scan_public_release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageAndScanPublicReleaseOutput {
    pub passed: bool,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    #[serde(default)]
    pub fault_detail: Option<String>,
    #[serde(default)]
    pub candidate_check_sha: String,
    #[serde(default)]
    pub final_tree_sha: String,
    #[serde(default)]
    pub pr_title: String,
    #[serde(default)]
    pub pr_body: String,
}

/// Input to `OrchestratorActivities::publish_public_release_pr` (`#45` AC 2 & AC 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishPublicReleasePrInput {
    pub workitem_id: String,
    pub project_id: String,
    pub primary_owner: String,
    pub primary_repo: String,
    pub primary_tag_sha: String,
    pub public_owner: String,
    pub public_repo: String,
    pub public_base_branch: String,
    #[serde(default)]
    pub public_base_sha: Option<String>,
    pub tag: String,
    pub final_tree_sha: String,
    pub pr_title: String,
    pub pr_body: String,
    #[serde(default)]
    pub run_id: Option<RunId>,
}

/// Output from `OrchestratorActivities::publish_public_release_pr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishPublicReleasePrOutput {
    pub branch_name: String,
    pub signed_head_sha: String,
    pub pr_number: u64,
    pub pr_url: String,
    pub release_gate_event_id: i64,
}

/// Input to `OrchestratorActivities::finalize_public_release` (`#45` AC 3 & AC 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizePublicReleaseInput {
    pub workitem_id: String,
    pub project_id: String,
    pub public_owner: String,
    pub public_repo: String,
    pub public_base_branch: String,
    pub tag: String,
    pub pr_number: u64,
    #[serde(default)]
    pub merge_commit_sha: Option<String>,
    #[serde(default)]
    pub expected_tree_sha: Option<String>,
    pub release_notes_md: String,
}

/// Output from `OrchestratorActivities::finalize_public_release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizePublicReleaseOutput {
    pub tagged_sha: String,
    pub release_url: String,
    pub verified_pages_urls: Vec<String>,
}

// --- #47: Read-only Explore Task & pre-code VerificationContract synthesis ---

/// Input to `OrchestratorActivities::fetch_explore_context` (`orchestrator` Task Queue, `#47`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchExploreContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    pub mode: ExploreTriggerMode,
    #[serde(default)]
    pub operator_login: String,
}

/// Output from `OrchestratorActivities::fetch_explore_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchExploreContextOutput {
    pub issue_number: u64,
    pub issue_title: String,
    pub issue_body_sha256: String,
    #[serde(default)]
    pub has_tsf_intake_label: bool,
    #[serde(default)]
    pub has_tsf_ready_label: bool,
    #[serde(default)]
    pub has_tsf_explore_label: bool,
    #[serde(default)]
    pub has_untrusted_public_content: bool,
    pub base_branch: String,
    pub base_sha: String,
    pub system_prompt: String,
    pub prompt_packet_md: String,
    #[serde(default)]
    pub included_discoveries: usize,
    #[serde(default)]
    pub stripped_bot_comments: usize,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
    #[serde(default)]
    pub existing_contract_sha256: Option<String>,
    #[serde(default)]
    pub existing_verification_contract: Option<VerificationContract>,
}

/// Tagged mutation payload handled by retryable `OrchestratorActivities::publish_explore_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExploreEffectKind {
    Proposal {
        proposal: Box<ExploreProposal>,
        mode: ExploreTriggerMode,
        #[serde(default)]
        explore_auto_ready: bool,
        #[serde(default)]
        has_tsf_intake_label: bool,
        #[serde(default)]
        has_tsf_ready_label: bool,
        #[serde(default)]
        prompt_rev: u32,
        issue_body_sha256: String,
        base_sha: String,
        operator_login: String,
    },
    QuotaPaused {
        #[serde(default)]
        resets_at_ms: Option<u64>,
        #[serde(default)]
        escalate_needs_human: bool,
        operator_login: String,
        reason: String,
    },
    Fault {
        fault_code: FaultCode,
        message: String,
        #[serde(default)]
        loud_escalation: bool,
        operator_login: String,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
}

/// Input to retryable `OrchestratorActivities::publish_explore_effects` (`orchestrator` Task Queue).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishExploreEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    pub epoch_id: u32,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub harness: Option<HarnessKind>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub discoveries_recorded: u32,
    #[serde(default)]
    pub num_turns: u32,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    #[serde(default)]
    pub usage: UsageStats,
    pub effect: ExploreEffectKind,
}

/// Output from `OrchestratorActivities::publish_explore_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishExploreEffectsOutput {
    pub run_id: RunId,
    #[serde(default)]
    pub comment_id: Option<u64>,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
    #[serde(default)]
    pub stamped_contract: Option<VerificationContract>,
    #[serde(default)]
    pub stamped_contract_sha256: Option<String>,
    #[serde(default)]
    pub promoted_to_ready: bool,
    #[serde(default)]
    pub proceed_to_implement: bool,
    #[serde(default)]
    pub routed_to_wayfinder: bool,
    #[serde(default)]
    pub routed_to_decompose: bool,
    #[serde(default)]
    pub applied_needs_human: bool,
    #[serde(default)]
    pub ledger_recorded: bool,
    #[serde(default)]
    pub event_id: Option<i64>,
}

// --- #49: Decompose spec-to-sub-issue DAG planner (`<= 25` contract-stamped children) & `/tsf approve-plan` ---

/// Input to `OrchestratorActivities::fetch_decompose_context` (`#49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchDecomposeContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub parent_issue_number: u64,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
}

/// Output from `OrchestratorActivities::fetch_decompose_context` (`#49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchDecomposeContextOutput {
    pub parent_issue_number: u64,
    pub parent_issue_title: String,
    pub issue_body_sha256: String,
    pub base_branch: String,
    pub base_sha: String,
    pub prompt_packet_md: String,
    #[serde(default)]
    pub existing_sub_issues_count: usize,
    #[serde(default)]
    pub included_discoveries: usize,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
}

/// Tagged mutation payload handled by retryable `OrchestratorActivities::publish_decompose_effects` (`#49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecomposeEffectKind {
    Plan {
        plan: DecomposePlanProposal,
        #[serde(default = "default_autonomy_mode")]
        autonomy_mode: AutonomyMode,
        #[serde(default = "default_decompose_max_workitems")]
        max_project_workitems: u32,
        #[serde(default = "default_linux_standard")]
        default_pool: RunnerPool,
        #[serde(default = "default_main_branch")]
        base_branch: String,
        #[serde(default = "default_tsf_branch_prefix")]
        branch_prefix: String,
        operator_login: String,
        #[serde(default)]
        prompt_rev: u32,
        #[serde(default)]
        issue_body_sha256: String,
        /// Decoupled Feature Request plan authorization (`Spec §8.3`, `ADR-0019`).
        /// When `Some(..)`, ticket promotion evaluates `plan_authorization` strictly
        /// independently of `autonomy_mode`; `None` preserves legacy `AutonomyMode` behavior.
        #[serde(default)]
        plan_authorization: Option<PlanAuthorization>,
    },
    QuotaPaused {
        #[serde(default)]
        resets_at_ms: Option<u64>,
        escalate_needs_human: bool,
        operator_login: String,
        reason: String,
    },
    Fault {
        fault_code: FaultCode,
        message: String,
        loud_escalation: bool,
        operator_login: String,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
}

const fn default_decompose_max_workitems() -> u32 {
    2
}

/// Input to retryable `OrchestratorActivities::publish_decompose_effects` (`#49`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishDecomposeEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub parent_issue_number: u64,
    pub epoch_id: u32,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub harness: Option<HarnessKind>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    #[serde(default)]
    pub usage: UsageStats,
    pub effect: DecomposeEffectKind,
}

/// Output from `OrchestratorActivities::publish_decompose_effects` (`#49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishDecomposeEffectsOutput {
    pub run_id: RunId,
    #[serde(default)]
    pub reconciled_nodes: Vec<ReconciledDecomposeNodeSummary>,
    #[serde(default)]
    pub frontier_started: Vec<u64>,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    #[serde(default)]
    pub fault_detail: Option<String>,
    /// Canonical SHA-256 digest of the frozen parent DAG snapshot (`FrozenParentDagSnapshot`)
    /// captured during `PublishDecomposeEffects` so initial plans bind every child body hash
    /// cryptographically into `plan_sha256` (#1).
    #[serde(default)]
    pub live_dag_sha256: Option<String>,
}

/// Input to retryable `OrchestratorActivities::approve_decompose_plan` (`/tsf approve-plan`, `#49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveDecomposePlanInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub parent_issue_number: u64,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default = "default_decompose_max_workitems")]
    pub max_project_workitems: u32,
    #[serde(default = "default_linux_standard")]
    pub default_pool: RunnerPool,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
    pub operator_login: String,
    /// Optional immutable `PlanAuthorization` binding `(planning_revision, plan_sha256, approved_child_issue_numbers)`.
    #[serde(default)]
    pub plan_authorization: Option<PlanAuthorization>,
    /// Optional cap on how many unblocked frontier children to launch in parallel.
    #[serde(default)]
    pub max_parallel_tickets: Option<u32>,
    /// Child issue numbers already dispatched by the parent workflow (for idempotency).
    #[serde(default)]
    pub already_dispatched_issue_numbers: Vec<u64>,
    /// Child issue numbers currently parked on branch-scoped `HumanOnlyBlocker`s (excluded from launch).
    #[serde(default)]
    pub parked_branch_issue_numbers: Vec<u64>,
    /// Child issues already proven merged onto `base_branch` via verified merged PRs.
    #[serde(default)]
    pub verified_merged_issue_numbers: Vec<u64>,
}

/// Output from `OrchestratorActivities::approve_decompose_plan` (`#49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveDecomposePlanOutput {
    pub parent_issue_number: u64,
    #[serde(default)]
    pub promoted_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub started_frontier_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub blocked_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
    /// Optional typed failure code when plan approval fails closed (e.g.
    /// `LEGACY_PLAN_SNAPSHOT_MISSING_CODE` on upgraded legacy workflows lacking frozen snapshots).
    #[serde(default)]
    pub failure_code: Option<String>,
}

/// Input to `OrchestratorActivities::reconcile_feature_frontier` (Spec §8.3, §8.7, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileFeatureFrontierInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub parent_issue_number: u64,
    /// Child issue whose PR merge triggered this reconciliation (`None` when reconciling after blocker resume).
    #[serde(default)]
    pub merged_child_issue_number: Option<u64>,
    /// PR number expected to be verified merged onto `base_branch`.
    #[serde(default)]
    pub merged_pr_number: Option<u64>,
    #[serde(default)]
    pub merged_commit_sha: Option<String>,
    pub plan_authorization: PlanAuthorization,
    /// Project's real `AutonomyMode` inherited by every launched child `WorkItemWorkflow` (NEVER escalated!).
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default = "default_decompose_max_workitems")]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub max_parallel_tickets: Option<u32>,
    #[serde(default = "default_linux_standard")]
    pub default_pool: RunnerPool,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
    pub operator_login: String,
    #[serde(default)]
    pub already_dispatched_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub parked_branch_issue_numbers: Vec<u64>,
    /// Child issues already proven merged onto `base_branch` in prior reconciliations so
    /// downstream dependencies blocked by manually-closed (unmerged) issues stay blocked.
    #[serde(default)]
    pub verified_merged_issue_numbers: Vec<u64>,
}

/// Typed failure code returned on `ReconcileFeatureFrontierOutput::failure_code` when an upgraded
/// legacy feature lacks frozen plan/DAG snapshot files on disk, signaling the parent workflow to
/// park cleanly in `AwaitingPlanApproval` for explicit operator reauthorization rather than
/// bypassing integrity checks or deadlocking permanently.
pub const LEGACY_PLAN_SNAPSHOT_MISSING_CODE: &str = "legacy_plan_snapshot_missing";

/// Output from `OrchestratorActivities::reconcile_feature_frontier` (Spec §8.3, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileFeatureFrontierOutput {
    pub parent_issue_number: u64,
    /// `true` when the triggering child PR was verified merged onto `base_branch` (or no merge check was required).
    pub merge_verified: bool,
    #[serde(default)]
    pub verification_detail: Option<String>,
    /// Optional typed failure code when reconciliation fails closed (e.g.
    /// `LEGACY_PLAN_SNAPSHOT_MISSING_CODE`).
    #[serde(default)]
    pub failure_code: Option<String>,
    #[serde(default)]
    pub promoted_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub started_frontier_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub blocked_issue_numbers: Vec<u64>,
    /// Child issues observed as closed on GitHub (informational only; NEVER treated as merged!).
    #[serde(default)]
    pub closed_issue_numbers: Vec<u64>,
    /// Child issues strictly verified merged onto `base_branch` via a merged PR with non-empty
    /// `merge_commit_sha`, exact `base_ref == base_branch`, and child-issue linkage.
    #[serde(default)]
    pub verified_merged_child_issues: Vec<u64>,
}

/// Input to `OrchestratorActivities::verify_human_blocker` (Spec §8.5, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyHumanBlockerInput {
    pub workitem_id: String,
    pub project_id: String,
    pub blocker: HumanOnlyBlocker,
    pub requirement: VerificationRequirement,
    #[serde(default)]
    pub resolution_note: String,
    #[serde(default)]
    pub resolved_by_principal: Option<String>,
    #[serde(default)]
    pub operator_confirmation_passed: bool,
}

/// Output from `OrchestratorActivities::verify_human_blocker` (Spec §8.5, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyHumanBlockerOutput {
    pub blocker_id: String,
    pub verified: bool,
    pub detail: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Input to `OrchestratorActivities::sync_feature_ledger_state` syncing Temporal checkpoints,
/// `HumanOnlyBlocker`s, verified blocker resolutions, and frozen plan snapshots into `RunsLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SyncFeatureLedgerStateInput {
    RecordPendingCheckpoint {
        feature_id: String,
        planning_revision: u64,
        package: Box<CheckpointReviewPackage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        parent_issue_number: u64,
        #[serde(default, skip_serializing_if = "is_false")]
        capture_parent_dag_snapshot: bool,
    },
    RecordApprovedPlanSnapshot {
        feature_id: String,
        workitem_id: String,
        owner: String,
        repo: String,
        parent_issue_number: u64,
        planning_revision: u64,
        plan_sha256: String,
        spec_summary_md: String,
        ticket_dag: Vec<CheckpointTicketNode>,
        #[serde(default)]
        plan_authorization_state: Option<String>,
    },
    RecordFeatureStage {
        feature_id: String,
        planning_revision: u64,
        stage: String,
    },
    RecordHumanOnlyBlocker {
        feature_id: String,
        workitem_id: String,
        planning_revision: u64,
        blocker: HumanOnlyBlocker,
    },
    MarkBlockerResolved {
        #[serde(default)]
        feature_id: String,
        blocker_id: String,
        #[serde(default)]
        resolved_by_principal: Option<String>,
        #[serde(default)]
        resolution_note: String,
    },
    MarkBlockerVerificationFailed {
        #[serde(default)]
        feature_id: String,
        blocker_id: String,
        #[serde(default)]
        reason: String,
    },
}

/// Output from `OrchestratorActivities::sync_feature_ledger_state`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFeatureLedgerStateOutput {
    pub synced: bool,
    #[serde(default)]
    pub ledger_blocker_id: Option<String>,
    #[serde(default)]
    pub detail: String,
    /// Updated checkpoint review package returned when `RecordPendingCheckpoint` captured
    /// live GitHub child bodies & `FrozenParentDagSnapshot` prior to operator reauthorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_checkpoint_package: Option<Box<CheckpointReviewPackage>>,
}

/// Input to `OrchestratorActivities::ensure_feature_parent_issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureFeatureParentIssueInput {
    pub feature_id: String,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub request_prompt: String,
}

/// Output from `OrchestratorActivities::ensure_feature_parent_issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureFeatureParentIssueOutput {
    pub parent_issue_number: u64,
    #[serde(default)]
    pub base_branch: Option<String>,
}

// --- #48: Stateless per-turn Wayfinder planning (`wayfinder:{map,grilling,research}`) ---

/// Input to `OrchestratorActivities::fetch_wayfinder_context` (`#48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchWayfinderContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    #[serde(default)]
    pub mode_hint: Option<WayfinderTicketMode>,
    #[serde(default)]
    pub prompt_rev: u32,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
}

/// Output from `OrchestratorActivities::fetch_wayfinder_context` (`#48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchWayfinderContextOutput {
    pub issue_number: u64,
    pub issue_title: String,
    pub mode: WayfinderTicketMode,
    #[serde(default)]
    pub parent_issue_number: Option<u64>,
    pub issue_body_sha256: String,
    pub base_branch: String,
    pub base_sha: String,
    pub prompt_packet_md: String,
    #[serde(default)]
    pub existing_sub_issues_count: usize,
    #[serde(default)]
    pub included_discoveries: usize,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
}

/// Tagged mutation payload handled by retryable `OrchestratorActivities::publish_wayfinder_effects` (`#48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WayfinderEffectKind {
    Turn {
        mode: WayfinderTicketMode,
        #[serde(default)]
        parent_issue_number: Option<u64>,
        issue_title: String,
        turn: WayfinderTurnProposal,
        #[serde(default = "default_main_branch")]
        base_branch: String,
        base_sha: String,
        #[serde(default)]
        bundle_path: Option<String>,
        #[serde(default = "default_autonomy_mode")]
        autonomy_mode: AutonomyMode,
        #[serde(default = "default_decompose_max_workitems")]
        max_project_workitems: u32,
        #[serde(default = "default_linux_standard")]
        default_pool: RunnerPool,
        #[serde(default = "default_tsf_branch_prefix")]
        branch_prefix: String,
        operator_login: String,
        #[serde(default)]
        prompt_rev: u32,
        #[serde(default)]
        issue_body_sha256: String,
        #[serde(default)]
        auto_decompose_after_wayfinder: bool,
    },
    QuotaPaused {
        mode: WayfinderTicketMode,
        #[serde(default)]
        resets_at_ms: Option<u64>,
        escalate_needs_human: bool,
        operator_login: String,
        reason: String,
    },
    Fault {
        mode: WayfinderTicketMode,
        fault_code: FaultCode,
        message: String,
        loud_escalation: bool,
        operator_login: String,
        #[serde(default)]
        add_labels: Vec<String>,
        #[serde(default)]
        trigger_global_ops: bool,
    },
}

/// Input to retryable `OrchestratorActivities::publish_wayfinder_effects` (`#48`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishWayfinderEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    pub epoch_id: u32,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub harness: Option<HarnessKind>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
    #[serde(default)]
    pub usage: UsageStats,
    pub effect: WayfinderEffectKind,
}

/// Output from `OrchestratorActivities::publish_wayfinder_effects` (`#48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishWayfinderEffectsOutput {
    pub run_id: RunId,
    #[serde(default)]
    pub committed_branch: Option<String>,
    #[serde(default)]
    pub committed_head_sha: Option<String>,
    #[serde(default)]
    pub docs_pr_number: Option<u64>,
    #[serde(default)]
    pub reconciled_children: Vec<ReconciledWayfinderChildSummary>,
    #[serde(default)]
    pub started_child_issues: Vec<u64>,
    #[serde(default)]
    pub ticket_closed: bool,
    #[serde(default)]
    pub ready_for_decompose: bool,
    #[serde(default)]
    pub updated_issue_body_sha256: Option<String>,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    #[serde(default)]
    pub fault_detail: Option<String>,
}

// --- #50: Scheduled Scout & 1-in-10 Retro ---

/// Input to `OrchestratorActivities::fetch_release_steward_context` (ADR-0026, Fix #68).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReleaseStewardContextInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    #[serde(default)]
    pub prompt_file: String,
    pub pool: RunnerPool,
    #[serde(default)]
    pub manual_trigger: bool,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::fetch_release_steward_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReleaseStewardContextOutput {
    #[serde(default)]
    pub skip_reason: Option<String>,
    pub base_sha: String,
    pub system_prompt: String,
    pub prompt_packet_md: String,
    pub pool: RunnerPool,
    pub timeout_minutes: u32,
    pub max_project_workitems: u32,
}

/// Input to `OrchestratorActivities::publish_release_steward_effects` (ADR-0026, Fix #68).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishReleaseStewardEffectsInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub base_sha: String,
    pub pool: RunnerPool,
    pub harness: Option<HarnessKind>,
    pub model: Option<String>,
    pub proposal: Option<tsf_policy::release_pipeline::ReleaseProposal>,
    pub fault_code: Option<FaultCode>,
    pub error_detail: Option<String>,
    pub usage: UsageStats,
    pub duration_ms: u64,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
}

/// Output from `OrchestratorActivities::publish_release_steward_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishReleaseStewardEffectsOutput {
    pub run_id: RunId,
    pub succeeded: bool,
    pub detail: String,
    #[serde(default)]
    pub outcome: Option<tsf_policy::release_pipeline::ExecuteLibraryReleaseOutcome>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
}

/// Input to `OrchestratorActivities::fetch_scout_context` (`#50` AC 2 & AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchScoutContextInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub prompt_file: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub schedule_ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub manual_trigger: bool,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::fetch_scout_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchScoutContextOutput {
    #[serde(default)]
    pub skip_reason: Option<String>,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub base_sha: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: u32,
    #[serde(default = "default_intake_ticket_policy")]
    pub effective_ticket_policy: ScheduledTicketPolicy,
    #[serde(default)]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub previous_cursor_json: Option<String>,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub prompt_packet_md: String,
}

const fn default_intake_ticket_policy() -> ScheduledTicketPolicy {
    ScheduledTicketPolicy::Intake
}

/// Input to retryable `OrchestratorActivities::publish_scout_effects` (`#50` AC 3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishScoutEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub schedule_ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub previous_cursor_json: Option<String>,
    #[serde(default)]
    pub base_sha: String,
    pub agent_outcome: Box<ExecuteAgentRunOutput>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::publish_scout_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishScoutEffectsOutput {
    pub run_id: RunId,
    pub outcome: String,
    pub cursor_updated: bool,
    #[serde(default)]
    pub created_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub supplemented_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub skipped_dedupe_keys: Vec<String>,
    #[serde(default)]
    pub downgraded_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    pub summary: String,
}

/// Input to `OrchestratorActivities::fetch_retro_context` (`#50` AC 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRetroContextInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub trigger_label: String,
    #[serde(default)]
    pub prompt_file: Option<String>,
    #[serde(default)]
    pub pool: Option<RunnerPool>,
    #[serde(default)]
    pub is_scheduled_tick: bool,
    #[serde(default)]
    pub manual_trigger: bool,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::fetch_retro_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRetroContextOutput {
    #[serde(default)]
    pub skip_reason: Option<String>,
    #[serde(default)]
    pub watermark_advanced_on_noop: bool,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub base_sha: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: u32,
    #[serde(default)]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub merged_delivery_prs: i64,
    #[serde(default)]
    pub retro_watermark_pr_count: i64,
    #[serde(default)]
    pub recurring_classes: Vec<RecurringRetroClass>,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub prompt_packet_md: String,
}

/// Input to retryable `OrchestratorActivities::publish_retro_effects` (`#50` AC 4, ADR-0013).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishRetroEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub trigger_label: String,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub base_sha: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub merged_delivery_prs: i64,
    pub agent_outcome: Box<ExecuteAgentRunOutput>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::publish_retro_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRetroEffectsOutput {
    pub run_id: RunId,
    pub outcome: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub pr_url: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub force_human_merge: bool,
    #[serde(default)]
    pub watermark_updated_to: i64,
    #[serde(default)]
    pub filed_latent_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub base_branch_sweep_passed: bool,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    pub summary: String,
}

// --- #51: Declarative Hill-Climbing ([[climbs]] / Ratchet) ---

/// Input to `OrchestratorActivities::fetch_climb_context` (`#51` AC 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchClimbContextInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub climb_name: String,
    #[serde(default)]
    pub schedule_name: Option<String>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub prompt_file: Option<String>,
    #[serde(default)]
    pub pool: Option<RunnerPool>,
    #[serde(default)]
    pub is_scheduled_tick: bool,
    #[serde(default)]
    pub manual_trigger: bool,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::fetch_climb_context`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FetchClimbContextOutput {
    #[serde(default)]
    pub skip_reason: Option<String>,
    #[serde(default)]
    pub refusal_fault: Option<FaultCode>,
    #[serde(default)]
    pub rung1_passed: bool,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub base_sha: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: u32,
    #[serde(default)]
    pub max_project_workitems: u32,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default)]
    pub immutable_globs: Vec<String>,
    #[serde(default)]
    pub cached_base_score: Option<f64>,
    #[serde(default)]
    pub cached_base_unit: Option<String>,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub prompt_packet_md: String,
}

/// Input to retryable `OrchestratorActivities::publish_climb_effects` (`#51` AC 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishClimbEffectsInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub climb_name: String,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub base_sha: String,
    #[serde(default = "default_tsf_branch_prefix")]
    pub branch_prefix: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub immutable_globs: Vec<String>,
    pub agent_outcome: Box<ExecuteAgentRunOutput>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::publish_climb_effects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishClimbEffectsOutput {
    pub run_id: RunId,
    pub outcome: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub pr_url: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub hypothesis: Option<String>,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub change_kind: Option<ChangeKind>,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    pub summary: String,
}

/// Input to `OrchestratorActivities::lookup_climb_base_score` (`climb_score_cache`, `#51` AC 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupClimbBaseScoreInput {
    pub repo: String,
    pub base_sha: String,
    pub climb_name: String,
    pub check_config_sha: String,
}

/// Cached baseline measurement retrieved from `climb_score_cache` (`#51` AC 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClimbBaseScoreSnapshot {
    pub median_score: f64,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub samples: Vec<f64>,
}

/// Input to `OrchestratorActivities::record_climb_base_score` (`#51` AC 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordClimbBaseScoreInput {
    pub run_id: RunId,
    pub project_id: String,
    pub repo: String,
    pub base_sha: String,
    pub climb_name: String,
    pub check_config_sha: String,
    pub measurement: ClimbCheckMeasurement,
    pub now_ms: i64,
}

/// Input to `OrchestratorActivities::finalize_climb_check_outcome` (`#51` AC 3 & AC 4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FinalizeClimbCheckOutcomeInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub branch_name: Option<String>,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    pub epoch_id: u32,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    pub climb_name: String,
    #[serde(default)]
    pub hypothesis: Option<String>,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    pub check_outcome: Box<ExecuteCheckRunOutput>,
    #[serde(default)]
    pub base_score_snapshot: Option<ClimbBaseScoreSnapshot>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::finalize_climb_check_outcome`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FinalizeClimbCheckOutcomeOutput {
    pub accepted: bool,
    pub discarded: bool,
    pub dead_end_recorded: bool,
    #[serde(default)]
    pub climb_result_event_id: Option<i64>,
    #[serde(default)]
    pub check_run_id: Option<u64>,
    #[serde(default)]
    pub improvement: Option<f64>,
    #[serde(default)]
    pub base_score: Option<f64>,
    #[serde(default)]
    pub candidate_score: Option<f64>,
    #[serde(default)]
    pub unit: Option<String>,
    pub summary: String,
}

// --- #52: Stage-2 Cold `Adversarial verification` & Rung-3 `autonomous_squash` ---

/// Input to `OrchestratorActivities::fetch_adversarial_stage2_context` (`#52` AC 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchAdversarialStage2ContextInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub kind: WorkItemKind,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub head_sha_hint: Option<String>,
    #[serde(default)]
    pub base_sha_hint: Option<String>,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
}

/// Output from `OrchestratorActivities::fetch_adversarial_stage2_context` (`#52` AC 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchAdversarialStage2ContextOutput {
    pub pr_number: u64,
    pub pr_title: String,
    pub pr_state: String,
    pub pr_is_draft: bool,
    pub head_branch: String,
    pub head_sha: String,
    pub base_branch: String,
    pub base_sha: String,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub ui_grant: Stage2UiRuntimeToolGrant,
    #[serde(default)]
    pub matched_ui_paths: Vec<String>,
    pub system_prompt: String,
    pub prompt_packet_md: String,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
}

/// Input to retryable `OrchestratorActivities::execute_autonomous_merge` (`#52` AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteAutonomousMergeInput {
    pub run_id: RunId,
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    #[serde(default)]
    pub issue_number: Option<u64>,
    pub head_sha: String,
    pub base_sha: String,
    #[serde(default)]
    pub head_branch_hint: Option<String>,
    pub epoch_id: u32,
    #[serde(default)]
    pub force_human_merge: bool,
    pub operator_login: String,
}

/// Deterministic proof that a zero-token host clean rebase produced a byte-for-byte identical
/// PR diff with disjoint changed paths from the base-branch advance and zero policy/manifest
/// mutations on `base_branch` (Fix #50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRebaseCarryForward {
    pub prior_head_sha: String,
    pub new_base_sha: String,
    pub identical_diff_sha256: String,
}

/// Disposition returned by `OrchestratorActivities::execute_autonomous_merge` (`#52` AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutonomousMergeDisposition {
    Merged {
        merge_commit_sha: String,
        undrafted: bool,
        #[serde(default)]
        companion_merged_prs: Vec<u64>,
        #[serde(default)]
        retro_watermark_dispatched: Option<i64>,
    },
    AlreadyMerged,
    MergeConflict {
        base_branch: String,
        base_sha: String,
        detail: String,
    },
    SupersededHeadSha {
        observed_head_sha: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_base_sha: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clean_rebase_carry_forward: Option<CleanRebaseCarryForward>,
    },
    DemotedToHumanMerge {
        reason: String,
    },
    ForceHumanMerge {
        reason: String,
    },
}

/// Output from `OrchestratorActivities::execute_autonomous_merge` (`#52` AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteAutonomousMergeOutput {
    pub run_id: RunId,
    pub disposition: AutonomousMergeDisposition,
    #[serde(default)]
    pub pinned_comment_id: Option<u64>,
}

/// Input to `OrchestratorActivities::fetch_scheduled_explore_target` (`task = "explore"` schedules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchScheduledExploreTargetInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    #[serde(default)]
    pub prompt_file: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub schedule_ticket_policy: Option<tsf_policy::config::ScheduledTicketPolicy>,
    #[serde(default)]
    pub manual_trigger: bool,
    pub now_ms: i64,
}

const fn default_human_merge_mode() -> AutonomyMode {
    AutonomyMode::HumanMerge
}

/// Output from `OrchestratorActivities::fetch_scheduled_explore_target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchScheduledExploreTargetOutput {
    #[serde(default)]
    pub skip_reason: Option<String>,
    #[serde(default)]
    pub target_issue_number: Option<u64>,
    #[serde(default)]
    pub explore_auto_ready: bool,
    #[serde(default = "default_human_merge_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: u32,
    #[serde(default)]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub operator_login: String,
    #[serde(default)]
    pub context: Option<FetchExploreContextOutput>,
}

// --- Track 1: Upstream Release Watchers DTOs (Spec §2, ADR-0016) ---

/// Input to zero-token host activity `OrchestratorActivities::poll_upstream_watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollUpstreamWatchInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub watch: UpstreamWatchConfig,
    #[serde(default)]
    pub manual_trigger: bool,
    #[serde(default)]
    pub force_reassess: bool,
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub retry_only: bool,
    pub now_ms: i64,
}

/// Discriminated outcome returned by `OrchestratorActivities::poll_upstream_watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PollUpstreamWatchOutcome {
    NoChange {
        reason: String,
    },
    AssessPending {
        assessment_id: String,
        observed_version: String,
    },
    PublishPending {
        assessment_id: String,
        observed_version: String,
    },
}

/// Output from `OrchestratorActivities::poll_upstream_watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollUpstreamWatchOutput {
    pub outcome: PollUpstreamWatchOutcome,
    #[serde(default)]
    pub skipped: bool,
    #[serde(default)]
    pub rate_limited_until_ms: Option<i64>,
}

/// Input to zero-token host activity `OrchestratorActivities::fetch_upstream_assess_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchUpstreamAssessContextInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub assessment_id: String,
    pub prompt_file: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub schedule_ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub manual_trigger: bool,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::fetch_upstream_assess_context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchUpstreamAssessContextOutput {
    #[serde(default)]
    pub skip_reason: Option<String>,
    #[serde(default)]
    pub base_branch: String,
    #[serde(default)]
    pub base_sha: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: u32,
    #[serde(default)]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub effective_ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub explore_auto_ready: bool,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub prompt_packet_md: String,
    #[serde(default)]
    pub broker_context: BrokerContextSnapshot,
}

/// Input to `OrchestratorActivities::persist_upstream_assessment` (Step 4, Spec §2.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistUpstreamAssessmentInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub assessment_id: String,
    pub base_sha: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    pub agent_outcome: Box<ExecuteAgentRunOutput>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::persist_upstream_assessment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistUpstreamAssessmentOutput {
    pub assessment_id: String,
    pub persisted: bool,
    pub retryable: bool,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    pub summary: String,
}

/// Input to retry-safe `OrchestratorActivities::publish_upstream_assessment` (Step 5, Spec §2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishUpstreamAssessmentInput {
    pub run_id: RunId,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub assessment_id: String,
    #[serde(default)]
    pub schedule_ticket_policy: Option<ScheduledTicketPolicy>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::publish_upstream_assessment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishUpstreamAssessmentOutput {
    pub assessment_id: String,
    pub outcome: String,
    #[serde(default)]
    pub created_issue_number: Option<u64>,
    #[serde(default)]
    pub supplemented_issue_number: Option<u64>,
    #[serde(default)]
    pub suppressed: bool,
    pub summary: String,
}

// --- Track 3: Trusted Host-Side iOS Release Staging & SpokenShelf Draft PR DTOs (Spec §4, ADR-0015) ---

/// Input to `OrchestratorActivities::stage_release_metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageReleaseMetadataInput {
    pub run_id: RunId,
    pub candidate_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub version: String,
    pub source_sha: String,
    pub base_branch: String,
    #[serde(default)]
    pub previous_tag: Option<String>,
    pub operator_login: String,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::stage_release_metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageReleaseMetadataOutput {
    pub candidate_id: String,
    pub skipped_empty_diff: bool,
    #[serde(default)]
    pub private_pr_number: Option<u64>,
    #[serde(default)]
    pub private_pr_url: Option<String>,
    #[serde(default)]
    pub private_pr_head_sha: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub qa_test_plan_md: String,
    #[serde(default)]
    pub what_to_test_en_us: String,
    pub summary: String,
}

/// Input to trusted host-side `OrchestratorActivities::archive_and_upload_testflight`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveAndUploadTestFlightInput {
    pub run_id: RunId,
    pub candidate_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub version: String,
    pub source_sha: String,
    #[serde(default)]
    pub resume_build_number: Option<u64>,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::archive_and_upload_testflight`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveAndUploadTestFlightOutput {
    pub candidate_id: String,
    pub build_number: u64,
    #[serde(default)]
    pub asc_build_id: Option<String>,
    pub upload_outcome_unknown: bool,
    pub succeeded: bool,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
    pub summary: String,
}

/// Input to `OrchestratorActivities::poll_testflight_processing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollTestFlightProcessingInput {
    pub candidate_id: String,
    pub project_id: String,
    pub version: String,
    pub build_number: u64,
    #[serde(default)]
    pub asc_build_id: Option<String>,
    pub now_ms: i64,
}

/// App Store Connect build `processingState` observed during Temporal-timer polling (Spec §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestFlightProcessingStatus {
    NotFound,
    Processing,
    Valid,
    Failed,
    Invalid,
}

/// Output from `OrchestratorActivities::poll_testflight_processing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollTestFlightProcessingOutput {
    pub status: TestFlightProcessingStatus,
    #[serde(default)]
    pub asc_build_id: Option<String>,
    pub detail: String,
}

/// Input to `OrchestratorActivities::upsert_testflight_what_to_test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertTestFlightWhatToTestInput {
    pub candidate_id: String,
    pub project_id: String,
    pub version: String,
    pub build_number: u64,
    pub asc_build_id: String,
    pub what_to_test_en_us: String,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::upsert_testflight_what_to_test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertTestFlightWhatToTestOutput {
    pub asc_build_id: String,
    pub localization_updated: bool,
    #[serde(default)]
    pub attached_internal_groups: Vec<String>,
    pub summary: String,
}

/// Input to `OrchestratorActivities::stage_spokenshelf_draft_pr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSpokenShelfDraftPrInput {
    pub run_id: RunId,
    pub candidate_id: String,
    pub project_id: String,
    pub primary_owner: String,
    pub primary_repo: String,
    pub version: String,
    pub source_sha: String,
    pub operator_login: String,
    pub now_ms: i64,
}

/// Output from `OrchestratorActivities::stage_spokenshelf_draft_pr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSpokenShelfDraftPrOutput {
    pub candidate_id: String,
    pub public_owner: String,
    pub public_repo: String,
    pub public_pr_number: u64,
    pub public_pr_url: String,
    pub public_head_sha: String,
    pub public_tree_sha: String,
    pub branch_name: String,
    pub summary: String,
}

// --- Phase 3 Spec §2.5: Interactive Session Turn Execution DTOs ---

/// Input to `OrchestratorActivities::execute_interactive_turn` (`maximum_attempts = 1`,
/// 20m default / 35m max, heartbeat-driven cancellation, Spec §2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteInteractiveTurnInput {
    pub session_id: String,
    pub turn_id: String,
    pub run_id: RunId,
    #[serde(default)]
    pub project_id: Option<String>,
    pub profile: SessionProfile,
    pub execution_mode: SessionExecutionMode,
    pub harness: String,
    #[serde(default)]
    pub adapter_mode: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    pub prompt: String,
    /// Optional per-turn execution deadline in seconds (clamped to `60s..=2100s`, 20m default / 35m max).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Phase 4C immutable admitted execution plan recorded in workflow history before capacity
    /// admission (Spec §3.3, ADR-0021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
}

/// Output from `OrchestratorActivities::execute_interactive_turn`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteInteractiveTurnOutput {
    pub session_id: String,
    pub turn_id: String,
    pub run_id: RunId,
    pub state: SessionTurnState,
    #[serde(default)]
    pub cli_session_ref: Option<String>,
    #[serde(default)]
    pub continuation_sha256: Option<String>,
    #[serde(default)]
    pub resumed_from_summary: bool,
    #[serde(default)]
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub committed_events: usize,
    /// True when the turn cooperatively yielded immediately upon persisting `approval.requested`
    /// or `question.requested` so the workflow releases Runner RAM + CLI slot without blocking.
    #[serde(default)]
    pub yielded_awaiting_operator: bool,
    #[serde(default)]
    pub yield_reason: Option<String>,
}

/// Input to `OrchestratorActivities::mark_session_turn_interrupted` for queued-before-lease
/// interrupts or post-cancellation cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkSessionTurnInterruptedInput {
    pub session_id: String,
    pub turn_id: String,
    pub reason: String,
}

/// Output from `OrchestratorActivities::mark_session_turn_interrupted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkSessionTurnInterruptedOutput {
    pub transitioned: bool,
}

const fn default_resumable_true() -> bool {
    true
}

/// Input to `OrchestratorActivities::mark_session_turn_failed` for capacity admission failures
/// or `ExecuteInteractiveTurn` activity errors/timeouts so sessions never wedge in `queued`/`running`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkSessionTurnFailedInput {
    pub session_id: String,
    pub turn_id: String,
    pub failure_bucket: String,
    #[serde(default)]
    pub fault_code: Option<String>,
    pub error_message: String,
    #[serde(default = "default_resumable_true")]
    pub resumable: bool,
}

/// Output from `OrchestratorActivities::mark_session_turn_failed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkSessionTurnFailedOutput {
    pub transitioned: bool,
}

// --- Phase 4C Spec §3.2–§3.3: Execution Plan Resolution & Ordered Check Groups ---

/// Workload kind resolved into an immutable [`ResolvedExecutionPlan`] (Spec §3.3, ADR-0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPlanTaskKind {
    Check,
    Agent,
    InteractiveTurn,
}

/// One ordered `.tsf.toml` v2 Check group paired with its admitted [`ResolvedExecutionPlan`]
/// (Spec §3.2, ADR-0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedCheckGroupPlan {
    pub name: String,
    pub plan: ResolvedExecutionPlan,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts_on_failure: Vec<String>,
}

/// Input to `OrchestratorActivities::resolve_execution_plan` (Spec §3.2, §3.3, ADR-0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveExecutionPlanInput {
    pub run_id: RunId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workitem_id: Option<String>,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional PR `base_sha` for ADR-0013 base-anchored Check group floor resolution so base
    /// `[[check_groups]]` deleted or weakened on PR head still receive independent admitted Runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    pub task_kind: ExecutionPlanTaskKind,
    /// Optional task/role name for `.tsf.toml` `task_pools` overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_name: Option<String>,
    /// Optional explicit Check group name when resolving a single `.tsf.toml` v2 Check group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_group_name: Option<String>,
    /// Legacy fallback `RunnerPool` used when `.tsf.toml` is absent or for v1 compatibility.
    #[serde(default = "default_linux_standard")]
    pub fallback_pool: RunnerPool,
    /// Optional explicit timeout request (minutes), clamped by host/project ceilings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_timeout_minutes: Option<u32>,
    /// Optional explicit portable requirements override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_requirements: Option<RunnerRequirements>,
}

/// Output from `OrchestratorActivities::resolve_execution_plan` (Spec §3.2, §3.3, ADR-0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveExecutionPlanOutput {
    pub plan: ResolvedExecutionPlan,
    /// Ordered resolved `.tsf.toml` v2 Check groups when resolving a Check task.
    /// Empty or single-element for `.tsf.toml` v1 repositories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check_groups: Vec<ResolvedCheckGroupPlan>,
}

impl ResolveExecutionPlanOutput {
    /// Synthesize a deterministic backward-compatible [`ResolveExecutionPlanOutput`] for a legacy
    /// [`RunnerPool`] (used in lightweight test harnesses and unconfigured fallback workers).
    pub fn fallback_for_pool(pool: RunnerPool, timeout_minutes: Option<u32>) -> Self {
        use std::collections::BTreeSet;
        use tsf_policy::execution_plan::{
            CapacityGroupId, PlatformId, ResourceAllocation, RunnerCapability,
            RunnerIsolationProfile,
        };
        let timeout = timeout_minutes.map(|t| t.clamp(1, tsf_policy::config::HOST_MAX_TIMEOUT_MINUTES));
        let plan = match pool {
            RunnerPool::LinuxStandard => ResolvedExecutionPlan {
                platform_id: PlatformId("studio-linux-base".to_string()),
                platform_revision: "fallback-v1".to_string(),
                image_revision: "fallback-linux".to_string(),
                capabilities: BTreeSet::from([RunnerCapability("linux".to_string())]),
                allocation: ResourceAllocation {
                    memory_mib: 8 * 1024,
                    vcpus: 4,
                    ephemeral_disk_gib: None,
                },
                capacity_group: CapacityGroupId("studio-linux".to_string()),
                task_queue: "runner-linux".to_string(),
                isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                timeout_minutes: timeout,
                model_candidates: Vec::new(),
            },
            RunnerPool::LinuxHeavy => ResolvedExecutionPlan {
                platform_id: PlatformId("studio-linux-base".to_string()),
                platform_revision: "fallback-v1".to_string(),
                image_revision: "fallback-linux".to_string(),
                capabilities: BTreeSet::from([RunnerCapability("linux".to_string())]),
                allocation: ResourceAllocation {
                    memory_mib: 16 * 1024,
                    vcpus: 8,
                    ephemeral_disk_gib: None,
                },
                capacity_group: CapacityGroupId("studio-linux".to_string()),
                task_queue: "runner-linux".to_string(),
                isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                timeout_minutes: timeout,
                model_candidates: Vec::new(),
            },
            RunnerPool::MacosXcode => ResolvedExecutionPlan {
                platform_id: PlatformId("studio-macos-xcode".to_string()),
                platform_revision: "fallback-v1".to_string(),
                image_revision: "fallback-macos".to_string(),
                capabilities: BTreeSet::from([
                    RunnerCapability("macos".to_string()),
                    RunnerCapability("xcode".to_string()),
                ]),
                allocation: ResourceAllocation {
                    memory_mib: 24 * 1024,
                    vcpus: 6,
                    ephemeral_disk_gib: None,
                },
                capacity_group: CapacityGroupId("studio-macos".to_string()),
                task_queue: "runner-macos".to_string(),
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                timeout_minutes: timeout,
                model_candidates: Vec::new(),
            },
        };
        Self {
            plan,
            check_groups: Vec::new(),
        }
    }
}
