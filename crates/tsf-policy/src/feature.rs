//! Pure, deterministic policy types for Phase 3 Feature Requests, the 3-level
//! `FeatureInvolvement` dial, decoupled `PlanAuthorization`, cross-model `DecisionArbiter`
//! verdicts, and typed `HumanOnlyBlocker` exceptions (Spec §8.1–§8.7, ADR-0019).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).
//! Types reachable from `RunProposal` (`DecisionVerdict`, `DecisionObjection`,
//! `HumanOnlyBlocker`, `VerificationRequirement`) use signed `i64` integers and avoid
//! free-form maps so generated Draft-07 and OpenAI `strict: true` JSON Schemas emit zero
//! `uint64` formats and satisfy `codex_output_schema_for_role`.

use std::fmt::{self, Write as _};
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::harness::{HarnessKind, ModelFamily, RoutingPolicyVersion};
use crate::mcp::MAX_DECOMPOSE_CHILDREN;
use crate::triage::sha256_hex;

/// Default maximum cross-model `DecisionArbiter` proposal/challenge rounds per decision (Spec §8.4).
pub const DEFAULT_MAX_DECISION_ROUNDS: u32 = 3;

/// Default maximum planning turns per Feature Request (Spec §8.1).
pub const DEFAULT_MAX_PLANNING_TURNS: u32 = 30;

/// Default maximum delivery tickets per Feature Request (`MAX_DECOMPOSE_CHILDREN`, Spec §8.1).
pub const DEFAULT_MAX_DELIVERY_TICKETS: u32 = MAX_DECOMPOSE_CHILDREN as u32;

/// Default maximum replanning cycles per Feature Request (Spec §8.1).
pub const DEFAULT_MAX_REPLANS: u32 = 2;

/// Canonical `OperatorConfirmation.confirmation_key` prefix used exclusively by TSF host-issued
/// cap-exceeded blockers (`PlanningTurnCapExceeded`, `DecisionRoundCapExceeded`,
/// `TicketCapExceeded`, `ReplanCapExceeded`) so agent-supplied blockers cannot relax host-owned
/// planning limits (Spec §8.1 anti-escalation invariant).
pub const CAP_OVERRIDE_CONFIRMATION_PREFIX: &str = "cap_override:";

/// Operator-selected degree of human participation during feature planning and delivery
/// preparation, strictly independent of Project merge autonomy (`AutonomyMode`, ADR-0019).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FeatureInvolvement {
    /// Level 1: Human drives grilling decisions, spec approval, decompose initiation, and ticket DAG approval.
    HandsOn,
    /// Level 2 (**default**): Cross-model `DecisionArbiter` resolves planning decisions and TSF pauses once for a consolidated checkpoint bound to `(planning_revision, plan_sha256)`.
    #[default]
    Checkpoint,
    /// Level 3: Cross-model `DecisionArbiter` + automatic `PolicyAuthorized` ticket frontier promotion while preserving all Brakes and Project `AutonomyMode`.
    Autonomous,
}

impl FeatureInvolvement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HandsOn => "hands_on",
            Self::Checkpoint => "checkpoint",
            Self::Autonomous => "autonomous",
        }
    }

    /// Downward-clamp requested involvement against host-owned `max_involvement`
    /// (`HandsOn < Checkpoint < Autonomous`, anti-escalation invariant, Spec §8.1).
    pub fn clamp_to_max(self, max_involvement: Self) -> Self {
        self.min(max_involvement)
    }

    /// Return `true` when planning design decisions are resolved by cross-model `DecisionArbiter`.
    pub const fn uses_decision_arbiter(self) -> bool {
        matches!(self, Self::Checkpoint | Self::Autonomous)
    }

    /// Return `true` when operator authorization is required before promoting delivery tickets.
    pub const fn requires_operator_plan_approval(self) -> bool {
        matches!(self, Self::HandsOn | Self::Checkpoint)
    }
}

impl fmt::Display for FeatureInvolvement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FeatureInvolvement {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hands_on" | "hands-on" => Ok(Self::HandsOn),
            "checkpoint" => Ok(Self::Checkpoint),
            "autonomous" => Ok(Self::Autonomous),
            other => Err(format!(
                "unsupported feature involvement '{other}'; expected 'hands_on', 'checkpoint', or 'autonomous'"
            )),
        }
    }
}

/// Host-owned `[projects.feature_planning]` defaults and safety ceilings (Spec §8.1, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FeaturePlanningLimits {
    #[serde(default)]
    pub default_involvement: FeatureInvolvement,
    #[serde(default = "default_max_involvement")]
    pub max_involvement: FeatureInvolvement,
    #[serde(default = "default_max_decision_rounds")]
    pub max_decision_rounds: u32,
    #[serde(default = "default_max_planning_turns")]
    pub max_planning_turns: u32,
    #[serde(default = "default_max_delivery_tickets")]
    pub max_delivery_tickets: u32,
    #[serde(default = "default_max_replans")]
    pub max_replans: u32,
}

const fn default_max_involvement() -> FeatureInvolvement {
    FeatureInvolvement::Autonomous
}

const fn default_max_decision_rounds() -> u32 {
    DEFAULT_MAX_DECISION_ROUNDS
}

const fn default_max_planning_turns() -> u32 {
    DEFAULT_MAX_PLANNING_TURNS
}

const fn default_max_delivery_tickets() -> u32 {
    DEFAULT_MAX_DELIVERY_TICKETS
}

const fn default_max_replans() -> u32 {
    DEFAULT_MAX_REPLANS
}

impl Default for FeaturePlanningLimits {
    fn default() -> Self {
        Self {
            default_involvement: FeatureInvolvement::Checkpoint,
            max_involvement: FeatureInvolvement::Autonomous,
            max_decision_rounds: DEFAULT_MAX_DECISION_ROUNDS,
            max_planning_turns: DEFAULT_MAX_PLANNING_TURNS,
            max_delivery_tickets: DEFAULT_MAX_DELIVERY_TICKETS,
            max_replans: DEFAULT_MAX_REPLANS,
        }
    }
}

impl FeaturePlanningLimits {
    /// Validate host safety bounds on `[projects.feature_planning]`.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_involvement > self.max_involvement {
            return Err(format!(
                "feature_planning.default_involvement ('{}') exceeds max_involvement ('{}')",
                self.default_involvement, self.max_involvement
            ));
        }
        if self.max_decision_rounds == 0 || self.max_decision_rounds > DEFAULT_MAX_DECISION_ROUNDS {
            return Err(format!(
                "feature_planning.max_decision_rounds={} must be within 1..={}",
                self.max_decision_rounds, DEFAULT_MAX_DECISION_ROUNDS
            ));
        }
        if self.max_planning_turns == 0 {
            return Err("feature_planning.max_planning_turns must be >= 1".into());
        }
        if self.max_delivery_tickets == 0
            || (self.max_delivery_tickets as usize) > MAX_DECOMPOSE_CHILDREN
        {
            return Err(format!(
                "feature_planning.max_delivery_tickets={} must be within 1..={}",
                self.max_delivery_tickets, MAX_DECOMPOSE_CHILDREN
            ));
        }
        Ok(())
    }

    /// Resolve effective involvement for an operator request, defaulting to `default_involvement`
    /// and clamping strictly to `<= max_involvement`.
    pub fn effective_involvement(
        &self,
        requested: Option<FeatureInvolvement>,
    ) -> FeatureInvolvement {
        requested
            .unwrap_or(self.default_involvement)
            .clamp_to_max(self.max_involvement)
    }
}

/// Durable Feature Request policy record tracked through a parent `WorkItemWorkflow` (Spec §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeatureRequest {
    pub feature_id: String,
    pub project_id: String,
    pub repo: String,
    pub parent_issue_number: u64,
    pub involvement: FeatureInvolvement,
    pub request_body_sha256: String,
    pub planning_revision: u64,
    pub policy_revision: String,
    pub limits: FeaturePlanningLimits,
}

impl FeatureRequest {
    /// Validate non-empty identifiers, limits, and that `involvement <= limits.max_involvement`.
    pub fn validate(&self) -> Result<(), String> {
        if self.feature_id.trim().is_empty()
            || self.project_id.trim().is_empty()
            || self.repo.trim().is_empty()
        {
            return Err("FeatureRequest feature_id, project_id, and repo must be non-empty".into());
        }
        if self.parent_issue_number == 0 {
            return Err("FeatureRequest parent_issue_number must be >= 1".into());
        }
        if self.planning_revision == 0 {
            return Err("FeatureRequest planning_revision must be >= 1".into());
        }
        if self.request_body_sha256.trim().is_empty() || self.policy_revision.trim().is_empty() {
            return Err(
                "FeatureRequest request_body_sha256 and policy_revision must be non-empty".into(),
            );
        }
        self.limits.validate()?;
        if self.involvement > self.limits.max_involvement {
            return Err(format!(
                "FeatureRequest involvement '{}' exceeds host ceiling '{}'",
                self.involvement, self.limits.max_involvement
            ));
        }
        Ok(())
    }
}

/// Decoupled ticket-frontier promotion authority, strictly orthogonal to `AutonomyMode`
/// (Spec §8.3, §8.7, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PlanAuthorization {
    AwaitingOperator,
    OperatorApproved {
        planning_revision: u64,
        plan_sha256: String,
        approved_child_issue_numbers: Vec<u64>,
    },
    PolicyAuthorized {
        planning_revision: u64,
        plan_sha256: String,
        approved_child_issue_numbers: Vec<u64>,
    },
}

impl PlanAuthorization {
    pub const fn state_str(&self) -> &'static str {
        match self {
            Self::AwaitingOperator => "awaiting_operator",
            Self::OperatorApproved { .. } => "operator_approved",
            Self::PolicyAuthorized { .. } => "policy_authorized",
        }
    }

    pub fn authorized_plan_sha256(&self) -> Option<&str> {
        match self {
            Self::AwaitingOperator => None,
            Self::OperatorApproved { plan_sha256, .. }
            | Self::PolicyAuthorized { plan_sha256, .. } => Some(plan_sha256.as_str()),
        }
    }

    /// Return `true` only when authorization matches the exact `(planning_revision, plan_sha256)`.
    pub fn is_authorized_for(&self, planning_revision: u64, plan_sha256: &str) -> bool {
        match self {
            Self::AwaitingOperator => false,
            Self::OperatorApproved {
                planning_revision: rev,
                plan_sha256: sha,
                ..
            }
            | Self::PolicyAuthorized {
                planning_revision: rev,
                plan_sha256: sha,
                ..
            } => *rev == planning_revision && !sha.is_empty() && sha == plan_sha256,
        }
    }

    /// Return `true` only when `(planning_revision, plan_sha256)` matches AND `child_issue_number`
    /// is a member of the frozen `approved_child_issue_numbers` set (Spec §8.3).
    pub fn is_child_approved(
        &self,
        planning_revision: u64,
        plan_sha256: &str,
        child_issue_number: u64,
    ) -> bool {
        if !self.is_authorized_for(planning_revision, plan_sha256) {
            return false;
        }
        match self {
            Self::AwaitingOperator => false,
            Self::OperatorApproved {
                approved_child_issue_numbers,
                ..
            }
            | Self::PolicyAuthorized {
                approved_child_issue_numbers,
                ..
            } => approved_child_issue_numbers.contains(&child_issue_number),
        }
    }
}

/// Exact 11 typed `HumanOnlyBlockerKind` variants (Spec §8.5, ADR-0019).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HumanOnlyBlockerKind {
    MissingCredential,
    InteractiveAuthentication,
    PrivilegedHostOperation,
    KeychainAuthorization,
    ExternalDashboardSetup,
    BillingAuthorization,
    PhysicalHardwareRequired,
    DecisionRoundCapExceeded,
    PlanningTurnCapExceeded,
    TicketCapExceeded,
    ReplanCapExceeded,
}

impl HumanOnlyBlockerKind {
    pub const ALL: [Self; 11] = [
        Self::MissingCredential,
        Self::InteractiveAuthentication,
        Self::PrivilegedHostOperation,
        Self::KeychainAuthorization,
        Self::ExternalDashboardSetup,
        Self::BillingAuthorization,
        Self::PhysicalHardwareRequired,
        Self::DecisionRoundCapExceeded,
        Self::PlanningTurnCapExceeded,
        Self::TicketCapExceeded,
        Self::ReplanCapExceeded,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingCredential => "missing_credential",
            Self::InteractiveAuthentication => "interactive_authentication",
            Self::PrivilegedHostOperation => "privileged_host_operation",
            Self::KeychainAuthorization => "keychain_authorization",
            Self::ExternalDashboardSetup => "external_dashboard_setup",
            Self::BillingAuthorization => "billing_authorization",
            Self::PhysicalHardwareRequired => "physical_hardware_required",
            Self::DecisionRoundCapExceeded => "decision_round_cap_exceeded",
            Self::PlanningTurnCapExceeded => "planning_turn_cap_exceeded",
            Self::TicketCapExceeded => "ticket_cap_exceeded",
            Self::ReplanCapExceeded => "replan_cap_exceeded",
        }
    }

    /// Return `true` for host-privileged blockers requiring Local Mac UDS authority to resolve.
    pub const fn requires_local_uds(self) -> bool {
        matches!(
            self,
            Self::PrivilegedHostOperation | Self::KeychainAuthorization
        )
    }

    /// Return `true` when this blocker was emitted because a planning/arbitration safety cap expired.
    pub const fn is_cap_exceeded(self) -> bool {
        matches!(
            self,
            Self::DecisionRoundCapExceeded
                | Self::PlanningTurnCapExceeded
                | Self::TicketCapExceeded
                | Self::ReplanCapExceeded
        )
    }
}

impl fmt::Display for HumanOnlyBlockerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical allowlisted host command probes shared identically across Console HTTP
/// (`POST /api/v1/features/{id}/blockers/{bid}/resolve`) and the Temporal Worker
/// (`VerifyHumanBlocker`, Spec §8.5, ADR-0019).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CommandProbeKind {
    StateDirExists,
    ProjectsTomlValid,
    AgyAuthValid,
    CodexAuthValid,
    GhAuthValid,
    XcodeInstalled,
    TartBaseImagePresent,
}

impl CommandProbeKind {
    pub const ALL: [Self; 7] = [
        Self::StateDirExists,
        Self::ProjectsTomlValid,
        Self::AgyAuthValid,
        Self::CodexAuthValid,
        Self::GhAuthValid,
        Self::XcodeInstalled,
        Self::TartBaseImagePresent,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StateDirExists => "state_dir_exists",
            Self::ProjectsTomlValid => "projects_toml_valid",
            Self::AgyAuthValid => "agy_auth_valid",
            Self::CodexAuthValid => "codex_auth_valid",
            Self::GhAuthValid => "gh_auth_valid",
            Self::XcodeInstalled => "xcode_installed",
            Self::TartBaseImagePresent => "tart_base_image_present",
        }
    }

    /// Resolve a canonical allowlisted `probe_id` string (case-insensitive, trimmed).
    /// Returns `None` for any unregistered probe so arbitrary command execution is refused fail-closed.
    pub fn parse(probe_id: &str) -> Option<Self> {
        match probe_id.trim().to_ascii_lowercase().as_str() {
            "state_dir_exists" => Some(Self::StateDirExists),
            "projects_toml_valid" => Some(Self::ProjectsTomlValid),
            "agy_auth_valid" => Some(Self::AgyAuthValid),
            "codex_auth_valid" => Some(Self::CodexAuthValid),
            "gh_auth_valid" => Some(Self::GhAuthValid),
            "xcode_installed" => Some(Self::XcodeInstalled),
            "tart_base_image_present" => Some(Self::TartBaseImagePresent),
            _ => None,
        }
    }
}

impl fmt::Display for CommandProbeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CommandProbeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!(
                "unsupported command_probe '{s}'; expected one of: {}",
                Self::ALL
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    }
}

/// Machine-verifiable completion requirement checked by TSF before resuming a parked
/// `HumanOnlyBlocker` branch (Spec §8.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerificationRequirement {
    /// Verify a named host Keychain/credential account exists (never soliciting secret text in chat).
    CredentialPresent { account: String },
    /// Verify a named `tsf doctor` host check passes.
    DoctorCheckPass { check_name: String },
    /// Verify a specific command/probe check exits zero inside a trusted verification boundary.
    CommandProbe { description: String, probe_id: String },
    /// Verify explicit operator confirmation/cap-override recorded via Console or CLI.
    OperatorConfirmation { confirmation_key: String },
}

impl VerificationRequirement {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::CredentialPresent { account } if account.trim().is_empty() => {
                Err("VerificationRequirement::CredentialPresent.account must not be empty".into())
            }
            Self::DoctorCheckPass { check_name } if check_name.trim().is_empty() => {
                Err("VerificationRequirement::DoctorCheckPass.check_name must not be empty".into())
            }
            Self::CommandProbe {
                description,
                probe_id,
            } if description.trim().is_empty() || probe_id.trim().is_empty() => Err(
                "VerificationRequirement::CommandProbe description and probe_id must not be empty"
                    .into(),
            ),
            Self::OperatorConfirmation { confirmation_key }
                if confirmation_key.trim().is_empty() =>
            {
                Err(
                    "VerificationRequirement::OperatorConfirmation.confirmation_key must not be empty"
                        .into(),
                )
            }
            _ => Ok(()),
        }
    }
}

/// Typed, durable human-only exception surfaced in Attention Inbox at zero idle lease cost
/// (Spec §8.5, ADR-0019). Uses signed `i64` integers for strict OpenAI & Draft-07 schema compliance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HumanOnlyBlocker {
    pub blocker_id: String,
    pub feature_id: String,
    pub workitem_id: String,
    pub kind: HumanOnlyBlockerKind,
    pub summary: String,
    pub required_action: String,
    pub verification: VerificationRequirement,
    pub planning_revision: i64,
    pub created_at_ms: i64,
}

impl HumanOnlyBlocker {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.blocker_id.trim().is_empty() {
            errs.push("HumanOnlyBlocker.blocker_id must not be empty".into());
        }
        if self.feature_id.trim().is_empty() {
            errs.push("HumanOnlyBlocker.feature_id must not be empty".into());
        }
        if self.workitem_id.trim().is_empty() {
            errs.push("HumanOnlyBlocker.workitem_id must not be empty".into());
        }
        if self.summary.trim().is_empty() {
            errs.push("HumanOnlyBlocker.summary must not be empty".into());
        }
        if self.required_action.trim().is_empty() {
            errs.push("HumanOnlyBlocker.required_action must not be empty".into());
        }
        if self.planning_revision < 1 {
            errs.push(format!(
                "HumanOnlyBlocker.planning_revision must be >= 1 (got {})",
                self.planning_revision
            ));
        }
        if let Err(err) = self.verification.validate() {
            errs.push(err);
        }
        if self.kind.is_cap_exceeded()
            && !matches!(
                self.verification,
                VerificationRequirement::OperatorConfirmation { .. }
            )
        {
            errs.push(format!(
                "HumanOnlyBlocker kind '{}' requires VerificationRequirement::OperatorConfirmation (anti-escalation invariant)",
                self.kind.as_str()
            ));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    /// Return `true` iff this blocker is a cap-exceeded blocker carrying a host-issued
    /// `cap_override:` `OperatorConfirmation` requirement (Spec §8.1 anti-escalation invariant).
    pub fn is_authorized_cap_override(&self) -> bool {
        self.kind.is_cap_exceeded()
            && matches!(
                &self.verification,
                VerificationRequirement::OperatorConfirmation { confirmation_key }
                    if confirmation_key.starts_with(CAP_OVERRIDE_CONFIRMATION_PREFIX)
            )
    }
}

/// Concrete cross-examination objection raised by `AgentTaskRole::DecisionArbiter` (Spec §8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionObjection {
    pub id: String,
    pub category: String,
    pub summary: String,
    pub required_resolution: String,
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// Structured cross-model verdict returned by `AgentTaskRole::DecisionArbiter` (Spec §8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum DecisionVerdict {
    Accept,
    Revise { objections: Vec<DecisionObjection> },
    HumanOnlyBlocker { blocker: HumanOnlyBlocker },
}

/// Structured proposal submitted by `AgentTaskRole::DecisionArbiter` via `submit_proposal`
/// (Spec §8.4, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionVerdictProposal {
    pub summary: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    pub verdict: DecisionVerdict,
}

/// Lifecycle stage of a Feature Request executing inside an extended parent `WorkItemWorkflow`
/// (Spec §8.3, §8.6, ADR-0019).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FeaturePlanningStage {
    #[default]
    Inactive,
    Wayfinder,
    AwaitingWayfinderApproval,
    DecisionArbitration,
    SpecAuthoring,
    AwaitingSpecApproval,
    Decompose,
    AwaitingPlanApproval,
    ParkedOnHumanBlocker,
    FrontierActive,
    Completed,
}

impl FeaturePlanningStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Wayfinder => "wayfinder",
            Self::AwaitingWayfinderApproval => "awaiting_wayfinder_approval",
            Self::DecisionArbitration => "decision_arbitration",
            Self::SpecAuthoring => "spec_authoring",
            Self::AwaitingSpecApproval => "awaiting_spec_approval",
            Self::Decompose => "decompose",
            Self::AwaitingPlanApproval => "awaiting_plan_approval",
            Self::ParkedOnHumanBlocker => "parked_on_human_blocker",
            Self::FrontierActive => "frontier_active",
            Self::Completed => "completed",
        }
    }
}

/// Terminal outcome of one cross-model `DecisionArbiter` topic arbitration (Spec §8.4, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DecisionArbiterOutcome {
    /// Primary proposer and cross-family challenger converged within `<= max_rounds`.
    Converged,
    /// `max_rounds` (`<= 3`) exhausted without convergence; escalated as a typed
    /// `DecisionRoundCapExceeded` `HumanOnlyBlocker` (or included in the Consolidated Checkpoint).
    ImpasseEscalated { blocker: HumanOnlyBlocker },
    /// Challenger raised a typed `HumanOnlyBlocker` requiring external human action.
    HumanBlockerRaised { blocker: HumanOnlyBlocker },
}

/// Single proposal/challenge round audit record for cross-model `DecisionArbiter` (Spec §8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionArbiterRoundRecord {
    pub round: u32,
    pub proposer_model: String,
    pub proposer_family: ModelFamily,
    pub challenger_model: String,
    pub challenger_family: ModelFamily,
    pub proposal_summary: String,
    pub verdict: DecisionVerdict,
    pub verdict_summary: String,
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// Durable audit summary persisted after `run_decision_arbiter_rounds` completes (Spec §8.4, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionArbiterSummary {
    pub topic: String,
    pub rounds_used: u32,
    pub max_rounds: u32,
    pub proposer_model: String,
    pub challenger_model: String,
    pub outcome: DecisionArbiterOutcome,
    pub transcript_summary: String,
    #[serde(default)]
    pub rounds: Vec<DecisionArbiterRoundRecord>,
}

/// Compact Ticket DAG entry included in a Level 2 Consolidated Checkpoint Review Package (Spec §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckpointTicketNode {
    pub node_slug: String,
    pub issue_number: u64,
    pub title: String,
    #[serde(default)]
    pub blocked_by_issue_numbers: Vec<u64>,
    pub contract_sha256: String,
}

/// Full per-ticket `VerificationContract` review entry attached to a Level 2 Consolidated
/// Checkpoint Review Package (Spec §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointTicketContract {
    pub node_slug: String,
    pub issue_number: u64,
    pub title: String,
    pub contract_sha256: String,
    #[serde(default)]
    pub blocked_by_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub verification_contract: Option<crate::contract::VerificationContract>,
}

/// Consolidated Level 2 (`checkpoint`) Review Package cryptographically bound to
/// `(planning_revision, plan_sha256)` (Spec §8.6, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointReviewPackage {
    pub feature_id: String,
    pub planning_revision: u64,
    pub plan_sha256: String,
    pub spec_summary_md: String,
    #[serde(default)]
    pub wayfinder_decisions: Vec<String>,
    #[serde(default)]
    pub arbiter_summaries: Vec<DecisionArbiterSummary>,
    #[serde(default)]
    pub ticket_dag: Vec<CheckpointTicketNode>,
    #[serde(default)]
    pub verification_contracts: Vec<CheckpointTicketContract>,
    #[serde(default)]
    pub setup_prerequisites: Vec<String>,
    #[serde(default)]
    pub assumptions_and_risks: Vec<String>,
    pub limits: FeaturePlanningLimits,
    pub plan_authorization: PlanAuthorization,
    #[serde(default)]
    pub pending_impasse_blockers: Vec<HumanOnlyBlocker>,
}

/// Clamp requested `max_decision_rounds` strictly into `1..=DEFAULT_MAX_DECISION_ROUNDS` (`1..=3`, Spec §8.4).
pub const fn clamp_decision_rounds(requested: u32) -> u32 {
    if requested == 0 {
        1
    } else if requested > DEFAULT_MAX_DECISION_ROUNDS {
        DEFAULT_MAX_DECISION_ROUNDS
    } else {
        requested
    }
}

/// Enforce mandatory cross-family independence between primary proposer and `DecisionArbiter`
/// challenger (zero self-approval, zero Claude calls, and exact non-reversible
/// Gemini proposer -> OpenAI challenger pairing under `NeonAstraHighV2`, ADR-0019).
pub fn validate_arbiter_cross_family(
    proposer_family: ModelFamily,
    challenger_family: ModelFamily,
    policy: RoutingPolicyVersion,
) -> Result<(), String> {
    if proposer_family == challenger_family {
        return Err(format!(
            "DecisionArbiter cross-family violation: proposer and challenger share family '{proposer_family:?}' (self-approval forbidden)"
        ));
    }
    if policy == RoutingPolicyVersion::NeonAstraHighV2 {
        if proposer_family == ModelFamily::Claude || challenger_family == ModelFamily::Claude {
            return Err(
                "DecisionArbiter routing policy violation: Claude is forbidden under NeonAstraHighV2"
                    .into(),
            );
        }
        if proposer_family != ModelFamily::Gemini || challenger_family != ModelFamily::OpenAi {
            return Err(format!(
                "DecisionArbiter routing policy violation: NeonAstraHighV2 requires Gemini Neon High proposer and Codex Astra 6.3 High (OpenAi) challenger, got proposer={proposer_family:?}, challenger={challenger_family:?}"
            ));
        }
    } else if policy == RoutingPolicyVersion::NeonClaudeOpus56MediumV3 {
        if proposer_family == ModelFamily::OpenAi || challenger_family == ModelFamily::OpenAi {
            return Err(
                "DecisionArbiter routing policy violation: Codex (OpenAi) is forbidden under NeonClaudeOpus56MediumV3"
                    .into(),
            );
        }
        if proposer_family != ModelFamily::Gemini || challenger_family != ModelFamily::Claude {
            return Err(format!(
                "DecisionArbiter routing policy violation: NeonClaudeOpus56MediumV3 requires Gemini Neon High proposer and Claude Opus 5.6 Medium (Claude) challenger, got proposer={proposer_family:?}, challenger={challenger_family:?}"
            ));
        }
    }
    Ok(())
}

/// Verify exact primary proposer identity for `DecisionArbiter` under `policy` (Spec §8.4, ADR-0019):
/// under `NeonAstraHighV2` and `NeonClaudeOpus56MediumV3`, the proposer MUST execute strictly on
/// Gemini Neon High (`HarnessKind::Agy`, `ModelFamily::Gemini`, model `"gemini-4-neon-high"` or
/// `"gemini-4-neon"`).
pub fn validate_arbiter_proposer_identity(
    harness: Option<HarnessKind>,
    model: Option<&str>,
    family: ModelFamily,
    policy: RoutingPolicyVersion,
) -> Result<(), String> {
    if !matches!(
        policy,
        RoutingPolicyVersion::NeonAstraHighV2 | RoutingPolicyVersion::NeonClaudeOpus56MediumV3
    ) {
        return Ok(());
    }
    if family != ModelFamily::Gemini {
        return Err(format!(
            "DecisionArbiter proposer policy violation: {policy:?} requires ModelFamily::Gemini (Gemini Neon High), got {family:?}"
        ));
    }
    if harness != Some(HarnessKind::Agy) {
        return Err(format!(
            "DecisionArbiter proposer policy violation: {policy:?} requires HarnessKind::Agy, got {harness:?}"
        ));
    }
    let normalized_model = model.map(str::trim).unwrap_or("");
    if !normalized_model.eq_ignore_ascii_case("gemini-4-neon-high")
        && !normalized_model.eq_ignore_ascii_case("gemini-4-neon")
    {
        return Err(format!(
            "DecisionArbiter proposer policy violation: {policy:?} requires Gemini Neon High ('gemini-4-neon-high' / 'gemini-4-neon'), got '{normalized_model}'"
        ));
    }
    Ok(())
}

/// Verify exact independent challenger identity for `AgentTaskRole::DecisionArbiter` under `policy`
/// (Spec §8.4, ADR-0019):
/// - under `NeonAstraHighV2`: Codex Astra 6.3 High (`HarnessKind::Codex`, `ModelFamily::OpenAi`,
///   model `"gpt-6.3-astra"`).
/// - under `NeonClaudeOpus56MediumV3`: Claude Opus 5.6 Medium (`HarnessKind::Claude`,
///   `ModelFamily::Claude`, model `"claude-opus-5-6"` or dated `"claude-opus-5-6-*"`).
pub fn validate_arbiter_challenger_identity(
    harness: Option<HarnessKind>,
    model: Option<&str>,
    family: ModelFamily,
    policy: RoutingPolicyVersion,
) -> Result<(), String> {
    match policy {
        RoutingPolicyVersion::NeonAstraHighV2 => {
            if family != ModelFamily::OpenAi {
                return Err(format!(
                    "DecisionArbiter challenger policy violation: NeonAstraHighV2 requires ModelFamily::OpenAi (Codex Astra 6.3 High), got {family:?}"
                ));
            }
            if harness != Some(HarnessKind::Codex) {
                return Err(format!(
                    "DecisionArbiter challenger policy violation: NeonAstraHighV2 requires HarnessKind::Codex, got {harness:?}"
                ));
            }
            let normalized_model = model.map(str::trim).unwrap_or("");
            if !normalized_model.eq_ignore_ascii_case("gpt-6.3-astra") {
                return Err(format!(
                    "DecisionArbiter challenger policy violation: NeonAstraHighV2 requires Codex Astra 6.3 High ('gpt-6.3-astra'), got '{normalized_model}'"
                ));
            }
            Ok(())
        }
        RoutingPolicyVersion::NeonClaudeOpus56MediumV3 => {
            if family != ModelFamily::Claude {
                return Err(format!(
                    "DecisionArbiter challenger policy violation: NeonClaudeOpus56MediumV3 requires ModelFamily::Claude (Claude Opus 5.6 Medium), got {family:?}"
                ));
            }
            if harness != Some(HarnessKind::Claude) {
                return Err(format!(
                    "DecisionArbiter challenger policy violation: NeonClaudeOpus56MediumV3 requires HarnessKind::Claude, got {harness:?}"
                ));
            }
            let normalized_model = model.map(str::trim).unwrap_or("").to_ascii_lowercase();
            if normalized_model != "claude-opus-5-6"
                && !normalized_model.starts_with("claude-opus-5-6-")
            {
                return Err(format!(
                    "DecisionArbiter challenger policy violation: NeonClaudeOpus56MediumV3 requires Claude Opus 5.6 Medium ('claude-opus-5-6'), got '{normalized_model}'"
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Build deterministic `(system_prompt, user_prompt)` for the primary proposer Run
/// (Gemini Neon High) in round `round` of `max_rounds` (Spec §8.4).
#[allow(clippy::too_many_arguments)]
pub fn build_decision_proposer_prompts(
    owner: &str,
    repo: &str,
    feature_id: &str,
    topic: &str,
    context_md: &str,
    round: u32,
    max_rounds: u32,
    prior_objections: &[DecisionObjection],
) -> (String, String) {
    let system_prompt = format!(
        "You are the primary architectural proposer (Gemini Neon High) for Feature Request '{feature_id}' \
in {owner}/{repo} (round {round}/{max_rounds}). Propose a concrete, evidence-backed decision for \
the topic, listing considered alternatives, codebase/primary-source evidence, constraints, and \
explicit assumptions. NEVER override existing ADRs, security boundaries, Verification contracts, \
or Project AutonomyMode. Do NOT create git commits; finish by calling submit_proposal(WayfinderTurn) \
with action='resolve_ticket' and your structured decision in markdown_body."
    );
    let mut user_prompt = format!(
        "# Feature Decision Proposal (Round {round}/{max_rounds})\n\n\
- **Feature ID**: `{feature_id}`\n\
- **Decision Topic**: {topic}\n\n\
## Planning Context\n\n{context_md}\n"
    );
    if !prior_objections.is_empty() {
        user_prompt.push_str("\n## Prior Cross-Model Challenger Objections (Must Address All)\n\n");
        for obj in prior_objections {
            let _ = writeln!(
                &mut user_prompt,
                "- **[{}] ({})**: {} — Required resolution: {}",
                obj.id, obj.category, obj.summary, obj.required_resolution
            );
            if !obj.evidence.is_empty() {
                let _ = writeln!(&mut user_prompt, "  - Evidence: {}", obj.evidence.join("; "));
            }
        }
    }
    (system_prompt, user_prompt)
}

/// Build deterministic `(system_prompt, user_prompt)` for the independent cross-family
/// `AgentTaskRole::DecisionArbiter` challenger Run (Codex Astra 6.3 High, Spec §8.4, ADR-0019).
#[allow(clippy::too_many_arguments)]
pub fn build_decision_challenger_prompts(
    owner: &str,
    repo: &str,
    feature_id: &str,
    topic: &str,
    proposer_model: &str,
    proposal_summary: &str,
    context_md: &str,
    round: u32,
    max_rounds: u32,
) -> (String, String) {
    let system_prompt = format!(
        "You are executing AgentTaskRole::DecisionArbiter (independent cross-family challenger) \
for Feature Request '{feature_id}' in {owner}/{repo} (round {round}/{max_rounds}). \
Critically examine the proposal produced by '{proposer_model}' with clean context for contradictions, \
missing evidence, unsafe assumptions, ADR conflicts, security regressions, or VerificationContract weakening. \
HARD CONSTRAINTS: consensus can NEVER override existing ADRs, security boundaries, Verification contracts, \
or Project AutonomyMode. Resolve ordinary engineering ambiguity with evidence; emit HumanOnlyBlocker \
ONLY for genuine human-only prerequisites (credentials, interactive auth, privileged host ops, keychain, \
external dashboards, billing, physical hardware) and NEVER solicit secrets in chat. \
Finish by calling submit_proposal(DecisionVerdict) with Accept, Revise {{ objections }}, or HumanOnlyBlocker {{ blocker }}."
    );
    let user_prompt = format!(
        "# Cross-Model Decision Cross-Examination (Round {round}/{max_rounds})\n\n\
- **Feature ID**: `{feature_id}`\n\
- **Decision Topic**: {topic}\n\
- **Proposer Model**: `{proposer_model}`\n\n\
## Candidate Decision Proposal\n\n{proposal_summary}\n\n\
## Planning Context\n\n{context_md}\n"
    );
    (system_prompt, user_prompt)
}

/// Parse and structurally validate a raw JSON `DecisionVerdictProposal` (including nested
/// `HumanOnlyBlocker::validate()` when `verdict` is `HumanOnlyBlocker`).
pub fn parse_decision_verdict_proposal(raw_json: &str) -> Result<DecisionVerdictProposal, String> {
    let parsed: DecisionVerdictProposal = serde_json::from_str(raw_json)
        .map_err(|err| format!("invalid DecisionVerdictProposal JSON: {err}"))?;
    if parsed.summary.trim().is_empty() {
        return Err("DecisionVerdictProposal.summary must not be empty".into());
    }
    match &parsed.verdict {
        DecisionVerdict::Accept => {}
        DecisionVerdict::Revise { objections } => {
            if objections.is_empty() {
                return Err(
                    "DecisionVerdict::Revise requires at least one concrete DecisionObjection"
                        .into(),
                );
            }
            for (idx, obj) in objections.iter().enumerate() {
                if obj.id.trim().is_empty()
                    || obj.summary.trim().is_empty()
                    || obj.required_resolution.trim().is_empty()
                {
                    return Err(format!(
                        "DecisionVerdict::Revise.objections[{idx}] requires non-empty id, summary, and required_resolution"
                    ));
                }
            }
        }
        DecisionVerdict::HumanOnlyBlocker { blocker } => {
            blocker
                .validate()
                .map_err(|errs| format!("invalid HumanOnlyBlocker: {}", errs.join("; ")))?;
        }
    }
    Ok(parsed)
}

/// Build a typed `DecisionRoundCapExceeded` `HumanOnlyBlocker` when cross-model arbitration
/// reaches `max_rounds` (`<= 3`) without convergence (Spec §8.4–§8.5, ADR-0019).
#[allow(clippy::too_many_arguments)]
pub fn build_impasse_blocker(
    blocker_id: String,
    feature_id: String,
    workitem_id: String,
    topic: &str,
    rounds_used: u32,
    last_objections: &[DecisionObjection],
    planning_revision: u64,
    created_at_ms: i64,
) -> HumanOnlyBlocker {
    let objection_brief = if last_objections.is_empty() {
        "models did not converge within the round cap".to_string()
    } else {
        last_objections
            .iter()
            .map(|o| format!("[{}] {}", o.id, o.summary))
            .collect::<Vec<_>>()
            .join("; ")
    };
    HumanOnlyBlocker {
        blocker_id: blocker_id.clone(),
        feature_id,
        workitem_id,
        kind: HumanOnlyBlockerKind::DecisionRoundCapExceeded,
        summary: format!(
            "Cross-model DecisionArbiter reached {rounds_used}-round impasse on '{topic}': {objection_brief}"
        ),
        required_action: format!(
            "Adjudicate decision '{topic}' via TSFConsole or CLI and confirm resolution for blocker '{blocker_id}'."
        ),
        verification: VerificationRequirement::OperatorConfirmation {
            confirmation_key: format!(
                "{CAP_OVERRIDE_CONFIRMATION_PREFIX}{}:rev-{planning_revision}",
                HumanOnlyBlockerKind::DecisionRoundCapExceeded.as_str()
            ),
        },
        planning_revision: planning_revision.max(1) as i64,
        created_at_ms,
    }
}

/// Build a typed cap-exceeded `HumanOnlyBlocker` (`PlanningTurnCapExceeded`, `TicketCapExceeded`,
/// or `ReplanCapExceeded`) with deterministic `OperatorConfirmation` verification (Spec §8.5).
#[allow(clippy::too_many_arguments)]
pub fn build_cap_exceeded_blocker(
    blocker_id: String,
    feature_id: String,
    workitem_id: String,
    kind: HumanOnlyBlockerKind,
    summary: String,
    required_action: String,
    planning_revision: u64,
    created_at_ms: i64,
) -> HumanOnlyBlocker {
    HumanOnlyBlocker {
        blocker_id: blocker_id.clone(),
        feature_id,
        workitem_id,
        kind,
        summary,
        required_action,
        verification: VerificationRequirement::OperatorConfirmation {
            confirmation_key: format!(
                "{CAP_OVERRIDE_CONFIRMATION_PREFIX}{}:rev-{planning_revision}",
                kind.as_str()
            ),
        },
        planning_revision: planning_revision.max(1) as i64,
        created_at_ms,
    }
}

/// Deterministically compute the canonical SHA-256 hash binding a feature plan's
/// `(planning_revision, spec_summary_md, ticket_dag)` for `PlanAuthorization` (Spec §8.3, §8.6).
pub fn compute_feature_plan_sha256(
    planning_revision: u64,
    spec_summary_md: &str,
    ticket_dag: &[CheckpointTicketNode],
) -> String {
    let mut sorted = ticket_dag.to_vec();
    sorted.sort_by(|a, b| {
        a.issue_number
            .cmp(&b.issue_number)
            .then_with(|| a.node_slug.cmp(&b.node_slug))
    });
    for node in &mut sorted {
        node.blocked_by_issue_numbers.sort_unstable();
        node.blocked_by_issue_numbers.dedup();
    }
    let payload = serde_json::json!({
        "planning_revision": planning_revision,
        "spec_summary_md": spec_summary_md.trim(),
        "ticket_dag": sorted,
    });
    let canonical = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_family_validation_enforces_exact_non_reversible_neon_astra_v2_roles() {
        assert!(
            validate_arbiter_cross_family(
                ModelFamily::Gemini,
                ModelFamily::OpenAi,
                RoutingPolicyVersion::NeonAstraHighV2
            )
            .is_ok()
        );
        // Reversed roles (Codex proposer + Gemini challenger) MUST be rejected under NeonAstraHighV2!
        assert!(
            validate_arbiter_cross_family(
                ModelFamily::OpenAi,
                ModelFamily::Gemini,
                RoutingPolicyVersion::NeonAstraHighV2
            )
            .is_err()
        );
        assert!(
            validate_arbiter_cross_family(
                ModelFamily::Gemini,
                ModelFamily::Gemini,
                RoutingPolicyVersion::NeonAstraHighV2
            )
            .is_err()
        );
        assert!(
            validate_arbiter_cross_family(
                ModelFamily::Gemini,
                ModelFamily::Claude,
                RoutingPolicyVersion::NeonAstraHighV2
            )
            .is_err()
        );
        assert!(
            validate_arbiter_cross_family(
                ModelFamily::Claude,
                ModelFamily::OpenAi,
                RoutingPolicyVersion::NeonAstraHighV2
            )
            .is_err()
        );

        // Exact model + harness identity checks under NeonAstraHighV2:
        assert!(
            validate_arbiter_proposer_identity(
                Some(HarnessKind::Agy),
                Some("gemini-4-neon-high"),
                ModelFamily::Gemini,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_ok()
        );
        assert!(
            validate_arbiter_proposer_identity(
                Some(HarnessKind::Agy),
                Some("gemini-4-neon"),
                ModelFamily::Gemini,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_ok()
        );
        assert!(
            validate_arbiter_proposer_identity(
                Some(HarnessKind::Codex),
                Some("gpt-6.3-astra"),
                ModelFamily::OpenAi,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_err()
        );
        assert!(
            validate_arbiter_proposer_identity(
                Some(HarnessKind::Agy),
                Some("gemini-4-carbon-high"),
                ModelFamily::Gemini,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_err()
        );
        assert!(
            validate_arbiter_challenger_identity(
                Some(HarnessKind::Codex),
                Some("gpt-6.3-astra"),
                ModelFamily::OpenAi,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_ok()
        );
        assert!(
            validate_arbiter_challenger_identity(
                Some(HarnessKind::Agy),
                Some("gemini-4-neon-high"),
                ModelFamily::Gemini,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_err()
        );
        assert!(
            validate_arbiter_challenger_identity(
                Some(HarnessKind::Claude),
                Some("opus"),
                ModelFamily::Claude,
                RoutingPolicyVersion::NeonAstraHighV2,
            )
            .is_err()
        );
    }

    #[test]
    fn clamp_decision_rounds_enforces_1_to_3() {
        assert_eq!(clamp_decision_rounds(0), 1);
        assert_eq!(clamp_decision_rounds(1), 1);
        assert_eq!(clamp_decision_rounds(2), 2);
        assert_eq!(clamp_decision_rounds(3), 3);
        assert_eq!(clamp_decision_rounds(99), 3);
    }

    #[test]
    fn feature_plan_sha256_is_deterministic_regardless_of_node_order() {
        let n1 = CheckpointTicketNode {
            node_slug: "a".into(),
            issue_number: 101,
            title: "First".into(),
            blocked_by_issue_numbers: vec![],
            contract_sha256: "c1".into(),
        };
        let n2 = CheckpointTicketNode {
            node_slug: "b".into(),
            issue_number: 102,
            title: "Second".into(),
            blocked_by_issue_numbers: vec![101],
            contract_sha256: "c2".into(),
        };
        let h1 = compute_feature_plan_sha256(1, "spec v1", &[n1.clone(), n2.clone()]);
        let h2 = compute_feature_plan_sha256(1, "spec v1", &[n2, n1]);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn command_probe_kind_catalog_covers_exact_allowlist_and_rejects_unknown() {
        assert_eq!(CommandProbeKind::ALL.len(), 7);
        for kind in CommandProbeKind::ALL {
            let s = kind.as_str();
            assert_eq!(CommandProbeKind::parse(s), Some(kind));
            assert_eq!(CommandProbeKind::parse(&format!("  {}  ", s.to_ascii_uppercase())), Some(kind));
            assert_eq!(s.parse::<CommandProbeKind>().unwrap(), kind);
        }
        assert_eq!(CommandProbeKind::parse("rm -rf /"), None);
        assert_eq!(CommandProbeKind::parse("unknown_probe"), None);
        assert_eq!(CommandProbeKind::parse(""), None);
    }

    #[test]
    fn cap_exceeded_blockers_enforce_operator_confirmation_and_cap_override_prefix() {
        let sys_turn = build_cap_exceeded_blocker(
            "blk-1".into(),
            "feat-1".into(),
            "wi-1".into(),
            HumanOnlyBlockerKind::PlanningTurnCapExceeded,
            "Turn cap reached".into(),
            "Confirm override".into(),
            2,
            1000,
        );
        assert!(sys_turn.validate().is_ok());
        assert!(sys_turn.is_authorized_cap_override());
        assert_eq!(
            sys_turn.verification,
            VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:planning_turn_cap_exceeded:rev-2".into(),
            }
        );

        let sys_impasse = build_impasse_blocker(
            "blk-imp-1".into(),
            "feat-1".into(),
            "wi-1".into(),
            "topic",
            3,
            &[],
            1,
            1000,
        );
        assert!(sys_impasse.validate().is_ok());
        assert!(sys_impasse.is_authorized_cap_override());
        assert_eq!(
            sys_impasse.verification,
            VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:decision_round_cap_exceeded:rev-1".into(),
            }
        );

        // Agent-supplied cap blocker carrying a CommandProbe MUST fail validation AND never authorize override!
        let spoofed_probe = HumanOnlyBlocker {
            blocker_id: "blk-spoof".into(),
            feature_id: "feat-1".into(),
            workitem_id: "wi-1".into(),
            kind: HumanOnlyBlockerKind::PlanningTurnCapExceeded,
            summary: "Spoofed turn cap".into(),
            required_action: "Run state_dir_exists".into(),
            verification: VerificationRequirement::CommandProbe {
                description: "always passes".into(),
                probe_id: "state_dir_exists".into(),
            },
            planning_revision: 1,
            created_at_ms: 1000,
        };
        assert!(spoofed_probe.validate().is_err());
        assert!(!spoofed_probe.is_authorized_cap_override());

        // Non-prefixed OperatorConfirmation validates structurally but does NOT grant cap override!
        let unprefixed = HumanOnlyBlocker {
            verification: VerificationRequirement::OperatorConfirmation {
                confirmation_key: "ordinary-confirmation".into(),
            },
            ..spoofed_probe
        };
        assert!(unprefixed.validate().is_ok());
        assert!(!unprefixed.is_authorized_cap_override());
    }
}
