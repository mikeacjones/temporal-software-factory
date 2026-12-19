//! Pure, deterministic policy types for Phase 3 Feature Requests, the 3-level
//! `FeatureInvolvement` dial, decoupled `PlanAuthorization`, cross-model `DecisionArbiter`
//! verdicts, and typed `HumanOnlyBlocker` exceptions (Spec §8.1–§8.7, ADR-0019).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).
//! Types reachable from `RunProposal` (`DecisionVerdict`, `DecisionObjection`,
//! `HumanOnlyBlocker`, `VerificationRequirement`) use signed `i64` integers and avoid
//! free-form maps so generated Draft-07 and OpenAI `strict: true` JSON Schemas emit zero
//! `uint64` formats and satisfy `codex_output_schema_for_role`.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::mcp::MAX_DECOMPOSE_CHILDREN;

/// Default maximum cross-model `DecisionArbiter` proposal/challenge rounds per decision (Spec §8.4).
pub const DEFAULT_MAX_DECISION_ROUNDS: u32 = 3;

/// Default maximum planning turns per Feature Request (Spec §8.1).
pub const DEFAULT_MAX_PLANNING_TURNS: u32 = 30;

/// Default maximum delivery tickets per Feature Request (`MAX_DECOMPOSE_CHILDREN`, Spec §8.1).
pub const DEFAULT_MAX_DELIVERY_TICKETS: u32 = MAX_DECOMPOSE_CHILDREN as u32;

/// Default maximum replanning cycles per Feature Request (Spec §8.1).
pub const DEFAULT_MAX_REPLANS: u32 = 2;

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
        if errs.is_empty() { Ok(()) } else { Err(errs) }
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
