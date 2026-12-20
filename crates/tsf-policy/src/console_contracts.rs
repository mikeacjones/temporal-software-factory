//! Console API v3 wire contracts, canonical `SessionEvent` v1 envelope (17 kinds),
//! immutable `ApprovalManifest` bindings (15-minute TTL), and server-derived
//! `CallerAuthority` enforcement matrix (Spec §1.2, §1.6, §2.2–§2.3, §3.1–§3.4, §7.3, §8.1–§8.5;
//! ADR-0014 amended, ADR-0017, ADR-0019).

use std::collections::BTreeMap;

use schemars::{JsonSchema, Schema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Version of the `:7334` / `/local/v1/*` Console API contract exported in `GET /api/v1/meta`
/// and `testdata/console-contracts/v1/manifest.json`.
pub const CONSOLE_CONTRACT_VERSION: u32 = 1;

/// Envelope `schema_version` for every persisted and streamed [`SessionEvent`].
pub const SESSION_EVENT_SCHEMA_VERSION: u32 = 1;

/// Strict 15-minute TTL for every [`ApprovalManifest`] (Spec §1.6 — no 60-minute override).
pub const APPROVAL_MANIFEST_TTL_MS: i64 = 15 * 60 * 1_000;

/// Single-use remote pairing challenge TTL (`120s`, Spec §3.2).
pub const PAIRING_CHALLENGE_TTL_MS: i64 = 120 * 1_000;

/// Single-writer session attachment lease TTL (`60s`, Spec §3.3).
pub const WRITER_LEASE_TTL_MS: i64 = 60 * 1_000;

/// Recommended client writer lease renew cadence (`20s`, Spec §3.3).
pub const WRITER_LEASE_RENEW_CADENCE_MS: i64 = 20 * 1_000;

/// SSE heartbeat comment cadence (`15s`, Spec §2.2).
pub const SSE_HEARTBEAT_INTERVAL_MS: u64 = 15_000;

/// SSE periodic SQLite catch-up poll interval (`500ms`, Spec §2.2).
pub const SSE_CATCHUP_POLL_INTERVAL_MS: u64 = 500;

/// Default retention window for closed interactive sessions (`30 days`, Spec §2.4).
pub const SESSION_RETENTION_DAYS: i64 = 30;

/// Independent retention window for approval audit records (`365 days`, Spec §2.4).
pub const APPROVAL_AUDIT_RETENTION_DAYS: i64 = 365;

/// Age after which `assistant.delta` rows in closed sessions are compacted (`14 days`, Spec §2.4).
pub const DELTA_COMPACTION_AGE_DAYS: i64 = 14;

/// Active Phase 3 factory-wide routing policy identifier (Spec §0.2).
pub const ACTIVE_ROUTING_POLICY_VERSION: &str = "neon_astra_high_v2";

/// Stable error code returned on legacy `tsf-ui-operator-secret` Bearer requests (`401`).
pub const ERROR_CODE_LEGACY_SECRET_RETIRED: &str = "legacy_secret_retired";

/// Stable error code returned when a remote paired device invokes a local-UDS-only operation (`403`).
pub const ERROR_CODE_LOCAL_UDS_REQUIRED: &str = "local_uds_required";

/// Stable error code returned when any HTTP/UDS client attempts `autonomous_squash` graduation (`403`).
pub const ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY: &str = "autonomy_graduation_cli_only";

/// Stable error code returned when an event cursor precedes `earliest_retained_seq` (`410`).
pub const ERROR_CODE_RESYNC_REQUIRED: &str = "resync_required";

/// Stable error code returned on stale `writer_revision` mutations (`409`).
pub const ERROR_CODE_STALE_WRITER_REVISION: &str = "stale_writer_revision";

// ---------------------------------------------------------------------------
// Server-derived Caller Authority & Permission Matrix (Spec §3.1)
// ---------------------------------------------------------------------------

/// Server-derived authority tier for an authenticated Console API caller.
///
/// **Invariant (Spec §3.1)**: Derived strictly from transport and authenticated principal
/// (`console-local.sock` UDS `LOCAL_PEERCRED` + per-launch capability vs. `:7334` TLS with
/// an active `console_devices` Bearer token). NEVER derived from client-supplied `platform`
/// headers or JSON fields. Paired LAN Macs and iOS/iPadOS devices share identical
/// [`CallerAuthority::RemotePairedDevice`] authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CallerAuthority {
    /// Authenticated over `0600` `console-local.sock` with kernel `LOCAL_PEERCRED` UID match
    /// and per-launch `X-TSF-Local-Capability` token.
    #[serde(rename = "local_uds")]
    LocalMacUds,
    /// Authenticated over `:7334` TLS with a valid, non-revoked per-device Bearer token in
    /// `console_devices` (LAN Mac, iPhone, and iPad hold equal authority).
    #[serde(rename = "remote_paired")]
    RemotePairedDevice,
}

impl CallerAuthority {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::LocalMacUds => "local_uds",
            Self::RemotePairedDevice => "remote_paired",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "local_uds" => Some(Self::LocalMacUds),
            "remote_paired" => Some(Self::RemotePairedDevice),
            _ => None,
        }
    }
}

/// Authority threshold required to execute an [`ApprovalManifest`] (Spec §1.6, §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequiredAuthority {
    LocalUds,
    AnyPaired,
}

impl RequiredAuthority {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::LocalUds => "local_uds",
            Self::AnyPaired => "any_paired",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "local_uds" => Some(Self::LocalUds),
            "any_paired" => Some(Self::AnyPaired),
            _ => None,
        }
    }

    /// Returns `true` iff `caller` satisfies this authority requirement.
    pub const fn is_satisfied_by(self, caller: CallerAuthority) -> bool {
        match self {
            Self::LocalUds => matches!(caller, CallerAuthority::LocalMacUds),
            Self::AnyPaired => true,
        }
    }
}

/// Informational device platform tag stored in `console_devices` (never used for authorization).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleDevicePlatform {
    MacosLocal,
    MacosLan,
    Ios,
    Ipados,
}

impl ConsoleDevicePlatform {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::MacosLocal => "macos_local",
            Self::MacosLan => "macos_lan",
            Self::Ios => "ios",
            Self::Ipados => "ipados",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "macos_local" => Some(Self::MacosLocal),
            "macos_lan" => Some(Self::MacosLan),
            "ios" => Some(Self::Ios),
            "ipados" => Some(Self::Ipados),
            _ => None,
        }
    }
}

/// Governed Console API operations evaluated by [`check_operation_authority`] (Spec §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleOperation {
    /// Read-only operational views (Inbox, Features, Projects, Runs, PRs, Schedules, Watches, Releases, Doctor, CLIs, Skills, Devices).
    ReadOperationalSurfaces,
    /// HITL actions (`clarification`, `promote-intake`, `slash-command`, `pr/review`, `pr/merge`).
    HitlAction,
    /// Creating/inspecting Feature Requests and approving Level 1/2 planning checkpoints.
    FeatureRequestManage,
    /// Resolving a `HumanOnlyBlocker`; host-privileged blockers require Local Mac UDS.
    FeatureBlockerResolve { host_privileged: bool },
    /// Project operational controls (`pause`, `resume`, emergency `demote-autonomy`).
    ProjectOperationalControl,
    /// Schedule operational controls (`trigger`, `pause`, `resume`, `reassess`, `retry`) respecting policy.
    ScheduleOperationalControl,
    /// Pre-tag Release Staging (`stage`, `restage`).
    ReleaseStageOrRestage,
    /// Starting/driving an Interactive Agent Session turn for the given profile.
    InteractiveSessionTurn { profile: SessionProfile },
    /// Forced writer takeover (`attach { takeover: true }`) while another writer lease is active.
    SessionWriterTakeover,
    /// Post-tag public release PR publication (`publish-public`).
    ReleasePublishPublic,
    /// Writing `projects.toml` during greenfield inception (`auto_accept_first`, `inception/pick`, `authorize-enroll`).
    InceptionEnrollProjectsToml,
    /// Pre-enrollment repo inspection, validation, dry-run, and `projects.toml` enrollment.
    RepoOnboardingPreEnrollment,
    /// Approving opening a `.tsf.toml` / pipeline configuration PR.
    ConfigPrApproval,
    /// Updating non-graduation host-owned Project settings (`PATCH /local/v1/projects/{id}/settings`).
    ProjectSettingsPatch,
    /// Reconciling Temporal schedules on demand (`POST /local/v1/schedules/reconcile`).
    SchedulesReconcile,
    /// Typed host operations (`host.*`, `release.setup_*`).
    HostOperation,
    /// Creating pairing challenges, local pairing, or revoking paired devices.
    DeviceManagement,
    /// Graduation into `autonomous_squash` (strictly CLI-only; rejected for every console authority).
    GraduateToAutonomousSquash,
}

impl ConsoleOperation {
    pub const fn operation_name(self) -> &'static str {
        match self {
            Self::ReadOperationalSurfaces => "read_operational_surfaces",
            Self::HitlAction => "hitl_action",
            Self::FeatureRequestManage => "feature_request_manage",
            Self::FeatureBlockerResolve {
                host_privileged: true,
            } => "feature_blocker_resolve_host_privileged",
            Self::FeatureBlockerResolve {
                host_privileged: false,
            } => "feature_blocker_resolve",
            Self::ProjectOperationalControl => "project_operational_control",
            Self::ScheduleOperationalControl => "schedule_operational_control",
            Self::ReleaseStageOrRestage => "release_stage_or_restage",
            Self::InteractiveSessionTurn {
                profile: SessionProfile::HostOnboarding,
            } => "session_host_onboarding",
            Self::InteractiveSessionTurn {
                profile: SessionProfile::RepoOnboarding,
            } => "session_repo_onboarding",
            Self::InteractiveSessionTurn {
                profile: SessionProfile::ProjectAssist,
            } => "session_project_assist",
            Self::InteractiveSessionTurn {
                profile: SessionProfile::PipelineAuthoring,
            } => "session_pipeline_authoring",
            Self::SessionWriterTakeover => "session_writer_takeover",
            Self::ReleasePublishPublic => "release_publish_public",
            Self::InceptionEnrollProjectsToml => "inception_enroll_projects_toml",
            Self::RepoOnboardingPreEnrollment => "repo_onboarding_pre_enrollment",
            Self::ConfigPrApproval => "config_pr_approval",
            Self::ProjectSettingsPatch => "project_settings_patch",
            Self::SchedulesReconcile => "schedules_reconcile",
            Self::HostOperation => "host_operation",
            Self::DeviceManagement => "device_management",
            Self::GraduateToAutonomousSquash => "graduate_to_autonomous_squash",
        }
    }
}

/// Pure policy error returned by [`check_operation_authority`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthorityCheckError {
    #[error("operation '{operation}' requires Local Mac UDS (console-local.sock) authority")]
    LocalUdsRequired { operation: &'static str },

    #[error("graduation into autonomous_squash is strictly CLI-only (tsf ctl project autonomy)")]
    AutonomyGraduationCliOnly,
}

impl AuthorityCheckError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::LocalUdsRequired { .. } => ERROR_CODE_LOCAL_UDS_REQUIRED,
            Self::AutonomyGraduationCliOnly => ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
        }
    }
}

/// Pure authorization matrix enforcing Spec §3.1:
/// - Paired LAN Mac and iOS/iPadOS devices share identical [`CallerAuthority::RemotePairedDevice`] authority.
/// - Enrollment, inception `projects.toml` writes, forced takeover, `publish-public`, config PR
///   approvals, host ops, `host_onboarding`, `repo_onboarding`, non-graduation settings patches,
///   schedule reconcile, and device management require [`CallerAuthority::LocalMacUds`].
/// - Graduation into `autonomous_squash` is denied for ALL console authorities (CLI-only).
pub fn check_operation_authority(
    caller: CallerAuthority,
    op: ConsoleOperation,
) -> Result<(), AuthorityCheckError> {
    match op {
        ConsoleOperation::GraduateToAutonomousSquash => {
            Err(AuthorityCheckError::AutonomyGraduationCliOnly)
        }
        ConsoleOperation::ReadOperationalSurfaces
        | ConsoleOperation::HitlAction
        | ConsoleOperation::FeatureRequestManage
        | ConsoleOperation::FeatureBlockerResolve {
            host_privileged: false,
        }
        | ConsoleOperation::ProjectOperationalControl
        | ConsoleOperation::ScheduleOperationalControl
        | ConsoleOperation::ReleaseStageOrRestage
        | ConsoleOperation::InteractiveSessionTurn {
            profile: SessionProfile::ProjectAssist | SessionProfile::PipelineAuthoring,
        } => Ok(()),
        ConsoleOperation::FeatureBlockerResolve {
            host_privileged: true,
        }
        | ConsoleOperation::InteractiveSessionTurn {
            profile: SessionProfile::HostOnboarding | SessionProfile::RepoOnboarding,
        }
        | ConsoleOperation::SessionWriterTakeover
        | ConsoleOperation::ReleasePublishPublic
        | ConsoleOperation::InceptionEnrollProjectsToml
        | ConsoleOperation::RepoOnboardingPreEnrollment
        | ConsoleOperation::ConfigPrApproval
        | ConsoleOperation::ProjectSettingsPatch
        | ConsoleOperation::SchedulesReconcile
        | ConsoleOperation::HostOperation
        | ConsoleOperation::DeviceManagement => match caller {
            CallerAuthority::LocalMacUds => Ok(()),
            CallerAuthority::RemotePairedDevice => Err(AuthorityCheckError::LocalUdsRequired {
                operation: op.operation_name(),
            }),
        },
    }
}

// ---------------------------------------------------------------------------
// Interactive Agent Sessions & Exact 17 Canonical SessionEvent Kinds (§1.2, §2.2, §2.3)
// ---------------------------------------------------------------------------

/// Immutable trust profile bound at Interactive Agent Session creation (Spec §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionProfile {
    HostOnboarding,
    RepoOnboarding,
    ProjectAssist,
    PipelineAuthoring,
}

impl SessionProfile {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::HostOnboarding => "host_onboarding",
            Self::RepoOnboarding => "repo_onboarding",
            Self::ProjectAssist => "project_assist",
            Self::PipelineAuthoring => "pipeline_authoring",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "host_onboarding" => Some(Self::HostOnboarding),
            "repo_onboarding" => Some(Self::RepoOnboarding),
            "project_assist" => Some(Self::ProjectAssist),
            "pipeline_authoring" => Some(Self::PipelineAuthoring),
            _ => None,
        }
    }

    /// Required caller authority to create or drive turns in this session profile.
    pub const fn required_authority(self) -> RequiredAuthority {
        match self {
            Self::HostOnboarding | Self::RepoOnboarding => RequiredAuthority::LocalUds,
            Self::ProjectAssist | Self::PipelineAuthoring => RequiredAuthority::AnyPaired,
        }
    }
}

/// Lifecycle state of an Interactive Agent Session (Spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Idle,
    Queued,
    Running,
    WaitingApproval,
    WaitingInput,
    Closed,
    Failed,
}

impl SessionState {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::WaitingApproval => "waiting_approval",
            Self::WaitingInput => "waiting_input",
            Self::Closed => "closed",
            Self::Failed => "failed",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "waiting_approval" => Some(Self::WaitingApproval),
            "waiting_input" => Some(Self::WaitingInput),
            "closed" => Some(Self::Closed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Execution substrate for a session (zero bare-host model execution, Spec §1.2, §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionExecutionMode {
    DeterministicLocal,
    BootstrapContainer,
    DisposableRunner,
}

impl SessionExecutionMode {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::DeterministicLocal => "deterministic_local",
            Self::BootstrapContainer => "bootstrap_container",
            Self::DisposableRunner => "disposable_runner",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "deterministic_local" => Some(Self::DeterministicLocal),
            "bootstrap_container" => Some(Self::BootstrapContainer),
            "disposable_runner" => Some(Self::DisposableRunner),
            _ => None,
        }
    }
}

/// Lifecycle state of a single interactive Agent turn (Spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionTurnState {
    Queued,
    Running,
    Completed,
    Interrupted,
    Failed,
}

impl SessionTurnState {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "interrupted" => Some(Self::Interrupted),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Attachment role on an Interactive Agent Session (Spec §2.2, §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentMode {
    Writer,
    Observer,
}

impl AttachmentMode {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Observer => "observer",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "writer" => Some(Self::Writer),
            "observer" => Some(Self::Observer),
            _ => None,
        }
    }
}

/// Origin of an interactive proposal (agent turn vs. deterministic agent-free wizard, Spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProposalOrigin {
    AgentTurn,
    DeterministicWizard,
}

impl ProposalOrigin {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::AgentTurn => "agent_turn",
            Self::DeterministicWizard => "deterministic_wizard",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "agent_turn" => Some(Self::AgentTurn),
            "deterministic_wizard" => Some(Self::DeterministicWizard),
            _ => None,
        }
    }
}

/// Kind of proposal emitted by a session or wizard (Spec §2.3, §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    ConfigChange,
    HostOperation,
    FeatureCheckpoint,
}

impl ProposalKind {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::ConfigChange => "config_change",
            Self::HostOperation => "host_operation",
            Self::FeatureCheckpoint => "feature_checkpoint",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "config_change" => Some(Self::ConfigChange),
            "host_operation" => Some(Self::HostOperation),
            "feature_checkpoint" => Some(Self::FeatureCheckpoint),
            _ => None,
        }
    }
}

/// Exhaustive 17 canonical `SessionEventKind` values (Spec §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub enum SessionEventKind {
    #[serde(rename = "session.created")]
    SessionCreated,
    #[serde(rename = "session.attached")]
    SessionAttached,
    #[serde(rename = "turn.queued")]
    TurnQueued,
    #[serde(rename = "turn.started")]
    TurnStarted,
    #[serde(rename = "assistant.delta")]
    AssistantDelta,
    #[serde(rename = "assistant.completed")]
    AssistantCompleted,
    #[serde(rename = "tool.started")]
    ToolStarted,
    #[serde(rename = "tool.completed")]
    ToolCompleted,
    #[serde(rename = "question.requested")]
    QuestionRequested,
    #[serde(rename = "proposal.created")]
    ProposalCreated,
    #[serde(rename = "approval.requested")]
    ApprovalRequested,
    #[serde(rename = "approval.resolved")]
    ApprovalResolved,
    #[serde(rename = "usage.updated")]
    UsageUpdated,
    #[serde(rename = "turn.completed")]
    TurnCompleted,
    #[serde(rename = "turn.interrupted")]
    TurnInterrupted,
    #[serde(rename = "turn.failed")]
    TurnFailed,
    #[serde(rename = "session.closed")]
    SessionClosed,
}

impl SessionEventKind {
    /// Complete ordered list of all 17 canonical session event kinds.
    pub const ALL: [Self; 17] = [
        Self::SessionCreated,
        Self::SessionAttached,
        Self::TurnQueued,
        Self::TurnStarted,
        Self::AssistantDelta,
        Self::AssistantCompleted,
        Self::ToolStarted,
        Self::ToolCompleted,
        Self::QuestionRequested,
        Self::ProposalCreated,
        Self::ApprovalRequested,
        Self::ApprovalResolved,
        Self::UsageUpdated,
        Self::TurnCompleted,
        Self::TurnInterrupted,
        Self::TurnFailed,
        Self::SessionClosed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionCreated => "session.created",
            Self::SessionAttached => "session.attached",
            Self::TurnQueued => "turn.queued",
            Self::TurnStarted => "turn.started",
            Self::AssistantDelta => "assistant.delta",
            Self::AssistantCompleted => "assistant.completed",
            Self::ToolStarted => "tool.started",
            Self::ToolCompleted => "tool.completed",
            Self::QuestionRequested => "question.requested",
            Self::ProposalCreated => "proposal.created",
            Self::ApprovalRequested => "approval.requested",
            Self::ApprovalResolved => "approval.resolved",
            Self::UsageUpdated => "usage.updated",
            Self::TurnCompleted => "turn.completed",
            Self::TurnInterrupted => "turn.interrupted",
            Self::TurnFailed => "turn.failed",
            Self::SessionClosed => "session.closed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "session.created" => Some(Self::SessionCreated),
            "session.attached" => Some(Self::SessionAttached),
            "turn.queued" => Some(Self::TurnQueued),
            "turn.started" => Some(Self::TurnStarted),
            "assistant.delta" => Some(Self::AssistantDelta),
            "assistant.completed" => Some(Self::AssistantCompleted),
            "tool.started" => Some(Self::ToolStarted),
            "tool.completed" => Some(Self::ToolCompleted),
            "question.requested" => Some(Self::QuestionRequested),
            "proposal.created" => Some(Self::ProposalCreated),
            "approval.requested" => Some(Self::ApprovalRequested),
            "approval.resolved" => Some(Self::ApprovalResolved),
            "usage.updated" => Some(Self::UsageUpdated),
            "turn.completed" => Some(Self::TurnCompleted),
            "turn.interrupted" => Some(Self::TurnInterrupted),
            "turn.failed" => Some(Self::TurnFailed),
            "session.closed" => Some(Self::SessionClosed),
            _ => None,
        }
    }
}

/// Canonical versioned `SessionEvent` envelope persisted in `interactive_events` and
/// streamed over SSE (`id: <seq>\nevent: <kind>\ndata: <json>\n\n`) or `/events` (Spec §2.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionEvent {
    pub schema_version: u32,
    pub seq: i64,
    pub event_id: String,
    pub session_id: String,
    pub turn_id: Option<String>,
    pub ts_ms: i64,
    pub kind: SessionEventKind,
    pub payload: Value,
}

// ---------------------------------------------------------------------------
// Complete Immutable ApprovalManifest & Verification (§1.6)
// ---------------------------------------------------------------------------

/// Two-phase crash-safe execution status of an [`ApprovalManifest`] (Spec §1.6, §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    ApprovedExecuting,
    Executed,
    Denied,
    Expired,
    Failed,
    UncertainReconciling,
}

impl ApprovalStatus {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ApprovedExecuting => "approved_executing",
            Self::Executed => "executed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Failed => "failed",
            Self::UncertainReconciling => "uncertain_reconciling",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "approved_executing" => Some(Self::ApprovedExecuting),
            "executed" => Some(Self::Executed),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            "failed" => Some(Self::Failed),
            "uncertain_reconciling" => Some(Self::UncertainReconciling),
            _ => None,
        }
    }
}

/// Operator decision submitted to `POST /{api,local}/v1/sessions/{id}/approvals/{approval_id}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

/// Immutable approval card manifest persisted in `interactive_approvals` with a strict
/// 15-minute TTL ([`APPROVAL_MANIFEST_TTL_MS`], Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalManifest {
    pub approval_id: String,
    pub nonce: String,
    pub authorized_principal: String,
    pub session_id: String,
    pub proposal_id: String,
    pub operation: String,
    pub target: String,
    pub base_sha: Option<String>,
    pub diff_sha256: String,
    pub payload_sha256: String,
    pub validation_evidence_sha256: Option<String>,
    pub registry_revision: Option<String>,
    pub policy_revision: Option<String>,
    pub required_authority: RequiredAuthority,
    pub expires_at_ms: i64,
    pub status: ApprovalStatus,
}

/// Request body required to approve or deny a pending [`ApprovalManifest`] (Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalDecisionRequest {
    pub decision: ApprovalDecision,
    pub expected_nonce: String,
    pub expected_diff_sha256: String,
    pub expected_base_sha: Option<String>,
    pub expected_validation_evidence_sha256: Option<String>,
    pub expected_registry_revision: Option<String>,
    pub expected_policy_revision: Option<String>,
    pub writer_revision: i64,
}

/// Verification failure when checking an [`ApprovalDecisionRequest`] against an [`ApprovalManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApprovalVerificationError {
    #[error("approval requires local_uds authority")]
    InsufficientAuthority,

    #[error("approval is no longer pending (current status: {status:?})")]
    AlreadyConsumed { status: ApprovalStatus },

    #[error("approval manifest expired at {expires_at_ms} (now: {now_ms})")]
    Expired { expires_at_ms: i64, now_ms: i64 },

    #[error("approval binding mismatch on '{field}'")]
    BindingMismatch { field: &'static str },
}

impl ApprovalVerificationError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InsufficientAuthority => ERROR_CODE_LOCAL_UDS_REQUIRED,
            Self::AlreadyConsumed { .. } => "approval_already_consumed",
            Self::Expired { .. } => "approval_expired",
            Self::BindingMismatch { .. } => "approval_binding_mismatch",
        }
    }
}

impl ApprovalManifest {
    /// Compute the strict 15-minute expiration timestamp for a newly minted manifest.
    pub const fn compute_expires_at_ms(created_at_ms: i64) -> i64 {
        created_at_ms.saturating_add(APPROVAL_MANIFEST_TTL_MS)
    }

    /// Enforce strict authority, non-empty/non-wildcard principal binding, and full cryptographic
    /// echo invariants independent of current status/expiry (used BEFORE idempotent retry matching).
    pub fn verify_decision_bindings(
        &self,
        req: &ApprovalDecisionRequest,
        caller_principal: &str,
        caller_authority: CallerAuthority,
    ) -> Result<(), ApprovalVerificationError> {
        if !self.required_authority.is_satisfied_by(caller_authority) {
            return Err(ApprovalVerificationError::InsufficientAuthority);
        }
        let expected_principal = self.authorized_principal.trim();
        let actual_principal = caller_principal.trim();
        if expected_principal.is_empty()
            || expected_principal == "*"
            || actual_principal.is_empty()
            || expected_principal != actual_principal
        {
            return Err(ApprovalVerificationError::BindingMismatch {
                field: "authorized_principal",
            });
        }
        if self.nonce != req.expected_nonce {
            return Err(ApprovalVerificationError::BindingMismatch { field: "nonce" });
        }
        if self.diff_sha256 != req.expected_diff_sha256 {
            return Err(ApprovalVerificationError::BindingMismatch {
                field: "diff_sha256",
            });
        }
        if self.base_sha != req.expected_base_sha {
            return Err(ApprovalVerificationError::BindingMismatch { field: "base_sha" });
        }
        if self.validation_evidence_sha256 != req.expected_validation_evidence_sha256 {
            return Err(ApprovalVerificationError::BindingMismatch {
                field: "validation_evidence_sha256",
            });
        }
        if self.registry_revision != req.expected_registry_revision {
            return Err(ApprovalVerificationError::BindingMismatch {
                field: "registry_revision",
            });
        }
        if self.policy_revision != req.expected_policy_revision {
            return Err(ApprovalVerificationError::BindingMismatch {
                field: "policy_revision",
            });
        }
        Ok(())
    }

    /// Enforce strict authority, pending status, 15-minute TTL, principal binding, and full
    /// cryptographic echo invariants (Spec §1.6).
    pub fn verify_decision_echo(
        &self,
        req: &ApprovalDecisionRequest,
        caller_principal: &str,
        caller_authority: CallerAuthority,
        now_ms: i64,
    ) -> Result<(), ApprovalVerificationError> {
        if !self.required_authority.is_satisfied_by(caller_authority) {
            return Err(ApprovalVerificationError::InsufficientAuthority);
        }
        if self.status != ApprovalStatus::Pending {
            return Err(ApprovalVerificationError::AlreadyConsumed {
                status: self.status,
            });
        }
        if now_ms >= self.expires_at_ms {
            return Err(ApprovalVerificationError::Expired {
                expires_at_ms: self.expires_at_ms,
                now_ms,
            });
        }
        self.verify_decision_bindings(req, caller_principal, caller_authority)
    }
}

// ---------------------------------------------------------------------------
// Feature Request, Involvement, PlanAuthorization & HumanOnlyBlocker DTOs (§8)
// ---------------------------------------------------------------------------

/// 3-level Feature Involvement dial exposed over Console API (Spec §8.1, ADR-0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleFeatureInvolvement {
    HandsOn,
    Checkpoint,
    Autonomous,
}

impl ConsoleFeatureInvolvement {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::HandsOn => "hands_on",
            Self::Checkpoint => "checkpoint",
            Self::Autonomous => "autonomous",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "hands_on" => Some(Self::HandsOn),
            "checkpoint" => Some(Self::Checkpoint),
            "autonomous" => Some(Self::Autonomous),
            _ => None,
        }
    }
}

/// Decoupled `PlanAuthorization` state persisted in `feature_requests` (Spec §2.4, §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsolePlanAuthorizationState {
    AwaitingOperator,
    OperatorApproved,
    PolicyAuthorized,
}

impl ConsolePlanAuthorizationState {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::AwaitingOperator => "awaiting_operator",
            Self::OperatorApproved => "operator_approved",
            Self::PolicyAuthorized => "policy_authorized",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "awaiting_operator" => Some(Self::AwaitingOperator),
            "operator_approved" => Some(Self::OperatorApproved),
            "policy_authorized" => Some(Self::PolicyAuthorized),
            _ => None,
        }
    }
}

/// Exact 11 `HumanOnlyBlockerKind` variants (Spec §2.4, §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleHumanOnlyBlockerKind {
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

impl ConsoleHumanOnlyBlockerKind {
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

    pub const fn as_db_str(self) -> &'static str {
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

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "missing_credential" => Some(Self::MissingCredential),
            "interactive_authentication" => Some(Self::InteractiveAuthentication),
            "privileged_host_operation" => Some(Self::PrivilegedHostOperation),
            "keychain_authorization" => Some(Self::KeychainAuthorization),
            "external_dashboard_setup" => Some(Self::ExternalDashboardSetup),
            "billing_authorization" => Some(Self::BillingAuthorization),
            "physical_hardware_required" => Some(Self::PhysicalHardwareRequired),
            "decision_round_cap_exceeded" => Some(Self::DecisionRoundCapExceeded),
            "planning_turn_cap_exceeded" => Some(Self::PlanningTurnCapExceeded),
            "ticket_cap_exceeded" => Some(Self::TicketCapExceeded),
            "replan_cap_exceeded" => Some(Self::ReplanCapExceeded),
            _ => None,
        }
    }

    /// Returns `true` for blockers requiring Local Mac UDS authority to resolve (Spec §3.1).
    pub const fn is_host_privileged(self) -> bool {
        matches!(
            self,
            Self::PrivilegedHostOperation | Self::KeychainAuthorization
        )
    }
}

/// Lifecycle state of a `HumanOnlyBlocker` (Spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleHumanOnlyBlockerStatus {
    Open,
    Verifying,
    Resolved,
    Cancelled,
}

impl ConsoleHumanOnlyBlockerStatus {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Verifying => "verifying",
            Self::Resolved => "resolved",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse_db_str(raw: &str) -> Option<Self> {
        match raw {
            "open" => Some(Self::Open),
            "verifying" => Some(Self::Verifying),
            "resolved" => Some(Self::Resolved),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Effective feature planning ceilings serialized on `feature_requests.limits_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleFeaturePlanningLimits {
    pub default_involvement: ConsoleFeatureInvolvement,
    pub max_involvement: ConsoleFeatureInvolvement,
    pub max_decision_rounds: u32,
    pub max_planning_turns: u32,
    pub max_delivery_tickets: u32,
    pub max_replans: u32,
}

impl Default for ConsoleFeaturePlanningLimits {
    fn default() -> Self {
        Self {
            default_involvement: ConsoleFeatureInvolvement::Checkpoint,
            max_involvement: ConsoleFeatureInvolvement::Autonomous,
            max_decision_rounds: 3,
            max_planning_turns: 30,
            max_delivery_tickets: 25,
            max_replans: 2,
        }
    }
}

// ---------------------------------------------------------------------------
// Versioned Console API DTOs (§3.4, §7.3, §8.2)
// ---------------------------------------------------------------------------

/// `GET /api/v1/meta` and `GET /local/v1/meta` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleMetaResponse {
    pub build_id: String,
    pub contract_version: u32,
    pub schema_sha256: String,
    pub tls_spki_pin: Option<String>,
    pub routing_policy_version: String,
    pub caller_authority: CallerAuthority,
    pub capabilities: Vec<String>,
}

/// Single diagnostic check item returned by `GET /api/v1/doctor` and `POST /api/v1/doctor/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorCheckItemDto {
    pub name: String,
    pub category: String,
    pub status: String,
    pub detail: String,
    pub informational_only: bool,
}

/// `GET /api/v1/doctor` and `POST /api/v1/doctor/run` response.
///
/// Explicitly separates `infrastructure_ready` from `agent_providers_ready` (Spec §5.2, §5.4)
/// so 0-CLI deterministic hosts report healthy infrastructure independently of LLM CLI auth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorReportResponse {
    pub infrastructure_ready: bool,
    pub agent_providers_ready: bool,
    pub routing_policy_version: String,
    pub checks: Vec<DoctorCheckItemDto>,
    pub checked_at_ms: i64,
}

/// LaunchAgent status entry in `GET /api/v1/ops/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LaunchAgentStatusDto {
    pub label: String,
    pub loaded: bool,
    pub pid: Option<u32>,
}

/// `GET /api/v1/ops/status` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OpsStatusResponse {
    pub service_healthy: bool,
    pub temporal_healthy: bool,
    pub worker_build_id: String,
    pub worker_draining: bool,
    pub disk_free_gib: Option<u64>,
    pub disk_floor_gib: u64,
    pub active_capacity_slots: BTreeMap<String, u32>,
    pub launch_agents: Vec<LaunchAgentStatusDto>,
    pub checked_at_ms: i64,
}

/// Single CLI inventory item in `GET /api/v1/clis`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CliToolStatusDto {
    pub harness: String,
    pub installed: bool,
    pub version: Option<String>,
    pub verified_version: Option<String>,
    pub version_drifted: bool,
    pub auth_present: bool,
    pub active_in_routing: bool,
    pub policy_role: String,
    pub informational_only: bool,
    pub quota_remaining_fraction: Option<f64>,
    pub quota_resets_at_ms: Option<i64>,
}

/// `GET /api/v1/clis` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CliInventoryResponse {
    pub routing_policy_version: String,
    pub clis: Vec<CliToolStatusDto>,
    pub checked_at_ms: i64,
}

/// Upstream watch cursor summary in `GET /api/v1/watches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WatchCursorDto {
    pub project_id: String,
    pub repo: String,
    pub schedule_name: String,
    pub last_seen_version: Option<String>,
    pub last_assessed_version: Option<String>,
    pub consecutive_errors: i64,
    pub backoff_until_ms: Option<i64>,
    pub last_checked_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub updated_at_ms: i64,
}

/// Upstream watch assessment summary in `GET /api/v1/watches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WatchAssessmentDto {
    pub assessment_id: String,
    pub project_id: String,
    pub repo: String,
    pub schedule_name: String,
    pub observed_version: String,
    pub status: String,
    pub issue_number: Option<i64>,
    pub attempts: i64,
    pub updated_at_ms: i64,
}

/// `GET /api/v1/watches` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WatchesResponse {
    pub cursors: Vec<WatchCursorDto>,
    pub assessments: Vec<WatchAssessmentDto>,
}

/// Pre-tag release staging candidate DTO in `GET /api/v1/releases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseCandidateDto {
    pub candidate_id: String,
    pub project_id: String,
    pub version: String,
    pub generation: i64,
    pub source_sha: String,
    pub private_pr_number: Option<i64>,
    pub public_pr_number: Option<i64>,
    pub build_number: Option<i64>,
    pub asc_build_id: Option<String>,
    pub state: String,
    pub updated_at_ms: i64,
}

/// `GET /api/v1/releases` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleasesResponse {
    pub releases: Vec<ReleaseCandidateDto>,
}

/// `POST /api/v1/releases/{project}/stage` request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct StageReleaseRequest {
    pub bump: Option<String>,
    pub version: Option<String>,
    #[serde(default)]
    pub skip_testflight: bool,
    #[serde(default)]
    pub skip_public_release: bool,
}

/// `POST /api/v1/releases/{project}/{version}/restage` request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RestageReleaseRequest {
    #[serde(default)]
    pub skip_testflight: bool,
    #[serde(default)]
    pub skip_public_release: bool,
}

/// Response from `POST /api/v1/releases/{project}/stage` and `/restage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseActionResponse {
    pub status: String,
    pub project_id: String,
    pub version: String,
    pub candidate_id: String,
    pub generation: i64,
}

/// `POST /api/v1/features` request (Spec §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreateFeatureRequestBody {
    pub project_id: String,
    pub request: String,
    pub involvement: Option<ConsoleFeatureInvolvement>,
    pub parent_issue_number: Option<u64>,
}

/// Feature Request summary returned by `GET /api/v1/features` and `POST /api/v1/features`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeatureSummaryDto {
    pub feature_id: String,
    pub project_id: String,
    pub repo: String,
    pub parent_issue_number: u64,
    pub workitem_id: String,
    pub involvement: ConsoleFeatureInvolvement,
    pub request_body_sha256: String,
    pub planning_revision: u64,
    pub policy_revision: String,
    pub plan_authorization_state: ConsolePlanAuthorizationState,
    pub authorized_plan_sha256: Option<String>,
    pub limits: ConsoleFeaturePlanningLimits,
    pub open_blocker_count: u64,
    pub created_by_principal: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// `GET /api/v1/features` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeaturesListResponse {
    pub features: Vec<FeatureSummaryDto>,
}

/// `HumanOnlyBlocker` DTO surfaced in Attention Inbox and Feature detail (Spec §8.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HumanOnlyBlockerDto {
    pub blocker_id: String,
    pub feature_id: String,
    pub workitem_id: String,
    pub kind: ConsoleHumanOnlyBlockerKind,
    pub summary: String,
    pub required_action: String,
    pub verification: Value,
    pub planning_revision: u64,
    pub status: ConsoleHumanOnlyBlockerStatus,
    pub host_privileged: bool,
    pub resolved_by_principal: Option<String>,
    pub created_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
}

/// Level 2 (`checkpoint`) consolidated review package DTO (Spec §7.3, §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckpointPackageDto {
    pub feature_id: String,
    pub planning_revision: u64,
    pub plan_sha256: String,
    pub spec_summary_md: String,
    pub accepted_decisions: Vec<Value>,
    pub child_issue_numbers: Vec<u64>,
    pub prerequisites: Vec<String>,
    pub assumptions_and_risks: Vec<String>,
    pub limits: ConsoleFeaturePlanningLimits,
}

/// `GET /api/v1/features/{id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeatureDetailResponse {
    pub feature: FeatureSummaryDto,
    pub checkpoint: Option<CheckpointPackageDto>,
    pub blockers: Vec<HumanOnlyBlockerDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planning_stage: Option<String>,
}

/// `POST /api/v1/features/{id}/approve-plan` and `/checkpoint/approve` request (Spec §8.3, §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApproveFeaturePlanRequest {
    pub expected_planning_revision: u64,
    pub expected_plan_sha256: String,
    pub approved_child_issue_numbers: Vec<u64>,
}

/// Response from `POST /api/v1/features/{id}/approve-plan` and `/checkpoint/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApproveFeaturePlanResponse {
    pub feature_id: String,
    pub planning_revision: u64,
    pub plan_authorization_state: ConsolePlanAuthorizationState,
    pub authorized_plan_sha256: String,
    pub approved_child_issue_numbers: Vec<u64>,
}

/// `POST /api/v1/features/{id}/checkpoint/request-changes` and `/request-changes` request
/// (Spec §8.1, §8.6, P3H `#126`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestFeaturePlanChangesRequest {
    pub expected_planning_revision: u64,
    pub expected_plan_sha256: String,
    pub feedback: String,
}

/// Response from `POST /api/v1/features/{id}/checkpoint/request-changes` and `/request-changes`
/// (HTTP `200 OK`, P3H `#126`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestFeaturePlanChangesResponse {
    pub feature_id: String,
    pub workitem_id: String,
    pub planning_revision: u64,
    pub status: String,
}

/// `POST /api/v1/features/{id}/blockers/{blocker_id}/resolve` request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ResolveBlockerRequest {
    pub verification_note: Option<String>,
}

/// Response from `POST /api/v1/features/{id}/blockers/{blocker_id}/resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolveBlockerResponse {
    pub blocker_id: String,
    pub feature_id: String,
    pub status: ConsoleHumanOnlyBlockerStatus,
    pub resolved_by_principal: String,
    pub resolved_at_ms: i64,
}

/// Effective skill entry returned by `GET /api/v1/skills`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillEntryDto {
    pub id: String,
    pub category: String,
    pub tier: String,
    pub provenance: String,
    pub source_layer: String,
    pub protected: bool,
    pub allowed_in_cold_review: bool,
    pub invocation: String,
    pub sha256: String,
    pub description: String,
}

/// `GET /api/v1/skills` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillsResponse {
    pub pack_version: String,
    pub cold_review_embedded_only: bool,
    pub skills: Vec<SkillEntryDto>,
    pub rejected_overrides: Vec<String>,
}

/// `GET /api/v1/skills/{name}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillDetailResponse {
    pub skill: SkillEntryDto,
    pub skill_md_preview: String,
}

/// Paired or revoked device summary in `GET /api/v1/devices` (never includes raw token or verifier).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleDeviceDto {
    pub device_id: String,
    pub display_name: String,
    pub platform: ConsoleDevicePlatform,
    pub authority_tier: CallerAuthority,
    pub spki_pin_sha256: Option<String>,
    pub created_at_ms: i64,
    pub last_seen_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
    pub revoked_reason: Option<String>,
}

/// `GET /api/v1/devices` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DevicesListResponse {
    pub devices: Vec<ConsoleDeviceDto>,
}

/// `POST /local/v1/devices/pair-challenge` request (Local UDS -> `ingress-control.sock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreatePairChallengeRequest {
    pub display_name: String,
    pub platform_hint: Option<ConsoleDevicePlatform>,
}

/// Response from `POST /local/v1/devices/pair-challenge` (carries ONLY single-use 120s challenge + SPKI pin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PairChallengeResponse {
    pub challenge: String,
    pub expires_at_ms: i64,
    pub spki_pin_sha256: String,
    pub pair_uri: String,
}

/// `POST /api/v1/devices/pair` and `POST /api/v1/devices/pair/exchange` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PairExchangeRequest {
    pub challenge: String,
    pub display_name: String,
    pub platform: ConsoleDevicePlatform,
}

/// Response from pairing exchange (returns freshly minted 256-bit per-device Bearer token once).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PairExchangeResponse {
    pub device_id: String,
    pub display_name: String,
    pub platform: ConsoleDevicePlatform,
    pub authority_tier: CallerAuthority,
    pub token: String,
    pub spki_pin_sha256: String,
    pub created_at_ms: i64,
}

/// `POST /local/v1/bootstrap/pair-local` response (Spec §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PairLocalResponse {
    pub local_url: String,
    pub lan_url: String,
    pub device_id: String,
    pub token: String,
    pub tls_spki_pin: String,
}

/// `POST /api/v1/devices/{id}/revoke` / `POST /local/v1/devices/{id}/revoke` request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RevokeDeviceRequest {
    pub reason: Option<String>,
}

/// Response from device revocation acknowledging immediate SSE stream teardown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevokeDeviceResponse {
    pub device_id: String,
    pub revoked: bool,
    pub closed_streams: u64,
    pub released_leases: u64,
    pub revoked_at_ms: i64,
}

/// Summary DTO for an Interactive Agent Session (`GET /sessions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionSummaryDto {
    pub session_id: String,
    pub profile: SessionProfile,
    pub state: SessionState,
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub workitem_id: Option<String>,
    pub pinned_sha: Option<String>,
    pub harness: Option<String>,
    pub adapter_mode: String,
    pub execution_mode: SessionExecutionMode,
    pub title: String,
    pub writer_device_id: Option<String>,
    pub writer_revision: i64,
    pub writer_lease_exp_ms: Option<i64>,
    pub earliest_retained_seq: i64,
    pub last_seq: i64,
    pub pending_approval_count: u64,
    pub created_by_device: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub closed_at_ms: Option<i64>,
}

/// `GET /api/v1/sessions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionsListResponse {
    pub sessions: Vec<SessionSummaryDto>,
}

/// `POST /api/v1/sessions` and `POST /local/v1/sessions` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreateSessionRequest {
    pub profile: SessionProfile,
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub workitem_id: Option<String>,
    pub pinned_sha: Option<String>,
    pub preferred_harness: Option<String>,
    pub title: Option<String>,
}

/// Initial or renewed writer/observer attachment lease DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionAttachmentDto {
    pub attachment_id: String,
    pub session_id: String,
    pub device_id: String,
    pub mode: AttachmentMode,
    pub writer_revision: i64,
    pub lease_expires_at_ms: Option<i64>,
}

/// Response from `POST /sessions` (`201 Created`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreateSessionResponse {
    pub session: SessionSummaryDto,
    pub writer_lease: SessionAttachmentDto,
}

/// Turn summary inside `GET /sessions/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionTurnDto {
    pub turn_id: String,
    pub session_id: String,
    pub turn_index: i64,
    pub workflow_id: Option<String>,
    pub prompt_redacted: String,
    pub harness: String,
    pub model: Option<String>,
    pub state: SessionTurnState,
    pub resumed_from_summary: bool,
    pub failure_bucket: Option<String>,
    pub fault_code: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cached_tokens: Option<i64>,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

/// Proposal summary inside `GET /sessions/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionProposalDto {
    pub proposal_id: String,
    pub session_id: Option<String>,
    pub session_id_audit: String,
    pub turn_id: Option<String>,
    pub origin: ProposalOrigin,
    pub proposal_kind: ProposalKind,
    pub operation: String,
    pub target: String,
    pub base_sha: Option<String>,
    pub diff_sha256: String,
    pub payload_sha256: String,
    pub validation_evidence_sha256: Option<String>,
    pub registry_revision: Option<String>,
    pub policy_revision: Option<String>,
    pub summary: String,
    pub diff_text: Option<String>,
    pub created_at_ms: i64,
}

/// `GET /sessions/{id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionDetailResponse {
    pub session: SessionSummaryDto,
    pub active_turn: Option<SessionTurnDto>,
    pub attachments: Vec<SessionAttachmentDto>,
    pub open_proposals: Vec<SessionProposalDto>,
    pub open_approvals: Vec<ApprovalManifest>,
}

/// `GET /sessions/{id}/events` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionEventsResponse {
    pub session_id: String,
    pub earliest_retained_seq: i64,
    pub latest_seq: i64,
    pub events: Vec<SessionEvent>,
}

/// `POST /sessions/{id}/attach` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttachSessionRequest {
    pub mode: AttachmentMode,
    #[serde(default)]
    pub takeover: bool,
    pub expected_writer_revision: Option<i64>,
}

/// `POST /sessions/{id}/attach` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttachSessionResponse {
    pub attachment_id: String,
    pub mode: AttachmentMode,
    pub writer_revision: i64,
    pub lease_expires_at_ms: Option<i64>,
}

/// `POST /sessions/{id}/detach` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DetachSessionRequest {
    pub attachment_id: String,
    pub writer_revision: Option<i64>,
}

/// `POST /sessions/{id}/detach` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DetachSessionResponse {
    pub session_id: String,
    pub attachment_id: String,
    pub detached: bool,
    pub writer_lease_released: bool,
}

/// `POST /sessions/{id}/turns` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubmitTurnRequest {
    pub prompt: String,
    pub writer_revision: i64,
    pub harness: Option<String>,
    pub model: Option<String>,
}

/// `POST /sessions/{id}/turns` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubmitTurnResponse {
    pub session_id: String,
    pub turn: SessionTurnDto,
}

/// `POST /sessions/{id}/interrupt` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterruptSessionRequest {
    pub writer_revision: i64,
    pub reason: Option<String>,
}

/// `POST /sessions/{id}/interrupt` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterruptSessionResponse {
    pub session_id: String,
    pub interrupted_turn_id: Option<String>,
    pub state: SessionState,
}

/// `POST /sessions/{id}/approvals/{approval_id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalDecisionResponse {
    pub approval_id: String,
    pub operation_id: Option<String>,
    pub status: ApprovalStatus,
    pub execution_result: Option<String>,
    pub resolved_at_ms: Option<i64>,
}

/// `POST /sessions/{id}/close` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CloseSessionRequest {
    pub writer_revision: i64,
    pub reason: Option<String>,
}

/// `POST /sessions/{id}/close` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CloseSessionResponse {
    pub session_id: String,
    pub state: SessionState,
    pub expired_approval_ids: Vec<String>,
    pub closed_at_ms: i64,
}

/// `POST /local/v1/onboarding/validate` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingValidateRequest {
    pub repo_toml: String,
    pub project_entry_toml: Option<String>,
    /// Optional post-merge pinned commit SHA; when supplied alongside `project_entry_toml`,
    /// `/local/v1/onboarding/validate` also verifies the isolated disposable Runner
    /// `[preflight]`+`[[checks]]` receipt and returns the exact combined `onboarding.enroll`
    /// `validation_evidence_sha256` digest required by Approval Card #2 (Spec §6.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
}

/// `POST /local/v1/onboarding/validate` response (Spec §6.2, §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingValidateResponse {
    pub valid: bool,
    pub validation_evidence_sha256: Option<String>,
    pub errors: Vec<String>,
}

/// Structured `410 Gone` (`resync_required`) response when an SSE or `/events` cursor precedes
/// `earliest_retained_seq` (Spec §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResyncRequiredResponse {
    pub error: String,
    pub session_id: String,
    pub requested_after: i64,
    pub earliest_retained_seq: i64,
    pub latest_seq: i64,
}

impl ResyncRequiredResponse {
    pub fn new(
        session_id: impl Into<String>,
        requested_after: i64,
        earliest_retained_seq: i64,
        latest_seq: i64,
    ) -> Self {
        Self {
            error: ERROR_CODE_RESYNC_REQUIRED.to_string(),
            session_id: session_id.into(),
            requested_after,
            earliest_retained_seq,
            latest_seq,
        }
    }
}

/// Structured `409 Conflict` response (stale writer revision, approval binding mismatch, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConflictErrorResponse {
    pub error: String,
    pub code: String,
    pub current_writer_device_id: Option<String>,
    pub current_writer_name: Option<String>,
    pub writer_revision: Option<i64>,
    pub lease_expires_at_ms: Option<i64>,
}

/// Structured `403 Forbidden` response (local UDS required, CLI-only graduation, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForbiddenErrorResponse {
    pub error: String,
    pub code: String,
}

/// Structured `401 Unauthorized` response (`legacy_secret_retired`, `device_revoked`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnauthorizedErrorResponse {
    pub error: String,
    pub code: String,
}

/// Contract fixture manifest written to `testdata/console-contracts/v1/manifest.json` (Spec §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleContractManifest {
    pub contract_version: u32,
    pub schema_sha256: String,
    pub tsf_build_id: String,
    pub routing_policy_version: String,
    pub fixtures: BTreeMap<String, String>,
}

/// Root bundle of all `:7334` `/api/v1/*` and `/local/v1/*` DTOs for `tsf ctl schema --target console-api`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleApiSchemaBundle {
    pub meta: ConsoleMetaResponse,
    pub doctor: DoctorReportResponse,
    pub ops_status: OpsStatusResponse,
    pub clis: CliInventoryResponse,
    pub watches: WatchesResponse,
    pub releases: ReleasesResponse,
    pub stage_release: StageReleaseRequest,
    pub restage_release: RestageReleaseRequest,
    pub release_action: ReleaseActionResponse,
    pub create_feature: CreateFeatureRequestBody,
    pub features: FeaturesListResponse,
    pub feature_detail: FeatureDetailResponse,
    pub approve_feature_plan: ApproveFeaturePlanRequest,
    pub approve_feature_plan_response: ApproveFeaturePlanResponse,
    pub request_feature_plan_changes_request: RequestFeaturePlanChangesRequest,
    pub request_feature_plan_changes_response: RequestFeaturePlanChangesResponse,
    pub resolve_blocker: ResolveBlockerRequest,
    pub resolve_blocker_response: ResolveBlockerResponse,
    pub skills: SkillsResponse,
    pub skill_detail: SkillDetailResponse,
    pub devices: DevicesListResponse,
    pub create_pair_challenge: CreatePairChallengeRequest,
    pub pair_challenge: PairChallengeResponse,
    pub pair_exchange: PairExchangeRequest,
    pub pair_exchange_response: PairExchangeResponse,
    pub pair_local_response: PairLocalResponse,
    pub revoke_device: RevokeDeviceRequest,
    pub revoke_device_response: RevokeDeviceResponse,
    pub sessions: SessionsListResponse,
    pub create_session: CreateSessionRequest,
    pub create_session_response: CreateSessionResponse,
    pub session_detail: SessionDetailResponse,
    pub session_events: SessionEventsResponse,
    pub session_event: SessionEvent,
    pub attach_session: AttachSessionRequest,
    pub attach_session_response: AttachSessionResponse,
    pub detach_session: DetachSessionRequest,
    pub detach_session_response: DetachSessionResponse,
    pub submit_turn: SubmitTurnRequest,
    pub submit_turn_response: SubmitTurnResponse,
    pub interrupt_session: InterruptSessionRequest,
    pub interrupt_session_response: InterruptSessionResponse,
    pub approval_manifest: ApprovalManifest,
    pub approval_decision: ApprovalDecisionRequest,
    pub approval_decision_response: ApprovalDecisionResponse,
    pub close_session: CloseSessionRequest,
    pub close_session_response: CloseSessionResponse,
    pub onboarding_validate_request: OnboardingValidateRequest,
    pub onboarding_validate_response: OnboardingValidateResponse,
    pub error_401: UnauthorizedErrorResponse,
    pub error_403: ForbiddenErrorResponse,
    pub error_409: ConflictErrorResponse,
    pub error_410: ResyncRequiredResponse,
    pub contract_manifest: ConsoleContractManifest,
}

/// Generate the deterministic JSON Schema document for `tsf ctl schema --target console-api`.
pub fn console_api_json_schema() -> Schema {
    schema_for!(ConsoleApiSchemaBundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_event_kind_has_exact_17_canonical_names_and_roundtrips() {
        assert_eq!(SessionEventKind::ALL.len(), 17);
        let expected = [
            "session.created",
            "session.attached",
            "turn.queued",
            "turn.started",
            "assistant.delta",
            "assistant.completed",
            "tool.started",
            "tool.completed",
            "question.requested",
            "proposal.created",
            "approval.requested",
            "approval.resolved",
            "usage.updated",
            "turn.completed",
            "turn.interrupted",
            "turn.failed",
            "session.closed",
        ];
        for (kind, name) in SessionEventKind::ALL.iter().zip(expected.iter()) {
            assert_eq!(kind.as_str(), *name);
            assert_eq!(SessionEventKind::parse(name), Some(*kind));
            let json = serde_json::to_string(kind).expect("serialize kind");
            assert_eq!(json, format!("\"{name}\""));
            let back: SessionEventKind = serde_json::from_str(&json).expect("deserialize kind");
            assert_eq!(back, *kind);
        }
    }

    #[test]
    fn authority_matrix_enforces_local_uds_equal_remote_and_cli_only_graduation() {
        let remote_allowed = [
            ConsoleOperation::ReadOperationalSurfaces,
            ConsoleOperation::HitlAction,
            ConsoleOperation::FeatureRequestManage,
            ConsoleOperation::FeatureBlockerResolve {
                host_privileged: false,
            },
            ConsoleOperation::ProjectOperationalControl,
            ConsoleOperation::ScheduleOperationalControl,
            ConsoleOperation::ReleaseStageOrRestage,
            ConsoleOperation::InteractiveSessionTurn {
                profile: SessionProfile::ProjectAssist,
            },
            ConsoleOperation::InteractiveSessionTurn {
                profile: SessionProfile::PipelineAuthoring,
            },
        ];
        for op in remote_allowed {
            assert!(check_operation_authority(CallerAuthority::RemotePairedDevice, op).is_ok());
            assert!(check_operation_authority(CallerAuthority::LocalMacUds, op).is_ok());
        }

        let local_only = [
            ConsoleOperation::FeatureBlockerResolve {
                host_privileged: true,
            },
            ConsoleOperation::InteractiveSessionTurn {
                profile: SessionProfile::HostOnboarding,
            },
            ConsoleOperation::InteractiveSessionTurn {
                profile: SessionProfile::RepoOnboarding,
            },
            ConsoleOperation::SessionWriterTakeover,
            ConsoleOperation::ReleasePublishPublic,
            ConsoleOperation::InceptionEnrollProjectsToml,
            ConsoleOperation::RepoOnboardingPreEnrollment,
            ConsoleOperation::ConfigPrApproval,
            ConsoleOperation::ProjectSettingsPatch,
            ConsoleOperation::SchedulesReconcile,
            ConsoleOperation::HostOperation,
            ConsoleOperation::DeviceManagement,
        ];
        for op in local_only {
            assert!(check_operation_authority(CallerAuthority::LocalMacUds, op).is_ok());
            let err = check_operation_authority(CallerAuthority::RemotePairedDevice, op)
                .expect_err("remote paired must be rejected");
            assert_eq!(err.error_code(), ERROR_CODE_LOCAL_UDS_REQUIRED);
        }

        // Graduation into autonomous_squash is CLI-only even for LocalMacUds.
        for caller in [
            CallerAuthority::LocalMacUds,
            CallerAuthority::RemotePairedDevice,
        ] {
            let err =
                check_operation_authority(caller, ConsoleOperation::GraduateToAutonomousSquash)
                    .expect_err("graduation must be CLI-only");
            assert_eq!(err.error_code(), ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY);
        }
    }

    #[test]
    fn approval_manifest_enforces_15m_ttl_and_all_bindings() {
        let created = 1_797_695_000_000_i64;
        let expires = ApprovalManifest::compute_expires_at_ms(created);
        assert_eq!(expires - created, 900_000);

        let manifest = ApprovalManifest {
            approval_id: "apr_01".into(),
            nonce: "nce_01".into(),
            authorized_principal: "device:dev_local".into(),
            session_id: "ses_01".into(),
            proposal_id: "prp_01".into(),
            operation: "onboarding.enroll".into(),
            target: "host:projects.toml:demo".into(),
            base_sha: Some("abc123".into()),
            diff_sha256: "diffhash".into(),
            payload_sha256: "payloadhash".into(),
            validation_evidence_sha256: Some("evhash".into()),
            registry_revision: Some("regrev".into()),
            policy_revision: Some("polrev".into()),
            required_authority: RequiredAuthority::LocalUds,
            expires_at_ms: expires,
            status: ApprovalStatus::Pending,
        };

        let valid_req = ApprovalDecisionRequest {
            decision: ApprovalDecision::Approve,
            expected_nonce: "nce_01".into(),
            expected_diff_sha256: "diffhash".into(),
            expected_base_sha: Some("abc123".into()),
            expected_validation_evidence_sha256: Some("evhash".into()),
            expected_registry_revision: Some("regrev".into()),
            expected_policy_revision: Some("polrev".into()),
            writer_revision: 1,
        };

        assert!(
            manifest
                .verify_decision_echo(
                    &valid_req,
                    "device:dev_local",
                    CallerAuthority::LocalMacUds,
                    created + 1000
                )
                .is_ok()
        );
        assert_eq!(
            manifest
                .verify_decision_echo(
                    &valid_req,
                    "device:dev_local",
                    CallerAuthority::RemotePairedDevice,
                    created + 1000
                )
                .unwrap_err(),
            ApprovalVerificationError::InsufficientAuthority
        );
        assert_eq!(
            manifest
                .verify_decision_echo(
                    &valid_req,
                    "device:dev_local",
                    CallerAuthority::LocalMacUds,
                    expires
                )
                .unwrap_err()
                .error_code(),
            "approval_expired"
        );
        let mut wrong_nonce = valid_req.clone();
        wrong_nonce.expected_nonce = "nce_wrong".into();
        assert_eq!(
            manifest
                .verify_decision_echo(
                    &wrong_nonce,
                    "device:dev_local",
                    CallerAuthority::LocalMacUds,
                    created + 1000
                )
                .unwrap_err(),
            ApprovalVerificationError::BindingMismatch { field: "nonce" }
        );

        // Empty or wildcard authorized_principal MUST ALWAYS be rejected (never bypass principal binding!).
        for bad_principal in ["", "   ", "*"] {
            let mut bad_manifest = manifest.clone();
            bad_manifest.authorized_principal = bad_principal.into();
            assert_eq!(
                bad_manifest
                    .verify_decision_echo(
                        &valid_req,
                        "device:dev_local",
                        CallerAuthority::LocalMacUds,
                        created + 1000
                    )
                    .unwrap_err(),
                ApprovalVerificationError::BindingMismatch {
                    field: "authorized_principal"
                },
                "authorized_principal='{bad_principal}' must be rejected"
            );
        }
        assert_eq!(
            manifest
                .verify_decision_echo(
                    &valid_req,
                    "device:dev_other",
                    CallerAuthority::LocalMacUds,
                    created + 1000
                )
                .unwrap_err(),
            ApprovalVerificationError::BindingMismatch {
                field: "authorized_principal"
            }
        );
    }

    #[test]
    fn console_api_schema_generates_deterministically() {
        let a = serde_json::to_string_pretty(&console_api_json_schema()).expect("schema a");
        let b = serde_json::to_string_pretty(&console_api_json_schema()).expect("schema b");
        assert_eq!(a, b);
        assert!(a.contains("SessionEvent"));
        assert!(a.contains("ApprovalManifest"));
        assert!(a.contains("ResyncRequiredResponse"));
        assert!(a.contains("RequestFeaturePlanChangesRequest"));
        assert!(a.contains("RequestFeaturePlanChangesResponse"));
    }
}
