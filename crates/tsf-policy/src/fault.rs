//! Unified two-level `(FailureBucket, FaultCode)` taxonomy and deterministic
//! operational surfacing matrix (Spec §2.4, ADR-0003, ADR-0007).
//!
//! Pure, clock-free, and zero-I/O so policy decisions are identical across
//! `tsf-policy` unit tests, Temporal workflows, harness adapters, and `runs-ledger.db` records.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::AutonomyMode;

/// Ceiling for zero-slot quota-reset timers before escalating to `needs-human` (`24h`).
pub const MAX_QUOTA_WAIT_MS: u64 = 24 * 60 * 60 * 1000;

/// Threshold at which persistent `TransientInfra` failures open a deduplicated `tsf:ops` ticket (`30m`).
pub const PERSISTENT_TRANSIENT_OPS_THRESHOLD_MS: u64 = 30 * 60 * 1000;

/// Canonical Temporal `ApplicationFailure` `type_name` returned by external-effect activities
/// when a Project is paused/disabled (`enabled = false` in `projects.toml`).
///
/// Activities MUST still fail closed (non-retryable) so zero external side effects occur while a
/// Project is paused, while `WorkItemWorkflow` catches this typed failure and suspends cleanly
/// (`paused_project`) instead of terminating with `WorkflowExecutionFailed`.
pub const PROJECT_DISABLED_ERROR_TYPE: &str = "ProjectDisabled";

/// Error returned when parsing an unknown `FailureBucket` or `FaultCode` string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown {kind} '{value}'")]
pub struct ParseFaultError {
    pub kind: &'static str,
    pub value: String,
}

/// Top-level failure classification across Runs, Work items, and global daemon operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FailureBucket {
    TransientInfra,
    RunnerFault,
    TaskFailure,
    PolicyStop,
    /// Daemon- and schedule-level operational faults from Spec §2.4's "Global Ops" row,
    /// modeled as a dedicated bucket alongside ADR-0003/ADR-0007's four task-level buckets.
    GlobalOps,
}

impl FailureBucket {
    /// Canonical string identifier used in Temporal Search Attributes (`TsfFailureBucket`)
    /// and `runs-ledger.db`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TransientInfra => "TransientInfra",
            Self::RunnerFault => "RunnerFault",
            Self::TaskFailure => "TaskFailure",
            Self::PolicyStop => "PolicyStop",
            Self::GlobalOps => "GlobalOps",
        }
    }
}

impl fmt::Display for FailureBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FailureBucket {
    type Err = ParseFaultError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "TransientInfra" => Ok(Self::TransientInfra),
            "RunnerFault" => Ok(Self::RunnerFault),
            "TaskFailure" => Ok(Self::TaskFailure),
            "PolicyStop" => Ok(Self::PolicyStop),
            "GlobalOps" => Ok(Self::GlobalOps),
            other => Err(ParseFaultError {
                kind: "FailureBucket",
                value: other.to_string(),
            }),
        }
    }
}

/// Canonical second-level fault code under [`FailureBucket`] (Spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FaultCode {
    // TransientInfra
    UpstreamOverloaded,
    NetworkBlip,

    // RunnerFault
    StartFailed,
    RunnerReaped,
    #[serde(rename = "RunnerOOM", alias = "RunnerOom")]
    RunnerOom,
    DiskFloorRefused,
    ContractParseFailed,

    // TaskFailure
    CheckFailed,
    AdversarialFailed,
    ReviewChangesRequested,
    TimeoutExceeded,
    SchemaProposalInvalid,

    // PolicyStop
    QuotaExhausted,
    NeedsClarification,
    #[serde(rename = "CIRefused", alias = "CiRefused")]
    CiRefused,
    BaseBranchBroken,
    DuplicateFailureSignature,
    ForbiddenPath,
    LeakScanRefused,
    ReworkCapReached,
    AuthFailed,

    // GlobalOps
    DrainStalled,
    DoctorContractFailed,
    AutonomyDemoted,
    IngressReplayFailed,
    BackupFailed,
}

impl FaultCode {
    /// Exhaustive list of all canonical fault codes in Spec §2.4 order.
    pub const ALL: &'static [FaultCode] = &[
        Self::UpstreamOverloaded,
        Self::NetworkBlip,
        Self::StartFailed,
        Self::RunnerReaped,
        Self::RunnerOom,
        Self::DiskFloorRefused,
        Self::ContractParseFailed,
        Self::CheckFailed,
        Self::AdversarialFailed,
        Self::ReviewChangesRequested,
        Self::TimeoutExceeded,
        Self::SchemaProposalInvalid,
        Self::QuotaExhausted,
        Self::NeedsClarification,
        Self::CiRefused,
        Self::BaseBranchBroken,
        Self::DuplicateFailureSignature,
        Self::ForbiddenPath,
        Self::LeakScanRefused,
        Self::ReworkCapReached,
        Self::AuthFailed,
        Self::DrainStalled,
        Self::DoctorContractFailed,
        Self::AutonomyDemoted,
        Self::IngressReplayFailed,
        Self::BackupFailed,
    ];

    /// Return the owning [`FailureBucket`] for this fault code.
    pub const fn bucket(self) -> FailureBucket {
        match self {
            Self::UpstreamOverloaded | Self::NetworkBlip => FailureBucket::TransientInfra,
            Self::StartFailed
            | Self::RunnerReaped
            | Self::RunnerOom
            | Self::DiskFloorRefused
            | Self::ContractParseFailed => FailureBucket::RunnerFault,
            Self::CheckFailed
            | Self::AdversarialFailed
            | Self::ReviewChangesRequested
            | Self::TimeoutExceeded
            | Self::SchemaProposalInvalid => FailureBucket::TaskFailure,
            Self::QuotaExhausted
            | Self::NeedsClarification
            | Self::CiRefused
            | Self::BaseBranchBroken
            | Self::DuplicateFailureSignature
            | Self::ForbiddenPath
            | Self::LeakScanRefused
            | Self::ReworkCapReached
            | Self::AuthFailed => FailureBucket::PolicyStop,
            Self::DrainStalled
            | Self::DoctorContractFailed
            | Self::AutonomyDemoted
            | Self::IngressReplayFailed
            | Self::BackupFailed => FailureBucket::GlobalOps,
        }
    }

    /// Canonical string identifier matching Spec §2.4 (`TsfFaultCode` Search Attribute & SQLite).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamOverloaded => "UpstreamOverloaded",
            Self::NetworkBlip => "NetworkBlip",
            Self::StartFailed => "StartFailed",
            Self::RunnerReaped => "RunnerReaped",
            Self::RunnerOom => "RunnerOOM",
            Self::DiskFloorRefused => "DiskFloorRefused",
            Self::ContractParseFailed => "ContractParseFailed",
            Self::CheckFailed => "CheckFailed",
            Self::AdversarialFailed => "AdversarialFailed",
            Self::ReviewChangesRequested => "ReviewChangesRequested",
            Self::TimeoutExceeded => "TimeoutExceeded",
            Self::SchemaProposalInvalid => "SchemaProposalInvalid",
            Self::QuotaExhausted => "QuotaExhausted",
            Self::NeedsClarification => "NeedsClarification",
            Self::CiRefused => "CIRefused",
            Self::BaseBranchBroken => "BaseBranchBroken",
            Self::DuplicateFailureSignature => "DuplicateFailureSignature",
            Self::ForbiddenPath => "ForbiddenPath",
            Self::LeakScanRefused => "LeakScanRefused",
            Self::ReworkCapReached => "ReworkCapReached",
            Self::AuthFailed => "AuthFailed",
            Self::DrainStalled => "DrainStalled",
            Self::DoctorContractFailed => "DoctorContractFailed",
            Self::AutonomyDemoted => "AutonomyDemoted",
            Self::IngressReplayFailed => "IngressReplayFailed",
            Self::BackupFailed => "BackupFailed",
        }
    }
}

impl fmt::Display for FaultCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FaultCode {
    type Err = ParseFaultError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "UpstreamOverloaded" => Ok(Self::UpstreamOverloaded),
            "NetworkBlip" => Ok(Self::NetworkBlip),
            "StartFailed" => Ok(Self::StartFailed),
            "RunnerReaped" => Ok(Self::RunnerReaped),
            "RunnerOOM" | "RunnerOom" => Ok(Self::RunnerOom),
            "DiskFloorRefused" => Ok(Self::DiskFloorRefused),
            "ContractParseFailed" => Ok(Self::ContractParseFailed),
            "CheckFailed" => Ok(Self::CheckFailed),
            "AdversarialFailed" => Ok(Self::AdversarialFailed),
            "ReviewChangesRequested" => Ok(Self::ReviewChangesRequested),
            "TimeoutExceeded" => Ok(Self::TimeoutExceeded),
            "SchemaProposalInvalid" => Ok(Self::SchemaProposalInvalid),
            "QuotaExhausted" => Ok(Self::QuotaExhausted),
            "NeedsClarification" => Ok(Self::NeedsClarification),
            "CIRefused" | "CiRefused" => Ok(Self::CiRefused),
            "BaseBranchBroken" => Ok(Self::BaseBranchBroken),
            "DuplicateFailureSignature" => Ok(Self::DuplicateFailureSignature),
            "ForbiddenPath" => Ok(Self::ForbiddenPath),
            "LeakScanRefused" => Ok(Self::LeakScanRefused),
            "ReworkCapReached" => Ok(Self::ReworkCapReached),
            "AuthFailed" => Ok(Self::AuthFailed),
            "DrainStalled" => Ok(Self::DrainStalled),
            "DoctorContractFailed" => Ok(Self::DoctorContractFailed),
            "AutonomyDemoted" => Ok(Self::AutonomyDemoted),
            "IngressReplayFailed" => Ok(Self::IngressReplayFailed),
            "BackupFailed" => Ok(Self::BackupFailed),
            other => Err(ParseFaultError {
                kind: "FaultCode",
                value: other.to_string(),
            }),
        }
    }
}

/// Unified `(FailureBucket, FaultCode)` pair formatted as `<Bucket>:<FaultCode>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FailureClassification {
    pub bucket: FailureBucket,
    pub fault_code: FaultCode,
}

impl FailureClassification {
    pub const fn new(bucket: FailureBucket, fault_code: FaultCode) -> Self {
        Self { bucket, fault_code }
    }

    pub const fn from_fault(fault_code: FaultCode) -> Self {
        Self {
            bucket: fault_code.bucket(),
            fault_code,
        }
    }
}

impl fmt::Display for FailureClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.bucket, self.fault_code)
    }
}

/// Git host Check Run conclusion published by `tsf/check` or `tsf/automated-review`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckRunConclusion {
    Success,
    Failure,
    ActionRequired,
    Neutral,
}

impl CheckRunConclusion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::ActionRequired => "action_required",
            Self::Neutral => "neutral",
        }
    }
}

/// Retry or halt directive derived deterministically from a `(FailureBucket, FaultCode)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryAction {
    /// Retry via Temporal backoff (`Retry-After` honored on Orchestrator activities; fresh `run/<ulid>` backoff on CLI 529).
    BackoffRetry,
    /// Quiet 1× retry on a fresh disposable Runner.
    FreshRunnerRetryOnce,
    /// Wake automated `Rework` (consuming `+1` epoch strike).
    WakeRework,
    /// Park on a zero-slot Temporal timer until `min(resets_at_ms)` (`<= 24h`).
    WaitQuotaTimer,
    /// Park waiting on a human reply verified by `(prompt_rev, issue_body_sha256)`.
    ParkForHuman,
    /// Halt the Work item until human intervention.
    HaltWorkItem,
    /// Pause new Run dispatches across affected items/pools.
    PauseDispatches,
    /// Daemon- or schedule-level fault (no single Work item retry).
    DaemonFault,
}

/// Quiet vs. loud notification mode on a Work item's Ticket tracker / Git host thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfacingMode {
    /// Edit the single pinned status comment in place without `@mention`.
    QuietPinnedEdit,
    /// Post loud escalation (`@mikeacjones`) and apply escalation labels.
    LoudEscalation,
    /// Surface only in the `ops/` channel and global `tsf:ops` ticket.
    OpsChannelOnly,
}

/// Standard factory labels applied on Work item escalation or pause transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WorkItemLabel {
    NeedsHuman,
    TsfFault,
    TsfPausedQuota,
    TsfPausedOps,
    TsfPaused,
}

impl WorkItemLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeedsHuman => "needs-human",
            Self::TsfFault => "tsf:fault",
            Self::TsfPausedQuota => "tsf:paused-quota",
            Self::TsfPausedOps => "tsf:paused-ops",
            Self::TsfPaused => "tsf:paused",
        }
    }
}

/// Per-Work-item notification and label surfacing directives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemSurfacing {
    pub mode: SurfacingMode,
    pub mention_owner: bool,
    pub add_labels: BTreeSet<WorkItemLabel>,
}

/// Global operational alerting directives (`tsf:ops` ticket, `terminal-notifier`, autonomy demotion).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GlobalOpsSurfacing {
    pub file_tsf_ops_ticket: bool,
    pub send_terminal_notifier: bool,
    pub triggers_autonomy_demotion: bool,
}

/// Contextual parameters needed to resolve stateful rows of the Spec §2.4 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultContext {
    /// Number of consecutive `RunnerFault` (`StartFailed`/`RunnerReaped`) occurrences already seen before this failure.
    pub consecutive_runner_faults: u8,
    /// Total duration (ms) a `TransientInfra` outage has persisted continuously.
    pub persistent_transient_duration_ms: u64,
    /// Duration (ms) until the next quota window resets (`resets_at_ms - now_ms`).
    pub quota_wait_duration_ms: Option<u64>,
    /// Autonomy graduation mode of the owning Project.
    pub autonomy_mode: AutonomyMode,
}

impl Default for FaultContext {
    fn default() -> Self {
        Self {
            consecutive_runner_faults: 0,
            persistent_transient_duration_ms: 0,
            quota_wait_duration_ms: None,
            autonomy_mode: AutonomyMode::HumanMerge,
        }
    }
}

/// Deterministic policy decision for a classified fault (Spec §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultPolicyDecision {
    pub bucket: FailureBucket,
    pub fault_code: FaultCode,
    pub retry_action: RetryAction,
    pub consumes_epoch_strike: bool,
    pub check_run_conclusion: Option<CheckRunConclusion>,
    pub surfacing: WorkItemSurfacing,
    pub global_ops: GlobalOpsSurfacing,
}

fn label_set(labels: &[WorkItemLabel]) -> BTreeSet<WorkItemLabel> {
    labels.iter().copied().collect()
}

/// Deterministically map a `(FaultCode, FaultContext)` pair into its retry/strike,
/// Check Run conclusion, quiet/loud Work item surfacing, and global `tsf:ops` alerts (Spec §2.4).
pub fn classify_fault(code: FaultCode, ctx: &FaultContext) -> FaultPolicyDecision {
    let bucket = code.bucket();

    match code {
        FaultCode::UpstreamOverloaded | FaultCode::NetworkBlip => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::BackoffRetry,
            consumes_epoch_strike: false,
            check_run_conclusion: None,
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::QuietPinnedEdit,
                mention_owner: false,
                add_labels: BTreeSet::new(),
            },
            global_ops: GlobalOpsSurfacing {
                file_tsf_ops_ticket: ctx.persistent_transient_duration_ms
                    > PERSISTENT_TRANSIENT_OPS_THRESHOLD_MS,
                send_terminal_notifier: false,
                triggers_autonomy_demotion: false,
            },
        },

        FaultCode::StartFailed | FaultCode::RunnerReaped => {
            if ctx.consecutive_runner_faults == 0 {
                FaultPolicyDecision {
                    bucket,
                    fault_code: code,
                    retry_action: RetryAction::FreshRunnerRetryOnce,
                    consumes_epoch_strike: false,
                    check_run_conclusion: None,
                    surfacing: WorkItemSurfacing {
                        mode: SurfacingMode::QuietPinnedEdit,
                        mention_owner: false,
                        add_labels: BTreeSet::new(),
                    },
                    global_ops: GlobalOpsSurfacing::default(),
                }
            } else {
                FaultPolicyDecision {
                    bucket,
                    fault_code: code,
                    retry_action: RetryAction::HaltWorkItem,
                    consumes_epoch_strike: false,
                    check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
                    surfacing: WorkItemSurfacing {
                        mode: SurfacingMode::LoudEscalation,
                        mention_owner: true,
                        add_labels: label_set(&[
                            WorkItemLabel::NeedsHuman,
                            WorkItemLabel::TsfFault,
                        ]),
                    },
                    global_ops: GlobalOpsSurfacing::default(),
                }
            }
        }

        FaultCode::RunnerOom => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::HaltWorkItem,
            consumes_epoch_strike: false,
            check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::LoudEscalation,
                mention_owner: true,
                add_labels: label_set(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault]),
            },
            global_ops: GlobalOpsSurfacing::default(),
        },

        FaultCode::DiskFloorRefused => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::PauseDispatches,
            consumes_epoch_strike: false,
            check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::QuietPinnedEdit,
                mention_owner: false,
                add_labels: label_set(&[WorkItemLabel::TsfPausedOps]),
            },
            global_ops: GlobalOpsSurfacing {
                file_tsf_ops_ticket: true,
                send_terminal_notifier: true,
                triggers_autonomy_demotion: false,
            },
        },

        FaultCode::ContractParseFailed => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::HaltWorkItem,
            consumes_epoch_strike: false,
            check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::LoudEscalation,
                mention_owner: true,
                add_labels: label_set(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault]),
            },
            global_ops: GlobalOpsSurfacing {
                file_tsf_ops_ticket: true,
                send_terminal_notifier: true,
                triggers_autonomy_demotion: false,
            },
        },

        FaultCode::CheckFailed
        | FaultCode::AdversarialFailed
        | FaultCode::ReviewChangesRequested
        | FaultCode::TimeoutExceeded
        | FaultCode::SchemaProposalInvalid => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::WakeRework,
            consumes_epoch_strike: true,
            check_run_conclusion: Some(CheckRunConclusion::Failure),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::QuietPinnedEdit,
                mention_owner: false,
                add_labels: BTreeSet::new(),
            },
            global_ops: GlobalOpsSurfacing::default(),
        },

        FaultCode::QuotaExhausted => {
            let exceeds_ceiling = ctx
                .quota_wait_duration_ms
                .is_some_and(|wait_ms| wait_ms > MAX_QUOTA_WAIT_MS);
            if exceeds_ceiling {
                FaultPolicyDecision {
                    bucket,
                    fault_code: code,
                    retry_action: RetryAction::HaltWorkItem,
                    consumes_epoch_strike: false,
                    check_run_conclusion: None,
                    surfacing: WorkItemSurfacing {
                        mode: SurfacingMode::LoudEscalation,
                        mention_owner: true,
                        add_labels: label_set(&[
                            WorkItemLabel::NeedsHuman,
                            WorkItemLabel::TsfPausedQuota,
                        ]),
                    },
                    global_ops: GlobalOpsSurfacing::default(),
                }
            } else {
                FaultPolicyDecision {
                    bucket,
                    fault_code: code,
                    retry_action: RetryAction::WaitQuotaTimer,
                    consumes_epoch_strike: false,
                    check_run_conclusion: None,
                    surfacing: WorkItemSurfacing {
                        mode: SurfacingMode::QuietPinnedEdit,
                        mention_owner: false,
                        add_labels: label_set(&[WorkItemLabel::TsfPausedQuota]),
                    },
                    global_ops: GlobalOpsSurfacing::default(),
                }
            }
        }

        FaultCode::NeedsClarification => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::ParkForHuman,
            consumes_epoch_strike: false,
            check_run_conclusion: None,
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::LoudEscalation,
                mention_owner: true,
                add_labels: label_set(&[WorkItemLabel::NeedsHuman]),
            },
            global_ops: GlobalOpsSurfacing::default(),
        },

        FaultCode::CiRefused | FaultCode::ForbiddenPath | FaultCode::LeakScanRefused => {
            FaultPolicyDecision {
                bucket,
                fault_code: code,
                retry_action: RetryAction::HaltWorkItem,
                consumes_epoch_strike: false,
                check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
                surfacing: WorkItemSurfacing {
                    mode: SurfacingMode::LoudEscalation,
                    mention_owner: true,
                    add_labels: label_set(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault]),
                },
                global_ops: GlobalOpsSurfacing::default(),
            }
        }

        FaultCode::BaseBranchBroken => {
            let demote = ctx.autonomy_mode == AutonomyMode::AutonomousSquash;
            FaultPolicyDecision {
                bucket,
                fault_code: code,
                retry_action: RetryAction::HaltWorkItem,
                consumes_epoch_strike: false,
                check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
                surfacing: WorkItemSurfacing {
                    mode: SurfacingMode::LoudEscalation,
                    mention_owner: true,
                    add_labels: label_set(&[WorkItemLabel::NeedsHuman]),
                },
                global_ops: GlobalOpsSurfacing {
                    file_tsf_ops_ticket: demote,
                    send_terminal_notifier: demote,
                    triggers_autonomy_demotion: demote,
                },
            }
        }

        FaultCode::DuplicateFailureSignature => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::HaltWorkItem,
            consumes_epoch_strike: false,
            check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::LoudEscalation,
                mention_owner: true,
                add_labels: label_set(&[WorkItemLabel::NeedsHuman]),
            },
            global_ops: GlobalOpsSurfacing::default(),
        },

        FaultCode::ReworkCapReached => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::HaltWorkItem,
            consumes_epoch_strike: false,
            check_run_conclusion: Some(CheckRunConclusion::Failure),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::LoudEscalation,
                mention_owner: true,
                add_labels: label_set(&[WorkItemLabel::NeedsHuman]),
            },
            global_ops: GlobalOpsSurfacing::default(),
        },

        FaultCode::AuthFailed => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::PauseDispatches,
            consumes_epoch_strike: false,
            check_run_conclusion: Some(CheckRunConclusion::ActionRequired),
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::LoudEscalation,
                mention_owner: true,
                add_labels: label_set(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfPausedOps]),
            },
            global_ops: GlobalOpsSurfacing {
                file_tsf_ops_ticket: true,
                send_terminal_notifier: true,
                triggers_autonomy_demotion: false,
            },
        },

        FaultCode::DrainStalled | FaultCode::DoctorContractFailed | FaultCode::AutonomyDemoted => {
            FaultPolicyDecision {
                bucket,
                fault_code: code,
                retry_action: RetryAction::DaemonFault,
                consumes_epoch_strike: false,
                check_run_conclusion: None,
                surfacing: WorkItemSurfacing {
                    mode: SurfacingMode::OpsChannelOnly,
                    mention_owner: false,
                    add_labels: BTreeSet::new(),
                },
                global_ops: GlobalOpsSurfacing {
                    file_tsf_ops_ticket: true,
                    send_terminal_notifier: true,
                    triggers_autonomy_demotion: false,
                },
            }
        }

        FaultCode::IngressReplayFailed | FaultCode::BackupFailed => FaultPolicyDecision {
            bucket,
            fault_code: code,
            retry_action: RetryAction::DaemonFault,
            consumes_epoch_strike: false,
            check_run_conclusion: None,
            surfacing: WorkItemSurfacing {
                mode: SurfacingMode::OpsChannelOnly,
                mention_owner: false,
                add_labels: BTreeSet::new(),
            },
            global_ops: GlobalOpsSurfacing {
                file_tsf_ops_ticket: true,
                send_terminal_notifier: false,
                triggers_autonomy_demotion: false,
            },
        },
    }
}
