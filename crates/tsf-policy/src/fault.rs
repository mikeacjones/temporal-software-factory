//! Unified `(FailureBucket, FaultCode)` failure taxonomy (spec §2.4, ADR-0003, ADR-0007).

use std::fmt;

use serde::{Deserialize, Serialize};

/// High-level retry and surfacing bucket for a Run or daemon fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FailureBucket {
    TransientInfra,
    RunnerFault,
    TaskFailure,
    PolicyStop,
}

impl FailureBucket {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TransientInfra => "TransientInfra",
            Self::RunnerFault => "RunnerFault",
            Self::TaskFailure => "TaskFailure",
            Self::PolicyStop => "PolicyStop",
        }
    }
}

impl fmt::Display for FailureBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Specific machine-readable fault code across Run and global ops surfaces (spec §2.4).
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FaultCode {
    UpstreamOverloaded,
    NetworkBlip,
    StartFailed,
    RunnerReaped,
    RunnerOOM,
    DiskFloorRefused,
    ContractParseFailed,
    CheckFailed,
    AdversarialFailed,
    ReviewChangesRequested,
    TimeoutExceeded,
    SchemaProposalInvalid,
    QuotaExhausted,
    NeedsClarification,
    CIRefused,
    BaseBranchBroken,
    DuplicateFailureSignature,
    ForbiddenPath,
    LeakScanRefused,
    ReworkCapReached,
    AuthFailed,
    DrainStalled,
    DoctorContractFailed,
    AutonomyDemoted,
    IngressReplayFailed,
    BackupFailed,
}

impl FaultCode {
    /// Canonical `FailureBucket` for this `FaultCode` per spec §2.4.
    pub const fn bucket(self) -> FailureBucket {
        match self {
            Self::UpstreamOverloaded | Self::NetworkBlip => FailureBucket::TransientInfra,
            Self::StartFailed
            | Self::RunnerReaped
            | Self::RunnerOOM
            | Self::DiskFloorRefused
            | Self::ContractParseFailed => FailureBucket::RunnerFault,
            Self::CheckFailed
            | Self::AdversarialFailed
            | Self::ReviewChangesRequested
            | Self::TimeoutExceeded
            | Self::SchemaProposalInvalid => FailureBucket::TaskFailure,
            Self::QuotaExhausted
            | Self::NeedsClarification
            | Self::CIRefused
            | Self::BaseBranchBroken
            | Self::DuplicateFailureSignature
            | Self::ForbiddenPath
            | Self::LeakScanRefused
            | Self::ReworkCapReached
            | Self::AuthFailed
            | Self::DrainStalled
            | Self::DoctorContractFailed
            | Self::AutonomyDemoted
            | Self::IngressReplayFailed
            | Self::BackupFailed => FailureBucket::PolicyStop,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamOverloaded => "UpstreamOverloaded",
            Self::NetworkBlip => "NetworkBlip",
            Self::StartFailed => "StartFailed",
            Self::RunnerReaped => "RunnerReaped",
            Self::RunnerOOM => "RunnerOOM",
            Self::DiskFloorRefused => "DiskFloorRefused",
            Self::ContractParseFailed => "ContractParseFailed",
            Self::CheckFailed => "CheckFailed",
            Self::AdversarialFailed => "AdversarialFailed",
            Self::ReviewChangesRequested => "ReviewChangesRequested",
            Self::TimeoutExceeded => "TimeoutExceeded",
            Self::SchemaProposalInvalid => "SchemaProposalInvalid",
            Self::QuotaExhausted => "QuotaExhausted",
            Self::NeedsClarification => "NeedsClarification",
            Self::CIRefused => "CIRefused",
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
