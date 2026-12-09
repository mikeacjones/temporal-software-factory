use tsf_policy::fault::{FailureBucket, FailureClassification, FaultCode};

#[test]
fn fault_codes_map_to_spec_2_4_buckets_and_format_canonical_labels() {
    let cases = [
        (
            FaultCode::UpstreamOverloaded,
            FailureBucket::TransientInfra,
            "TransientInfra:UpstreamOverloaded",
        ),
        (
            FaultCode::NetworkBlip,
            FailureBucket::TransientInfra,
            "TransientInfra:NetworkBlip",
        ),
        (
            FaultCode::StartFailed,
            FailureBucket::RunnerFault,
            "RunnerFault:StartFailed",
        ),
        (
            FaultCode::RunnerReaped,
            FailureBucket::RunnerFault,
            "RunnerFault:RunnerReaped",
        ),
        (
            FaultCode::RunnerOOM,
            FailureBucket::RunnerFault,
            "RunnerFault:RunnerOOM",
        ),
        (
            FaultCode::DiskFloorRefused,
            FailureBucket::RunnerFault,
            "RunnerFault:DiskFloorRefused",
        ),
        (
            FaultCode::ContractParseFailed,
            FailureBucket::RunnerFault,
            "RunnerFault:ContractParseFailed",
        ),
        (
            FaultCode::CheckFailed,
            FailureBucket::TaskFailure,
            "TaskFailure:CheckFailed",
        ),
        (
            FaultCode::AdversarialFailed,
            FailureBucket::TaskFailure,
            "TaskFailure:AdversarialFailed",
        ),
        (
            FaultCode::ReviewChangesRequested,
            FailureBucket::TaskFailure,
            "TaskFailure:ReviewChangesRequested",
        ),
        (
            FaultCode::TimeoutExceeded,
            FailureBucket::TaskFailure,
            "TaskFailure:TimeoutExceeded",
        ),
        (
            FaultCode::SchemaProposalInvalid,
            FailureBucket::TaskFailure,
            "TaskFailure:SchemaProposalInvalid",
        ),
        (
            FaultCode::QuotaExhausted,
            FailureBucket::PolicyStop,
            "PolicyStop:QuotaExhausted",
        ),
        (
            FaultCode::NeedsClarification,
            FailureBucket::PolicyStop,
            "PolicyStop:NeedsClarification",
        ),
        (
            FaultCode::CIRefused,
            FailureBucket::PolicyStop,
            "PolicyStop:CIRefused",
        ),
        (
            FaultCode::BaseBranchBroken,
            FailureBucket::PolicyStop,
            "PolicyStop:BaseBranchBroken",
        ),
        (
            FaultCode::DuplicateFailureSignature,
            FailureBucket::PolicyStop,
            "PolicyStop:DuplicateFailureSignature",
        ),
        (
            FaultCode::ForbiddenPath,
            FailureBucket::PolicyStop,
            "PolicyStop:ForbiddenPath",
        ),
        (
            FaultCode::LeakScanRefused,
            FailureBucket::PolicyStop,
            "PolicyStop:LeakScanRefused",
        ),
        (
            FaultCode::ReworkCapReached,
            FailureBucket::PolicyStop,
            "PolicyStop:ReworkCapReached",
        ),
        (
            FaultCode::AuthFailed,
            FailureBucket::PolicyStop,
            "PolicyStop:AuthFailed",
        ),
        (
            FaultCode::DrainStalled,
            FailureBucket::PolicyStop,
            "PolicyStop:DrainStalled",
        ),
        (
            FaultCode::DoctorContractFailed,
            FailureBucket::PolicyStop,
            "PolicyStop:DoctorContractFailed",
        ),
        (
            FaultCode::AutonomyDemoted,
            FailureBucket::PolicyStop,
            "PolicyStop:AutonomyDemoted",
        ),
        (
            FaultCode::IngressReplayFailed,
            FailureBucket::PolicyStop,
            "PolicyStop:IngressReplayFailed",
        ),
        (
            FaultCode::BackupFailed,
            FailureBucket::PolicyStop,
            "PolicyStop:BackupFailed",
        ),
    ];

    for (code, expected_bucket, expected_label) in cases {
        assert_eq!(code.bucket(), expected_bucket);
        let classification = FailureClassification::from_fault(code);
        assert_eq!(classification.bucket, expected_bucket);
        assert_eq!(classification.fault_code, code);
        assert_eq!(classification.to_string(), expected_label);

        let encoded = serde_json::to_string(&classification).expect("serialize classification");
        let decoded: FailureClassification =
            serde_json::from_str(&encoded).expect("deserialize classification");
        assert_eq!(decoded, classification);
    }
}
