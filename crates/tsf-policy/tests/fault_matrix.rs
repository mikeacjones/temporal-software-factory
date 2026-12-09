use std::collections::BTreeSet;

use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{
    CheckRunConclusion, FailureBucket, FaultCode, FaultContext, MAX_QUOTA_WAIT_MS,
    PERSISTENT_TRANSIENT_OPS_THRESHOLD_MS, RetryAction, SurfacingMode, WorkItemLabel,
    classify_fault,
};

fn labels(items: &[WorkItemLabel]) -> BTreeSet<WorkItemLabel> {
    items.iter().copied().collect()
}

#[test]
fn all_fault_codes_map_to_canonical_failure_buckets_and_round_trip_strings() {
    let cases = [
        (FaultCode::UpstreamOverloaded, FailureBucket::TransientInfra),
        (FaultCode::NetworkBlip, FailureBucket::TransientInfra),
        (FaultCode::StartFailed, FailureBucket::RunnerFault),
        (FaultCode::RunnerReaped, FailureBucket::RunnerFault),
        (FaultCode::RunnerOom, FailureBucket::RunnerFault),
        (FaultCode::DiskFloorRefused, FailureBucket::RunnerFault),
        (FaultCode::ContractParseFailed, FailureBucket::RunnerFault),
        (FaultCode::CheckFailed, FailureBucket::TaskFailure),
        (FaultCode::AdversarialFailed, FailureBucket::TaskFailure),
        (
            FaultCode::ReviewChangesRequested,
            FailureBucket::TaskFailure,
        ),
        (FaultCode::TimeoutExceeded, FailureBucket::TaskFailure),
        (FaultCode::SchemaProposalInvalid, FailureBucket::TaskFailure),
        (FaultCode::QuotaExhausted, FailureBucket::PolicyStop),
        (FaultCode::NeedsClarification, FailureBucket::PolicyStop),
        (FaultCode::CiRefused, FailureBucket::PolicyStop),
        (FaultCode::BaseBranchBroken, FailureBucket::PolicyStop),
        (
            FaultCode::DuplicateFailureSignature,
            FailureBucket::PolicyStop,
        ),
        (FaultCode::ForbiddenPath, FailureBucket::PolicyStop),
        (FaultCode::LeakScanRefused, FailureBucket::PolicyStop),
        (FaultCode::ReworkCapReached, FailureBucket::PolicyStop),
        (FaultCode::AuthFailed, FailureBucket::PolicyStop),
        (FaultCode::DrainStalled, FailureBucket::GlobalOps),
        (FaultCode::DoctorContractFailed, FailureBucket::GlobalOps),
        (FaultCode::AutonomyDemoted, FailureBucket::GlobalOps),
        (FaultCode::IngressReplayFailed, FailureBucket::GlobalOps),
        (FaultCode::BackupFailed, FailureBucket::GlobalOps),
    ];

    assert_eq!(cases.len(), FaultCode::ALL.len());

    for (code, expected_bucket) in cases {
        assert_eq!(
            code.bucket(),
            expected_bucket,
            "bucket mismatch for {code:?}"
        );
        let s = code.as_str();
        let parsed: FaultCode = s.parse().expect("FaultCode::from_str must succeed");
        assert_eq!(parsed, code);

        let b_str = expected_bucket.as_str();
        let parsed_bucket: FailureBucket =
            b_str.parse().expect("FailureBucket::from_str must succeed");
        assert_eq!(parsed_bucket, expected_bucket);
    }
}

#[test]
fn transient_infra_is_quiet_zero_strike_until_persistent_over_30_minutes() {
    for code in [FaultCode::UpstreamOverloaded, FaultCode::NetworkBlip] {
        let short = classify_fault(code, &FaultContext::default());
        assert_eq!(short.bucket, FailureBucket::TransientInfra);
        assert_eq!(short.retry_action, RetryAction::BackoffRetry);
        assert!(!short.consumes_epoch_strike);
        assert_eq!(short.check_run_conclusion, None);
        assert_eq!(short.surfacing.mode, SurfacingMode::QuietPinnedEdit);
        assert!(!short.surfacing.mention_owner);
        assert!(short.surfacing.add_labels.is_empty());
        assert!(!short.global_ops.file_tsf_ops_ticket);
        assert!(!short.global_ops.send_terminal_notifier);

        let persistent = classify_fault(
            code,
            &FaultContext {
                persistent_transient_duration_ms: PERSISTENT_TRANSIENT_OPS_THRESHOLD_MS + 1,
                ..FaultContext::default()
            },
        );
        assert!(persistent.global_ops.file_tsf_ops_ticket);
        assert!(!persistent.consumes_epoch_strike);
    }
}

#[test]
fn runner_fault_start_failed_and_reaped_retry_quietly_once_then_escalate_loudly() {
    for code in [FaultCode::StartFailed, FaultCode::RunnerReaped] {
        let first = classify_fault(
            code,
            &FaultContext {
                consecutive_runner_faults: 0,
                ..FaultContext::default()
            },
        );
        assert_eq!(first.bucket, FailureBucket::RunnerFault);
        assert_eq!(first.retry_action, RetryAction::FreshRunnerRetryOnce);
        assert!(!first.consumes_epoch_strike);
        assert_eq!(first.check_run_conclusion, None);
        assert_eq!(first.surfacing.mode, SurfacingMode::QuietPinnedEdit);
        assert!(!first.surfacing.mention_owner);
        assert!(first.surfacing.add_labels.is_empty());
        assert!(!first.global_ops.file_tsf_ops_ticket);

        let second = classify_fault(
            code,
            &FaultContext {
                consecutive_runner_faults: 1,
                ..FaultContext::default()
            },
        );
        assert_eq!(second.retry_action, RetryAction::HaltWorkItem);
        assert!(!second.consumes_epoch_strike);
        assert_eq!(
            second.check_run_conclusion,
            Some(CheckRunConclusion::ActionRequired)
        );
        assert_eq!(second.surfacing.mode, SurfacingMode::LoudEscalation);
        assert!(second.surfacing.mention_owner);
        assert_eq!(
            second.surfacing.add_labels,
            labels(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault])
        );
        assert!(!second.global_ops.file_tsf_ops_ticket);
    }
}

#[test]
fn runner_oom_disk_floor_and_contract_parse_follow_spec_matrix() {
    let oom = classify_fault(FaultCode::RunnerOom, &FaultContext::default());
    assert_eq!(oom.retry_action, RetryAction::HaltWorkItem);
    assert!(!oom.consumes_epoch_strike);
    assert_eq!(
        oom.check_run_conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert_eq!(oom.surfacing.mode, SurfacingMode::LoudEscalation);
    assert!(oom.surfacing.mention_owner);
    assert_eq!(
        oom.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault])
    );
    assert!(!oom.global_ops.file_tsf_ops_ticket);
    assert!(!oom.global_ops.send_terminal_notifier);

    let disk = classify_fault(FaultCode::DiskFloorRefused, &FaultContext::default());
    assert_eq!(disk.retry_action, RetryAction::PauseDispatches);
    assert!(!disk.consumes_epoch_strike);
    assert_eq!(
        disk.check_run_conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert_eq!(disk.surfacing.mode, SurfacingMode::QuietPinnedEdit);
    assert!(!disk.surfacing.mention_owner);
    assert_eq!(
        disk.surfacing.add_labels,
        labels(&[WorkItemLabel::TsfPausedOps])
    );
    assert!(disk.global_ops.file_tsf_ops_ticket);
    assert!(disk.global_ops.send_terminal_notifier);

    let contract = classify_fault(FaultCode::ContractParseFailed, &FaultContext::default());
    assert_eq!(contract.retry_action, RetryAction::HaltWorkItem);
    assert!(!contract.consumes_epoch_strike);
    assert_eq!(
        contract.check_run_conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert_eq!(contract.surfacing.mode, SurfacingMode::LoudEscalation);
    assert!(contract.surfacing.mention_owner);
    assert_eq!(
        contract.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault])
    );
    assert!(contract.global_ops.file_tsf_ops_ticket);
    assert!(contract.global_ops.send_terminal_notifier);
}

#[test]
fn task_failures_consume_one_strike_and_remain_quiet_within_epoch() {
    for code in [
        FaultCode::CheckFailed,
        FaultCode::AdversarialFailed,
        FaultCode::ReviewChangesRequested,
        FaultCode::TimeoutExceeded,
        FaultCode::SchemaProposalInvalid,
    ] {
        let decision = classify_fault(code, &FaultContext::default());
        assert_eq!(decision.bucket, FailureBucket::TaskFailure);
        assert_eq!(decision.retry_action, RetryAction::WakeRework);
        assert!(decision.consumes_epoch_strike);
        assert_eq!(
            decision.check_run_conclusion,
            Some(CheckRunConclusion::Failure)
        );
        assert_eq!(decision.surfacing.mode, SurfacingMode::QuietPinnedEdit);
        assert!(!decision.surfacing.mention_owner);
        assert!(decision.surfacing.add_labels.is_empty());
        assert!(!decision.global_ops.file_tsf_ops_ticket);
        assert!(!decision.global_ops.send_terminal_notifier);
    }
}

#[test]
fn policy_stop_codes_map_conclusions_labels_and_autonomy_demotion_precisely() {
    // QuotaExhausted within <= 24h is quiet with tsf:paused-quota
    let quota_ok = classify_fault(
        FaultCode::QuotaExhausted,
        &FaultContext {
            quota_wait_duration_ms: Some(MAX_QUOTA_WAIT_MS),
            ..FaultContext::default()
        },
    );
    assert_eq!(quota_ok.retry_action, RetryAction::WaitQuotaTimer);
    assert!(!quota_ok.consumes_epoch_strike);
    assert_eq!(quota_ok.check_run_conclusion, None);
    assert_eq!(quota_ok.surfacing.mode, SurfacingMode::QuietPinnedEdit);
    assert!(!quota_ok.surfacing.mention_owner);
    assert_eq!(
        quota_ok.surfacing.add_labels,
        labels(&[WorkItemLabel::TsfPausedQuota])
    );

    // QuotaExhausted > 24h escalates loudly to needs-human
    let quota_long = classify_fault(
        FaultCode::QuotaExhausted,
        &FaultContext {
            quota_wait_duration_ms: Some(MAX_QUOTA_WAIT_MS + 1),
            ..FaultContext::default()
        },
    );
    assert_eq!(quota_long.retry_action, RetryAction::HaltWorkItem);
    assert!(!quota_long.consumes_epoch_strike);
    assert_eq!(quota_long.surfacing.mode, SurfacingMode::LoudEscalation);
    assert!(quota_long.surfacing.mention_owner);
    assert_eq!(
        quota_long.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfPausedQuota])
    );

    // NeedsClarification
    let clarify = classify_fault(FaultCode::NeedsClarification, &FaultContext::default());
    assert_eq!(clarify.retry_action, RetryAction::ParkForHuman);
    assert!(!clarify.consumes_epoch_strike);
    assert_eq!(clarify.check_run_conclusion, None);
    assert_eq!(clarify.surfacing.mode, SurfacingMode::LoudEscalation);
    assert!(clarify.surfacing.mention_owner);
    assert_eq!(
        clarify.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman])
    );

    // CIRefused, ForbiddenPath, LeakScanRefused carry tsf:fault + needs-human + action_required
    for code in [
        FaultCode::CiRefused,
        FaultCode::ForbiddenPath,
        FaultCode::LeakScanRefused,
    ] {
        let d = classify_fault(code, &FaultContext::default());
        assert_eq!(d.retry_action, RetryAction::HaltWorkItem);
        assert!(!d.consumes_epoch_strike);
        assert_eq!(
            d.check_run_conclusion,
            Some(CheckRunConclusion::ActionRequired)
        );
        assert_eq!(d.surfacing.mode, SurfacingMode::LoudEscalation);
        assert!(d.surfacing.mention_owner);
        assert_eq!(
            d.surfacing.add_labels,
            labels(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfFault])
        );
    }

    // DuplicateFailureSignature: action_required + needs-human (no tsf:fault)
    let dup = classify_fault(
        FaultCode::DuplicateFailureSignature,
        &FaultContext::default(),
    );
    assert_eq!(
        dup.check_run_conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert_eq!(
        dup.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman])
    );
    assert!(!dup.consumes_epoch_strike);

    // ReworkCapReached: failure conclusion + needs-human
    let cap = classify_fault(FaultCode::ReworkCapReached, &FaultContext::default());
    assert_eq!(cap.check_run_conclusion, Some(CheckRunConclusion::Failure));
    assert_eq!(cap.surfacing.mode, SurfacingMode::LoudEscalation);
    assert!(cap.surfacing.mention_owner);
    assert_eq!(
        cap.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman])
    );

    // BaseBranchBroken: triggers AutonomyDemoted strictly on AutonomousSquash
    let base_human = classify_fault(
        FaultCode::BaseBranchBroken,
        &FaultContext {
            autonomy_mode: AutonomyMode::HumanMerge,
            ..FaultContext::default()
        },
    );
    assert_eq!(
        base_human.check_run_conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert!(!base_human.global_ops.triggers_autonomy_demotion);

    let base_auto = classify_fault(
        FaultCode::BaseBranchBroken,
        &FaultContext {
            autonomy_mode: AutonomyMode::AutonomousSquash,
            ..FaultContext::default()
        },
    );
    assert!(base_auto.global_ops.triggers_autonomy_demotion);
    assert!(base_auto.global_ops.file_tsf_ops_ticket);
    assert!(base_auto.global_ops.send_terminal_notifier);

    // AuthFailed: pauses dispatches, loud + tsf:paused-ops + tsf:ops + terminal-notifier
    let auth = classify_fault(FaultCode::AuthFailed, &FaultContext::default());
    assert_eq!(auth.retry_action, RetryAction::PauseDispatches);
    assert_eq!(
        auth.check_run_conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert_eq!(auth.surfacing.mode, SurfacingMode::LoudEscalation);
    assert!(auth.surfacing.mention_owner);
    assert_eq!(
        auth.surfacing.add_labels,
        labels(&[WorkItemLabel::NeedsHuman, WorkItemLabel::TsfPausedOps])
    );
    assert!(auth.global_ops.file_tsf_ops_ticket);
    assert!(auth.global_ops.send_terminal_notifier);
}

#[test]
fn global_ops_faults_always_file_tsf_ops_and_selectively_trigger_terminal_notifier() {
    for (code, expected_notifier) in [
        (FaultCode::DrainStalled, true),
        (FaultCode::DoctorContractFailed, true),
        (FaultCode::AutonomyDemoted, true),
        (FaultCode::IngressReplayFailed, false),
        (FaultCode::BackupFailed, false),
    ] {
        let d = classify_fault(code, &FaultContext::default());
        assert_eq!(d.bucket, FailureBucket::GlobalOps);
        assert_eq!(d.retry_action, RetryAction::DaemonFault);
        assert!(!d.consumes_epoch_strike);
        assert_eq!(d.check_run_conclusion, None);
        assert_eq!(d.surfacing.mode, SurfacingMode::OpsChannelOnly);
        assert!(!d.surfacing.mention_owner);
        assert!(d.global_ops.file_tsf_ops_ticket);
        assert_eq!(
            d.global_ops.send_terminal_notifier, expected_notifier,
            "notifier mismatch for {code:?}"
        );
    }
}
