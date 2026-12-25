use std::collections::BTreeSet;

use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::triage::{
    BaseCheckResult, CheckFailureTriageInput, ExitClass, FailureSignatureInput, FlakyRerunOutcome,
    PreflightFailure, RunnerFailureKind, TriageDecision, compute_failure_signature,
    evaluate_six_gate_triage,
};

fn base_input() -> CheckFailureTriageInput {
    CheckFailureTriageInput {
        check_step: "unit".into(),
        base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        exit_code: Some(101),
        raw_output: "error[E0308]: mismatched types\n  --> src/parser.rs:42:13\ntest parser::tests::handles_stream ... FAILED\n".into(),
        failing_identifiers: vec!["parser::tests::handles_stream".into()],
        preflight_failure: None,
        runner_failure: None,
        consecutive_runner_faults: 0,
        seen_signatures_in_epoch: BTreeSet::new(),
        flaky_reruns_allowed: 1,
        flaky_rerun_outcome: None,
        base_check_cache: None,
        autonomy_mode: AutonomyMode::HumanMerge,
    }
}

#[test]
fn failure_signature_strips_timestamps_temp_paths_pids_ulids_and_line_numbers_deterministically() {
    let run_a = compute_failure_signature(&FailureSignatureInput {
        check_step: "unit".into(),
        exit_class: ExitClass::NonZero(101),
        raw_output: concat!(
            "2026-12-09T17:51:07.123Z [41201] FAIL /tmp/tsf-work-abc123/src/foo.rs:42:13\n",
            "run tsf-run-01JF8X9ABCDEFGHJKMNPQRSTVW pid=41201 in /var/folders/ab/cd1234/T/test-99/out.log line 88\n",
            "error[E0308]: mismatched types at 0x7ff8a1b2c3d4 (0.42s)\n",
            "test alpha::one ... FAILED\n",
            "test beta::two ... FAILED\n",
        )
        .into(),
        failing_identifiers: vec!["beta::two".into(), "alpha::one".into()],
    });

    let run_b = compute_failure_signature(&FailureSignatureInput {
        check_step: "unit".into(),
        exit_class: ExitClass::NonZero(101),
        raw_output: concat!(
            "2026-12-10T03:12:44.987Z [99812] FAIL /private/tmp/other-xyz789/src/foo.rs:199:7\n",
            "run tsf-run-01JZZZZZZZZZZZZZZZZZZZZZZZ pid=99812 in /private/var/folders/zz/yy9876/T/test-01/out.log line 304\n",
            "error[E0308]: mismatched types at 0x00001234deadbeef (3.19s)\n",
            "test beta::two ... FAILED\n",
            "test alpha::one ... FAILED\n",
        )
        .into(),
        failing_identifiers: vec!["alpha::one".into(), "beta::two".into()],
    });

    assert_eq!(run_a.hash.len(), 64, "SHA-256 hex digest must be 64 chars");
    assert_eq!(
        run_a.hash, run_b.hash,
        "signatures should match across noise"
    );
    assert_eq!(run_a.canonical, run_b.canonical);

    // Distinct failure identifier produces distinct signature hash
    let run_c = compute_failure_signature(&FailureSignatureInput {
        check_step: "unit".into(),
        exit_class: ExitClass::NonZero(101),
        raw_output: "error[E0599]: no method named `foo` found\n".into(),
        failing_identifiers: vec!["gamma::three".into()],
    });
    assert_ne!(run_a.hash, run_c.hash);

    // Distinct check_step produces distinct signature hash
    let run_d = compute_failure_signature(&FailureSignatureInput {
        check_step: "lint".into(),
        exit_class: ExitClass::NonZero(101),
        raw_output: run_a.canonical.clone(),
        failing_identifiers: vec!["alpha::one".into(), "beta::two".into()],
    });
    assert_ne!(run_a.hash, run_d.hash);
}

#[test]
fn gate_0_preflight_failure_halts_with_ci_refused_and_zero_strikes() {
    let mut input = base_input();
    input.preflight_failure = Some(PreflightFailure::MissingPreflightBinary("swiftlint".into()));

    let decision = evaluate_six_gate_triage(&input);
    match decision {
        TriageDecision::Halt {
            gate,
            fault,
            conclusion,
            triggers_autonomy_demotion,
            ..
        } => {
            assert_eq!(gate, 0);
            assert_eq!(fault, FaultCode::CiRefused);
            assert_eq!(conclusion, CheckRunConclusion::ActionRequired);
            assert!(!triggers_autonomy_demotion);
        }
        other => panic!("expected Gate 0 Halt(CiRefused), got {other:?}"),
    }
}

#[test]
fn gate_1_retries_first_runner_fault_quietly_and_halts_on_second_or_oom() {
    // 1st StartFailed -> quiet 1x retry
    let mut first = base_input();
    first.runner_failure = Some(RunnerFailureKind::StartFailed);
    first.consecutive_runner_faults = 0;
    assert_eq!(
        evaluate_six_gate_triage(&first),
        TriageDecision::RetryFreshRunner {
            gate: 1,
            fault: FaultCode::StartFailed,
        }
    );

    // 2nd consecutive RunnerReaped -> halt with ActionRequired
    let mut second = base_input();
    second.runner_failure = Some(RunnerFailureKind::RunnerReaped);
    second.consecutive_runner_faults = 1;
    match evaluate_six_gate_triage(&second) {
        TriageDecision::Halt {
            gate,
            fault,
            conclusion,
            ..
        } => {
            assert_eq!(gate, 1);
            assert_eq!(fault, FaultCode::RunnerReaped);
            assert_eq!(conclusion, CheckRunConclusion::ActionRequired);
        }
        other => panic!("expected Gate 1 Halt(RunnerReaped), got {other:?}"),
    }

    // RunnerOom -> immediate halt even on first occurrence (no OOM loop)
    let mut oom = base_input();
    oom.runner_failure = Some(RunnerFailureKind::RunnerOom);
    oom.consecutive_runner_faults = 0;
    match evaluate_six_gate_triage(&oom) {
        TriageDecision::Halt {
            gate,
            fault,
            conclusion,
            ..
        } => {
            assert_eq!(gate, 1);
            assert_eq!(fault, FaultCode::RunnerOom);
            assert_eq!(conclusion, CheckRunConclusion::ActionRequired);
        }
        other => panic!("expected Gate 1 Halt(RunnerOom), got {other:?}"),
    }
}

#[test]
fn gate_2_classifies_exit_126_127_xcode_sdk_and_registry_outages_as_ci_refused() {
    for (exit_code, raw_output) in [
        (Some(127), "sh: cargo-nextest: command not found"),
        (Some(126), "permission denied: ./scripts/check.sh"),
        (
            Some(69),
            "Agreeing to the Xcode/iOS license requires admin privileges; You have not agreed to the Xcode license",
        ),
        (
            Some(1),
            "xcodebuild: error: SDK \"iphonesimulator27.2\" cannot be located.",
        ),
        (
            Some(1),
            "error: failed to get `serde` as a dependency: Could not resolve host: index.crates.io",
        ),
        (
            Some(1),
            "npm ERR! 503 Service Unavailable - GET https://registry.npmjs.org/zod",
        ),
        (
            Some(1),
            "TLS handshake failure: certificate verify failed while downloading crate",
        ),
    ] {
        let mut input = base_input();
        input.exit_code = exit_code;
        input.raw_output = raw_output.into();
        match evaluate_six_gate_triage(&input) {
            TriageDecision::Halt {
                gate,
                fault,
                conclusion,
                ..
            } => {
                assert_eq!(gate, 2, "expected Gate 2 for '{raw_output}'");
                assert_eq!(fault, FaultCode::CiRefused);
                assert_eq!(conclusion, CheckRunConclusion::ActionRequired);
            }
            other => panic!("expected Gate 2 Halt(CiRefused) for '{raw_output}', got {other:?}"),
        }
    }
}

#[test]
fn gate_3_short_circuits_duplicate_failure_signature_in_same_epoch_before_flaky_rerun() {
    let mut input = base_input();
    let sig = compute_failure_signature(&FailureSignatureInput {
        check_step: input.check_step.clone(),
        exit_class: ExitClass::NonZero(101),
        raw_output: input.raw_output.clone(),
        failing_identifiers: input.failing_identifiers.clone(),
    });
    input.seen_signatures_in_epoch.insert(sig.hash.clone());

    match evaluate_six_gate_triage(&input) {
        TriageDecision::Halt {
            gate,
            fault,
            conclusion,
            failure_sig_hash,
            ..
        } => {
            assert_eq!(gate, 3);
            assert_eq!(fault, FaultCode::DuplicateFailureSignature);
            assert_eq!(conclusion, CheckRunConclusion::ActionRequired);
            assert_eq!(failure_sig_hash.as_deref(), Some(sig.hash.as_str()));
        }
        other => panic!("expected Gate 3 Halt(DuplicateFailureSignature), got {other:?}"),
    }
}

#[test]
fn gate_4_requests_single_flaky_rerun_and_resolves_green_as_flake() {
    let input = base_input();
    match evaluate_six_gate_triage(&input) {
        TriageDecision::RequestFlakyRerun { gate, .. } => assert_eq!(gate, 4),
        other => panic!("expected Gate 4 RequestFlakyRerun, got {other:?}"),
    }

    let mut passed_rerun = base_input();
    passed_rerun.flaky_rerun_outcome = Some(FlakyRerunOutcome::Passed);
    match evaluate_six_gate_triage(&passed_rerun) {
        TriageDecision::ResolvedAsFlake { gate, .. } => assert_eq!(gate, 4),
        other => panic!("expected Gate 4 ResolvedAsFlake, got {other:?}"),
    }
}

#[test]
fn gate_5_checks_cached_base_sha_and_wakes_rework_only_when_base_is_green() {
    // Uncached base_sha -> RequestBaseCheck
    let mut uncached = base_input();
    uncached.flaky_rerun_outcome = Some(FlakyRerunOutcome::Failed);
    uncached.base_check_cache = None;
    match evaluate_six_gate_triage(&uncached) {
        TriageDecision::RequestBaseCheck { gate, base_sha, .. } => {
            assert_eq!(gate, 5);
            assert_eq!(base_sha, uncached.base_sha);
        }
        other => panic!("expected Gate 5 RequestBaseCheck, got {other:?}"),
    }

    // Cached base_sha failing same step/sig -> BaseBranchBroken (and demotion on AutonomousSquash)
    let mut broken_base = uncached.clone();
    broken_base.autonomy_mode = AutonomyMode::AutonomousSquash;
    broken_base.base_check_cache = Some(BaseCheckResult::Failed {
        failing_step: Some("unit".into()),
        failure_sig_hash: None,
    });
    match evaluate_six_gate_triage(&broken_base) {
        TriageDecision::Halt {
            gate,
            fault,
            conclusion,
            triggers_autonomy_demotion,
            ..
        } => {
            assert_eq!(gate, 5);
            assert_eq!(fault, FaultCode::BaseBranchBroken);
            assert_eq!(conclusion, CheckRunConclusion::ActionRequired);
            assert!(triggers_autonomy_demotion);
        }
        other => panic!("expected Gate 5 Halt(BaseBranchBroken), got {other:?}"),
    }

    // Cached base_sha passing -> WakeRework(TaskFailure:CheckFailed)
    let mut green_base = uncached.clone();
    green_base.base_check_cache = Some(BaseCheckResult::Passed);
    match evaluate_six_gate_triage(&green_base) {
        TriageDecision::WakeRework {
            fault,
            failure_sig_hash,
        } => {
            assert_eq!(fault, FaultCode::CheckFailed);
            assert_eq!(failure_sig_hash.len(), 64);
        }
        other => panic!("expected WakeRework(CheckFailed), got {other:?}"),
    }
}

#[test]
fn zig_failure_signatures_match_identical_test_failures_and_gate5_wakes_rework_on_distinct_pr_failure() {
    let base_output_run1 = "\
error: 'testing.test.client: reset request_id' failed:
failed command: ./.zig-cache/o/aaaa1111/test --seed=0x11111111
Build Summary: 175/178 steps succeeded (1 failed); 2102/2118 tests passed (12 skipped, 1 failed)
";
    let base_output_run2 = "\
error: 'testing.test.client: reset request_id' failed:
failed command: ./.zig-cache/o/bbbb2222/test --seed=0x99999999
Build Summary: 175/178 steps succeeded (1 failed); 2102/2118 tests passed (12 skipped, 1 failed)
";
    let pr_compile_error = "\
src/client.zig:6758:48: error: member function expected 3 argument(s), found 4
error: 1 compilation errors
";

    let sig_base_1 = compute_failure_signature(&FailureSignatureInput {
        check_step: "unit-and-integration-debug".into(),
        exit_class: ExitClass::from_exit_code(Some(1)),
        raw_output: base_output_run1.into(),
        failing_identifiers: vec![],
    });
    let sig_base_2 = compute_failure_signature(&FailureSignatureInput {
        check_step: "unit-and-integration-debug".into(),
        exit_class: ExitClass::from_exit_code(Some(1)),
        raw_output: base_output_run2.into(),
        failing_identifiers: vec![],
    });
    let sig_pr_compile = compute_failure_signature(&FailureSignatureInput {
        check_step: "unit-and-integration-debug".into(),
        exit_class: ExitClass::from_exit_code(Some(1)),
        raw_output: pr_compile_error.into(),
        failing_identifiers: vec![],
    });

    assert_eq!(
        sig_base_1.hash, sig_base_2.hash,
        "identical Zig failing tests must produce the same failure_sig_hash despite different seeds/cache hashes"
    );
    assert_ne!(
        sig_base_1.hash, sig_pr_compile.hash,
        "a newly introduced Zig compile error must have a distinct signature from a broken base test"
    );

    // 1. Unrelated PR hitting the EXACT SAME broken base test halts with BaseBranchBroken.
    let mut same_as_base = base_input();
    same_as_base.check_step = "unit-and-integration-debug".into();
    same_as_base.exit_code = Some(1);
    same_as_base.failing_identifiers.clear();
    same_as_base.raw_output = base_output_run2.into();
    same_as_base.flaky_rerun_outcome = Some(FlakyRerunOutcome::Failed);
    same_as_base.base_check_cache = Some(BaseCheckResult::Failed {
        failing_step: Some("unit-and-integration-debug".into()),
        failure_sig_hash: Some(sig_base_1.hash.clone()),
    });
    assert!(matches!(
        evaluate_six_gate_triage(&same_as_base),
        TriageDecision::Halt {
            gate: 5,
            fault: FaultCode::BaseBranchBroken,
            ..
        }
    ));

    // 2. Fix-main PR (or Simplify pass) introducing a DIFFERENT failure in the same step
    //    MUST wake Rework instead of falsely blaming BaseBranchBroken!
    let mut distinct_pr_fail = same_as_base;
    distinct_pr_fail.raw_output = pr_compile_error.into();
    assert!(matches!(
        evaluate_six_gate_triage(&distinct_pr_fail),
        TriageDecision::WakeRework {
            fault: FaultCode::CheckFailed,
            ..
        }
    ));
}
