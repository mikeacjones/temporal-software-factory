use tsf_policy::adversarial::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, ADVERSARIAL_VERIFY_CHECK_NAME, ExpectFailOnBaseResult,
    RedOnBaseFailureKind, Stage1AdversarialEvaluationInput, TransplantExecutionResult,
    build_adversarial_proof_payload, classify_red_on_base_failure, evaluate_stage1_adversarial,
    parse_executed_test_count, partition_test_glob_paths, scan_diff_for_test_tampering,
};
use tsf_policy::mcp::ChangeKind;
use tsf_policy::rework::{
    ActiveFailurePacket, ReworkOrigin, ReworkPromptInput, build_rework_prompt_packet,
};

#[test]
fn diff_scanner_rejects_deleted_assertions_and_newly_added_skips_across_rust_swift_zig_and_js() {
    assert_eq!(ADVERSARIAL_VERIFY_CHECK_NAME, "tsf/adversarial-verify");
    assert_eq!(ADVERSARIAL_PROOF_BLOCK_SCHEMA, "adversarial-proof@1");

    // 1. Deleted assertions across Rust (`assert_eq!`), Swift Testing (`#expect`), XCTest (`XCTAssertEqual`), and Zig (`testing.expectEqual`).
    for (label, diff) in [
        (
            "rust-assert",
            "--- a/tests/auth.rs\n+++ b/tests/auth.rs\n@@ -10,2 +10,1 @@\n-    assert_eq!(user.is_admin, false);\n+    let _ = user.is_admin;\n",
        ),
        (
            "swift-expect",
            "--- a/SpokenShelfTests/TimerTests.swift\n+++ b/SpokenShelfTests/TimerTests.swift\n@@ -5,2 +5,1 @@\n-    #expect(timer.remainingSeconds == 0)\n",
        ),
        (
            "xctest-assert",
            "--- a/IronPathTests/WorkoutTests.swift\n+++ b/IronPathTests/WorkoutTests.swift\n@@ -8,2 +8,1 @@\n-    XCTAssertEqual(workout.sets.count, 3)\n",
        ),
        (
            "zig-expect",
            "--- a/src/client_test.zig\n+++ b/src/client_test.zig\n@@ -14,2 +14,1 @@\n-    try testing.expectEqual(@as(u32, 42), result);\n",
        ),
    ] {
        let report = scan_diff_for_test_tampering(diff);
        assert!(
            !report.deleted_assertions.is_empty(),
            "expected deleted assertion detection for {label}, got {report:?}"
        );
    }

    // Reformatting/strengthening an assertion in the same file is NOT flagged as deletion.
    let reformatted_diff = "--- a/tests/auth.rs\n+++ b/tests/auth.rs\n@@ -10,1 +10,2 @@\n-    assert_eq!(user.is_admin, false);\n+    assert_eq!(user.is_admin, false, \"guest must not be admin\");\n+    assert!(user.session_valid);\n";
    let clean_report = scan_diff_for_test_tampering(reformatted_diff);
    assert!(clean_report.is_clean(), "unexpected tampering: {clean_report:?}");

    // 2. Newly added skips across Rust (`#[ignore]`), JS/Playwright (`.skip`), Swift (`XCTSkip`), and Zig (`error.SkipZigTest`).
    for (label, diff) in [
        (
            "rust-ignore",
            "--- a/tests/api.rs\n+++ b/tests/api.rs\n@@ -3,0 +4,1 @@\n+#[ignore = \"flaky\"]\n",
        ),
        (
            "js-skip",
            "--- a/tests/inbox.spec.ts\n+++ b/tests/inbox.spec.ts\n@@ -1,1 +1,1 @@\n-test('snoozes item', async () => {\n+test.skip('snoozes item', async () => {\n",
        ),
        (
            "swift-xctskip",
            "--- a/SpokenShelfUITests/PlayerUITests.swift\n+++ b/SpokenShelfUITests/PlayerUITests.swift\n@@ -12,0 +13,1 @@\n+    throw XCTSkip(\"simulator busy\")\n",
        ),
        (
            "zig-skip",
            "--- a/src/worker_test.zig\n+++ b/src/worker_test.zig\n@@ -6,0 +7,1 @@\n+    return error.SkipZigTest;\n",
        ),
    ] {
        let report = scan_diff_for_test_tampering(diff);
        assert!(
            !report.added_skips.is_empty(),
            "expected newly added skip detection for {label}, got {report:?}"
        );
    }
}

#[test]
fn executed_test_count_parser_and_stage1_evaluator_enforce_change_kind_red_on_base_and_rework_packet()
 {
    assert_eq!(
        parse_executed_test_count(
            "test result: ok. 12 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out\n\
             test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
        ),
        Some(17)
    );
    assert_eq!(parse_executed_test_count("All 24 tests passed.\n"), Some(24));
    assert_eq!(
        parse_executed_test_count(
            "Test Suite 'All tests' passed at 2026-12-10.\n\t Executed 31 tests, with 0 failures (0 unexpected) in 1.2s"
        ),
        Some(31)
    );

    // Partition test_globs vs implementation files.
    let part = partition_test_glob_paths(
        &["src/timer.rs".into(), "tests/timer_repro.rs".into()],
        &["tests/**/*.rs".into()],
    );
    assert_eq!(part.test_paths, vec!["tests/timer_repro.rs".to_string()]);
    assert_eq!(part.code_paths, vec!["src/timer.rs".to_string()]);

    // Compile error vs runtime test failure classification on base_sha.
    assert_eq!(
        classify_red_on_base_failure(
            "error[E0425]: cannot find function `new_helper` in this scope\nerror: could not compile `demo`",
            Some(101)
        ),
        RedOnBaseFailureKind::CompileOrMissingSymbol
    );
    assert_eq!(
        classify_red_on_base_failure(
            "running 1 test\ntest timer_zero_bounds ... FAILED\nthread 'timer_zero_bounds' panicked at 'assertion `left == right` failed'",
            Some(101)
        ),
        RedOnBaseFailureKind::RuntimeTestFailure
    );

    let clean_bugfix_diff = "--- a/tests/timer_repro.rs\n+++ b/tests/timer_repro.rs\n@@ -0,0 +1,5 @@\n+#[test]\n+fn timer_zero_bounds() {\n+    assert_eq!(clamp_timer(0), 0);\n+}\n";

    // 1. Bugfix MUST fail at runtime on base_sha: compile/missing-symbol failure on base_sha is REJECTED!
    let bugfix_compile_fail = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Bugfix,
        changed_paths: vec!["src/timer.rs".into(), "tests/timer_repro.rs".into()],
        test_globs: vec!["tests/**/*.rs".into()],
        allow_untested_globs: vec!["docs/**".into()],
        unified_diff: clean_bugfix_diff.into(),
        base_executed_tests: Some(10),
        head_executed_tests: Some(11),
        expect_fail_on_base_results: vec![ExpectFailOnBaseResult {
            name: "repro".into(),
            cmd: "cargo test timer_zero_bounds".into(),
            failed_on_base: true,
            passed_on_head: true,
            base_output_excerpt: "FAILED".into(),
        }],
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: vec!["tests/timer_repro.rs".into()],
            failure_kind_on_base: RedOnBaseFailureKind::CompileOrMissingSymbol,
            passed_on_head: true,
            base_output_excerpt: "error[E0425]: cannot find function `clamp_timer`".into(),
        }),
    });
    assert!(!bugfix_compile_fail.passed);
    assert!(
        bugfix_compile_fail
            .failure_reasons
            .iter()
            .any(|r| r.contains("compile") || r.contains("runtime"))
    );

    // 2. Bugfix compiling and failing at test runtime on base_sha while passing on head_sha PASSES!
    let bugfix_runtime_fail = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Bugfix,
        changed_paths: vec!["src/timer.rs".into(), "tests/timer_repro.rs".into()],
        test_globs: vec!["tests/**/*.rs".into()],
        allow_untested_globs: vec!["docs/**".into()],
        unified_diff: clean_bugfix_diff.into(),
        base_executed_tests: Some(10),
        head_executed_tests: Some(11),
        expect_fail_on_base_results: vec![ExpectFailOnBaseResult {
            name: "repro".into(),
            cmd: "cargo test timer_zero_bounds".into(),
            failed_on_base: true,
            passed_on_head: true,
            base_output_excerpt: "test timer_zero_bounds ... FAILED".into(),
        }],
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: vec!["tests/timer_repro.rs".into()],
            failure_kind_on_base: RedOnBaseFailureKind::RuntimeTestFailure,
            passed_on_head: true,
            base_output_excerpt: "test timer_zero_bounds ... FAILED".into(),
        }),
    });
    assert!(bugfix_runtime_fail.passed, "{bugfix_runtime_fail:?}");

    // 3. NewFeature accepts red_missing_symbol on base_sha, requires >= 1 net-new passing test on head_sha,
    //    and rejects reduced or unchanged test count!
    let new_feat_no_net_new = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec!["src/feature.rs".into(), "tests/feature.rs".into()],
        test_globs: vec!["tests/**/*.rs".into()],
        allow_untested_globs: vec!["docs/**".into()],
        unified_diff: clean_bugfix_diff.into(),
        base_executed_tests: Some(10),
        head_executed_tests: Some(10),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: vec!["tests/feature.rs".into()],
            failure_kind_on_base: RedOnBaseFailureKind::CompileOrMissingSymbol,
            passed_on_head: true,
            base_output_excerpt: "error[E0425]: missing symbol".into(),
        }),
    });
    assert!(!new_feat_no_net_new.passed);

    // 4. Reduced executed test count is rejected even on Refactor.
    let reduced_count = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Refactor,
        changed_paths: vec!["src/lib.rs".into()],
        test_globs: vec!["tests/**/*.rs".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: String::new(),
        base_executed_tests: Some(15),
        head_executed_tests: Some(14),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(!reduced_count.passed);
    assert!(
        reduced_count
            .failure_reasons
            .iter()
            .any(|r| r.contains("15") && r.contains("14"))
    );

    // 5. Proof payload formats `adversarial-proof@1` cleanly and `Rework` renders `AdversarialFailed`.
    let proof_json = build_adversarial_proof_payload(
        "base111",
        "head222",
        ChangeKind::Bugfix,
        &bugfix_compile_fail,
    );
    assert_eq!(proof_json["passed"], serde_json::Value::Bool(false));
    assert_eq!(proof_json["stage"], serde_json::Value::String("stage1_zero_token".into()));

    let rework_pkt = build_rework_prompt_packet(&ReworkPromptInput {
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        pr_number: 42,
        head_branch: "tsf/issue-46-fix".into(),
        head_sha: "head222".into(),
        base_branch: "main".into(),
        base_sha: "base111".into(),
        epoch_id: 1,
        attempt_in_epoch: 1,
        max_attempts_in_epoch: 3,
        origin: ReworkOrigin::Delivery {
            issue_number: 46,
            issue_title: "Fix timer".into(),
            issue_body: "Fix zero timer bug.".into(),
            comments: Vec::new(),
        },
        active_failure: ActiveFailurePacket::AdversarialFailed {
            stage: "stage1_zero_token".into(),
            summary: bugfix_compile_fail.summary.clone(),
            failure_reasons: bugfix_compile_fail.failure_reasons.clone(),
            excerpt: "error[E0425]: cannot find function `clamp_timer`".into(),
        },
        prior_attempts: Vec::new(),
        discoveries: Vec::new(),
    });
    assert!(rework_pkt.markdown.contains("tsf/adversarial-verify"));
    assert!(rework_pkt.markdown.contains("clamp_timer"));
}
