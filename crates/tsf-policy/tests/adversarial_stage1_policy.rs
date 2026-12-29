use tsf_policy::adversarial::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, ADVERSARIAL_VERIFY_CHECK_NAME, ExpectFailOnBaseResult,
    RedOnBaseFailureKind, Stage1AdversarialEvaluationInput, TransplantExecutionResult,
    apply_inline_test_addition, apply_root_module_test_import, build_adversarial_proof_payload,
    build_phase_c_verification_cmds, classify_red_on_base_failure, evaluate_stage1_adversarial, extract_added_inline_test_blocks,
    extract_root_module_test_imports, parse_executed_test_count, partition_test_glob_paths,
    scan_diff_for_test_tampering, select_stage1_checks, stage1_checks_hash,
};
use tsf_policy::config::{CheckStepConfig, CheckTier};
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

    // Multi-byte UTF-8 (en-dash `–`, em-dash `—`, `µs`) inside code lines must not panic.
    let utf8_diff = "--- a/src/utf8_test.zig\n+++ b/src/utf8_test.zig\n@@ -1,1 +1,1 @@\n-    const label = \"range 1–10 µs — ok\"; try testing.expectEqual(@as(u8, 1), 1);\n+    const label = \"range 1–10 µs — ok\"; try testing.expectEqual(@as(u8, 1), 1);\n";
    let utf8_report = scan_diff_for_test_tampering(utf8_diff);
    assert!(utf8_report.is_clean(), "unexpected UTF-8 tampering: {utf8_report:?}");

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
            "Build Summary: 178/178 steps succeeded; 1947/1959 tests passed (12 skipped)\n"
        ),
        Some(1947)
    );
    assert_eq!(
        parse_executed_test_count("12/12 tests passed\n"),
        Some(12)
    );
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
            concurrent_review_findings: vec![tsf_policy::mcp::ReviewFinding {
                repo: "acme/app".into(),
                path: "src/timer.rs".into(),
                start_line: 12,
                end_line: 18,
                message: "zero timeout overflows duration cast".into(),
                suggestion: Some("clamp to 1ms".into()),
            }],
        },
        rework_mode: Default::default(),
        accumulated_invariants: Vec::new(),
        structural_drift: None,
        prior_attempts: Vec::new(),
        discoveries: Vec::new(),
    });
    assert!(rework_pkt.markdown.contains("tsf/adversarial-verify"));
    assert!(rework_pkt.markdown.contains("clamp_timer"));
    assert!(
        rework_pkt
            .markdown
            .contains("Concurrent Blocking Automated Review Findings")
    );
    assert!(
        rework_pkt
            .markdown
            .contains("zero timeout overflows duration cast")
    );
    assert!(rework_pkt.markdown.contains("clamp to 1ms"));
}

#[test]
fn select_stage1_checks_and_hash_handle_empty_subset_fallback_and_mutations() {
    let checks = vec![
        CheckStepConfig {
            name: "fmt".into(),
            tier: CheckTier::Hermetic,
            cmd: "zig fmt --check src".into(),
        },
        CheckStepConfig {
            name: "unit".into(),
            tier: CheckTier::Hermetic,
            cmd: "zig build test".into(),
        },
        CheckStepConfig {
            name: "e2e".into(),
            tier: CheckTier::Host,
            cmd: "zig build e2e".into(),
        },
    ];

    // Empty stage1_checks returns all effective checks.
    assert_eq!(select_stage1_checks(&checks, &[]), checks);

    // Matching subset preserves order.
    let subset = select_stage1_checks(&checks, &["e2e".into(), "unit".into()]);
    assert_eq!(
        subset.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        vec!["unit", "e2e"]
    );

    // Unmatched names fall back to all effective checks.
    assert_eq!(
        select_stage1_checks(&checks, &["nonexistent".into()]),
        checks
    );

    // Deterministic SHA-256 hash invalidates on any name or cmd change.
    let h1 = stage1_checks_hash(&subset);
    let h1_again = stage1_checks_hash(&subset);
    assert_eq!(h1.len(), 64);
    assert_eq!(h1, h1_again);

    let mut mutated = subset.clone();
    mutated[0].cmd = "zig build test --summary all".into();
    assert_ne!(stage1_checks_hash(&mutated), h1);
}

#[test]
fn issue_82_extracts_root_module_test_imports_and_inline_test_blocks_for_zig_and_rust() {
    // 1. Zig root-module test registration in `src/temporal.zig` (default heuristic) + overlay grafting.
    let zig_root_diff = "\
diff --git a/src/temporal.zig b/src/temporal.zig
--- a/src/temporal.zig
+++ b/src/temporal.zig
@@ -10,4 +10,5 @@
 test {
     _ = @import(\"existing_test.zig\");
+    _ = @import(\"workflow/retry_test.zig\");
+    _ = @import(\"helper.zig\");
 }
";
    let zig_overlays = extract_root_module_test_imports(
        zig_root_diff,
        &["src/workflow/retry_test.zig".into()],
        &[],
    );
    assert_eq!(zig_overlays.len(), 1, "only transplanted test import should be extracted: {zig_overlays:?}");
    assert_eq!(zig_overlays[0].root_path, "src/temporal.zig");
    assert_eq!(zig_overlays[0].imported_test_path, "src/workflow/retry_test.zig");
    assert!(zig_overlays[0].inside_zig_test_block);

    let base_temporal_zig = "pub const Worker = @import(\"worker.zig\");\n\ntest {\n    _ = @import(\"existing_test.zig\");\n}\n";
    let overlaid_zig = apply_root_module_test_import(base_temporal_zig, &zig_overlays[0]);
    assert!(overlaid_zig.contains("_ = @import(\"workflow/retry_test.zig\");"));
    assert!(overlaid_zig.contains("_ = @import(\"existing_test.zig\");"));
    // Verify the import was inserted inside `test { ... }`, not after closing `}`.
    let import_pos = overlaid_zig.find("workflow/retry_test.zig").unwrap();
    let close_pos = overlaid_zig.rfind('}').unwrap();
    assert!(import_pos < close_pos, "import must stay inside test block:\n{overlaid_zig}");

    // 2. Rust root-module test registration (`mod foo_test;` / `pub mod bar_test;`) in `src/lib.rs` + custom `test_root_globs`.
    let rust_root_diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,5 @@
 pub mod timer;
+mod timer_test;
+pub mod unrelated;
";
    let rust_overlays = extract_root_module_test_imports(
        rust_root_diff,
        &["src/timer_test.rs".into()],
        &[],
    );
    assert_eq!(rust_overlays.len(), 1);
    assert_eq!(rust_overlays[0].root_path, "src/lib.rs");
    assert_eq!(rust_overlays[0].imported_test_path, "src/timer_test.rs");
    assert_eq!(rust_overlays[0].added_line, "mod timer_test;");
    let overlaid_rs = apply_root_module_test_import("pub mod timer;\n", &rust_overlays[0]);
    assert_eq!(overlaid_rs, "pub mod timer;\nmod timer_test;\n");

    // 3. Inline Zig `test "..." { ... }` extraction (ignoring braces in strings/comments and skipping `test_globs` files).
    let zig_inline_diff = "\
diff --git a/src/worker.zig b/src/worker.zig
--- a/src/worker.zig
+++ b/src/worker.zig
@@ -10,3 +10,9 @@
 pub fn clamp(x: i32) i32 {
     return if (x < 0) 0 else x;
 }
+
+test \"clamp rejects negative {braces}\" {
+    // comment with }
+    try std.testing.expectEqual(@as(i32, 0), clamp(-1));
+}
diff --git a/src/ignored_test.zig b/src/ignored_test.zig
--- a/src/ignored_test.zig
+++ b/src/ignored_test.zig
@@ -0,0 +1,3 @@
+test \"standalone file test\" {
+    try std.testing.expect(true);
+}
";
    let zig_inlines =
        extract_added_inline_test_blocks(zig_inline_diff, &["src/*_test.zig".into()]);
    assert_eq!(zig_inlines.len(), 1, "got {zig_inlines:?}");
    assert_eq!(zig_inlines[0].path, "src/worker.zig");
    assert!(zig_inlines[0].snippet.contains("test \"clamp rejects negative {braces}\""));

    let base_worker_zig = "pub fn clamp(x: i32) i32 {\n    return x;\n}\n";
    let grafted_zig = apply_inline_test_addition(base_worker_zig, &zig_inlines[0]);
    assert!(grafted_zig.contains("return x;"));
    assert!(grafted_zig.contains("test \"clamp rejects negative {braces}\""));

    // 4. Inline Rust `#[test]` / `#[tokio::test]` (with lifetimes!) & `#[cfg(test)] mod tests`,
    //    ignoring `#[cfg(test)] mod external_test;`.
    let rust_inline_diff = "\
diff --git a/src/timer.rs b/src/timer.rs
--- a/src/timer.rs
+++ b/src/timer.rs
@@ -12,6 +12,12 @@
     #[test]
     fn existing() {
         assert_eq!(clamp(5), 5);
     }
+
+    #[tokio::test]
+    async fn clamps_zero_lifetime() {
+        let _s: &'static str = \"{\";
+        assert_eq!(clamp(0), 0);
+    }
 }
";
    let rust_inlines =
        extract_added_inline_test_blocks(rust_inline_diff, &["tests/**/*.rs".into()]);
    assert_eq!(rust_inlines.len(), 1, "got {rust_inlines:?}");
    assert_eq!(rust_inlines[0].path, "src/timer.rs");
    assert!(rust_inlines[0].snippet.contains("#[tokio::test]"));

    let base_timer_rs = "pub fn clamp(x: i32) -> i32 { x - 1 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn existing() {\n        assert_eq!(clamp(5), 5);\n    }\n}\n";
    let grafted_rs = apply_inline_test_addition(base_timer_rs, &rust_inlines[0]);
    let fn_pos = grafted_rs.find("clamps_zero_lifetime").unwrap();
    let mod_close = grafted_rs.rfind('}').unwrap();
    assert!(
        fn_pos < mod_close,
        "Rust #[test] fn must be grafted INSIDE existing #[cfg(test)] mod tests:\n{grafted_rs}"
    );
}

#[test]
fn issue_82_stage1_evaluator_accepts_new_feature_expect_fail_on_base_and_inline_tests() {
    // 1. NewFeature with empty `transplanted_paths` + passing `expect_fail_on_base` contract check PASSES!
    let new_feat_expect_fail = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec!["src/cli.zig".into()],
        test_globs: vec!["src/*_test.zig".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: String::new(),
        base_executed_tests: Some(20),
        head_executed_tests: Some(20),
        expect_fail_on_base_results: vec![ExpectFailOnBaseResult {
            name: "cli-new-flag".into(),
            cmd: "./zig-out/bin/cli --new-flag".into(),
            failed_on_base: true,
            passed_on_head: true,
            base_output_excerpt: "unknown flag --new-flag".into(),
        }],
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: Vec::new(),
            failure_kind_on_base: RedOnBaseFailureKind::PassedUnexpectedly,
            passed_on_head: true,
            base_output_excerpt: String::new(),
        }),
    });
    assert!(
        new_feat_expect_fail.passed,
        "NewFeature with expect_fail_on_base must pass: {new_feat_expect_fail:?}"
    );

    // 2. NewFeature with inline test in a brand-new source file (untransplantable onto base_sha)
    //    and net-new executed tests PASSES!
    let inline_feature_diff = "\
diff --git a/src/new_feature.zig b/src/new_feature.zig
--- /dev/null
+++ b/src/new_feature.zig
@@ -0,0 +1,6 @@
+pub fn add(a: u32, b: u32) u32 { return a + b; }
+
+test \"add sums two numbers\" {
+    try std.testing.expectEqual(@as(u32, 3), add(1, 2));
+}
";
    let new_feat_inline = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec!["src/new_feature.zig".into()],
        test_globs: vec!["src/*_test.zig".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: inline_feature_diff.into(),
        base_executed_tests: Some(20),
        head_executed_tests: Some(21),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: Vec::new(),
            failure_kind_on_base: RedOnBaseFailureKind::PassedUnexpectedly,
            passed_on_head: true,
            base_output_excerpt: String::new(),
        }),
    });
    assert!(
        new_feat_inline.passed,
        "NewFeature with inline test block and net-new executed tests must pass: {new_feat_inline:?}"
    );

    // 3. Bugfix with inline-test-transplanted path failing at runtime on base PASSES!
    let bugfix_inline = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Bugfix,
        changed_paths: vec!["src/worker.zig".into()],
        test_globs: vec!["src/*_test.zig".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: inline_feature_diff.into(),
        base_executed_tests: Some(20),
        head_executed_tests: Some(21),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: vec!["src/worker.zig".into()],
            failure_kind_on_base: RedOnBaseFailureKind::RuntimeTestFailure,
            passed_on_head: true,
            base_output_excerpt: "error: TestExpectedEqual".into(),
        }),
    });
    assert!(
        bugfix_inline.passed,
        "Bugfix with grafted inline test failing at runtime on base must pass: {bugfix_inline:?}"
    );
}

#[test]
fn phase_a_tampering_short_circuit_does_not_emit_false_missing_tests_error_when_test_globs_present()
{
    let diff_with_skip_in_test_file = "\
diff --git a/src/client.zig b/src/client.zig
--- a/src/client.zig
+++ b/src/client.zig
@@ -1,2 +1,3 @@
 pub fn pause() void {}
+pub fn reset() void {}
diff --git a/src/client_test.zig b/src/client_test.zig
--- a/src/client_test.zig
+++ b/src/client_test.zig
@@ -1,2 +1,6 @@
 test \"existing\" {}
+test \"reset\" {
+    if (!enabled) return error.SkipZigTest;
+    try std.testing.expect(true);
+}
";

    // When Phase A short-circuits before Phase C (`transplant_result: None`), a PR that
    // actually modified `test_globs` files must report ONLY the skip tampering finding — never
    // a misleading "without adding any test_globs tests" error.
    let new_feat = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec!["src/client.zig".into(), "src/client_test.zig".into()],
        test_globs: vec!["**/*_test.zig".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: diff_with_skip_in_test_file.into(),
        base_executed_tests: None,
        head_executed_tests: None,
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(!new_feat.passed);
    assert!(
        new_feat
            .failure_reasons
            .iter()
            .any(|r| r.contains("newly added test skip")),
        "must report skip tampering: {:?}",
        new_feat.failure_reasons
    );
    assert!(
        !new_feat
            .failure_reasons
            .iter()
            .any(|r| r.contains("without adding any test_globs tests")),
        "must NOT emit false missing-tests error when test_globs files were modified: {:?}",
        new_feat.failure_reasons
    );

    // Same for Bugfix short-circuit when test_globs were modified.
    let bugfix = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Bugfix,
        changed_paths: vec!["src/client.zig".into(), "src/client_test.zig".into()],
        test_globs: vec!["**/*_test.zig".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: diff_with_skip_in_test_file.into(),
        base_executed_tests: None,
        head_executed_tests: None,
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(!bugfix.passed);
    assert!(
        !bugfix
            .failure_reasons
            .iter()
            .any(|r| r.contains("without adding or updating any test_globs")),
        "must NOT emit false missing-tests error on bugfix short-circuit: {:?}",
        bugfix.failure_reasons
    );

    // Contrast: if ZERO test_globs files were modified, the missing-tests finding IS still reported.
    let no_tests_diff = "\
diff --git a/src/client.zig b/src/client.zig
--- a/src/client.zig
+++ b/src/client.zig
@@ -1,2 +1,2 @@
-try testing.expect(true);
+return error.SkipZigTest;
";
    let missing_tests = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec!["src/client.zig".into()],
        test_globs: vec!["**/*_test.zig".into()],
        allow_untested_globs: Vec::new(),
        unified_diff: no_tests_diff.into(),
        base_executed_tests: None,
        head_executed_tests: None,
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(!missing_tests.passed);
    assert!(
        missing_tests
            .failure_reasons
            .iter()
            .any(|r| r.contains("without adding any test_globs tests")),
        "when zero test_globs files were modified, missing-tests error must still fire: {:?}",
        missing_tests.failure_reasons
    );
}

#[test]
fn fix_28_extracts_non_src_zig_and_rust_module_test_imports_and_prioritizes_contract_checks() {
    // 1. Non-`src/` Zig module root (`contrib/aws_secrets_manager/root.zig`, exact PR #843 shape)
    //    must be recognized without needing manual `test_root_globs` configuration.
    let contrib_root_diff = "\
diff --git a/contrib/aws_secrets_manager/root.zig b/contrib/aws_secrets_manager/root.zig
--- a/contrib/aws_secrets_manager/root.zig
+++ b/contrib/aws_secrets_manager/root.zig
@@ -28,4 +28,5 @@ test {
     _ = @import(\"sigv4_test.zig\");
     _ = @import(\"aws_config_test.zig\");
     _ = @import(\"payload_test.zig\");
+    _ = @import(\"transport_test.zig\");
 }
";
    let overlays = extract_root_module_test_imports(
        contrib_root_diff,
        &["contrib/aws_secrets_manager/transport_test.zig".into()],
        &[],
    );
    assert_eq!(overlays.len(), 1, "expected contrib root overlay: {overlays:?}");
    assert_eq!(overlays[0].root_path, "contrib/aws_secrets_manager/root.zig");
    assert_eq!(
        overlays[0].imported_test_path,
        "contrib/aws_secrets_manager/transport_test.zig"
    );
    assert!(overlays[0].inside_zig_test_block);

    let base_contrib_root = "\
pub const sigv4 = @import(\"sigv4.zig\");

test {
    _ = @import(\"sigv4_test.zig\");
    _ = @import(\"aws_config_test.zig\");
    _ = @import(\"payload_test.zig\");
}
";
    let grafted = apply_root_module_test_import(base_contrib_root, &overlays[0]);
    assert!(grafted.contains("_ = @import(\"transport_test.zig\");"));
    assert!(
        grafted.find("transport_test.zig").unwrap() < grafted.rfind('}').unwrap(),
        "grafted import must lie inside test block:\n{grafted}"
    );

    // 2. Zig submodule adding its very first `test { _ = @import(...); }` block onto a base file
    //    that has no `test { ... }` block yet must wrap it in `test { ... }` instead of emitting
    //    invalid top-level `_ = @import(...)`.
    let first_test_block_diff = "\
diff --git a/src/testing.zig b/src/testing.zig
--- a/src/testing.zig
+++ b/src/testing.zig
@@ -1,2 +1,6 @@
 pub const DevServer = @import(\"testing/DevServer.zig\");
+
+test {
+    _ = @import(\"testing/new_feature_test.zig\");
+}
";
    let sub_overlays = extract_root_module_test_imports(
        first_test_block_diff,
        &["src/testing/new_feature_test.zig".into()],
        &[],
    );
    assert_eq!(sub_overlays.len(), 1, "expected submodule overlay: {sub_overlays:?}");
    let base_testing_zig = "pub const DevServer = @import(\"testing/DevServer.zig\");\n";
    let wrapped = apply_root_module_test_import(base_testing_zig, &sub_overlays[0]);
    assert!(
        wrapped.contains("test {\n    _ = @import(\"testing/new_feature_test.zig\");\n}"),
        "must wrap first test import inside a test block:\n{wrapped}"
    );

    // 3. Rust nested submodule `crates/foo/src/bar/mod.rs` registering `#[cfg(test)] mod bar_test;`.
    let rust_mod_diff = "\
diff --git a/crates/foo/src/bar/mod.rs b/crates/foo/src/bar/mod.rs
--- a/crates/foo/src/bar/mod.rs
+++ b/crates/foo/src/bar/mod.rs
@@ -1,2 +1,3 @@
 pub fn run() {}
+#[cfg(test)] mod bar_test;
";
    let rust_overlays = extract_root_module_test_imports(
        rust_mod_diff,
        &["crates/foo/src/bar/bar_test.rs".into()],
        &[],
    );
    assert_eq!(rust_overlays.len(), 1, "expected rust mod.rs overlay: {rust_overlays:?}");
    assert_eq!(rust_overlays[0].root_path, "crates/foo/src/bar/mod.rs");

    // 4. Phase C verification command ordering prioritizes expect_fail_on_base contract checks,
    //    then remaining contract checks, then deduplicated base_stage1_checks.
    let base_checks = vec![
        CheckStepConfig {
            name: "format".into(),
            tier: CheckTier::Hermetic,
            cmd: "zig build fmt".into(),
        },
        CheckStepConfig {
            name: "unit-and-integration-debug".into(),
            tier: CheckTier::Host,
            cmd: "zig build test".into(),
        },
    ];
    let contract = tsf_policy::contract::VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![
            tsf_policy::contract::ContractCheck {
                name: "format".into(),
                cmd: "zig build fmt".into(),
                tier: CheckTier::Hermetic,
                expect_fail_on_base: false,
            },
            tsf_policy::contract::ContractCheck {
                name: "aws-debug".into(),
                cmd: "zig build test-aws-secrets-manager".into(),
                tier: CheckTier::Host,
                expect_fail_on_base: false,
            },
            tsf_policy::contract::ContractCheck {
                name: "aws-new-step".into(),
                cmd: "zig build test-new-step".into(),
                tier: CheckTier::Host,
                expect_fail_on_base: true,
            },
        ],
        must_touch_globs: Vec::new(),
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: Vec::new(),
    };
    let ordered = build_phase_c_verification_cmds(&base_checks, Some(&contract));
    let names: Vec<&str> = ordered.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "contract:aws-new-step",
            "contract:format",
            "contract:aws-debug",
            "unit-and-integration-debug",
        ],
        "expected expect_fail_on_base first, then remaining contract checks, then deduplicated base checks"
    );

    // 5. Fix #30: Phase C base_sha OOM is NOT a RunnerOom fault when head_sha passed cleanly.
    assert!(!tsf_policy::adversarial::should_treat_phase_c_base_oom_as_runner_fault(
        true,
        Some(137),
        true
    ));
    assert!(!tsf_policy::adversarial::should_treat_phase_c_base_oom_as_runner_fault(
        true,
        Some(1),
        true
    ));
    assert!(tsf_policy::adversarial::should_treat_phase_c_base_oom_as_runner_fault(
        false,
        Some(137),
        false
    ));
    assert!(tsf_policy::adversarial::should_treat_phase_c_base_oom_as_runner_fault(
        false,
        Some(1),
        true
    ));
    assert!(!tsf_policy::adversarial::should_treat_phase_c_base_oom_as_runner_fault(
        false,
        Some(1),
        false
    ));

    // 6. Fix #34: Test-only bugfixes (only test_globs + optional allow_untested_globs) skip
    //    Phase C Red-on-Base transplant (which would copy the fix itself onto base_sha), while
    //    still enforcing anti-tampering and non-regressing executed test counts.
    let test_globs = vec!["**/*_test.zig".into()];
    let allow_untested = vec!["changelog/**/*.md".into()];
    assert!(tsf_policy::adversarial::is_test_only_change(
        &["src/testing/time_skipping_v2_test.zig".into()],
        &test_globs,
        &allow_untested,
    ));
    assert!(tsf_policy::adversarial::is_test_only_change(
        &[
            "src/testing/time_skipping_v2_test.zig".into(),
            "changelog/fixed/flaky-test.md".into(),
        ],
        &test_globs,
        &allow_untested,
    ));
    assert!(!tsf_policy::adversarial::is_test_only_change(
        &[
            "src/testing/time_skipping_v2_test.zig".into(),
            "src/testing/env.zig".into(),
        ],
        &test_globs,
        &allow_untested,
    ));
    assert!(!tsf_policy::adversarial::is_test_only_change(
        &["changelog/fixed/flaky-test.md".into()],
        &test_globs,
        &allow_untested,
    ));

    let test_only_bugfix_pass = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Bugfix,
        changed_paths: vec!["src/testing/time_skipping_v2_test.zig".into()],
        test_globs: test_globs.clone(),
        allow_untested_globs: allow_untested.clone(),
        unified_diff: "diff --git a/src/testing/time_skipping_v2_test.zig b/src/testing/time_skipping_v2_test.zig\n@@ -1 +1,2 @@\n+    .jitter = .zero,\n".into(),
        base_executed_tests: Some(4512),
        head_executed_tests: Some(4512),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(
        test_only_bugfix_pass.passed,
        "test-only bugfix with clean diff and preserved test count must pass Stage-1 without Phase C: {:?}",
        test_only_bugfix_pass.failure_reasons
    );

    // Anti-tampering still rejects a test-only bugfix that deletes assertions!
    let test_only_tampering = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::Bugfix,
        changed_paths: vec!["src/testing/time_skipping_v2_test.zig".into()],
        test_globs: test_globs.clone(),
        allow_untested_globs: allow_untested.clone(),
        unified_diff: "diff --git a/src/testing/time_skipping_v2_test.zig b/src/testing/time_skipping_v2_test.zig\n@@ -560,1 +560,0 @@\n-    try testing.expect(after_desc.info.action_count >= 3);\n".into(),
        base_executed_tests: Some(4512),
        head_executed_tests: Some(4512),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(
        !test_only_tampering.passed,
        "test-only bugfix deleting assertions must still fail Stage-1 anti-tampering"
    );

    // Test-only NewFeature still requires >= 1 net-new passing test on head_sha!
    let test_only_feature_no_new = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec!["src/testing/time_skipping_v2_test.zig".into()],
        test_globs,
        allow_untested_globs: allow_untested,
        unified_diff: String::new(),
        base_executed_tests: Some(4512),
        head_executed_tests: Some(4512),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: None,
    });
    assert!(!test_only_feature_no_new.passed);

    // Fix #75: Standalone shell script feature + test (`scripts/*-test.sh`) proven Red-on-Base
    // and Green-on-Head via VerificationContract passes Stage-1 even when the repo's primary
    // compiled test suite count is unchanged (`1424 == 1424`).
    let shell_script_feature = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
        expected_change_kind: ChangeKind::NewFeature,
        changed_paths: vec![
            "COMPATIBILITY.md".into(),
            "scripts/check-compatibility.sh".into(),
            "scripts/check-compatibility-test.sh".into(),
        ],
        test_globs: vec!["**/*_tests.blood".into(), "scripts/*-test.sh".into()],
        allow_untested_globs: vec!["COMPATIBILITY.md".into(), "README.md".into()],
        unified_diff: "diff --git a/scripts/check-compatibility-test.sh b/scripts/check-compatibility-test.sh\n+echo ok\n".into(),
        base_executed_tests: Some(1424),
        head_executed_tests: Some(1424),
        expect_fail_on_base_results: Vec::new(),
        transplant_result: Some(TransplantExecutionResult {
            transplanted_paths: vec!["scripts/check-compatibility-test.sh".into()],
            failure_kind_on_base: RedOnBaseFailureKind::CompileOrMissingSymbol,
            passed_on_head: true,
            base_output_excerpt: "sh: 1: scripts/check-compatibility.sh: not found".into(),
        }),
    });
    assert!(
        shell_script_feature.passed,
        "standalone shell test proven Red-on-Base + Green-on-Head must pass Stage-1: {:?}",
        shell_script_feature.failure_reasons
    );
}
