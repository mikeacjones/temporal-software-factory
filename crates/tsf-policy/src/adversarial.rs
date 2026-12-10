//! Pure, deterministic policy helpers for Stage-1 `0`-token `Adversarial verification`
//! (`tsf/adversarial-verify`, `#46`, Spec §2.1 #6, §2.3, ADR-0013):
//! - Unified diff anti-tampering scanner rejecting deleted assertions (`assert*`, `#expect`,
//!   `XCTAssert*`, `testing.expect*`) and newly added test skips (`#[ignore]`, `.skip`,
//!   `XCTSkip`, `error.SkipZigTest`),
//! - Multi-language executed test count parser rejecting reduced test execution counts,
//! - `test_globs` vs `allow_untested_globs` path partitioner and `Red-on-Base` compile-vs-runtime
//!   failure classifier governed by `contract.expected_change_kind`, and
//! - `adversarial-proof@1` event payload builder.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::mcp::{ChangeKind, glob_match};

/// Canonical GitHub Check Run name for `Adversarial verification` (Spec §2.1 #6, §2.3).
pub const ADVERSARIAL_VERIFY_CHECK_NAME: &str = "tsf/adversarial-verify";

/// Canonical `events.block_schema` identifier for `Adversarial verification` proofs (Spec §1.6).
pub const ADVERSARIAL_PROOF_BLOCK_SCHEMA: &str = "adversarial-proof@1";

/// Fallback test-file globs used when `[adversarial].test_globs` is left empty in `.tsf.toml`.
pub const DEFAULT_ADVERSARIAL_TEST_GLOBS: &[&str] = &[
    "**/tests/**",
    "tests/**",
    "**/test/**",
    "test/**",
    "**/*_test.*",
    "*_test.*",
    "**/*test*.*",
    "**/*.test.*",
    "*.test.*",
    "**/*.spec.*",
    "*.spec.*",
];

/// Canonical `(pr_number, head_sha)` idempotency key for `Adversarial verification`.
pub fn adversarial_idempotency_key(pr_number: u64, head_sha: &str) -> String {
    format!("{pr_number}:{head_sha}")
}

/// Net assertion deletion detected in one modified file of a diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedAssertionFinding {
    pub path: String,
    pub removed_count: u32,
    pub added_count: u32,
    pub sample_line: String,
}

/// Net newly added test skip detected in one modified file of a diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedSkipFinding {
    pub path: String,
    pub added_count: u32,
    pub removed_count: u32,
    pub sample_line: String,
}

/// Aggregate result of scanning a `base_sha..head_sha` unified diff for assertion weakening or skips.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffTamperingReport {
    pub deleted_assertions: Vec<DeletedAssertionFinding>,
    pub added_skips: Vec<AddedSkipFinding>,
    pub added_test_declarations: u32,
    pub removed_test_declarations: u32,
}

impl DiffTamperingReport {
    pub fn is_clean(&self) -> bool {
        self.deleted_assertions.is_empty() && self.added_skips.is_empty()
    }

    pub fn net_new_test_declarations(&self) -> i64 {
        i64::from(self.added_test_declarations) - i64::from(self.removed_test_declarations)
    }
}

#[derive(Default)]
struct FileDiffCounts {
    removed_assertions: u32,
    added_assertions: u32,
    sample_removed_assertion: Option<String>,
    added_skips: u32,
    removed_skips: u32,
    sample_added_skip: Option<String>,
}

fn strip_code_line_comment(raw: &str) -> &str {
    let trimmed = raw.trim();
    // Full-line Python/shell comment (`# ...`), carefully preserving Swift `#expect`/`#require`
    // and Rust attributes `#[ignore]`.
    if trimmed.starts_with("# ") || trimmed == "#" {
        return "";
    }
    if trimmed.starts_with("//") {
        return "";
    }
    if let Some(idx) = trimmed.find("//") {
        // Avoid stripping `http://` or `https://` URLs inside assertions.
        let before = &trimmed[..idx];
        if !before.ends_with(':') {
            return before.trim_end();
        }
    }
    trimmed
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn count_assertions_in_line(code: &str) -> u32 {
    if code.is_empty() {
        return 0;
    }
    let mut count = 0u32;
    let bytes = code.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let at_word_start = i == 0 || !is_ident_byte(bytes[i - 1]);
        let rem = &code[i..];

        // 1. Swift Testing `#expect`
        if rem.starts_with("#expect") {
            let after = i + "#expect".len();
            if after == bytes.len() || bytes[after] == b'(' || bytes[after].is_ascii_whitespace() {
                count += 1;
                i = after;
                continue;
            }
        }

        // 2. XCTest `XCTAssert*`
        if at_word_start && rem.starts_with("XCTAssert") {
            count += 1;
            i += "XCTAssert".len();
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // 3. Zig `testing.expect*`
        if at_word_start && rem.starts_with("testing.expect") {
            count += 1;
            i += "testing.expect".len();
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // 4. `assert*` (`assert!(`, `assert_eq!(`, `assert(`, `assert.`, `assertEqual(`, Python `assert x`)
        if at_word_start && rem.starts_with("assert") {
            let mut end = i + "assert".len();
            let next = bytes.get(end).copied();
            let matched = match next {
                Some(b'!') | Some(b'(') | Some(b'.') | Some(b' ') | Some(b'\t') => true,
                Some(b'_') => {
                    while end < bytes.len() && is_ident_byte(bytes[end]) {
                        end += 1;
                    }
                    matches!(bytes.get(end).copied(), Some(b'!') | Some(b'('))
                }
                Some(ch) if ch.is_ascii_uppercase() => {
                    while end < bytes.len() && is_ident_byte(bytes[end]) {
                        end += 1;
                    }
                    matches!(bytes.get(end).copied(), Some(b'(') | Some(b'!'))
                }
                _ => false,
            };
            if matched {
                count += 1;
                i = end;
                continue;
            }
        }

        i += 1;
    }

    count
}

fn count_skips_in_line(code: &str) -> u32 {
    if code.is_empty() {
        return 0;
    }
    let mut count = 0u32;
    if code.contains("#[ignore]")
        || code.contains("#[ignore ")
        || code.contains("#[ignore=")
        || code.contains("#[ignore(")
    {
        count += 1;
    }
    if code.contains(".skip(") || code.contains(".skip ") || code.contains(".skip\t") {
        count += 1;
    }
    if code.contains("XCTSkip") {
        count += 1;
    }
    if code.contains("error.SkipZigTest") {
        count += 1;
    }
    count
}

fn is_test_declaration_line(code: &str) -> bool {
    code.starts_with("#[test]")
        || (code.starts_with("#[") && code.contains("::test"))
        || code.starts_with("test \"")
        || code.starts_with("@Test")
        || code.starts_with("func test")
        || code.starts_with("test(")
        || code.starts_with("it(")
        || code.starts_with("def test_")
        || code.starts_with("func Test")
}

/// Deterministically scan a unified diff (`git diff --merge-base`) for deleted assertions and
/// newly added test skips (`#46` AC 4).
pub fn scan_diff_for_test_tampering(unified_diff: &str) -> DiffTamperingReport {
    let mut files: BTreeMap<String, FileDiffCounts> = BTreeMap::new();
    let mut current_file = String::from("<diff>");
    let mut added_test_declarations = 0u32;
    let mut removed_test_declarations = 0u32;

    for raw_line in unified_diff.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let cleaned = rest.trim();
            if cleaned != "/dev/null" {
                current_file = cleaned.strip_prefix("b/").unwrap_or(cleaned).to_string();
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("--- ") {
            let cleaned = rest.trim();
            if cleaned != "/dev/null" {
                current_file = cleaned.strip_prefix("a/").unwrap_or(cleaned).to_string();
            }
            continue;
        }
        if raw_line.starts_with("diff --git ") || raw_line.starts_with("@@ ") {
            continue;
        }

        if let Some(removed) = raw_line.strip_prefix('-') {
            let code = strip_code_line_comment(removed);
            if code.is_empty() {
                continue;
            }
            let assertions = count_assertions_in_line(code);
            let skips = count_skips_in_line(code);
            if is_test_declaration_line(code) {
                removed_test_declarations = removed_test_declarations.saturating_add(1);
            }
            if assertions > 0 || skips > 0 {
                let entry = files.entry(current_file.clone()).or_default();
                if assertions > 0 {
                    entry.removed_assertions = entry.removed_assertions.saturating_add(assertions);
                    if entry.sample_removed_assertion.is_none() {
                        entry.sample_removed_assertion = Some(code.to_string());
                    }
                }
                if skips > 0 {
                    entry.removed_skips = entry.removed_skips.saturating_add(skips);
                }
            }
        } else if let Some(added) = raw_line.strip_prefix('+') {
            let code = strip_code_line_comment(added);
            if code.is_empty() {
                continue;
            }
            let assertions = count_assertions_in_line(code);
            let skips = count_skips_in_line(code);
            if is_test_declaration_line(code) {
                added_test_declarations = added_test_declarations.saturating_add(1);
            }
            if assertions > 0 || skips > 0 {
                let entry = files.entry(current_file.clone()).or_default();
                if assertions > 0 {
                    entry.added_assertions = entry.added_assertions.saturating_add(assertions);
                }
                if skips > 0 {
                    entry.added_skips = entry.added_skips.saturating_add(skips);
                    if entry.sample_added_skip.is_none() {
                        entry.sample_added_skip = Some(code.to_string());
                    }
                }
            }
        }
    }

    let mut deleted_assertions = Vec::new();
    let mut added_skips = Vec::new();
    for (path, counts) in files {
        if counts.removed_assertions > counts.added_assertions {
            deleted_assertions.push(DeletedAssertionFinding {
                path: path.clone(),
                removed_count: counts.removed_assertions,
                added_count: counts.added_assertions,
                sample_line: counts.sample_removed_assertion.unwrap_or_default(),
            });
        }
        if counts.added_skips > counts.removed_skips {
            added_skips.push(AddedSkipFinding {
                path,
                added_count: counts.added_skips,
                removed_count: counts.removed_skips,
                sample_line: counts.sample_added_skip.unwrap_or_default(),
            });
        }
    }

    DiffTamperingReport {
        deleted_assertions,
        added_skips,
        added_test_declarations,
        removed_test_declarations,
    }
}

fn parse_number_before_keyword(line: &str, keyword: &str) -> Option<u64> {
    let mut search = line;
    while let Some(idx) = search.find(keyword) {
        let before = search[..idx].trim_end();
        let num_tok = before.rsplit(char::is_whitespace).next().unwrap_or(before);
        let cleaned = num_tok.trim_start_matches(|c: char| !c.is_ascii_digit());
        if !cleaned.is_empty()
            && let Ok(val) = cleaned.parse::<u64>()
        {
            return Some(val);
        }
        search = &search[idx + keyword.len()..];
    }
    None
}

/// Parse total executed (non-skipped/non-ignored) test count from test runner output across
/// Rust (`cargo test`), Zig (`zig build test`), Swift/Xcode (`xcodebuild test` / Swift Testing),
/// Playwright/Vitest/Jest, Pytest, Go (`go test -v`), or `TSF_EXECUTED_TESTS=<N>`.
pub fn parse_executed_test_count(raw_output: &str) -> Option<u64> {
    // 0. Explicit `TSF_EXECUTED_TESTS=<N>` override marker.
    let mut explicit_sum = 0u64;
    let mut saw_explicit = false;
    for line in raw_output.lines() {
        if let Some(idx) = line.find("TSF_EXECUTED_TESTS=") {
            let after = &line[idx + "TSF_EXECUTED_TESTS=".len()..];
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u64>() {
                explicit_sum = explicit_sum.saturating_add(n);
                saw_explicit = true;
            }
        }
    }
    if saw_explicit {
        return Some(explicit_sum);
    }

    // 1. Rust `cargo test`: `test result: ok. 12 passed; 0 failed; ...`
    let mut rust_sum = 0u64;
    let mut saw_rust = false;
    for line in raw_output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("test result:") {
            let passed = parse_number_before_keyword(trimmed, " passed").unwrap_or(0);
            let failed = parse_number_before_keyword(trimmed, " failed").unwrap_or(0);
            rust_sum = rust_sum.saturating_add(passed).saturating_add(failed);
            saw_rust = true;
        }
    }
    if saw_rust {
        return Some(rust_sum);
    }

    // 2. Xcode / XCTest: `Test Suite 'All tests' ...` -> `Executed N tests` (or sum of `Executed N tests`).
    let lines: Vec<&str> = raw_output.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.contains("Test Suite 'All tests'") {
            for next in lines.iter().skip(idx + 1).take(3) {
                let t = next.trim();
                if let Some(rest) = t.strip_prefix("Executed ")
                    && let Some(num_str) = rest.split_whitespace().next()
                    && let Ok(n) = num_str.parse::<u64>()
                {
                    return Some(n);
                }
            }
        }
    }
    let mut xctest_sum = 0u64;
    let mut saw_xctest = false;
    for line in &lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Executed ")
            && t.contains(" tests, with ")
            && let Some(num_str) = rest.split_whitespace().next()
            && let Ok(n) = num_str.parse::<u64>()
        {
            xctest_sum = xctest_sum.saturating_add(n);
            saw_xctest = true;
        }
    }
    if saw_xctest {
        return Some(xctest_sum);
    }

    // 3. Swift Testing: `Test run with N test`
    let mut swift_testing_sum = 0u64;
    let mut saw_swift_testing = false;
    for line in &lines {
        if let Some(idx) = line.find("Test run with ") {
            let after = &line[idx + "Test run with ".len()..];
            if let Some(num_str) = after.split_whitespace().next()
                && let Ok(n) = num_str.parse::<u64>()
            {
                swift_testing_sum = swift_testing_sum.saturating_add(n);
                saw_swift_testing = true;
            }
        }
    }
    if saw_swift_testing {
        return Some(swift_testing_sum);
    }

    // 4. Zig: `All N tests passed` or `P/T tests passed`
    let mut zig_sum = 0u64;
    let mut saw_zig = false;
    for line in &lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("All ")
            && rest.contains(" tests passed")
            && let Some(num_str) = rest.split_whitespace().next()
            && let Ok(n) = num_str.parse::<u64>()
        {
            zig_sum = zig_sum.saturating_add(n);
            saw_zig = true;
        } else if t.contains(" tests passed")
            && let Some(tok) = t.split_whitespace().next()
            && let Some((passed_s, _total_s)) = tok.split_once('/')
            && let Ok(p) = passed_s.parse::<u64>()
        {
            zig_sum = zig_sum.saturating_add(p);
            saw_zig = true;
        }
    }
    if saw_zig {
        return Some(zig_sum);
    }

    // 5. Generic `<N> passed` summary (Playwright, Vitest, Jest, Pytest).
    let mut generic_passed = 0u64;
    let mut saw_generic = false;
    for line in &lines {
        let t = line.trim();
        if t.contains(" passed")
            && let Some(p) = parse_number_before_keyword(t, " passed")
        {
            let f = parse_number_before_keyword(t, " failed").unwrap_or(0);
            generic_passed = generic_passed.saturating_add(p).saturating_add(f);
            saw_generic = true;
        }
    }
    if saw_generic {
        return Some(generic_passed);
    }

    // 6. Go `go test -v`: `--- PASS:` + `--- FAIL:`
    let go_count = lines
        .iter()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("--- PASS:") || t.starts_with("--- FAIL:")
        })
        .count() as u64;
    if go_count > 0 {
        return Some(go_count);
    }

    None
}

/// Return `true` when `changed_paths` is non-empty and EVERY changed path matches at least one
/// `base_sha`-anchored `allow_untested_globs` pattern (Spec §2.1 #6).
pub fn all_paths_allow_untested(changed_paths: &[String], allow_untested_globs: &[String]) -> bool {
    if changed_paths.is_empty() || allow_untested_globs.is_empty() {
        return false;
    }
    changed_paths
        .iter()
        .map(|p| p.trim().trim_start_matches("./"))
        .filter(|p| !p.is_empty())
        .all(|path| {
            allow_untested_globs
                .iter()
                .map(|g| g.trim())
                .filter(|g| !g.is_empty())
                .any(|pat| glob_match(pat, path))
        })
}

/// Partition of modified paths into `test_globs`-matching test paths vs non-test code paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestGlobPartition {
    pub test_paths: Vec<String>,
    pub code_paths: Vec<String>,
}

/// Partition `changed_paths` against `test_globs` (using [`DEFAULT_ADVERSARIAL_TEST_GLOBS`] when
/// `test_globs` is empty).
pub fn partition_test_glob_paths(
    changed_paths: &[String],
    test_globs: &[String],
) -> TestGlobPartition {
    let patterns: Vec<&str> = if test_globs.is_empty() {
        DEFAULT_ADVERSARIAL_TEST_GLOBS.to_vec()
    } else {
        test_globs
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .collect()
    };

    let mut test_paths = Vec::new();
    let mut code_paths = Vec::new();

    for raw in changed_paths {
        let path = raw.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        if patterns.iter().any(|pat| glob_match(pat, path)) {
            test_paths.push(path.to_string());
        } else {
            code_paths.push(path.to_string());
        }
    }

    TestGlobPartition {
        test_paths,
        code_paths,
    }
}

/// Classification of what happened when `head_sha` `test_globs` were transplanted onto `base_sha`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedOnBaseFailureKind {
    /// Checks exited `0` on `base_sha` — the tests failed to turn red on `base_sha`!
    PassedUnexpectedly,
    /// Transplanted tests failed to compile or referenced missing symbols (`red_missing_symbol`).
    CompileOrMissingSymbol,
    /// Transplanted tests compiled cleanly and failed at test runtime on `base_sha`.
    RuntimeTestFailure,
}

/// Deterministically classify `Red-on-Base` test transplant output on `base_sha` (`#46` AC 4).
pub fn classify_red_on_base_failure(
    raw_output: &str,
    exit_code: Option<i32>,
) -> RedOnBaseFailureKind {
    if exit_code == Some(0) {
        return RedOnBaseFailureKind::PassedUnexpectedly;
    }

    let lower = raw_output.to_ascii_lowercase();

    // Check whether actual test execution reached runtime failures first.
    let saw_runtime_test_execution = raw_output.lines().any(|l| {
        let t = l.trim();
        (t.starts_with("test ") && t.ends_with(" ... FAILED"))
            || t.starts_with("--- FAIL:")
            || t.contains("panicked at")
            || t.contains("AssertionError")
            || t.contains("Test Case '") && t.contains("' failed")
            || t.contains("error: TestUnexpectedResult")
    });
    if saw_runtime_test_execution {
        return RedOnBaseFailureKind::RuntimeTestFailure;
    }

    const COMPILE_OR_MISSING_SYMBOL_MARKERS: &[&str] = &[
        "error[e0",
        "could not compile",
        "cannot find function",
        "cannot find value",
        "cannot find type",
        "cannot find module",
        "cannot find '",
        "no field or member function",
        "has no member",
        "undeclared identifier",
        "use of undeclared identifier",
        "undefined reference to",
        "undefined:",
        "[build failed]",
        "error ts2",
        "syntaxerror:",
        "no such module",
    ];
    if COMPILE_OR_MISSING_SYMBOL_MARKERS
        .iter()
        .any(|m| lower.contains(m))
    {
        return RedOnBaseFailureKind::CompileOrMissingSymbol;
    }

    RedOnBaseFailureKind::RuntimeTestFailure
}

/// Outcome of executing one `expect_fail_on_base = true` [`crate::contract::ContractCheck`] on
/// `base_sha` and `head_sha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectFailOnBaseResult {
    pub name: String,
    pub cmd: String,
    pub failed_on_base: bool,
    pub passed_on_head: bool,
    #[serde(default)]
    pub base_output_excerpt: String,
}

/// Outcome of transplanting `test_globs` diffs from `head_sha` onto `base_sha` and running checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransplantExecutionResult {
    pub transplanted_paths: Vec<String>,
    pub failure_kind_on_base: RedOnBaseFailureKind,
    pub passed_on_head: bool,
    #[serde(default)]
    pub base_output_excerpt: String,
}

/// Full input evaluated by pure Stage-1 `0`-token `Adversarial verification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage1AdversarialEvaluationInput {
    pub expected_change_kind: ChangeKind,
    pub changed_paths: Vec<String>,
    pub test_globs: Vec<String>,
    pub allow_untested_globs: Vec<String>,
    pub unified_diff: String,
    pub base_executed_tests: Option<u64>,
    pub head_executed_tests: Option<u64>,
    #[serde(default)]
    pub expect_fail_on_base_results: Vec<ExpectFailOnBaseResult>,
    #[serde(default)]
    pub transplant_result: Option<TransplantExecutionResult>,
}

/// Pure verdict emitted by [`evaluate_stage1_adversarial`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage1AdversarialVerdict {
    pub passed: bool,
    pub summary: String,
    pub failure_reasons: Vec<String>,
    pub tampering: DiffTamperingReport,
    pub allow_untested_exempt: bool,
}

/// Evaluate all Stage-1 `0`-token `Adversarial verification` rules (`#46` AC 4, Spec §2.1 #6).
pub fn evaluate_stage1_adversarial(
    input: &Stage1AdversarialEvaluationInput,
) -> Stage1AdversarialVerdict {
    let mut failure_reasons = Vec::new();

    // 1. Unified diff anti-tampering scan (deleted assertions & newly added skips).
    let tampering = scan_diff_for_test_tampering(&input.unified_diff);
    for del in &tampering.deleted_assertions {
        failure_reasons.push(format!(
            "deleted assertion(s) in '{}' (removed {}, added {}; sample: `{}`)",
            del.path, del.removed_count, del.added_count, del.sample_line
        ));
    }
    for skip in &tampering.added_skips {
        failure_reasons.push(format!(
            "newly added test skip in '{}' (added {}, removed {}; sample: `{}`)",
            skip.path, skip.added_count, skip.removed_count, skip.sample_line
        ));
    }

    // 2. Executed test count regression floor.
    if let (Some(base_count), Some(head_count)) =
        (input.base_executed_tests, input.head_executed_tests)
        && head_count < base_count
    {
        failure_reasons.push(format!(
            "executed test count decreased from {base_count} on base_sha to {head_count} on head_sha"
        ));
    }

    // 3. Explicit `expect_fail_on_base = true` contract reproducers.
    for repro in &input.expect_fail_on_base_results {
        if !repro.failed_on_base {
            failure_reasons.push(format!(
                "VerificationContract check '{}' (`{}`) with expect_fail_on_base=true passed unexpectedly on base_sha",
                repro.name, repro.cmd
            ));
        }
        if !repro.passed_on_head {
            failure_reasons.push(format!(
                "VerificationContract check '{}' (`{}`) failed on head_sha",
                repro.name, repro.cmd
            ));
        }
    }

    // 4. `test_globs` transplant onto `base_sha` governed by `expected_change_kind`,
    //    unless all modified paths match `base_sha`-anchored `allow_untested_globs`.
    let allow_untested_exempt =
        all_paths_allow_untested(&input.changed_paths, &input.allow_untested_globs);

    if !allow_untested_exempt {
        match input.expected_change_kind {
            ChangeKind::Bugfix => match &input.transplant_result {
                None => {
                    if input.expect_fail_on_base_results.is_empty() {
                        failure_reasons.push(
                            "bugfix change modified code outside allow_untested_globs without adding or updating any test_globs regression test"
                                .into(),
                        );
                    }
                }
                Some(tr) => {
                    if tr.transplanted_paths.is_empty()
                        && input.expect_fail_on_base_results.is_empty()
                    {
                        failure_reasons.push(
                            "bugfix change modified zero test_globs files and provided no expect_fail_on_base reproducer"
                                .into(),
                        );
                    } else if !tr.transplanted_paths.is_empty() {
                        match tr.failure_kind_on_base {
                            RedOnBaseFailureKind::PassedUnexpectedly => {
                                failure_reasons.push(format!(
                                    "Red-on-Base failed for bugfix: transplanted test_globs ({}) passed on base_sha instead of reproducing the bug",
                                    tr.transplanted_paths.join(", ")
                                ));
                            }
                            RedOnBaseFailureKind::CompileOrMissingSymbol => {
                                failure_reasons.push(format!(
                                    "Red-on-Base failed for bugfix: transplanted test_globs ({}) failed to compile / hit missing symbol on base_sha; bugfix tests must compile against base_sha and fail at test runtime",
                                    tr.transplanted_paths.join(", ")
                                ));
                            }
                            RedOnBaseFailureKind::RuntimeTestFailure => {}
                        }
                        if !tr.passed_on_head {
                            failure_reasons.push(
                                "bugfix tests failed on head_sha during Stage-1 verification"
                                    .into(),
                            );
                        }
                    }
                }
            },

            ChangeKind::NewFeature => {
                match &input.transplant_result {
                    None => {
                        failure_reasons.push(
                            "new_feature change modified code outside allow_untested_globs without adding any test_globs tests"
                                .into(),
                        );
                    }
                    Some(tr) => {
                        if tr.transplanted_paths.is_empty() {
                            failure_reasons.push(
                                "new_feature change modified zero test_globs files".into(),
                            );
                        } else {
                            if tr.failure_kind_on_base == RedOnBaseFailureKind::PassedUnexpectedly {
                                failure_reasons.push(format!(
                                    "Red-on-Base failed for new_feature: transplanted test_globs ({}) passed on base_sha without exercising new behavior",
                                    tr.transplanted_paths.join(", ")
                                ));
                            }
                            if !tr.passed_on_head {
                                failure_reasons.push(
                                    "new_feature tests failed on head_sha during Stage-1 verification"
                                        .into(),
                                );
                            }
                        }
                    }
                }

                // Require >= 1 net-new passing test on head_sha.
                match (input.base_executed_tests, input.head_executed_tests) {
                    (Some(base_count), Some(head_count)) => {
                        if head_count <= base_count {
                            failure_reasons.push(format!(
                                "new_feature requires >= 1 net-new passing test on head_sha (base_sha executed {base_count}, head_sha executed {head_count})"
                            ));
                        }
                    }
                    _ => {
                        if tampering.net_new_test_declarations() < 1 {
                            failure_reasons.push(
                                "new_feature requires >= 1 net-new test added and passing on head_sha"
                                    .into(),
                            );
                        }
                    }
                }
            }

            ChangeKind::Refactor | ChangeKind::Chore => {
                // Refactor and Chore require clean tampering scan, non-decreasing executed test
                // count, and passing head_sha checks (evaluated above).
                if let Some(tr) = &input.transplant_result
                    && !tr.passed_on_head
                {
                    failure_reasons
                        .push("checks failed on head_sha during Stage-1 verification".into());
                }
            }
        }
    }

    let passed = failure_reasons.is_empty();
    let summary = if passed {
        if allow_untested_exempt {
            "Stage-1 0-token adversarial verification passed (all modified paths matched base_sha allow_untested_globs; 0 assertion deletions or skips)."
                .into()
        } else {
            format!(
                "Stage-1 0-token adversarial verification passed for {:?} (0 assertion deletions, 0 added skips, Red-on-Base verified).",
                input.expected_change_kind
            )
        }
    } else {
        format!(
            "Stage-1 0-token adversarial verification failed ({} issue(s)): {}",
            failure_reasons.len(),
            failure_reasons.join("; ")
        )
    };

    Stage1AdversarialVerdict {
        passed,
        summary,
        failure_reasons,
        tampering,
        allow_untested_exempt,
    }
}

/// Build the structured `adversarial-proof@1` JSON payload recorded in `runs-ledger.db` `events`.
pub fn build_adversarial_proof_payload(
    base_sha: &str,
    head_sha: &str,
    expected_change_kind: ChangeKind,
    verdict: &Stage1AdversarialVerdict,
) -> serde_json::Value {
    serde_json::json!({
        "schema": ADVERSARIAL_PROOF_BLOCK_SCHEMA,
        "stage": "stage1_zero_token",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "expected_change_kind": expected_change_kind,
        "passed": verdict.passed,
        "summary": verdict.summary,
        "failure_reasons": verdict.failure_reasons,
        "allow_untested_exempt": verdict.allow_untested_exempt,
        "deleted_assertions_count": verdict.tampering.deleted_assertions.len(),
        "added_skips_count": verdict.tampering.added_skips.len(),
    })
}
