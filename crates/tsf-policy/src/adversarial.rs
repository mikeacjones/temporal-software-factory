//! Pure, deterministic policy helpers for Stage-1 `0`-token `Adversarial verification`
//! (`tsf/adversarial-verify`, `#46`, Spec §2.1 #6, §2.3, ADR-0013):
//! - Unified diff anti-tampering scanner rejecting deleted assertions (`assert*`, `#expect`,
//!   `XCTAssert*`, `testing.expect*`) and newly added test skips (`#[ignore]`, `.skip`,
//!   `XCTSkip`, `error.SkipZigTest`),
//! - Multi-language executed test count parser rejecting reduced test execution counts,
//! - `test_globs` vs `allow_untested_globs` path partitioner and `Red-on-Base` compile-vs-runtime
//!   failure classifier governed by `contract.expected_change_kind`, and
//! - `adversarial-proof@1` event payload builder.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::config::{
    AdversarialConfig, AdversarialProbeMode, AutonomyMode, CheckStepConfig, RunnerPool,
};
use crate::contract::{
    VerificationContract, render_contract_prompt_section, resolve_workitem_verification_contract,
};
use crate::implement::{
    CLARIFICATION_MARKER_PREFIX, MAX_PROMPT_PACKET_BYTES, PromptCommentInput, is_bot_status_comment,
};
use crate::mcp::{AdversarialProbeOutcome, AdversarialProbeProposal, ChangeKind, glob_match};
use crate::triage::sha256_hex;
use crate::truncate_utf8_bytes;
use crate::workitem::DEFAULT_OPERATOR_LOGIN;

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

/// Fallback root-module file globs scanned for standalone test registrations when
/// `[adversarial].test_root_globs` is empty (`#82`, Fix #28).
///
/// `extract_root_module_test_imports` strictly filters to lines that import or register a path
/// already present in `transplanted_test_paths`, so scanning any `.zig` / `.rs` module file
/// safely covers non-`src/` module roots (such as `contrib/<mod>/root.zig`) and submodules
/// (`mod.rs`, `src/testing.zig`) without ever transplanting production logic.
pub const DEFAULT_TEST_ROOT_GLOBS: &[&str] = &[
    "src/temporal.zig",
    "src/root.zig",
    "src/main.zig",
    "src/lib.rs",
    "src/main.rs",
    "**/src/temporal.zig",
    "**/src/root.zig",
    "**/src/main.zig",
    "**/src/lib.rs",
    "**/src/main.rs",
    "root.zig",
    "main.zig",
    "lib.rs",
    "main.rs",
    "mod.rs",
    "**/root.zig",
    "**/main.zig",
    "**/temporal.zig",
    "**/lib.rs",
    "**/main.rs",
    "**/mod.rs",
    "*.zig",
    "**/*.zig",
    "*.rs",
    "**/*.rs",
];

/// Order Phase C Red-on-Base verification commands so ticket-scoped `VerificationContract`
/// checks run BEFORE full-suite `base_stage1_checks` (`Fix #28`):
/// 1. `contract.verifications` with `expect_fail_on_base = true`
/// 2. remaining `contract.verifications`
/// 3. `base_stage1_checks` (deduplicated by trimmed `cmd`)
///
/// Because Phase C short-circuits on the first non-zero exit, running targeted contract test
/// commands (e.g. `zig build test-aws-secrets-manager`) first proves Red-on-Base in seconds
/// instead of waiting for unrelated full-suite builds, while still falling through to all
/// `base_stage1_checks` whenever every contract check passes on `base_sha`.
pub fn build_phase_c_verification_cmds(
    base_stage1_checks: &[CheckStepConfig],
    verification_contract: Option<&VerificationContract>,
) -> Vec<(String, String)> {
    let mut cmds: Vec<(String, String)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(contract) = verification_contract {
        for (idx, c) in contract.verifications.iter().enumerate() {
            if c.expect_fail_on_base {
                let norm = c.cmd.trim().to_string();
                if !norm.is_empty() && seen.insert(norm) {
                    cmds.push((format!("contract:{}", c.effective_name(idx)), c.cmd.clone()));
                }
            }
        }
        for (idx, c) in contract.verifications.iter().enumerate() {
            if !c.expect_fail_on_base {
                let norm = c.cmd.trim().to_string();
                if !norm.is_empty() && seen.insert(norm) {
                    cmds.push((format!("contract:{}", c.effective_name(idx)), c.cmd.clone()));
                }
            }
        }
    }

    for step in base_stage1_checks {
        let norm = step.cmd.trim().to_string();
        if !norm.is_empty() && seen.insert(norm) {
            cmds.push((step.name.clone(), step.cmd.clone()));
        }
    }

    cmds
}

/// Select the subset of `effective_checks` to run during Stage-1 `AdversarialVerify` (`#84`).
///
/// - When `stage1_check_names` is empty, returns all `effective_checks`.
/// - Otherwise returns matching checks in `effective_checks` order, falling back to all
///   `effective_checks` if none of the configured names match.
pub fn select_stage1_checks(
    effective_checks: &[CheckStepConfig],
    stage1_check_names: &[String],
) -> Vec<CheckStepConfig> {
    let wanted: BTreeSet<&str> = stage1_check_names
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if wanted.is_empty() {
        return effective_checks.to_vec();
    }
    let selected: Vec<CheckStepConfig> = effective_checks
        .iter()
        .filter(|c| wanted.contains(c.name.as_str()))
        .cloned()
        .collect();
    if selected.is_empty() {
        effective_checks.to_vec()
    } else {
        selected
    }
}

/// Deterministic SHA-256 hex digest of the selected Stage-1 `(name, cmd)` pairs so
/// `executed_test_count_cache` entries invalidate automatically whenever `.tsf.toml` checks
/// change (`#84`).
pub fn stage1_checks_hash(checks: &[CheckStepConfig]) -> String {
    let mut canonical = String::from("stage1-checks-v1\n");
    for check in checks {
        let _ = writeln!(
            &mut canonical,
            "{}:{}\0{}:{}",
            check.name.len(),
            check.name,
            check.cmd.len(),
            check.cmd
        );
    }
    sha256_hex(canonical.as_bytes())
}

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
        let rem = &bytes[i..];

        // 1. Swift Testing `#expect`
        if rem.starts_with(b"#expect") {
            let after = i + "#expect".len();
            if after == bytes.len() || bytes[after] == b'(' || bytes[after].is_ascii_whitespace() {
                count += 1;
                i = after;
                continue;
            }
        }

        // 2. XCTest `XCTAssert*`
        if at_word_start && rem.starts_with(b"XCTAssert") {
            count += 1;
            i += "XCTAssert".len();
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // 3. Zig `testing.expect*`
        if at_word_start && rem.starts_with(b"testing.expect") {
            count += 1;
            i += "testing.expect".len();
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // 4. `assert*` (`assert!(`, `assert_eq!(`, `assert(`, `assert.`, `assertEqual(`, Python `assert x`)
        if at_word_start && rem.starts_with(b"assert") {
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
        || code == "test {"
        || code.starts_with("test { ")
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

    // 4. Zig: `All N tests passed`, `P/T tests passed`, or
    //    `Build Summary: 178/178 steps succeeded; 1947/1959 tests passed (12 skipped)`.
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
        } else if let Some(idx) = t.find(" tests passed")
            && let Some(tok) = t[..idx].split_whitespace().last()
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

/// Returns `true` when `changed_paths` modifies at least one `test_globs` file and zero
/// non-test production code files outside `allow_untested_globs` (for example, a PR fixing
/// a flaky test file and optionally adding a changelog fragment).
///
/// For test-only changes, Stage-1 Phase C (`test_globs` transplant onto `base_sha`) is
/// meaningless because transplanting the modified test file(s) onto `base_sha` copies the
/// entire fix onto `base_sha`, making the transplanted tree identical to `head_sha`.
pub fn is_test_only_change(
    changed_paths: &[String],
    test_globs: &[String],
    allow_untested_globs: &[String],
) -> bool {
    let partition = partition_test_glob_paths(changed_paths, test_globs);
    !partition.test_paths.is_empty()
        && (partition.code_paths.is_empty()
            || all_paths_allow_untested(&partition.code_paths, allow_untested_globs))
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
            || t.contains("error: TestExpected")
            || t.contains("FAIL (Test")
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
        "no file named",
    ];
    if COMPILE_OR_MISSING_SYMBOL_MARKERS
        .iter()
        .any(|m| lower.contains(m))
    {
        return RedOnBaseFailureKind::CompileOrMissingSymbol;
    }

    RedOnBaseFailureKind::RuntimeTestFailure
}

/// Decide whether a non-zero exit during Stage-1 Phase C (`Red-on-Base` on `base_sha`)
/// should halt the Run as `RunnerFailureKind::RunnerOom` rather than count as a genuine
/// Red-on-Base failure on `base_sha`.
///
/// When `head_sha` already passed cleanly with zero OOM under the same runner memory limit
/// (`head_passed_without_oom == true`), an OOM / `SIGKILL` (`exit 137` or sticky container
/// cgroup `oom_kill`) while running transplanted tests or `expect_fail_on_base` checks on
/// `base_sha` reproduces the exact OOM / memory-budget bug that `head_sha` fixes (and
/// Docker's container-wide `OOMKilled` flag can also remain sticky from Phase B's
/// `expect_fail_on_base` check on `base_sha`). Escalating that as `RunnerOom` makes OOM
/// bugfix PRs impossible to verify. Only when `head_sha` itself did not pass cleanly without
/// OOM should a Phase C OOM be treated as a runner infrastructure fault.
pub fn should_treat_phase_c_base_oom_as_runner_fault(
    head_passed_without_oom: bool,
    exit_code: Option<i32>,
    container_oom_killed: bool,
) -> bool {
    if head_passed_without_oom {
        return false;
    }
    exit_code == Some(137) || container_oom_killed
}

/// A newly added inline test block extracted from a non-`test_globs` `.zig` or `.rs` source file
/// in a unified diff (`#82`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineTestAddition {
    pub path: String,
    pub snippet: String,
    #[serde(default)]
    pub anchor_before: Vec<String>,
    #[serde(default)]
    pub anchor_after: Vec<String>,
}

/// One added test-registration line in a root-module file (e.g. Zig `_ = @import("foo_test.zig");`
/// or Rust `mod foo_test;`) that registers one of `transplanted_test_paths` (`#82`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootTestImportOverlay {
    pub root_path: String,
    pub imported_test_path: String,
    pub added_line: String,
    #[serde(default)]
    pub anchor_before: Vec<String>,
    #[serde(default)]
    pub anchor_after: Vec<String>,
    #[serde(default)]
    pub inside_zig_test_block: bool,
}

fn update_brace_depth(line: &str, depth: &mut i32, saw_open_brace: &mut bool) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        let b = bytes[i];
        if !in_double && !in_single && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => {
                // Distinguish char literals (`'{'`, `'\''`) from Rust lifetimes (`'a`, `'static`).
                if (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                    || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'')
                {
                    in_single = true;
                }
            }
            b'{' => {
                *depth += 1;
                *saw_open_brace = true;
            }
            b'}' => {
                *depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
}

fn extract_zig_inline_tests_from_added_run(
    path: &str,
    added_lines: &[String],
    anchor_before: &[String],
    anchor_after: &[String],
    out: &mut Vec<InlineTestAddition>,
) {
    let mut i = 0usize;
    while i < added_lines.len() {
        let code = strip_code_line_comment(&added_lines[i]);
        let is_named = code.starts_with("test \"");
        let is_anon = code == "test {" || code.starts_with("test { ");
        if !is_named && !is_anon {
            i += 1;
            continue;
        }

        let start = i;
        let mut depth = 0i32;
        let mut saw_open = false;
        let mut end = None;
        while i < added_lines.len() {
            update_brace_depth(&added_lines[i], &mut depth, &mut saw_open);
            if saw_open && depth <= 0 {
                end = Some(i);
                i += 1;
                break;
            }
            i += 1;
        }

        if let Some(end_idx) = end {
            let block_lines = &added_lines[start..=end_idx];
            // Skip anonymous `test { _ = @import(...); }` registration-only blocks.
            if is_anon {
                let body_has_non_import = block_lines[1..block_lines.len().saturating_sub(1)]
                    .iter()
                    .map(|l| strip_code_line_comment(l))
                    .filter(|c| !c.is_empty())
                    .any(|c| !c.contains("@import(") && !c.contains("refAllDecls"));
                if !body_has_non_import && block_lines.len() > 2 {
                    continue;
                }
            }
            out.push(InlineTestAddition {
                path: path.to_string(),
                snippet: block_lines.join("\n"),
                anchor_before: anchor_before.to_vec(),
                anchor_after: anchor_after.to_vec(),
            });
        }
    }
}

fn is_rust_test_attr(code: &str) -> bool {
    code == "#[test]"
        || code.starts_with("#[test]")
        || (code.starts_with("#[") && code.contains("::test"))
}

fn extract_rust_inline_tests_from_added_run(
    path: &str,
    added_lines: &[String],
    anchor_before: &[String],
    anchor_after: &[String],
    out: &mut Vec<InlineTestAddition>,
) {
    let mut i = 0usize;
    while i < added_lines.len() {
        let code = strip_code_line_comment(&added_lines[i]);
        let is_cfg_test = code.starts_with("#[cfg(test)]");
        let is_test_fn = is_rust_test_attr(code);
        if !is_cfg_test && !is_test_fn {
            i += 1;
            continue;
        }

        let start = i;
        let mut depth = 0i32;
        let mut saw_open = false;
        let mut end = None;
        let mut aborted_semicolon = false;

        while i < added_lines.len() {
            let cur_code = strip_code_line_comment(&added_lines[i]);
            update_brace_depth(&added_lines[i], &mut depth, &mut saw_open);
            // Reject `#[cfg(test)]\nmod external_test;` declarations (handled by root-import overlay).
            if !saw_open && cur_code.ends_with(';') {
                aborted_semicolon = true;
                i += 1;
                break;
            }
            if saw_open && depth <= 0 {
                end = Some(i);
                i += 1;
                break;
            }
            i += 1;
        }

        if !aborted_semicolon && let Some(end_idx) = end {
            out.push(InlineTestAddition {
                path: path.to_string(),
                snippet: added_lines[start..=end_idx].join("\n"),
                anchor_before: anchor_before.to_vec(),
                anchor_after: anchor_after.to_vec(),
            });
        }
    }
}

/// Inspect unified diff hunks in non-`test_globs` `.zig` and `.rs` files and extract newly added
/// complete inline test blocks (`#82`):
/// - Zig: `test "..." { ... }` and `test { ... }` blocks,
/// - Rust: `#[cfg(test)] mod ... { ... }` blocks and `#[test]` / `#[tokio::test]` functions.
pub fn extract_added_inline_test_blocks(
    unified_diff: &str,
    test_globs: &[String],
) -> Vec<InlineTestAddition> {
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

    let mut out = Vec::new();
    let mut current_file: Option<String> = None;
    let mut pre_context: Vec<String> = Vec::new();
    let mut pending_added: Vec<String> = Vec::new();
    let mut pending_anchor_before: Vec<String> = Vec::new();
    let mut pending_anchor_after: Vec<String> = Vec::new();
    let mut collecting_after = false;

    let flush_pending = |file_opt: &Option<String>,
                         added: &mut Vec<String>,
                         before: &mut Vec<String>,
                         after: &mut Vec<String>,
                         results: &mut Vec<InlineTestAddition>| {
        if added.is_empty() {
            return;
        }
        if let Some(path) = file_opt {
            if path.ends_with(".zig") {
                extract_zig_inline_tests_from_added_run(path, added, before, after, results);
            } else if path.ends_with(".rs") {
                extract_rust_inline_tests_from_added_run(path, added, before, after, results);
            }
        }
        added.clear();
        before.clear();
        after.clear();
    };

    for raw_line in unified_diff.lines() {
        if raw_line.starts_with("diff --git ") {
            flush_pending(
                &current_file,
                &mut pending_added,
                &mut pending_anchor_before,
                &mut pending_anchor_after,
                &mut out,
            );
            collecting_after = false;
            pre_context.clear();
            current_file = None;
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let cleaned = rest.trim();
            if cleaned == "/dev/null" {
                current_file = None;
            } else {
                let path = cleaned.strip_prefix("b/").unwrap_or(cleaned);
                let is_test_file = patterns.iter().any(|pat| glob_match(pat, path));
                if !is_test_file && (path.ends_with(".zig") || path.ends_with(".rs")) {
                    current_file = Some(path.to_string());
                } else {
                    current_file = None;
                }
            }
            continue;
        }
        if raw_line.starts_with("--- ") {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            flush_pending(
                &current_file,
                &mut pending_added,
                &mut pending_anchor_before,
                &mut pending_anchor_after,
                &mut out,
            );
            collecting_after = false;
            pre_context.clear();
            continue;
        }

        if current_file.is_none() {
            continue;
        }

        if let Some(added) = raw_line.strip_prefix('+') {
            if collecting_after {
                flush_pending(
                    &current_file,
                    &mut pending_added,
                    &mut pending_anchor_before,
                    &mut pending_anchor_after,
                    &mut out,
                );
                collecting_after = false;
            }
            if pending_added.is_empty() {
                pending_anchor_before = pre_context.clone();
            }
            pending_added.push(added.to_string());
        } else if raw_line.starts_with('-') {
            if !pending_added.is_empty() {
                flush_pending(
                    &current_file,
                    &mut pending_added,
                    &mut pending_anchor_before,
                    &mut pending_anchor_after,
                    &mut out,
                );
                collecting_after = false;
            }
            pre_context.clear();
        } else if let Some(ctx_line) = raw_line.strip_prefix(' ') {
            if !pending_added.is_empty() {
                collecting_after = true;
                if pending_anchor_after.len() < 3 {
                    pending_anchor_after.push(ctx_line.to_string());
                }
            }
            pre_context.push(ctx_line.to_string());
            if pre_context.len() > 3 {
                pre_context.remove(0);
            }
        }
    }

    flush_pending(
        &current_file,
        &mut pending_added,
        &mut pending_anchor_before,
        &mut pending_anchor_after,
        &mut out,
    );

    out
}

fn normalize_rel_path(base_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in base_dir.split('/').chain(rel.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn extract_zig_import_target(code: &str) -> Option<&str> {
    let idx = code.find("@import(\"")?;
    let after = &code[idx + "@import(\"".len()..];
    let end = after.find('"')?;
    Some(&after[..end])
}

fn extract_rust_mod_ident(code: &str) -> Option<&str> {
    let mut rest = code.trim();
    if let Some(r) = rest.strip_prefix("#[cfg(test)]") {
        rest = r.trim_start();
    }
    if let Some(r) = rest.strip_prefix("pub(") {
        let close = r.find(')')?;
        rest = r[close + 1..].trim_start();
    } else if let Some(r) = rest.strip_prefix("pub ") {
        rest = r.trim_start();
    }
    let after_mod = rest.strip_prefix("mod ")?.trim_start();
    let ident = after_mod.strip_suffix(';')?.trim();
    if !ident.is_empty() && ident.bytes().all(is_ident_byte) {
        Some(ident)
    } else {
        None
    }
}

fn is_root_module_candidate(path: &str, test_root_globs: &[String]) -> bool {
    let custom_hit = test_root_globs
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .any(|pat| glob_match(pat, path));
    custom_hit
        || DEFAULT_TEST_ROOT_GLOBS
            .iter()
            .any(|pat| glob_match(pat, path))
}

/// Find added lines in modified root-module files (matching `test_root_globs` or
/// [`DEFAULT_TEST_ROOT_GLOBS`]) that register one of `transplanted_test_paths` (`#82`):
/// - Zig: `_ = @import("..._test.zig");` / `@import("..._test.zig")`
/// - Rust: `mod foo_test;` / `pub mod foo_test;`
pub fn extract_root_module_test_imports(
    unified_diff: &str,
    transplanted_test_paths: &[String],
    test_root_globs: &[String],
) -> Vec<RootTestImportOverlay> {
    if transplanted_test_paths.is_empty() {
        return Vec::new();
    }
    let normalized_transplanted: Vec<String> = transplanted_test_paths
        .iter()
        .map(|p| p.trim().trim_start_matches("./").to_string())
        .filter(|p| !p.is_empty())
        .collect();
    let transplanted_set: BTreeSet<&str> = normalized_transplanted
        .iter()
        .map(String::as_str)
        .collect();

    let mut overlays: Vec<RootTestImportOverlay> = Vec::new();
    let mut current_file: Option<String> = None;
    let mut pre_context: Vec<String> = Vec::new();
    let mut in_zig_test_block = false;
    let mut pending_indices: Vec<usize> = Vec::new();
    let mut pending_after: Vec<String> = Vec::new();
    let mut collecting_after = false;

    let finalize_after = |overlays: &mut [RootTestImportOverlay],
                          indices: &mut Vec<usize>,
                          after: &mut Vec<String>| {
        if !indices.is_empty() && !after.is_empty() {
            for &idx in indices.iter() {
                if let Some(ov) = overlays.get_mut(idx) {
                    ov.anchor_after = after.clone();
                }
            }
        }
        indices.clear();
        after.clear();
    };

    for raw_line in unified_diff.lines() {
        if raw_line.starts_with("diff --git ") {
            finalize_after(&mut overlays, &mut pending_indices, &mut pending_after);
            collecting_after = false;
            pre_context.clear();
            in_zig_test_block = false;
            current_file = None;
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let cleaned = rest.trim();
            if cleaned == "/dev/null" {
                current_file = None;
            } else {
                let path = cleaned.strip_prefix("b/").unwrap_or(cleaned);
                if !transplanted_set.contains(path)
                    && is_root_module_candidate(path, test_root_globs)
                {
                    current_file = Some(path.to_string());
                } else {
                    current_file = None;
                }
            }
            continue;
        }
        if raw_line.starts_with("--- ") {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            finalize_after(&mut overlays, &mut pending_indices, &mut pending_after);
            collecting_after = false;
            pre_context.clear();
            // Hunk header may include trailing context like `@@ -40,4 +40,5 @@ test {`.
            in_zig_test_block = raw_line.contains("@@ test {") || raw_line.contains("@@ test \"");
            continue;
        }

        let Some(ref root_path) = current_file else {
            continue;
        };

        if let Some(added) = raw_line.strip_prefix('+') {
            if collecting_after {
                finalize_after(&mut overlays, &mut pending_indices, &mut pending_after);
                collecting_after = false;
            }
            let code = strip_code_line_comment(added);
            if code.is_empty() {
                continue;
            }
            if code == "test {" || code.starts_with("test { ") {
                in_zig_test_block = true;
            }
            let root_dir = root_path
                .rsplit_once('/')
                .map(|(dir, _)| dir)
                .unwrap_or("");

            let matched_test_path: Option<String> = if root_path.ends_with(".zig") {
                extract_zig_import_target(code).and_then(|import_rel| {
                    let resolved = normalize_rel_path(root_dir, import_rel);
                    if transplanted_set.contains(resolved.as_str()) {
                        Some(resolved)
                    } else {
                        normalized_transplanted
                            .iter()
                            .find(|tp| {
                                tp.as_str() == import_rel
                                    || tp.ends_with(&format!("/{import_rel}"))
                            })
                            .cloned()
                    }
                })
            } else if root_path.ends_with(".rs") {
                extract_rust_mod_ident(code).and_then(|ident| {
                    let cand1 = normalize_rel_path(root_dir, &format!("{ident}.rs"));
                    let cand2 = normalize_rel_path(root_dir, &format!("{ident}/mod.rs"));
                    if transplanted_set.contains(cand1.as_str()) {
                        Some(cand1)
                    } else if transplanted_set.contains(cand2.as_str()) {
                        Some(cand2)
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            if let Some(imported_test_path) = matched_test_path {
                let inside_zig = root_path.ends_with(".zig")
                    && (in_zig_test_block
                        || pre_context.iter().any(|l| {
                            let t = l.trim();
                            t.starts_with("test {")
                                || t.starts_with("_ = @import(")
                                || t.contains("refAllDecls")
                        }));
                overlays.push(RootTestImportOverlay {
                    root_path: root_path.clone(),
                    imported_test_path,
                    added_line: added.to_string(),
                    anchor_before: pre_context.clone(),
                    anchor_after: Vec::new(),
                    inside_zig_test_block: inside_zig,
                });
                pending_indices.push(overlays.len() - 1);
            }
        } else if raw_line.starts_with('-') {
            if !pending_indices.is_empty() {
                finalize_after(&mut overlays, &mut pending_indices, &mut pending_after);
                collecting_after = false;
            }
            pre_context.clear();
        } else if let Some(ctx_line) = raw_line.strip_prefix(' ') {
            let trimmed = ctx_line.trim();
            if trimmed == "test {" || trimmed.starts_with("test { ") {
                in_zig_test_block = true;
            } else if trimmed == "}" {
                // Keep `in_zig_test_block` intact for any pending overlays that preceded `}`,
                // then clear once we pass it.
                if !pending_indices.is_empty() {
                    collecting_after = true;
                    if pending_after.len() < 3 {
                        pending_after.push(ctx_line.to_string());
                    }
                }
                in_zig_test_block = false;
                pre_context.push(ctx_line.to_string());
                if pre_context.len() > 3 {
                    pre_context.remove(0);
                }
                continue;
            }

            if !pending_indices.is_empty() {
                collecting_after = true;
                if pending_after.len() < 3 {
                    pending_after.push(ctx_line.to_string());
                }
            }
            pre_context.push(ctx_line.to_string());
            if pre_context.len() > 3 {
                pre_context.remove(0);
            }
        }
    }

    finalize_after(&mut overlays, &mut pending_indices, &mut pending_after);
    overlays
}

fn find_unique_subslice(haystack: &[&str], needle: &[String]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut found = None;
    for start in 0..=haystack.len() - needle.len() {
        if haystack[start..start + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(h, n)| *h == n.as_str())
        {
            if found.is_some() {
                return None; // ambiguous
            }
            found = Some(start);
        }
    }
    found
}

fn insert_snippet_at_line(base_content: &str, insert_idx: usize, snippet: &str) -> String {
    let mut lines: Vec<&str> = base_content.lines().collect();
    let snippet_lines: Vec<&str> = snippet.lines().collect();
    let idx = insert_idx.min(lines.len());
    lines.splice(idx..idx, snippet_lines);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn is_line_inside_zig_test_block(lines: &[&str], insert_idx: usize) -> bool {
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed == "test {" || trimmed.starts_with("test { ") {
            let mut depth = 0i32;
            let mut saw_open = false;
            let mut j = i;
            while j < lines.len() {
                update_brace_depth(lines[j], &mut depth, &mut saw_open);
                if saw_open && depth <= 0 {
                    if insert_idx > i && insert_idx <= j {
                        return true;
                    }
                    i = j;
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }
    false
}

/// Deterministically graft a [`RootTestImportOverlay`] line onto `base_content` (`#82`).
pub fn apply_root_module_test_import(
    base_content: &str,
    overlay: &RootTestImportOverlay,
) -> String {
    let needle_trimmed = overlay.added_line.trim();
    if base_content.lines().any(|l| l.trim() == needle_trimmed) {
        return base_content.to_string();
    }

    let lines: Vec<&str> = base_content.lines().collect();

    // 1. Exact anchor_before match (when inside a Zig `test { ... }` block, require the
    //    matched insertion point to actually lie inside an existing `test { ... }` block so
    //    we never emit bare `_ = @import(...)` at container top level when the PR added the
    //    file's very first `test { ... }` block).
    if let Some(pos) = find_unique_subslice(&lines, &overlay.anchor_before) {
        let insert_idx = pos + overlay.anchor_before.len();
        if !overlay.inside_zig_test_block || is_line_inside_zig_test_block(&lines, insert_idx) {
            return insert_snippet_at_line(base_content, insert_idx, &overlay.added_line);
        }
    }

    // 2. Exact anchor_after match.
    if let Some(pos) = find_unique_subslice(&lines, &overlay.anchor_after)
        && (!overlay.inside_zig_test_block || is_line_inside_zig_test_block(&lines, pos))
    {
        return insert_snippet_at_line(base_content, pos, &overlay.added_line);
    }

    // 3. Zig `test { ... }` block insertion fallback.
    if overlay.inside_zig_test_block {
        let mut best_close: Option<usize> = None;
        let mut i = 0usize;
        while i < lines.len() {
            let trimmed = lines[i].trim();
            if trimmed == "test {" || trimmed.starts_with("test { ") {
                let mut depth = 0i32;
                let mut saw_open = false;
                let mut has_import = false;
                let mut j = i;
                while j < lines.len() {
                    if lines[j].contains("@import(") || lines[j].contains("refAllDecls") {
                        has_import = true;
                    }
                    update_brace_depth(lines[j], &mut depth, &mut saw_open);
                    if saw_open && depth <= 0 {
                        if has_import || best_close.is_none() {
                            best_close = Some(j);
                        }
                        i = j;
                        break;
                    }
                    j += 1;
                }
            }
            i += 1;
        }
        if let Some(close_idx) = best_close {
            return insert_snippet_at_line(base_content, close_idx, &overlay.added_line);
        }
        let mut out = base_content.to_string();
        if !out.ends_with('\n') && !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(&mut out, "\ntest {{\n{}\n}}", overlay.added_line);
        return out;
    }

    // 4. Top-level append fallback (e.g., Rust `mod foo_test;`).
    let mut out = base_content.to_string();
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    let _ = writeln!(&mut out, "{}", overlay.added_line);
    out
}

/// Deterministically graft a newly added [`InlineTestAddition`] onto `base_content` (`#82`).
pub fn apply_inline_test_addition(base_content: &str, addition: &InlineTestAddition) -> String {
    if base_content.contains(&addition.snippet) {
        return base_content.to_string();
    }

    let lines: Vec<&str> = base_content.lines().collect();

    // 1. Exact anchor_before match.
    if let Some(pos) = find_unique_subslice(&lines, &addition.anchor_before) {
        return insert_snippet_at_line(
            base_content,
            pos + addition.anchor_before.len(),
            &addition.snippet,
        );
    }

    // 2. Exact anchor_after match.
    if let Some(pos) = find_unique_subslice(&lines, &addition.anchor_after) {
        return insert_snippet_at_line(base_content, pos, &addition.snippet);
    }

    // 3. For Rust `#[test]` functions (not wrapped in `#[cfg(test)]`), insert inside an existing
    //    `#[cfg(test)]` module block if present so `use super::*;` and test helpers remain in scope.
    if addition.path.ends_with(".rs") && !addition.snippet.trim_start().starts_with("#[cfg(test)]")
    {
        let mut i = 0usize;
        while i < lines.len() {
            if lines[i].trim().starts_with("#[cfg(test)]") {
                let mut depth = 0i32;
                let mut saw_open = false;
                let mut j = i;
                while j < lines.len() {
                    update_brace_depth(lines[j], &mut depth, &mut saw_open);
                    if saw_open && depth <= 0 {
                        return insert_snippet_at_line(base_content, j, &addition.snippet);
                    }
                    j += 1;
                }
            }
            i += 1;
        }
    }

    // 4. Append at EOF (works for Zig top-level `test "..." { ... }` and Rust `#[cfg(test)] mod`).
    let mut out = base_content.to_string();
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    let _ = writeln!(&mut out, "\n{}", addition.snippet);
    out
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
    //    unless all modified paths match `base_sha`-anchored `allow_untested_globs`,
    //    or the PR is a test-only change (only `test_globs` + optional `allow_untested_globs`,
    //    where transplanting `test_globs` onto `base_sha` literally copies the fix itself).
    let allow_untested_exempt =
        all_paths_allow_untested(&input.changed_paths, &input.allow_untested_globs);
    let test_only_change = is_test_only_change(
        &input.changed_paths,
        &input.test_globs,
        &input.allow_untested_globs,
    );
    // When Phase A static diff tampering short-circuits Stage-1 BEFORE Phase C runs
    // (`transplant_result == None`), do not emit a misleading "without adding any test_globs
    // tests" error if the PR actually modified `test_globs` files — only report the true
    // Phase-A tampering findings.
    let phase_c_short_circuited_by_tampering = !tampering.is_clean()
        && input.transplant_result.is_none()
        && !partition_test_glob_paths(&input.changed_paths, &input.test_globs)
            .test_paths
            .is_empty();

    if !allow_untested_exempt {
        match input.expected_change_kind {
            ChangeKind::Bugfix => {
                if !test_only_change {
                    match &input.transplant_result {
                        None => {
                            if input.expect_fail_on_base_results.is_empty()
                                && !phase_c_short_circuited_by_tampering
                            {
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
                    }
                }
            }

            ChangeKind::NewFeature => {
                let valid_expect_fail = !input.expect_fail_on_base_results.is_empty()
                    && input
                        .expect_fail_on_base_results
                        .iter()
                        .all(|r| r.failed_on_base && r.passed_on_head);
                let inline_additions =
                    extract_added_inline_test_blocks(&input.unified_diff, &input.test_globs);
                let has_inline_tests = !inline_additions.is_empty();

                if !test_only_change {
                    match &input.transplant_result {
                        None => {
                            if input.expect_fail_on_base_results.is_empty()
                                && !has_inline_tests
                                && !phase_c_short_circuited_by_tampering
                            {
                                failure_reasons.push(
                                    "new_feature change modified code outside allow_untested_globs without adding any test_globs tests"
                                        .into(),
                                );
                            }
                        }
                        Some(tr) => {
                            if tr.transplanted_paths.is_empty() {
                                if input.expect_fail_on_base_results.is_empty() && !has_inline_tests {
                                    failure_reasons
                                        .push("new_feature change modified zero test_globs files".into());
                                } else if !tr.passed_on_head {
                                    failure_reasons.push(
                                        "new_feature tests failed on head_sha during Stage-1 verification"
                                            .into(),
                                    );
                                }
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
                }

                // Require >= 1 net-new passing test on head_sha (unless an explicit
                // `expect_fail_on_base` contract verification already proved new behavior
                // failed on `base_sha` and passed on `head_sha`, `#82`, OR standalone script
                // tests such as `scripts/*-test.sh` proved Red-on-Base + Green-on-Head via
                // VerificationContract without decreasing the repo's primary test count, Fix #75).
                let standalone_script_red_on_base_proven = input.transplant_result.as_ref().is_some_and(|tr| {
                    tr.passed_on_head
                        && tr.failure_kind_on_base != RedOnBaseFailureKind::PassedUnexpectedly
                        && !tr.transplanted_paths.is_empty()
                        && tr.transplanted_paths.iter().all(|p| {
                            let lower = p.trim().to_ascii_lowercase();
                            lower.ends_with(".sh")
                                || lower.ends_with(".bash")
                                || lower.ends_with(".zsh")
                        })
                });
                if !valid_expect_fail && !standalone_script_red_on_base_proven {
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

// ── Stage-2 Cross-Family Cold `Adversarial verification` (`#52`, Spec §2.1 #6, ADR-0013) ────

/// Fallback UI file globs inspected when `.tsf.toml` `[evidence].require_pr_screenshots_on_globs`
/// is empty so UI-touching diffs still enable read-only runtime probing (`#52` AC 1).
pub const DEFAULT_STAGE2_UI_PROBE_GLOBS: &[&str] = &[
    "**/*View.swift",
    "*View.swift",
    "**/*ViewController.swift",
    "**/*.storyboard",
    "**/*.xib",
    "**/*.tsx",
    "*.tsx",
    "**/*.jsx",
    "*.jsx",
    "**/*.vue",
    "*.vue",
    "**/*.svelte",
    "*.svelte",
    "**/ui/**/*.rs",
    "**/*.html",
    "*.html",
    "**/*.css",
    "*.css",
];

/// Read-only live Simulator (`MobileBuildMCP`) tool whitelist granted to Stage-2 cold
/// `AdversarialVerify` on UI-touching `macos-xcode` diffs (excluding project-mutating / archive-export tools).
pub const READ_ONLY_SIMULATOR_MCP_TOOLS: &[&str] = &[
    "list_simulators",
    "boot_sim",
    "install_app_sim",
    "launch_app_sim",
    "launch_app",
    "stop_app_sim",
    "describe_ui",
    "screenshot",
    "tap",
    "type_text",
    "swipe",
    "gesture",
    "key_press",
    "button",
    "open_url_sim",
    "get_app_logs",
];

/// Read-only headless Playwright runtime inspection tool whitelist granted to Stage-2 cold
/// `AdversarialVerify` on UI-touching Linux/web diffs.
pub const READ_ONLY_PLAYWRIGHT_MCP_TOOLS: &[&str] = &[
    "browser_navigate",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_press_key",
    "browser_select_option",
    "browser_hover",
    "browser_wait_for",
    "browser_console_messages",
    "browser_network_requests",
    "browser_take_screenshot",
];

/// Determine whether Stage-2 cross-family cold `Adversarial verification` must run after Stage 1
/// passes (`#52` AC 1, Spec §2.1 #6, ADR-0012):
/// - Requires `[adversarial].enabled == true`,
/// - Skips pure `allow_untested_globs` documentation-only diffs (`all_paths_allow_untested == true`),
/// - Runs when `probe == Always` or (`probe == AutonomousOnly` and `autonomy_mode == AutonomousSquash`).
pub fn should_run_stage2_adversarial_probe(
    adversarial_cfg: Option<&AdversarialConfig>,
    autonomy_mode: AutonomyMode,
    all_paths_allow_untested: bool,
) -> bool {
    let Some(cfg) = adversarial_cfg else {
        return false;
    };
    if !cfg.enabled || all_paths_allow_untested {
        return false;
    }
    match cfg.probe {
        AdversarialProbeMode::Always => true,
        AdversarialProbeMode::AutonomousOnly => autonomy_mode == AutonomyMode::AutonomousSquash,
        AdversarialProbeMode::Never => false,
    }
}

/// Read-only live UI runtime tool grant computed for Stage-2 cold `AdversarialVerify` (`#52` AC 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage2UiRuntimeToolGrant {
    #[default]
    None,
    SimulatorReadOnly,
    PlaywrightReadOnly,
}

impl Stage2UiRuntimeToolGrant {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SimulatorReadOnly => "simulator_read_only",
            Self::PlaywrightReadOnly => "playwright_read_only",
        }
    }
}

/// Result of inspecting modified paths for Stage-2 live UI runtime probing (`#52` AC 1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage2UiProbeDetection {
    pub grant: Stage2UiRuntimeToolGrant,
    pub matched_ui_paths: Vec<String>,
}

/// Detect whether `changed_paths` touch UI globs (`[evidence].require_pr_screenshots_on_globs`, or
/// [`DEFAULT_STAGE2_UI_PROBE_GLOBS`] when `require_pr_screenshots_on_globs` is empty), granting
/// read-only Simulator (`MobileBuildMCP`/`AXe`) tools on `MacosXcode` and read-only headless
/// Playwright tools on Linux pools (`#52` AC 1).
pub fn detect_stage2_ui_runtime_tools(
    changed_paths: &[String],
    require_pr_screenshots_on_globs: &[String],
    pool: RunnerPool,
) -> Stage2UiProbeDetection {
    let patterns: Vec<&str> = if require_pr_screenshots_on_globs.is_empty() {
        DEFAULT_STAGE2_UI_PROBE_GLOBS.to_vec()
    } else {
        require_pr_screenshots_on_globs
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .collect()
    };

    let mut matched_ui_paths = Vec::new();
    for raw_path in changed_paths {
        let path = raw_path.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        let repo_stripped = path.split_once('/').map(|(_, rest)| rest);
        if patterns.iter().any(|pat| {
            glob_match(pat, path) || repo_stripped.is_some_and(|sub| glob_match(pat, sub))
        }) {
            matched_ui_paths.push(path.to_string());
        }
    }

    let grant = if matched_ui_paths.is_empty() {
        Stage2UiRuntimeToolGrant::None
    } else if pool == RunnerPool::MacosXcode {
        Stage2UiRuntimeToolGrant::SimulatorReadOnly
    } else {
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly
    };

    Stage2UiProbeDetection {
        grant,
        matched_ui_paths,
    }
}

/// Origin metadata permitted across the Stage-2 cold `Adversarial verification` read barrier.
///
/// Physically excludes `<project>/discoveries`, `<project>/ci-health`, `prior_attempts`,
/// prior review threads, and generator PR prose (`Spec §1.5`, `§2.1 #6`, `#52` AC 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Stage2AdversarialOrigin {
    Delivery {
        issue_number: u64,
        issue_title: String,
        issue_body: String,
        #[serde(default)]
        comments: Vec<PromptCommentInput>,
    },
    StandalonePr {
        pr_number: u64,
        pr_title: String,
        pr_author: String,
        #[serde(default)]
        pr_author_is_bot: bool,
        #[serde(default)]
        pr_body: String,
    },
}

/// Input to [`build_stage2_adversarial_prompt_packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage2AdversarialPromptInput {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    pub base_branch: String,
    pub base_sha: String,
    pub head_branch: String,
    pub head_sha: String,
    pub pool: RunnerPool,
    pub origin: Stage2AdversarialOrigin,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub require_pr_screenshots_on_globs: Vec<String>,
    #[serde(default)]
    pub tsf_toml_diff: Option<String>,
}

/// Bounded `<= 32 KiB` cold Stage-2 `Adversarial verification` prompt packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage2AdversarialPromptPacket {
    pub markdown: String,
    pub ui_probe: Stage2UiProbeDetection,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    pub included_human_comments: usize,
    pub stripped_bot_comments: usize,
}

/// Build the system prompt for Stage-2 cross-family cold `Adversarial verification` (`#52` AC 1).
pub fn build_stage2_adversarial_system_prompt(
    owner: &str,
    repo: &str,
    pr_number: u64,
    base_sha: &str,
    head_sha: &str,
    ui_grant: Stage2UiRuntimeToolGrant,
) -> String {
    let ui_directive = match ui_grant {
        Stage2UiRuntimeToolGrant::SimulatorReadOnly => {
            " Because this diff touches UI paths on `macos-xcode`, read-only live Simulator tools \
             (`MobileBuildMCP` and `AXe`) are granted: build/launch the live app on the booted Simulator, \
             interact with every modified control (`tap`, `type_text`, `swipe`), and inspect post-action \
             UI hierarchy/state (`describe_ui`, `screenshot`, `get_app_logs`) so display-only UI stubs, \
             unwired handlers, or runtime crashes fail with `counterexample_found`."
        }
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly => {
            " Because this diff touches UI paths, read-only headless Playwright inspection tools \
             are granted: launch the built application locally and drive every modified control in \
             headless Playwright (`browser_navigate`, `browser_click`, `browser_type`, `browser_snapshot`, \
             `browser_console_messages`, or `npx playwright test`) so display-only UI stubs, unwired \
             event handlers, or console/runtime errors fail with `counterexample_found`."
        }
        Stage2UiRuntimeToolGrant::None => "",
    };

    format!(
        "You are executing Stage-2 cross-family cold Adversarial verification (`tsf/adversarial-verify`) \
         for {owner}/{repo} PR #{pr_number} (`{base_sha}`...`{head_sha}`). \
         Read and apply the staged host engineering skills (`diagnosing-bugs` and `tdd` boundary and \
         failure-mode probing) while designing counterexample probes. \
         Test every positive and negative clause of the Work item's `VerificationContract.behavioral_criteria` \
         against the clean-room checkout: author temporary uncommitted counterexample tests and execute them \
         locally to falsify edge cases or spec omissions, but never commit probe edits to the PR branch \
         (all dirty working-tree edits are discarded on exit). \
         Time budget: clean-room `tsf/check` has already verified the full repository check suite at `{head_sha}`; \
         run targeted/filtered test invocations (for example `-Dtest-filter`, single-test, or single-crate runs) \
         that exercise your adversarial probes instead of re-running full multi-mode repository test suites.{ui_directive} \
         Finish by calling `submit_proposal(AdversarialProbeResult)` with `outcome: \"survived\"` only if \
         every clause holds at runtime, or `outcome: \"counterexample_found\"` with `test_diff`, \
         `failing_step`, and `failure_excerpt`."
    )
}

/// Assemble a stateless `<= 32 KiB` Stage-2 cold `Adversarial verification` prompt packet
/// stripping all bot/generator prose, highlighting `contract.behavioral_criteria`, and injecting
/// read-only live Simulator (`MobileBuildMCP`/`AXe`) or headless Playwright probing directives
/// whenever UI globs are modified (`#52` AC 1, Spec §2.1 #6, ADR-0013).
pub fn build_stage2_adversarial_prompt_packet(
    input: &Stage2AdversarialPromptInput,
) -> Stage2AdversarialPromptPacket {
    let ui_probe = detect_stage2_ui_runtime_tools(
        &input.changed_paths,
        &input.require_pr_screenshots_on_globs,
        input.pool,
    );

    let mut header = String::new();
    let _ = writeln!(
        &mut header,
        "# Stage-2 Cold Adversarial Verification — `{}/{}` PR #{}\n",
        input.owner, input.repo, input.pr_number
    );
    let _ = writeln!(
        &mut header,
        "- **Base**: `{}` (`{}`)",
        input.base_branch, input.base_sha
    );
    let _ = writeln!(
        &mut header,
        "- **Head**: `{}` (`{}`)",
        input.head_branch, input.head_sha
    );
    let _ = writeln!(
        &mut header,
        "- **Diff Command**: `git diff --merge-base {} {}`",
        input.base_sha, input.head_sha
    );
    let _ = writeln!(
        &mut header,
        "- **Probe Isolation**: Do NOT `git commit` counterexample probes; working-tree edits are discarded automatically when the Runner exits.\n"
    );

    let mut ui_section = String::new();
    match ui_probe.grant {
        Stage2UiRuntimeToolGrant::SimulatorReadOnly => {
            ui_section.push_str(
                "## Live UI Runtime Probing Required (`MobileBuildMCP` / `AXe` Read-Only Simulator Tools)\n\n",
            );
            let _ = writeln!(
                &mut ui_section,
                "- **Modified UI Path(s)**: `{}`",
                ui_probe.matched_ui_paths.join("`, `")
            );
            let _ = writeln!(
                &mut ui_section,
                "- **Granted Read-Only Simulator Tools**: `{}` (plus `axe` CLI)",
                READ_ONLY_SIMULATOR_MCP_TOOLS.join("`, `")
            );
            ui_section.push_str(
                "- **Mandate**: Build and launch the live app on the booted iOS/watchOS Simulator, trigger every modified control interactively, and assert real post-action state mutations (`describe_ui` / accessibility state / logs). Report `counterexample_found` on any display-only stub, unwired button/handler, or runtime failure.\n\n",
            );
        }
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly => {
            ui_section.push_str(
                "## Live UI Runtime Probing Required (Headless `Playwright` Read-Only Browser Tools)\n\n",
            );
            let _ = writeln!(
                &mut ui_section,
                "- **Modified UI Path(s)**: `{}`",
                ui_probe.matched_ui_paths.join("`, `")
            );
            let _ = writeln!(
                &mut ui_section,
                "- **Granted Read-Only Browser Tools**: `{}`",
                READ_ONLY_PLAYWRIGHT_MCP_TOOLS.join("`, `")
            );
            ui_section.push_str(
                "- **Mandate**: Start the built UI locally and drive every modified control via headless Playwright, asserting real DOM/state transitions and zero console errors. Report `counterexample_found` on any display-only UI stub or unwired event handler.\n\n",
            );
        }
        Stage2UiRuntimeToolGrant::None => {}
    }

    if let Some(diff) = input
        .tsf_toml_diff
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ui_section.push_str("## `.tsf.toml` Diff Highlight\n\n```diff\n");
        ui_section.push_str(truncate_utf8_bytes(diff, 4 * 1024));
        ui_section.push_str("\n```\n\n");
    }

    let mut changed_section = String::new();
    if !input.changed_paths.is_empty() {
        changed_section.push_str("## Changed Paths\n\n");
        for path in input.changed_paths.iter().take(200) {
            let _ = writeln!(&mut changed_section, "- `{path}`");
        }
        if input.changed_paths.len() > 200 {
            let _ = writeln!(
                &mut changed_section,
                "- ... ({} additional files)",
                input.changed_paths.len() - 200
            );
        }
        changed_section.push('\n');
    }

    let mut included_human_comments = 0usize;
    let mut stripped_bot_comments = 0usize;
    let mut contract_sha256 = None;
    let mut verification_contract = None;
    let mut criteria_section = String::new();
    let mut spec_section = String::new();

    match &input.origin {
        Stage2AdversarialOrigin::Delivery {
            issue_number,
            issue_title,
            issue_body,
            comments,
        } => {
            if let Ok(Some(parsed)) =
                resolve_workitem_verification_contract(issue_body, comments, DEFAULT_OPERATOR_LOGIN)
            {
                criteria_section.push_str(&render_contract_prompt_section(
                    &parsed.contract,
                    &parsed.contract_sha256,
                ));
                if !parsed.contract.behavioral_criteria.is_empty() {
                    criteria_section.push_str(
                        "### Behavioral Criteria Falsification Checklist\n\n\
                         Attempt to break every positive and negative clause below with a concrete counterexample test or live UI interaction:\n\n",
                    );
                    for (idx, clause) in parsed.contract.behavioral_criteria.iter().enumerate() {
                        let _ = writeln!(&mut criteria_section, "{}. {}", idx + 1, clause.trim());
                    }
                    criteria_section.push('\n');
                }
                contract_sha256 = Some(parsed.contract_sha256);
                verification_contract = Some(parsed.contract);
            }
            let _ = writeln!(
                &mut spec_section,
                "## Originating Ticket #{}: {}\n\n{}\n",
                issue_number,
                issue_title.trim(),
                issue_body.trim()
            );

            let mut human_comments = Vec::new();
            for c in comments {
                let is_bot_or_factory = c.is_bot
                    || c.author.ends_with("[bot]")
                    || is_bot_status_comment(&c.body)
                    || c.body.contains(CLARIFICATION_MARKER_PREFIX);
                if is_bot_or_factory {
                    stripped_bot_comments += 1;
                } else if !c.body.trim().is_empty() {
                    human_comments.push(c);
                }
            }
            if !human_comments.is_empty() {
                spec_section.push_str("\n## Human Clarifications\n\n");
                for c in human_comments {
                    let _ = writeln!(
                        &mut spec_section,
                        "### @{} (comment #{})\n\n{}\n",
                        c.author,
                        c.id,
                        c.body.trim()
                    );
                    included_human_comments += 1;
                }
            }
        }
        Stage2AdversarialOrigin::StandalonePr {
            pr_number,
            pr_title,
            pr_author,
            pr_author_is_bot,
            pr_body,
        } => {
            let _ = writeln!(
                &mut spec_section,
                "## Standalone Pull Request #{}: {}\n\n- **Author**: `@{}`\n",
                pr_number,
                pr_title.trim(),
                pr_author
            );
            let is_bot_prose = *pr_author_is_bot
                || pr_author.ends_with("[bot]")
                || pr_body.contains("<!-- tsf-workitem:");
            if !is_bot_prose && !pr_body.trim().is_empty() {
                let _ = writeln!(
                    &mut spec_section,
                    "### Human PR Context\n\n{}\n",
                    pr_body.trim()
                );
            }
        }
    }

    let mut markdown = String::new();
    markdown.push_str(&header);
    markdown.push_str(&ui_section);
    markdown.push_str(&criteria_section);
    markdown.push_str(&changed_section);

    let remaining = MAX_PROMPT_PACKET_BYTES.saturating_sub(markdown.len());
    if spec_section.len() <= remaining {
        markdown.push_str(&spec_section);
    } else {
        let budget = remaining.saturating_sub(24);
        markdown.push_str(truncate_utf8_bytes(&spec_section, budget));
        markdown.push_str("\n...[truncated]\n");
    }

    if markdown.len() > MAX_PROMPT_PACKET_BYTES {
        markdown = truncate_utf8_bytes(&markdown, MAX_PROMPT_PACKET_BYTES).to_string();
    }

    Stage2AdversarialPromptPacket {
        markdown,
        ui_probe,
        contract_sha256,
        verification_contract,
        included_human_comments,
        stripped_bot_comments,
    }
}

/// Build the structured `adversarial-proof@1` JSON payload for Stage-2 cross-family cold probes.
pub fn build_stage2_adversarial_proof_payload(
    base_sha: &str,
    head_sha: &str,
    contract_sha256: Option<&str>,
    ui_grant: Stage2UiRuntimeToolGrant,
    proposal: &AdversarialProbeProposal,
) -> serde_json::Value {
    let passed = proposal.outcome == AdversarialProbeOutcome::Survived;
    serde_json::json!({
        "schema": ADVERSARIAL_PROOF_BLOCK_SCHEMA,
        "stage": "stage2_cross_family_probe",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "contract_sha256": contract_sha256,
        "ui_runtime_grant": ui_grant.as_str(),
        "outcome": proposal.outcome,
        "passed": passed,
        "failing_step": proposal.failing_step,
        "test_diff": proposal.test_diff,
        "failure_excerpt": proposal.failure_excerpt,
    })
}
