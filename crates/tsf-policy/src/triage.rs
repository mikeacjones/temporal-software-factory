//! Six-gate zero-cost-first pre-fix failure triage and deterministic LLM-free
//! failure-signature hashing (Spec §2.3, ADR-0009).
//!
//! Pure, zero-I/O, zero-`HashMap`/`HashSet` implementation suitable for both
//! `tsf-policy` unit tests and Temporal workflow determinism.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::config::AutonomyMode;
use crate::fault::{CheckRunConclusion, FaultCode};

/// Gate-0 in-Runner preflight failure classification (`PolicyStop:CIRefused`, `0` strikes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightFailure {
    EgressGuardMissing,
    SoftnetPermissionsInvalid,
    DiskBelowFloor { available_gib: u64, floor_gib: u64 },
    InvalidTsfToml(String),
    MissingPreflightBinary(String),
    PreflightCommandFailed { command: String, detail: String },
    SimulatorBootFailed(String),
}

/// Gate-1 host / disposable Runner execution fault (`RunnerFault`, `0` strikes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerFailureKind {
    StartFailed,
    RunnerReaped,
    ExecReadinessTimeout,
    RunnerOom,
    TimeoutExceeded,
    CleanupFailed,
}

impl RunnerFailureKind {
    pub const fn fault_code(self) -> FaultCode {
        match self {
            Self::StartFailed | Self::ExecReadinessTimeout => FaultCode::StartFailed,
            Self::RunnerReaped | Self::CleanupFailed => FaultCode::RunnerReaped,
            Self::RunnerOom => FaultCode::RunnerOom,
            Self::TimeoutExceeded => FaultCode::TimeoutExceeded,
        }
    }
}

/// Normalized exit classification included in failure signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitClass {
    NonZero(i32),
    Signal(i32),
    TimedOut,
    Unknown,
}

impl ExitClass {
    pub fn from_exit_code(code: Option<i32>) -> Self {
        match code {
            Some(c) if c > 128 && c < 192 => Self::Signal(c - 128),
            Some(c) => Self::NonZero(c),
            None => Self::Unknown,
        }
    }

    pub fn as_token(self) -> String {
        match self {
            Self::NonZero(c) => format!("exit:{c}"),
            Self::Signal(s) => format!("sig:{s}"),
            Self::TimedOut => "timeout".into(),
            Self::Unknown => "unknown".into(),
        }
    }
}

/// Outcome of the optional Gate-4 single flaky rerun at `head_sha`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlakyRerunOutcome {
    Passed,
    Failed,
}

/// Cached outcome of running `Check` on `(repo, base_sha, check_config_sha)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseCheckResult {
    Passed,
    Failed {
        failing_step: Option<String>,
        failure_sig_hash: Option<String>,
    },
}

/// Input to the deterministic LLM-free failure-signature normalizer & hasher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignatureInput {
    pub check_step: String,
    pub exit_class: ExitClass,
    pub raw_output: String,
    #[serde(default)]
    pub failing_identifiers: Vec<String>,
}

/// Deterministic canonical failure signature and its SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignature {
    pub canonical: String,
    pub hash: String,
}

/// Full input evaluated by the six-gate pre-fix failure triage (Spec §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFailureTriageInput {
    pub check_step: String,
    pub base_sha: String,
    pub exit_code: Option<i32>,
    pub raw_output: String,
    #[serde(default)]
    pub failing_identifiers: Vec<String>,
    pub preflight_failure: Option<PreflightFailure>,
    pub runner_failure: Option<RunnerFailureKind>,
    pub consecutive_runner_faults: u8,
    pub seen_signatures_in_epoch: BTreeSet<String>,
    pub flaky_reruns_allowed: u8,
    pub flaky_rerun_outcome: Option<FlakyRerunOutcome>,
    pub base_check_cache: Option<BaseCheckResult>,
    pub autonomy_mode: AutonomyMode,
}

/// Deterministic action emitted by the six-gate pre-fix failure triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageDecision {
    /// Gate 1: Retry once quietly on a fresh disposable Runner (`0` strikes).
    RetryFreshRunner { gate: u8, fault: FaultCode },
    /// Gate 4: Request 1× fresh-Runner flaky rerun at `head_sha` (`0` strikes).
    RequestFlakyRerun { gate: u8, failure_sig_hash: String },
    /// Gate 4: Flaky rerun passed -> mark `tsf/check` `success`, record `flake-sighting@1`, proceed.
    ResolvedAsFlake { gate: u8, failure_sig_hash: String },
    /// Gate 5: Run `Check` on `base_sha` once and cache `(repo, base_sha, check_config_sha)`.
    RequestBaseCheck {
        gate: u8,
        base_sha: String,
        failure_sig_hash: String,
    },
    /// Gates 0, 1 (OOM / 2nd consecutive), 2, 3, or 5: Halt without waking `Rework` (`0` strikes).
    Halt {
        gate: u8,
        fault: FaultCode,
        conclusion: CheckRunConclusion,
        failure_sig_hash: Option<String>,
        reason: String,
        triggers_autonomy_demotion: bool,
    },
    /// Survived all 6 gates: real, reproducible, newly introduced, non-duplicate failure -> wake `Rework` (`+1` strike).
    WakeRework {
        fault: FaultCode,
        failure_sig_hash: String,
    },
}

/// Evaluate the Spec §2.3 six-gate deterministic pre-fix failure triage in strict order:
/// Gate 0 (preflight) → Gate 1 (RunnerFault) → Gate 2 (non-code exit / SDK / registry) →
/// Gate 3 (same-epoch duplicate signature) → Gate 4 (1× flaky rerun) →
/// Gate 5 (cached `base_sha` verification) → `WakeRework`.
pub fn evaluate_six_gate_triage(input: &CheckFailureTriageInput) -> TriageDecision {
    evaluate_six_gate_triage_with_options(input, true)
}

/// Replay-safe variant of [`evaluate_six_gate_triage`] controlling whether Gate 5 requires a
/// matching `failure_sig_hash` when `base_check_cache` recorded one (`true`), or falls back to
/// legacy `same_step || same_sig` (`false`) for historical replay.
pub fn evaluate_six_gate_triage_with_options(
    input: &CheckFailureTriageInput,
    require_matching_base_sig: bool,
) -> TriageDecision {
    // Gate 0: In-Runner preflight failure -> PolicyStop:CIRefused (0 strikes)
    if let Some(preflight) = &input.preflight_failure {
        return TriageDecision::Halt {
            gate: 0,
            fault: FaultCode::CiRefused,
            conclusion: CheckRunConclusion::ActionRequired,
            failure_sig_hash: None,
            reason: format!("gate 0 preflight refused: {preflight:?}"),
            triggers_autonomy_demotion: false,
        };
    }

    // Gate 1: Host / Runner fault (1x fresh-Runner retry on first StartFailed/RunnerReaped, immediate stop on RunnerOOM or 2nd fault)
    if let Some(runner_fail) = input.runner_failure {
        let fault = runner_fail.fault_code();
        if runner_fail == RunnerFailureKind::RunnerOom
            || runner_fail == RunnerFailureKind::TimeoutExceeded
            || runner_fail == RunnerFailureKind::CleanupFailed
        {
            return TriageDecision::Halt {
                gate: 1,
                fault,
                conclusion: CheckRunConclusion::ActionRequired,
                failure_sig_hash: None,
                reason: match runner_fail {
                    RunnerFailureKind::RunnerOom => {
                        "gate 1 runner OOM: halted without retry".into()
                    }
                    RunnerFailureKind::CleanupFailed => {
                        "gate 1 runner cleanup failed: halted without retry to prevent orphan leak"
                            .into()
                    }
                    _ => "gate 1 runner timeout exceeded: halted without retry".into(),
                },
                triggers_autonomy_demotion: false,
            };
        }
        if input.consecutive_runner_faults == 0 {
            return TriageDecision::RetryFreshRunner { gate: 1, fault };
        }
        return TriageDecision::Halt {
            gate: 1,
            fault,
            conclusion: CheckRunConclusion::ActionRequired,
            failure_sig_hash: None,
            reason: format!(
                "gate 1 consecutive runner fault ({}) halted",
                input.consecutive_runner_faults + 1
            ),
            triggers_autonomy_demotion: false,
        };
    }

    // Gate 2: Pure-code non-code exit classifier -> PolicyStop:CIRefused (0 strikes, 0 extra Runs)
    if let Some(reason) = classify_non_code_ci_refusal(input.exit_code, &input.raw_output) {
        return TriageDecision::Halt {
            gate: 2,
            fault: FaultCode::CiRefused,
            conclusion: CheckRunConclusion::ActionRequired,
            failure_sig_hash: None,
            reason: format!("gate 2 non-code CI refusal: {reason}"),
            triggers_autonomy_demotion: false,
        };
    }

    // Gate 3: Same-epoch duplicate failure signature -> PolicyStop:DuplicateFailureSignature (0 extra Runs)
    let sig = compute_failure_signature(&FailureSignatureInput {
        check_step: input.check_step.clone(),
        exit_class: ExitClass::from_exit_code(input.exit_code),
        raw_output: input.raw_output.clone(),
        failing_identifiers: input.failing_identifiers.clone(),
    });

    if input.seen_signatures_in_epoch.contains(&sig.hash) {
        return TriageDecision::Halt {
            gate: 3,
            fault: FaultCode::DuplicateFailureSignature,
            conclusion: CheckRunConclusion::ActionRequired,
            failure_sig_hash: Some(sig.hash),
            reason: "gate 3 identical failure signature already seen in current epoch".into(),
            triggers_autonomy_demotion: false,
        };
    }

    // Gate 4: Single flaky test rerun (when flaky_reruns_allowed >= 1)
    if input.flaky_reruns_allowed > 0 {
        match input.flaky_rerun_outcome {
            None => {
                return TriageDecision::RequestFlakyRerun {
                    gate: 4,
                    failure_sig_hash: sig.hash,
                };
            }
            Some(FlakyRerunOutcome::Passed) => {
                return TriageDecision::ResolvedAsFlake {
                    gate: 4,
                    failure_sig_hash: sig.hash,
                };
            }
            Some(FlakyRerunOutcome::Failed) => {}
        }
    }

    // Gate 5: Cached base_sha verification -> PolicyStop:BaseBranchBroken
    match &input.base_check_cache {
        None => {
            return TriageDecision::RequestBaseCheck {
                gate: 5,
                base_sha: input.base_sha.clone(),
                failure_sig_hash: sig.hash,
            };
        }
        Some(BaseCheckResult::Failed {
            failing_step,
            failure_sig_hash,
        }) => {
            let same_step = failing_step
                .as_deref()
                .is_some_and(|step| step == input.check_step);
            let matches_base = if require_matching_base_sig {
                match failure_sig_hash.as_deref().map(str::trim) {
                    Some(base_sig) if !base_sig.is_empty() => base_sig == sig.hash,
                    _ => same_step,
                }
            } else {
                same_step || failure_sig_hash.as_deref().is_some_and(|h| h == sig.hash)
            };
            if matches_base {
                return TriageDecision::Halt {
                    gate: 5,
                    fault: FaultCode::BaseBranchBroken,
                    conclusion: CheckRunConclusion::ActionRequired,
                    failure_sig_hash: Some(sig.hash),
                    reason: format!(
                        "gate 5 base_sha {} already fails step '{}'",
                        input.base_sha, input.check_step
                    ),
                    triggers_autonomy_demotion: input.autonomy_mode
                        == AutonomyMode::AutonomousSquash,
                };
            }
        }
        Some(BaseCheckResult::Passed) => {}
    }

    // All 6 gates passed -> Wake Rework (TaskFailure:CheckFailed, +1 strike)
    TriageDecision::WakeRework {
        fault: FaultCode::CheckFailed,
        failure_sig_hash: sig.hash,
    }
}

/// Gate-2 pure-code classifier catching missing executables (`126`/`127`),
/// Xcode SDK/license failures, and upstream package-registry DNS/TLS/5xx outages.
fn classify_non_code_ci_refusal(exit_code: Option<i32>, raw_output: &str) -> Option<&'static str> {
    if let Some(code) = exit_code {
        if code == 126 {
            return Some("exit 126 (command not executable)");
        }
        if code == 127 {
            return Some("exit 127 (command not found)");
        }
    }

    let lower = raw_output.to_ascii_lowercase();

    // Xcode SDK / license failures
    const XCODE_PATTERNS: &[(&str, &str)] = &[
        (
            "have not agreed to the xcode license",
            "Xcode license agreement required",
        ),
        ("cannot be located", "Xcode SDK cannot be located"),
        (
            "invalid active developer path",
            "invalid active Xcode developer path",
        ),
        (
            "xcode-select: error:",
            "xcode-select developer directory error",
        ),
    ];
    for &(needle, reason) in XCODE_PATTERNS {
        if lower.contains(needle) {
            // Avoid false positives on generic "cannot be located" unless xcode/sdk context exists.
            if needle == "cannot be located"
                && !(lower.contains("sdk")
                    || lower.contains("xcodebuild")
                    || lower.contains("xcrun"))
            {
                continue;
            }
            return Some(reason);
        }
    }

    // Package registry DNS / TLS / 5xx outages
    const REGISTRY_OUTAGE_PATTERNS: &[(&str, &str)] = &[
        ("could not resolve host", "DNS resolution failure"),
        (
            "temporary failure in name resolution",
            "DNS resolution failure",
        ),
        ("eai_again", "DNS temporary resolution failure (EAI_AGAIN)"),
        ("enotfound", "DNS host not found (ENOTFOUND)"),
        ("tls handshake", "TLS handshake failure"),
        (
            "certificate verify failed",
            "TLS certificate verification failure",
        ),
        ("502 bad gateway", "upstream HTTP 502 Bad Gateway"),
        (
            "503 service unavailable",
            "upstream HTTP 503 Service Unavailable",
        ),
        ("504 gateway timeout", "upstream HTTP 504 Gateway Timeout"),
        (
            "500 internal server error",
            "upstream HTTP 500 Internal Server Error",
        ),
    ];
    for &(needle, reason) in REGISTRY_OUTAGE_PATTERNS {
        if lower.contains(needle) {
            return Some(reason);
        }
    }

    None
}

/// Compute a deterministic, LLM-free failure signature over
/// `(check_step, exit_class, sorted_failing_test_ids_or_compiler_codes_and_symbols)`,
/// stripping timestamps, temp paths, PIDs, ULIDs, hex addresses, durations, and line numbers.
pub fn compute_failure_signature(input: &FailureSignatureInput) -> FailureSignature {
    let mut symbols: BTreeSet<String> = BTreeSet::new();

    for ident in &input.failing_identifiers {
        let norm = normalize_text(ident);
        if !norm.is_empty() {
            symbols.insert(format!("id:{norm}"));
        }
    }

    // Extract structured compiler diagnostic codes & failing test markers from raw output.
    for line in input.raw_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        extract_compiler_codes(trimmed, &mut symbols);
        if let Some(test_name) = extract_failed_test_name(trimmed) {
            let norm = normalize_text(&test_name);
            if !norm.is_empty() {
                symbols.insert(format!("id:{norm}"));
            }
        }
    }

    // Fallback when neither structured identifiers nor compiler codes were found:
    // include normalized diagnostic/error lines in deterministic sorted order.
    if symbols.is_empty() {
        for line in input.raw_output.lines() {
            let norm = normalize_text(line);
            if !norm.is_empty() {
                symbols.insert(format!("line:{norm}"));
            }
        }
    }

    let mut canonical = String::new();
    let _ = writeln!(&mut canonical, "step={}", input.check_step.trim());
    let _ = writeln!(&mut canonical, "exit={}", input.exit_class.as_token());
    for item in &symbols {
        let _ = writeln!(&mut canonical, "{item}");
    }

    let hash = sha256_hex(canonical.as_bytes());
    FailureSignature { canonical, hash }
}

/// Extract compiler diagnostic codes (`error[E0308]`, `TS2322`, etc.) from a line.
fn extract_compiler_codes(line: &str, out: &mut BTreeSet<String>) {
    // Rust: `error[E0308]: ...`
    if let Some(start) = line.find("error[") {
        let rest = &line[start + 6..];
        if let Some(end) = rest.find(']') {
            let code = &rest[..end];
            if !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                out.insert(format!("code:{code}"));
            }
        }
    }
    // TypeScript: `error TS2322:`
    for token in line.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if let Some(digits) = cleaned.strip_prefix("TS")
            && digits.len() >= 4
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            out.insert(format!("code:{cleaned}"));
        }
    }
    // Zig compiler diagnostic: `<path>.zig:<line>:<col>: error: <message>`
    if let Some((loc, msg)) = line.split_once(": error: ") {
        let file = loc.split(':').next().unwrap_or("").trim();
        if file.ends_with(".zig") {
            let norm_msg = normalize_text(msg);
            if !norm_msg.is_empty() {
                out.insert(format!("zig:{file}:{norm_msg}"));
            }
        }
    }
}

/// Extract failing test name from common test runner output lines (`cargo test`, `go test`, `pytest`, `zig build test`).
fn extract_failed_test_name(line: &str) -> Option<String> {
    // Rust `cargo test`: `test foo::bar ... FAILED`
    if let Some(rest) = line.strip_prefix("test ")
        && let Some(name) = rest.strip_suffix(" ... FAILED")
    {
        return Some(name.trim().to_string());
    }
    // Go `go test`: `--- FAIL: TestFoo (0.01s)`
    if let Some(rest) = line.strip_prefix("--- FAIL: ")
        && let Some(name) = rest.split_whitespace().next()
    {
        return Some(name.to_string());
    }
    // Pytest: `FAILED tests/test_x.py::test_y - ...`
    if let Some(rest) = line.strip_prefix("FAILED ")
        && let Some(name) = rest.split_whitespace().next()
    {
        return Some(name.to_string());
    }
    // Zig custom/stdlib test runner:
    // `error: 'suite.test.case name' failed:`
    // `error: 'suite.test.case name' logged 1 errors:`
    if let Some(rest) = line.strip_prefix("error: '") {
        if let Some(name) = rest.strip_suffix("' failed:") {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some((name, suffix)) = rest.rsplit_once("' logged ")
            && suffix.ends_with(" errors:")
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Strip nondeterministic tokens (timestamps, temp paths, PIDs, ULIDs, line/col numbers,
/// hex addresses, elapsed durations) from a single string cleanly without regex dependencies.
pub fn normalize_text(input: &str) -> String {
    let mut out_tokens: Vec<String> = Vec::new();
    let mut prev_was_line_kw = false;
    let mut prev_was_pid_kw = false;

    for raw_token in input.split_whitespace() {
        if prev_was_line_kw
            && raw_token
                .trim_matches(|c: char| !c.is_ascii_digit())
                .bytes()
                .all(|b| b.is_ascii_digit())
            && !raw_token
                .trim_matches(|c: char| !c.is_ascii_digit())
                .is_empty()
        {
            prev_was_line_kw = false;
            continue;
        }
        prev_was_line_kw = false;

        if prev_was_pid_kw
            && raw_token
                .trim_matches(|c: char| !c.is_ascii_digit())
                .bytes()
                .all(|b| b.is_ascii_digit())
            && !raw_token
                .trim_matches(|c: char| !c.is_ascii_digit())
                .is_empty()
        {
            prev_was_pid_kw = false;
            continue;
        }
        prev_was_pid_kw = false;

        let lower = raw_token.to_ascii_lowercase();

        // Skip ISO-8601 timestamps (`2026-12-09T17:51:07.123Z`) or dates (`2026-12-09`) or times (`17:51:07.123`)
        if is_timestamp_token(raw_token) {
            continue;
        }

        // Skip bracketed numeric PIDs like `[41201]` or `(pid=41201)`
        if is_pid_token(&lower) {
            continue;
        }

        // Handle `pid` / `line` keywords followed by a number
        if lower == "line" || lower == "line:" {
            prev_was_line_kw = true;
            continue;
        }
        if lower == "pid" || lower == "pid:" {
            prev_was_pid_kw = true;
            continue;
        }

        // Skip durations like `(0.42s)`, `123ms`, `3.19s`
        if is_duration_token(&lower) {
            continue;
        }

        // Strip ULIDs (including `tsf-run-<ulid>` and `run/<ulid>`)
        let token = strip_ulid_in_token(raw_token);

        // Strip hex addresses (`0x7ff8...`)
        if is_hex_addr_token(&token) {
            continue;
        }

        // Normalize temp paths (`/tmp/...`, `/private/tmp/...`, `/var/folders/...`, `/private/var/folders/...`)
        let token = normalize_path_and_line_numbers(&token);
        if !token.is_empty() {
            out_tokens.push(token);
        }
    }

    out_tokens.join(" ")
}

fn is_timestamp_token(tok: &str) -> bool {
    let trimmed =
        tok.trim_matches(|c: char| c == '[' || c == ']' || c == '(' || c == ')' || c == ',');
    let bytes = trimmed.as_bytes();
    // YYYY-MM-DD... (at least 10 chars)
    if bytes.len() >= 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    // HH:MM:SS... (at least 8 chars)
    if bytes.len() >= 8
        && bytes[0..2].iter().all(u8::is_ascii_digit)
        && bytes[2] == b':'
        && bytes[3..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b':'
        && bytes[6..8].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    false
}

fn is_pid_token(lower: &str) -> bool {
    let trimmed = lower.trim_matches(|c: char| c == '(' || c == ')' || c == ',');
    if let Some(rest) = trimmed
        .strip_prefix("pid=")
        .or_else(|| trimmed.strip_prefix("pid:"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_duration_token(lower: &str) -> bool {
    let trimmed = lower.trim_matches(|c: char| c == '(' || c == ')' || c == ',' || c == ';');
    let num = trimmed
        .strip_suffix("ms")
        .or_else(|| trimmed.strip_suffix("us"))
        .or_else(|| trimmed.strip_suffix("ns"))
        .or_else(|| trimmed.strip_suffix('s'));
    if let Some(n) = num {
        return !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && n.bytes().any(|b| b.is_ascii_digit());
    }
    false
}

fn is_hex_addr_token(tok: &str) -> bool {
    let trimmed = tok.trim_matches(|c: char| c == '(' || c == ')' || c == ',' || c == ';');
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return hex.len() >= 6 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn is_crockford_ulid(s: &str) -> bool {
    if s.len() != 26 {
        return false;
    }
    s.bytes().all(|b| {
        let u = b.to_ascii_uppercase();
        matches!(u, b'0'..=b'9' | b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z')
    })
}

fn strip_ulid_in_token(tok: &str) -> String {
    if is_crockford_ulid(tok) {
        return "<ULID>".into();
    }
    for prefix in ["tsf-run-", "run/"] {
        if let Some(rest) = tok.strip_prefix(prefix) {
            let trimmed = rest.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            if is_crockford_ulid(trimmed) {
                return format!("{prefix}<ULID>");
            }
        }
    }
    tok.to_string()
}

fn normalize_path_and_line_numbers(tok: &str) -> String {
    // Strip trailing `:line` or `:line:col` suffixes (preserving Rust `::` paths).
    let stripped = strip_trailing_line_col(tok);

    // Collapse ephemeral temp directory prefixes (`/private/tmp/<dir>/...`, `/tmp/<dir>/...`, `/var/folders/.../T/<dir>/...`).
    for prefix in [
        "/private/var/folders/",
        "/var/folders/",
        "/private/tmp/",
        "/tmp/",
    ] {
        if let Some(rest) = stripped.strip_prefix(prefix) {
            // If this temp path embeds a repo-like subpath (e.g. `/src/...`, `/tests/...`, `/crates/...`), keep from there.
            for anchor in ["/src/", "/tests/", "/crates/", "/packages/", "/lib/"] {
                if let Some(idx) = rest.find(anchor) {
                    return format!("<TMP>{}", &rest[idx..]);
                }
            }
            // Otherwise keep only the basename so different temp directories hash identically.
            if let Some(base) = rest.rsplit('/').next()
                && !base.is_empty()
            {
                return format!("<TMP>/{base}");
            }
            return "<TMP>".into();
        }
    }

    stripped.to_string()
}

fn strip_trailing_line_col(tok: &str) -> &str {
    // Remove up to two trailing `:digits` segments (e.g. `foo.rs:42:13` -> `foo.rs`),
    // ensuring we never corrupt `::` module separators.
    let mut cur = tok;
    for _ in 0..2 {
        if let Some((head, tail)) = cur.rsplit_once(':')
            && !head.ends_with(':')
            && !tail.is_empty()
            && tail.bytes().all(|b| b.is_ascii_digit())
        {
            cur = head;
        } else {
            break;
        }
    }
    cur
}

/// Pure, zero-dependency FIPS 180-4 SHA-256 hex digest (deterministic, no `unsafe`).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn pure_sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
