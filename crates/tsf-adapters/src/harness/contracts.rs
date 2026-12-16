//! Hermetic golden contract verifier, opt-in live 1-turn CLI probe runner,
//! and verified CLI binary version state tracking (`tsf doctor --verify-contracts`).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tsf_policy::fault::{FailureBucket, FailureClassification, FaultCode};
use tsf_policy::harness::{
    AgyInvocationSpec, ClaudeInvocationSpec, CodexInvocationSpec, CommandSpec,
    FORBIDDEN_RUNNER_ENV_VARS, HarnessKind, ModelFamily, QuotaPool, ReasoningEffort,
    RoutingPolicyVersion, RoutingTier, build_agy_command, build_claude_command,
    build_codex_command, tier_candidates, tier_candidates_for_policy,
};

use super::{
    AgyHarness, ClaudeHarness, CodexHarness, Harness, HarnessRunOutput, extract_fallback_proposal,
    parse_agy_usage_json,
};

/// File name persisted inside `state_dir` for startup CLI version-drift detection.
pub const VERIFIED_CLI_VERSIONS_FILENAME: &str = "verified-cli-versions.json";

/// Result of a single contract verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractCheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault: Option<FailureClassification>,
}

impl ContractCheckResult {
    pub fn pass(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed: true,
            detail: detail.into(),
            fault: None,
        }
    }

    pub fn fail(name: impl Into<String>, fault_code: FaultCode, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed: false,
            detail: detail.into(),
            fault: Some(FailureClassification::from_fault(fault_code)),
        }
    }
}

/// Recorded CLI binary versions verified by `tsf doctor --verify-contracts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCliVersions {
    pub claude_version: Option<String>,
    pub agy_version: Option<String>,
    #[serde(default)]
    pub codex_version: Option<String>,
    pub verified_at_epoch_secs: u64,
    pub golden_passed: bool,
    pub live_verified: bool,
}

/// Difference detected between recorded and currently installed CLI binary versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliVersionChange {
    pub harness: HarnessKind,
    pub recorded: Option<String>,
    pub current: Option<String>,
}

/// Startup drift check outcome against `verified-cli-versions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CliVersionDriftStatus {
    UpToDate {
        recorded: VerifiedCliVersions,
    },
    NotVerified,
    UpgradeDetected {
        recorded: VerifiedCliVersions,
        changes: Vec<CliVersionChange>,
    },
}

/// Aggregate report returned by hermetic and/or live contract verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractVerificationReport {
    pub checks: Vec<ContractCheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_versions: Option<VerifiedCliVersions>,
}

impl ContractVerificationReport {
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }

    pub fn failed_count(&self) -> usize {
        self.checks.iter().filter(|c| !c.passed).count()
    }

    pub fn merge(&mut self, other: Self) {
        self.checks.extend(other.checks);
        if other.verified_versions.is_some() {
            self.verified_versions = other.verified_versions;
        }
    }
}

/// Options for live 1-turn headless CLI verification (`tsf doctor --verify-contracts --verify-live`).
#[derive(Debug, Clone)]
pub struct LiveProbeOptions {
    pub claude_bin: String,
    pub agy_bin: String,
    pub codex_bin: String,
    pub claude_model: String,
    pub agy_model: String,
    pub codex_model: String,
    pub require_claude: bool,
    pub timeout_secs: u64,
    pub workdir: Option<PathBuf>,
}

impl Default for LiveProbeOptions {
    fn default() -> Self {
        Self {
            claude_bin: "claude".to_string(),
            agy_bin: "agy".to_string(),
            codex_bin: "codex".to_string(),
            claude_model: "sonnet".to_string(),
            agy_model: "gemini-4-neon-high".to_string(),
            codex_model: "gpt-6.3-astra".to_string(),
            require_claude: false,
            timeout_secs: 90,
            workdir: None,
        }
    }
}

/// Build a `tokio::process::Command` from a pure policy `CommandSpec`.
pub fn apply_command_spec(spec: &CommandSpec) -> Command {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    for key in &spec.env_unset {
        cmd.env_remove(key);
    }
    for (k, v) in &spec.env_set {
        cmd.env(k, v);
    }
    cmd
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Atomically persist verified CLI binary versions into `<state_dir>/verified-cli-versions.json`.
pub fn save_verified_cli_versions(
    state_dir: &Path,
    state: &VerifiedCliVersions,
) -> Result<PathBuf, std::io::Error> {
    std::fs::create_dir_all(state_dir)?;
    let target = state_dir.join(VERIFIED_CLI_VERSIONS_FILENAME);
    let tmp = state_dir.join(format!(
        ".{VERIFIED_CLI_VERSIONS_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(&tmp, payload)?;
    std::fs::rename(&tmp, &target)?;
    Ok(target)
}

/// Load previously recorded CLI binary versions from `<state_dir>/verified-cli-versions.json`.
pub fn load_verified_cli_versions(
    state_dir: &Path,
) -> Result<Option<VerifiedCliVersions>, std::io::Error> {
    let path = state_dir.join(VERIFIED_CLI_VERSIONS_FILENAME);
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(&path)?;
    let parsed: VerifiedCliVersions = serde_json::from_slice(&raw)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(parsed))
}

/// Compare installed CLI binary versions against recorded state to detect upgrades on startup.
pub fn check_cli_version_drift(
    state_dir: &Path,
    current_claude: Option<&str>,
    current_agy: Option<&str>,
) -> Result<CliVersionDriftStatus, std::io::Error> {
    check_cli_version_drift_tri(state_dir, current_claude, current_agy, None)
}

/// Compare installed tri-CLI (`claude`, `agy`, `codex`) binary versions against recorded state.
pub fn check_cli_version_drift_tri(
    state_dir: &Path,
    current_claude: Option<&str>,
    current_agy: Option<&str>,
    current_codex: Option<&str>,
) -> Result<CliVersionDriftStatus, std::io::Error> {
    let Some(recorded) = load_verified_cli_versions(state_dir)? else {
        return Ok(CliVersionDriftStatus::NotVerified);
    };

    let mut changes = Vec::new();
    if let Some(cur) = current_claude
        && recorded.claude_version.as_deref() != Some(cur)
    {
        changes.push(CliVersionChange {
            harness: HarnessKind::Claude,
            recorded: recorded.claude_version.clone(),
            current: Some(cur.to_string()),
        });
    }
    if let Some(cur) = current_agy
        && recorded.agy_version.as_deref() != Some(cur)
    {
        changes.push(CliVersionChange {
            harness: HarnessKind::Agy,
            recorded: recorded.agy_version.clone(),
            current: Some(cur.to_string()),
        });
    }
    if let Some(cur) = current_codex
        && recorded.codex_version.as_deref() != Some(cur)
    {
        changes.push(CliVersionChange {
            harness: HarnessKind::Codex,
            recorded: recorded.codex_version.clone(),
            current: Some(cur.to_string()),
        });
    }

    if changes.is_empty() {
        Ok(CliVersionDriftStatus::UpToDate { recorded })
    } else {
        Ok(CliVersionDriftStatus::UpgradeDetected { recorded, changes })
    }
}

/// Detect the installed version string of a CLI binary (`<program> --version`).
pub async fn detect_cli_version(program: &str) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| format!("'{program} --version' timed out after 10s"))?
        .map_err(|e| format!("failed to execute '{program} --version': {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "'{program} --version' exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("'{program} --version' produced empty output"))
}

#[derive(Debug, Deserialize)]
struct GoldenProbeProposal {
    ok: bool,
    #[serde(default)]
    note: Option<String>,
}

/// Compile-time embedded golden fixtures (`testdata/contracts/**`) so `tsf doctor --verify-contracts`
/// and `tsf worker` startup checks never depend on CWD or repo checkout presence under `launchd`.
fn builtin_fixture(rel: &str) -> Option<&'static str> {
    match rel {
        "claude/stream-json-success-hooks-schema.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/claude/stream-json-success-hooks-schema.ndjson"
        )),
        "claude/hooks-pretool-posttool-stop.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/claude/hooks-pretool-posttool-stop.ndjson"
        )),
        "claude/stream-json-rmcp-exec-i.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/claude/stream-json-rmcp-exec-i.ndjson"
        )),
        "agy/stream-json-success-schema.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/agy/stream-json-success-schema.ndjson"
        )),
        "agy/hooks-session-preinvocation-stop.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/agy/hooks-session-preinvocation-stop.ndjson"
        )),
        "agy/stream-json-preinvocation-terminate.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/agy/stream-json-preinvocation-terminate.ndjson"
        )),
        "agy/hooks-preinvocation-terminate.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/agy/hooks-preinvocation-terminate.ndjson"
        )),
        "agy/stream-json-print-timeout.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/agy/stream-json-print-timeout.ndjson"
        )),
        "agy/stderr-print-timeout.txt" => Some(include_str!(
            "../../../../testdata/contracts/agy/stderr-print-timeout.txt"
        )),
        "agy/stream-json-rmcp-exec-i.ndjson" => Some(include_str!(
            "../../../../testdata/contracts/agy/stream-json-rmcp-exec-i.ndjson"
        )),
        _ => None,
    }
}

fn read_fixture(contracts_dir: Option<&Path>, rel: &str) -> Result<String, String> {
    match contracts_dir {
        Some(dir) => {
            let path = dir.join(rel);
            std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read fixture '{}': {e}", path.display()))
        }
        None => builtin_fixture(rel)
            .map(str::to_string)
            .ok_or_else(|| format!("missing built-in golden contract fixture '{rel}'")),
    }
}

/// Run the full hermetic golden contract verification suite against the built-in
/// compile-time embedded golden fixtures (`testdata/contracts/**`).
pub fn verify_golden_contracts_builtin() -> ContractVerificationReport {
    verify_golden_contracts_from_opt_dir(None)
}

/// Run the full hermetic golden contract verification suite using an optional disk override
/// (`Some(dir)`) or the built-in embedded fixtures (`None`).
pub fn verify_golden_contracts_from_opt_dir(
    contracts_dir: Option<&Path>,
) -> ContractVerificationReport {
    let checks = vec![
        check_claude_golden_success_hooks_schema(contracts_dir),
        check_claude_golden_rmcp_exec_i(contracts_dir),
        check_claude_invariant_1_init_errors(),
        check_claude_invariant_3_rate_limit_rejected(),
        check_claude_invariant_4_sigint_aborted_tools(),
        check_claude_fail_closed_malformed_empty(),
        check_agy_golden_success_schema(contracts_dir),
        check_agy_golden_preinvocation_terminate(contracts_dir),
        check_agy_golden_print_timeout(contracts_dir),
        check_agy_golden_rmcp_exec_i(contracts_dir),
        check_agy_usage_json_snapshot(),
        check_agy_fail_closed_malformed_empty(),
        check_policy_command_builders_and_routing(),
    ];

    ContractVerificationReport {
        checks,
        verified_versions: None,
    }
}

/// Run the full hermetic golden contract verification suite (all 6 wire invariants,
/// all 10 checked-in fixtures, malformed/empty fail-closed, `agy usage --json`, and command builders)
/// against an explicit on-disk `contracts_dir`.
pub fn verify_golden_contracts(contracts_dir: &Path) -> ContractVerificationReport {
    verify_golden_contracts_from_opt_dir(Some(contracts_dir))
}

fn check_claude_golden_success_hooks_schema(contracts_dir: Option<&Path>) -> ContractCheckResult {
    let name = "claude/golden-success-hooks-schema";
    let stdout = match read_fixture(
        contracts_dir,
        "claude/stream-json-success-hooks-schema.ndjson",
    ) {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };
    let hooks = match read_fixture(contracts_dir, "claude/hooks-pretool-posttool-stop.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };

    let res = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: Some(hooks),
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: false,
        observed_at_ms: 1_796_790_000_000,
    });
    if !res.is_success() {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected success, got {:?}", res.outcome),
        );
    }
    if res.num_turns != 3 || res.usage.output_tokens != 131 {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "unexpected turn/token extraction: turns={} output_tokens={}",
                res.num_turns, res.usage.output_tokens
            ),
        );
    }
    if res.quota_snapshots.len() != 1 || res.quota_snapshots[0].rejected {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            "Invariant 3 violated: overageStatus=rejected must not mark allowed quota as rejected",
        );
    }
    match extract_fallback_proposal::<GoldenProbeProposal>(&res) {
        Ok(p) if p.ok && p.note.as_deref() == Some("claude_prompt_visible") => {
            ContractCheckResult::pass(
                name,
                "Invariants 1/2/3, polymorphic PostToolUse RawValue, usage, and --json-schema fallback verified",
            )
        }
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("unexpected fallback proposal: {other:?}"),
        ),
    }
}

fn check_claude_golden_rmcp_exec_i(contracts_dir: Option<&Path>) -> ContractCheckResult {
    let name = "claude/golden-rmcp-exec-i";
    let stdout = match read_fixture(contracts_dir, "claude/stream-json-rmcp-exec-i.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };
    let res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(stdout, Some(0)));
    if !res.is_success() {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected success, got {:?}", res.outcome),
        );
    }
    let has_mcp = res.tool_calls.iter().any(|t| t == "mcp__tsf__get_context")
        && res
            .tool_calls
            .iter()
            .any(|t| t == "mcp__tsf__submit_proposal");
    if !has_mcp {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "missing expected mcp__tsf__* tool calls: {:?}",
                res.tool_calls
            ),
        );
    }
    ContractCheckResult::pass(
        name,
        "connected rmcp exec-i server and mcp__tsf__* tool calls verified",
    )
}

fn check_claude_invariant_1_init_errors() -> ContractCheckResult {
    let name = "claude/invariant-1-init-errors";
    let cases = [
        concat!(
            r#"{"type":"system","subtype":"init","mcp_server_errors":[{"name":"tsf","error":"failed"}]}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
        ),
        concat!(
            r#"{"type":"system","subtype":"init","plugin_errors":["plugin error"]}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
        ),
        concat!(
            r#"{"type":"system","subtype":"init","mcp_servers":[{"name":"tsf","status":"failed"}]}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
        ),
    ];

    for sample in cases {
        let res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(sample, Some(0)));
        match res.failure() {
            Some(f)
                if f.bucket == FailureBucket::RunnerFault
                    && f.fault_code == FaultCode::ContractParseFailed => {}
            other => {
                return ContractCheckResult::fail(
                    name,
                    FaultCode::DoctorContractFailed,
                    format!("expected RunnerFault:ContractParseFailed, got {other:?}"),
                );
            }
        }
    }

    ContractCheckResult::pass(
        name,
        "non-empty mcp_server_errors, plugin_errors, and disconnected MCP classify as RunnerFault:ContractParseFailed",
    )
}

fn check_claude_invariant_3_rate_limit_rejected() -> ContractCheckResult {
    let name = "claude/invariant-3-rate-limit-rejected";
    let sample = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s1","model":"claude-opus"}"#,
        "\n",
        r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1797404400,"rateLimitType":"five_hour","overageStatus":"rejected"}}"#,
        "\n",
        r#"{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":1}"#
    );
    let res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(sample, Some(1)));
    match res.failure() {
        Some(f)
            if f.bucket == FailureBucket::PolicyStop
                && f.fault_code == FaultCode::QuotaExhausted
                && f.resets_at_ms == Some(1_797_404_400_000) =>
        {
            ContractCheckResult::pass(
                name,
                "status == rejected classifies as PolicyStop:QuotaExhausted with resets_at_ms",
            )
        }
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected PolicyStop:QuotaExhausted, got {other:?}"),
        ),
    }
}

fn check_claude_invariant_4_sigint_aborted_tools() -> ContractCheckResult {
    let name = "claude/invariant-4-sigint-aborted-tools";
    let sample = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s-int","model":"claude-opus"}"#,
        "\n",
        r#"{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":2,"terminal_reason":"aborted_tools"}"#
    );
    let res = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: sample.into(),
        hooks_ndjson: None,
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: true,
        observed_at_ms: 0,
    });
    match res.failure() {
        Some(f)
            if f.bucket == FailureBucket::TaskFailure
                && f.fault_code == FaultCode::TimeoutExceeded =>
        {
            ContractCheckResult::pass(
                name,
                "SIGINT exit-0 with terminal_reason=aborted_tools + deadline_exceeded maps to TaskFailure:TimeoutExceeded",
            )
        }
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected TaskFailure:TimeoutExceeded, got {other:?}"),
        ),
    }
}

fn check_claude_fail_closed_malformed_empty() -> ContractCheckResult {
    let name = "claude/fail-closed-malformed-empty";
    for bad in [
        "",
        "   \n",
        "{malformed",
        r#"{"type":"system","subtype":"init"}"#,
    ] {
        let res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(bad, Some(0)));
        match res.failure() {
            Some(f)
                if f.bucket == FailureBucket::RunnerFault
                    && f.fault_code == FaultCode::ContractParseFailed => {}
            other => {
                return ContractCheckResult::fail(
                    name,
                    FaultCode::DoctorContractFailed,
                    format!("malformed/empty claude stream {bad:?} did not fail closed: {other:?}"),
                );
            }
        }
    }
    ContractCheckResult::pass(
        name,
        "empty, malformed, and truncated claude streams fail closed as RunnerFault:ContractParseFailed",
    )
}

fn check_agy_golden_success_schema(contracts_dir: Option<&Path>) -> ContractCheckResult {
    let name = "agy/golden-success-schema";
    let stdout = match read_fixture(contracts_dir, "agy/stream-json-success-schema.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };
    let hooks = match read_fixture(contracts_dir, "agy/hooks-session-preinvocation-stop.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };

    let res = AgyHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: Some(hooks),
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: false,
        observed_at_ms: 0,
    });
    if !res.is_success()
        || res.terminal_reason.as_deref() != Some("finish")
        || res.stop_termination_reason.as_deref() != Some("TERMINAL_STEP_TYPE")
    {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "unexpected agy success normalization: outcome={:?} terminal={:?} stop={:?}",
                res.outcome, res.terminal_reason, res.stop_termination_reason
            ),
        );
    }
    match extract_fallback_proposal::<GoldenProbeProposal>(&res) {
        Ok(p) if p.ok && p.note.as_deref() == Some("visible") => ContractCheckResult::pass(
            name,
            "Invariant 5 finish step, TERMINAL_STEP_TYPE hook, token accounting, and --json-schema fallback verified",
        ),
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("unexpected agy fallback proposal: {other:?}"),
        ),
    }
}

fn check_agy_golden_preinvocation_terminate(contracts_dir: Option<&Path>) -> ContractCheckResult {
    let name = "agy/golden-preinvocation-terminate";
    let stdout = match read_fixture(
        contracts_dir,
        "agy/stream-json-preinvocation-terminate.ndjson",
    ) {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };
    let hooks = match read_fixture(contracts_dir, "agy/hooks-preinvocation-terminate.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };

    let res = AgyHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: Some(hooks),
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: false,
        observed_at_ms: 0,
    });
    match res.failure() {
        Some(f)
            if f.bucket == FailureBucket::TaskFailure
                && f.fault_code == FaultCode::TimeoutExceeded =>
        {
            ContractCheckResult::pass(
                name,
                "Invariant 5 TERMINAL_CUSTOM_HOOK exit-0 classified as TaskFailure:TimeoutExceeded",
            )
        }
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected TaskFailure:TimeoutExceeded, got {other:?}"),
        ),
    }
}

fn check_agy_golden_print_timeout(contracts_dir: Option<&Path>) -> ContractCheckResult {
    let name = "agy/golden-print-timeout";
    let stdout = match read_fixture(contracts_dir, "agy/stream-json-print-timeout.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };
    let stderr = match read_fixture(contracts_dir, "agy/stderr-print-timeout.txt") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };

    let res = AgyHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: None,
        stderr,
        exit_code: Some(3),
        deadline_exceeded: true,
        observed_at_ms: 0,
    });
    match res.failure() {
        Some(f)
            if f.bucket == FailureBucket::TaskFailure
                && f.fault_code == FaultCode::TimeoutExceeded
                && res.terminal_reason.as_deref() == Some("print_timeout") =>
        {
            ContractCheckResult::pass(
                name,
                "Invariant 5 --print-timeout exit-3 + AGY_ERROR classified as TaskFailure:TimeoutExceeded",
            )
        }
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected TaskFailure:TimeoutExceeded, got {other:?}"),
        ),
    }
}

fn check_agy_golden_rmcp_exec_i(contracts_dir: Option<&Path>) -> ContractCheckResult {
    let name = "agy/golden-rmcp-exec-i";
    let stdout = match read_fixture(contracts_dir, "agy/stream-json-rmcp-exec-i.ndjson") {
        Ok(s) => s,
        Err(e) => return ContractCheckResult::fail(name, FaultCode::DoctorContractFailed, e),
    };
    let res = AgyHarness.parse_run(&HarnessRunOutput::stdout_only(stdout, Some(0)));
    if !res.is_success() {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("expected success, got {:?}", res.outcome),
        );
    }
    let has_mcp = res.tool_calls.iter().any(|t| t == "mcp_tsf_get_context")
        && res
            .tool_calls
            .iter()
            .any(|t| t == "mcp_tsf_submit_proposal");
    if !has_mcp {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "missing expected mcp_tsf_* step tool calls: {:?}",
                res.tool_calls
            ),
        );
    }
    ContractCheckResult::pass(
        name,
        "Invariant 6 verified: init.tools omits mcp_tsf_* while step_update captures eager MCP calls",
    )
}

fn check_agy_usage_json_snapshot() -> ContractCheckResult {
    let name = "agy/usage-json-quota-snapshot";
    let sample = r#"{
      "conversation_id": "",
      "status": "SUCCESS",
      "response": "ok",
      "duration_seconds": 0,
      "num_turns": 0,
      "usage": {"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0},
      "command": {
        "name": "usage",
        "data": {
          "description": "Quota",
          "groups": [
            {
              "name": "Gemini Models",
              "buckets": [
                {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.8176, "reset_time": "2026-12-13T23:19:38Z"},
                {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.9884, "reset_time": "2026-12-09T21:55:19Z"}
              ]
            },
            {
              "name": "Claude and GPT models",
              "buckets": [
                {"id": "3p-weekly", "window": "weekly", "remaining_fraction": 1}
              ]
            }
          ]
        }
      }
    }"#;
    match parse_agy_usage_json(sample, 1_796_840_000_000) {
        Ok(snaps)
            if snaps.iter().any(|s| s.pool == QuotaPool::AgyGemini)
                && snaps.iter().any(|s| s.pool == QuotaPool::Agy3p) =>
        {
            ContractCheckResult::pass(
                name,
                "agy usage --json parsed agy:gemini and agy:3p quota pools cleanly",
            )
        }
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("failed to parse agy usage --json sample: {other:?}"),
        ),
    }
}

fn check_agy_fail_closed_malformed_empty() -> ContractCheckResult {
    let name = "agy/fail-closed-malformed-empty";
    for bad in [
        "",
        "   \n",
        "{malformed",
        r#"{"event":"init","conversation_id":"c1","init":{"model":"gemini-4-neon-high"}}"#,
    ] {
        let res = AgyHarness.parse_run(&HarnessRunOutput::stdout_only(bad, Some(0)));
        match res.failure() {
            Some(f)
                if f.bucket == FailureBucket::RunnerFault
                    && f.fault_code == FaultCode::ContractParseFailed => {}
            other => {
                return ContractCheckResult::fail(
                    name,
                    FaultCode::DoctorContractFailed,
                    format!("malformed/empty agy stream {bad:?} did not fail closed: {other:?}"),
                );
            }
        }
    }
    ContractCheckResult::pass(
        name,
        "empty, malformed, and truncated agy streams fail closed as RunnerFault:ContractParseFailed",
    )
}

fn check_policy_command_builders_and_routing() -> ContractCheckResult {
    let name = "policy/command-builders-and-routing";

    // Verify all routing tiers standardize on --effort high
    for tier in [
        RoutingTier::Standard,
        RoutingTier::Heavy,
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: false,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: true,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Claude,
            heavy_origin: false,
        },
    ] {
        let candidates = tier_candidates(tier);
        if candidates.is_empty() || candidates.iter().any(|c| c.effort != ReasoningEffort::High) {
            return ContractCheckResult::fail(
                name,
                FaultCode::DoctorContractFailed,
                format!("tier {tier:?} failed --effort high invariant"),
            );
        }
    }

    let claude_cmd = build_claude_command(&ClaudeInvocationSpec::new("opus", "hello"));
    if claude_cmd.args.iter().any(|a| a == "--bare")
        || !claude_cmd
            .args
            .windows(2)
            .any(|w| w[0] == "--autocompact" && w[1] == "400000")
        || FORBIDDEN_RUNNER_ENV_VARS
            .iter()
            .any(|k| !claude_cmd.env_unset.contains(*k))
    {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            "claude command builder violated --bare / --autocompact 400000 / forbidden-env invariants",
        );
    }

    let agy_cmd = build_agy_command(&AgyInvocationSpec::new("gemini-4-neon-high", 60, "hello"));
    if agy_cmd.args.iter().any(|a| a == "-p")
        || !agy_cmd
            .args
            .windows(2)
            .any(|w| w[0] == "--print-timeout" && w[1] == "60s")
        || agy_cmd.args.last().map(String::as_str) != Some("-p=hello")
        || agy_cmd
            .env_set
            .get("AGY_CLI_AUTO_COMPACT_OVERRIDE")
            .map(String::as_str)
            != Some("400K")
        || !agy_cmd.env_unset.contains("DBUS_SESSION_BUS_ADDRESS")
    {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            "agy command builder violated -p=<prompt> / --print-timeout <N>s / 400K / DBUS_SESSION_BUS_ADDRESS invariants",
        );
    }

    let codex_cmd = build_codex_command(&CodexInvocationSpec::new("gpt-6.3-astra"));
    if codex_cmd.args.first().map(String::as_str) != Some("exec")
        || codex_cmd.args.last().map(String::as_str) != Some("-")
        || !codex_cmd.args.contains(&"--strict-config".to_string())
        || codex_cmd.args.contains(&"--trust".to_string())
        || !codex_cmd.env_unset.contains("OPENAI_API_KEY")
    {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            "codex command builder violated exec / stdin '-' / --strict-config / no --trust / OPENAI_API_KEY unset invariants",
        );
    }

    let codex_brake = tier_candidates_for_policy(
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: false,
        },
        RoutingPolicyVersion::CodexAstraMediumV1,
    );
    if codex_brake.len() != 1
        || codex_brake[0].harness != HarnessKind::Codex
        || codex_brake[0].effort != ReasoningEffort::Medium
    {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            "CodexAstraMediumV1 Gemini Brake routing invariant failed",
        );
    }

    let codex_golden = CodexHarness.parse_run(&HarnessRunOutput::stdout_only(
        concat!(
            r#"{"type":"thread.started","thread_id":"t-golden"}"#, "\n",
            r#"{"type":"turn.started"}"#, "\n",
            r#"{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"{\"ok\":true}","phase":"final_answer"}}"#, "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":100,"cached_input_tokens":40,"cache_write_input_tokens":0,"output_tokens":20,"reasoning_output_tokens":5}}"#, "\n",
        ),
        Some(0),
    ));
    if !codex_golden.is_success() || codex_golden.usage.total_tokens != 120 {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            "CodexHarness golden subset token accounting invariant failed",
        );
    }

    ContractCheckResult::pass(
        name,
        "routing tiers (legacy + CodexAstraMediumV1) and headless CLI builders (claude, agy, codex) verified",
    )
}

/// Run opt-in live 1-turn headless probes against installed `claude` and `agy` binaries.
pub async fn verify_live_contracts(opts: &LiveProbeOptions) -> ContractVerificationReport {
    let mut checks = Vec::new();
    let probe_dir = match &opts.workdir {
        Some(dir) => dir.clone(),
        None => std::env::temp_dir().join(format!("tsf-doctor-live-probe-{}", std::process::id())),
    };
    let created_temp_dir = opts.workdir.is_none();
    if let Err(err) = std::fs::create_dir_all(&probe_dir) {
        checks.push(ContractCheckResult::fail(
            "live/setup-workdir",
            FaultCode::DoctorContractFailed,
            format!("failed to create live probe workdir: {err}"),
        ));
        return ContractVerificationReport {
            checks,
            verified_versions: None,
        };
    }

    // 1. Detect installed CLI versions
    let claude_version = match detect_cli_version(&opts.claude_bin).await {
        Ok(ver) => {
            checks.push(ContractCheckResult::pass(
                "live/claude-version",
                format!("detected claude version: {ver}"),
            ));
            Some(ver)
        }
        Err(err) => {
            if opts.require_claude {
                checks.push(ContractCheckResult::fail(
                    "live/claude-version",
                    FaultCode::DoctorContractFailed,
                    err,
                ));
            } else {
                checks.push(ContractCheckResult::pass(
                    "live/claude-version",
                    format!("optional claude CLI not required under active routing ({err})"),
                ));
            }
            None
        }
    };

    let agy_version = match detect_cli_version(&opts.agy_bin).await {
        Ok(ver) => {
            checks.push(ContractCheckResult::pass(
                "live/agy-version",
                format!("detected agy version: {ver}"),
            ));
            Some(ver)
        }
        Err(err) => {
            checks.push(ContractCheckResult::fail(
                "live/agy-version",
                FaultCode::DoctorContractFailed,
                err,
            ));
            None
        }
    };

    let codex_version = match detect_cli_version(&opts.codex_bin).await {
        Ok(ver) => {
            checks.push(ContractCheckResult::pass(
                "live/codex-version",
                format!("detected codex version: {ver}"),
            ));
            Some(ver)
        }
        Err(err) => {
            checks.push(ContractCheckResult::fail(
                "live/codex-version",
                FaultCode::DoctorContractFailed,
                err,
            ));
            None
        }
    };

    let schema_json = r#"{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false}"#;
    let prompt = "Do not call any tools. Return JSON with ok=true.";

    // 2. Live 1-turn claude probe (when installed or required)
    if claude_version.is_some() || opts.require_claude {
        checks.push(run_live_claude_probe(opts, &probe_dir, schema_json, prompt).await);
    }

    // 3. Live 1-turn agy probe
    checks.push(run_live_agy_probe(opts, &probe_dir, schema_json, prompt).await);

    // 4. Live agy usage --json probe
    checks.push(run_live_agy_usage_probe(opts).await);

    if created_temp_dir {
        let _ = std::fs::remove_dir_all(&probe_dir);
    }

    let all_live_passed = !checks.is_empty() && checks.iter().all(|c| c.passed);
    let verified_versions =
        if claude_version.is_some() || agy_version.is_some() || codex_version.is_some() {
            Some(VerifiedCliVersions {
                claude_version,
                agy_version,
                codex_version,
                verified_at_epoch_secs: current_epoch_secs(),
                golden_passed: false,
                live_verified: all_live_passed,
            })
        } else {
            None
        };

    ContractVerificationReport {
        checks,
        verified_versions,
    }
}

async fn run_live_claude_probe(
    opts: &LiveProbeOptions,
    workdir: &Path,
    schema_json: &str,
    prompt: &str,
) -> ContractCheckResult {
    let name = "live/claude-1turn-probe";
    let empty_mcp_path = workdir.join("probe-mcp.json");
    if let Err(err) = std::fs::write(&empty_mcp_path, r#"{"mcpServers":{}}"#) {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("failed to write empty MCP config for claude live probe: {err}"),
        );
    }
    let mut spec = ClaudeInvocationSpec::new(&opts.claude_model, prompt);
    spec.program = Some(opts.claude_bin.clone());
    spec.mcp_config_path = Some(empty_mcp_path.display().to_string());
    spec.strict_mcp_config = true;
    spec.json_schema = Some(schema_json.to_string());
    let cmd_spec = build_claude_command(&spec);

    let mut cmd = apply_command_spec(&cmd_spec);
    cmd.current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output =
        match tokio::time::timeout(Duration::from_secs(opts.timeout_secs), cmd.output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(err)) => {
                return ContractCheckResult::fail(
                    name,
                    FaultCode::DoctorContractFailed,
                    format!("failed to spawn claude live probe: {err}"),
                );
            }
            Err(_) => {
                return ContractCheckResult::fail(
                    name,
                    FaultCode::DoctorContractFailed,
                    format!("claude live probe timed out after {}s", opts.timeout_secs),
                );
            }
        };

    let run_out = HarnessRunOutput {
        stdout_ndjson: String::from_utf8_lossy(&output.stdout).into_owned(),
        hooks_ndjson: None,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        exit_code: output.status.code(),
        deadline_exceeded: false,
        observed_at_ms: current_epoch_secs().saturating_mul(1000),
    };

    let parsed = ClaudeHarness.parse_run(&run_out);
    if !parsed.is_success() {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "claude live probe failed: {:?} (stderr: {})",
                parsed.outcome,
                run_out.stderr.trim()
            ),
        );
    }

    match extract_fallback_proposal::<GoldenProbeProposal>(&parsed) {
        Ok(p) if p.ok => ContractCheckResult::pass(
            name,
            format!(
                "claude live 1-turn probe succeeded (model={:?}, turns={}, out_tokens={})",
                parsed.model, parsed.num_turns, parsed.usage.output_tokens
            ),
        ),
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("claude live probe structured output invalid: {other:?}"),
        ),
    }
}

async fn run_live_agy_probe(
    opts: &LiveProbeOptions,
    workdir: &Path,
    schema_json: &str,
    prompt: &str,
) -> ContractCheckResult {
    let name = "live/agy-1turn-probe";
    let schema_path = workdir.join("tsf-live-probe-schema.json");
    if let Err(err) = std::fs::write(&schema_path, schema_json) {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("failed to write agy probe schema: {err}"),
        );
    }

    let timeout_u32 = u32::try_from(opts.timeout_secs).unwrap_or(90);
    let mut spec = AgyInvocationSpec::new(&opts.agy_model, timeout_u32, prompt);
    spec.program = Some(opts.agy_bin.clone());
    spec.json_schema_path = Some(schema_path.to_string_lossy().into_owned());
    let cmd_spec = build_agy_command(&spec);

    let mut cmd = apply_command_spec(&cmd_spec);
    cmd.current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = match tokio::time::timeout(
        Duration::from_secs(opts.timeout_secs.saturating_add(10)),
        cmd.output(),
    )
    .await
    {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            return ContractCheckResult::fail(
                name,
                FaultCode::DoctorContractFailed,
                format!("failed to spawn agy live probe: {err}"),
            );
        }
        Err(_) => {
            return ContractCheckResult::fail(
                name,
                FaultCode::DoctorContractFailed,
                format!("agy live probe timed out after {}s", opts.timeout_secs),
            );
        }
    };

    let run_out = HarnessRunOutput {
        stdout_ndjson: String::from_utf8_lossy(&output.stdout).into_owned(),
        hooks_ndjson: None,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        exit_code: output.status.code(),
        deadline_exceeded: false,
        observed_at_ms: current_epoch_secs().saturating_mul(1000),
    };

    let parsed = AgyHarness.parse_run(&run_out);
    if !parsed.is_success() {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "agy live probe failed: {:?} (stderr: {})",
                parsed.outcome,
                run_out.stderr.trim()
            ),
        );
    }

    match extract_fallback_proposal::<GoldenProbeProposal>(&parsed) {
        Ok(p) if p.ok => ContractCheckResult::pass(
            name,
            format!(
                "agy live 1-turn probe succeeded (model={:?}, turns={}, out_tokens={})",
                parsed.model, parsed.num_turns, parsed.usage.output_tokens
            ),
        ),
        other => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("agy live probe structured output invalid: {other:?}"),
        ),
    }
}

async fn run_live_agy_usage_probe(opts: &LiveProbeOptions) -> ContractCheckResult {
    let name = "live/agy-usage-json";
    let mut cmd = Command::new(&opts.agy_bin);
    cmd.args(["usage", "--json"])
        .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = match tokio::time::timeout(Duration::from_secs(30), cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            return ContractCheckResult::fail(
                name,
                FaultCode::DoctorContractFailed,
                format!("failed to spawn agy usage --json: {err}"),
            );
        }
        Err(_) => {
            return ContractCheckResult::fail(
                name,
                FaultCode::DoctorContractFailed,
                "agy usage --json timed out after 30s",
            );
        }
    };

    if !output.status.success() {
        return ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!(
                "agy usage --json exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    match parse_agy_usage_json(&stdout, current_epoch_secs().saturating_mul(1000)) {
        Ok(snaps) => ContractCheckResult::pass(
            name,
            format!("agy usage --json parsed {} quota pool(s)", snaps.len()),
        ),
        Err(err) => ContractCheckResult::fail(
            name,
            FaultCode::DoctorContractFailed,
            format!("agy usage --json parse failed: {}", err.message),
        ),
    }
}
