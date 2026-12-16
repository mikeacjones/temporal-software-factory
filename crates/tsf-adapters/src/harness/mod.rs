//! Dual-CLI headless stream parsers, quota-snapshot readers, and contract verifiers
//! for `claude` and `agy` (spec §1.5, ADR-0006).

pub mod agy;
pub mod claude;
pub mod codex;
pub mod contracts;

use serde::de::DeserializeOwned;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessFailure, HarnessKind, HarnessResult};

pub use agy::{
    AgyHarness, AgyHookRecord, AgyStderrError, parse_agy_hooks, parse_agy_stderr_error,
    parse_agy_usage_json, parse_rfc3339_ms,
};
pub use claude::{ClaudeHarness, ClaudeHookRecord, parse_claude_hooks};
pub use codex::{CodexHarness, parse_codex_hook_usage};
pub use contracts::{
    CliVersionChange, CliVersionDriftStatus, ContractCheckResult, ContractVerificationReport,
    LiveProbeOptions, VERIFIED_CLI_VERSIONS_FILENAME, VerifiedCliVersions, apply_command_spec,
    check_cli_version_drift, detect_cli_version, load_verified_cli_versions,
    save_verified_cli_versions, verify_golden_contracts, verify_live_contracts,
};

/// Raw captured outputs from a single headless CLI execution.
#[derive(Debug, Clone, Default)]
pub struct HarnessRunOutput {
    pub stdout_ndjson: String,
    pub hooks_ndjson: Option<String>,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub deadline_exceeded: bool,
    pub observed_at_ms: u64,
}

impl HarnessRunOutput {
    pub fn stdout_only(stdout_ndjson: impl Into<String>, exit_code: Option<i32>) -> Self {
        Self {
            stdout_ndjson: stdout_ndjson.into(),
            hooks_ndjson: None,
            stderr: String::new(),
            exit_code,
            deadline_exceeded: false,
            observed_at_ms: 0,
        }
    }
}

/// Narrow CLI-agnostic parser trait normalizing `claude` and `agy` headless runs (ADR-0006).
pub trait Harness {
    fn kind(&self) -> HarnessKind;
    fn parse_run(&self, input: &HarnessRunOutput) -> HarnessResult;
}

/// Extract a typed post-exit `--json-schema` fallback proposal from a `HarnessResult`.
///
/// Prefers the CLI's native `structured_output` field; falls back to parsing `response_text`
/// as JSON if `structured_output` was omitted. Fails with `TaskFailure:SchemaProposalInvalid`
/// when neither yields a valid `T`.
pub fn extract_fallback_proposal<T: DeserializeOwned>(
    result: &HarnessResult,
) -> Result<T, HarnessFailure> {
    if let Some(value) = &result.structured_output {
        return serde_json::from_value(value.clone()).map_err(|err| {
            HarnessFailure::with_bucket(
                FailureBucket::TaskFailure,
                FaultCode::SchemaProposalInvalid,
                format!("structured_output did not match proposal schema: {err}"),
            )
        });
    }

    let trimmed = result.response_text.trim();
    if trimmed.is_empty() {
        return Err(HarnessFailure::with_bucket(
            FailureBucket::TaskFailure,
            FaultCode::SchemaProposalInvalid,
            "CLI exited without structured_output or JSON response_text",
        ));
    }

    serde_json::from_str(trimmed).map_err(|err| {
        HarnessFailure::with_bucket(
            FailureBucket::TaskFailure,
            FaultCode::SchemaProposalInvalid,
            format!("response_text fallback JSON did not match proposal schema: {err}"),
        )
    })
}
