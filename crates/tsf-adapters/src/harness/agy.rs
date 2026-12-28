//! Tolerant public-envelope NDJSON stream, lifecycle-hook, stderr `AGY_ERROR`,
//! and `agy usage --json` parsers for headless `agy` (spec §1.5, ADR-0006).

use std::collections::BTreeSet;

use serde::Deserialize;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{
    HarnessFailure, HarnessKind, HarnessOutcome, HarnessResult, QuotaPool, QuotaSnapshot,
    QuotaWindowSnapshot, UsageStats,
};

use super::{Harness, HarnessRunOutput};

/// Headless `agy --output-format stream-json` stream, hook, and stderr parser.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgyHarness;

#[derive(Debug, Deserialize)]
struct AgyEnvelopeHeader {
    event: String,
    #[serde(default)]
    conversation_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AgyInitEvent {
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    init: Option<AgyInitPayload>,
}

#[derive(Debug, Default, Deserialize)]
struct AgyInitPayload {
    #[serde(default)]
    model: Option<String>,
    /// Deliberately NOT checked for `mcp_tsf_*` (Invariant 6: `agy` omits eager MCP tools here).
    #[serde(default)]
    _tools: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AgyStepUpdateEvent {
    #[serde(default)]
    step_update: Option<AgyStepUpdatePayload>,
}

#[derive(Debug, Default, Deserialize)]
struct AgyStepUpdatePayload {
    #[serde(default)]
    step_index: Option<u64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    step_type: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AgyUsagePayload {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    thinking_tokens: u64,
    #[serde(default)]
    cache_read_tokens: u64,
    #[serde(default)]
    total_tokens: u64,
}

#[derive(Debug, Default, Deserialize)]
struct AgyResultEvent {
    #[serde(default)]
    result: Option<AgyResultPayload>,
}

#[derive(Debug, Default, Deserialize)]
struct AgyResultPayload {
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    response: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    duration_seconds: Option<f64>,
    #[serde(default)]
    num_turns: u32,
    #[serde(default)]
    structured_output: Option<serde_json::Value>,
    #[serde(default)]
    usage: Option<AgyUsagePayload>,
    #[serde(default)]
    finished_reason: Option<String>,
}

/// Structured `AGY_ERROR: {...}` trailer parsed from `agy` stderr.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgyStderrError {
    #[serde(default)]
    pub short_error: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub retryable: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Parsed lifecycle hook entry from Agy's `hooks.ndjson`.
#[derive(Debug, Clone)]
pub struct AgyHookRecord {
    pub event: String,
    pub termination_reason: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WrappedAgyHookLine {
    event: String,
    payload: AgyHookPayload,
}

#[derive(Debug, Deserialize)]
struct AgyHookPayload {
    #[serde(rename = "hookEventName", default)]
    hook_event_name: Option<String>,
    #[serde(rename = "terminationReason", default)]
    termination_reason: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Parse `agy` lifecycle hooks NDJSON (`SessionStart`, `PreInvocation`, `Stop`).
pub fn parse_agy_hooks(hooks_ndjson: &str) -> Result<Vec<AgyHookRecord>, HarnessFailure> {
    let mut records = Vec::new();
    for (idx, raw_line) in hooks_ndjson.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(wrapped) = serde_json::from_str::<WrappedAgyHookLine>(line) {
            records.push(AgyHookRecord {
                event: wrapped.event,
                termination_reason: wrapped.payload.termination_reason,
                error: wrapped.payload.error,
            });
            continue;
        }
        let payload = serde_json::from_str::<AgyHookPayload>(line).map_err(|err| {
            HarnessFailure::with_bucket(
                FailureBucket::RunnerFault,
                FaultCode::ContractParseFailed,
                format!("malformed agy hook NDJSON on line {}: {err}", idx + 1),
            )
        })?;
        let event = payload.hook_event_name.ok_or_else(|| {
            HarnessFailure::with_bucket(
                FailureBucket::RunnerFault,
                FaultCode::ContractParseFailed,
                format!(
                    "agy hook NDJSON on line {} missing event/hookEventName",
                    idx + 1
                ),
            )
        })?;
        records.push(AgyHookRecord {
            event,
            termination_reason: payload.termination_reason,
            error: payload.error,
        });
    }
    Ok(records)
}

/// Extract the structured `AGY_ERROR: <json>` payload from `agy` stderr, if present.
pub fn parse_agy_stderr_error(stderr: &str) -> Option<AgyStderrError> {
    for line in stderr.lines().rev() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("AGY_ERROR:")
            && let Ok(parsed) = serde_json::from_str::<AgyStderrError>(rest.trim())
        {
            return Some(parsed);
        }
    }
    None
}

fn is_agy_transient_network_error(msg: &str, stderr: &str, num_turns: u32) -> bool {
    let lower_msg = msg.to_ascii_lowercase();
    let lower_stderr = stderr.to_ascii_lowercase();
    let combined = format!("{lower_msg}\n{lower_stderr}");
    // Offline OAuth / token exchange timeout emits `"authentication failed or timed out"` with
    // `num_turns == 0` and no structured `UNAUTHENTICATED`/`PERMISSION_DENIED` AGY_ERROR status.
    if num_turns == 0 && lower_msg.contains("authentication failed or timed out") {
        return true;
    }
    [
        "timed out",
        "timeout",
        "connection refused",
        "connection reset",
        "network is unreachable",
        "no route to host",
        "name resolution",
        "could not resolve host",
        "dns error",
        "temporary failure in name resolution",
        "tls handshake",
        "broken pipe",
        "unexpected eof",
        "socket hang up",
        "econnreset",
        "etimedout",
        "eai_again",
        "enotfound",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
}

fn contract_parse_failure(result: &mut HarnessResult, message: impl Into<String>) -> HarnessResult {
    result.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
        FailureBucket::RunnerFault,
        FaultCode::ContractParseFailed,
        message,
    ));
    result.clone()
}

impl Harness for AgyHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Agy
    }

    fn parse_run(&self, input: &HarnessRunOutput) -> HarnessResult {
        let mut out = HarnessResult {
            harness: HarnessKind::Agy,
            model: None,
            session_id: None,
            cli_version: None,
            num_turns: 0,
            duration_ms: None,
            response_text: String::new(),
            structured_output: None,
            usage: UsageStats::default(),
            quota_snapshots: Vec::new(),
            tool_calls: Vec::new(),
            terminal_reason: None,
            stop_termination_reason: None,
            outcome: HarnessOutcome::Failure(HarnessFailure::with_bucket(
                FailureBucket::RunnerFault,
                FaultCode::ContractParseFailed,
                "agy stream contained no terminal result frame",
            )),
        };

        if let Some(hooks_raw) = &input.hooks_ndjson {
            match parse_agy_hooks(hooks_raw) {
                Ok(records) => {
                    for rec in records {
                        if rec.event == "Stop" && rec.termination_reason.is_some() {
                            out.stop_termination_reason = rec.termination_reason;
                        }
                    }
                }
                Err(failure) => {
                    out.outcome = HarnessOutcome::Failure(failure);
                    return out;
                }
            }
        }

        let mut saw_any_line = false;
        let mut saw_finish_step = false;
        let mut seen_tool_steps: BTreeSet<(Option<u64>, String)> = BTreeSet::new();
        let mut terminal_result: Option<AgyResultPayload> = None;

        for (idx, raw_line) in input.stdout_ndjson.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            saw_any_line = true;

            let header: AgyEnvelopeHeader = match serde_json::from_str(line) {
                Ok(h) => h,
                Err(err) => {
                    return contract_parse_failure(
                        &mut out,
                        format!("malformed agy NDJSON on line {}: {err}", idx + 1),
                    );
                }
            };
            if out.session_id.is_none() && header.conversation_id.is_some() {
                out.session_id = header.conversation_id;
            }

            match header.event.as_str() {
                "init" => {
                    let frame: AgyInitEvent = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!("invalid agy init frame on line {}: {err}", idx + 1),
                            );
                        }
                    };
                    if frame.conversation_id.is_some() {
                        out.session_id = frame.conversation_id;
                    }
                    if let Some(init) = frame.init
                        && init.model.is_some()
                    {
                        out.model = init.model;
                    }
                }
                "step_update" => {
                    let frame: AgyStepUpdateEvent = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!("invalid agy step_update frame on line {}: {err}", idx + 1),
                            );
                        }
                    };
                    if let Some(step) = frame.step_update {
                        if step.step_type.as_deref() == Some("finish")
                            && step.state.as_deref() == Some("DONE")
                        {
                            saw_finish_step = true;
                        }
                        if step.step_type.as_deref() == Some("tool")
                            && let Some(tool_name) = step.tool_name
                            && seen_tool_steps.insert((step.step_index, tool_name.clone()))
                        {
                            out.tool_calls.push(tool_name);
                        }
                    }
                }
                "result" => {
                    let frame: AgyResultEvent = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!("invalid agy result frame on line {}: {err}", idx + 1),
                            );
                        }
                    };
                    let Some(payload) = frame.result else {
                        return contract_parse_failure(
                            &mut out,
                            format!(
                                "agy result frame on line {} missing nested result object",
                                idx + 1
                            ),
                        );
                    };
                    terminal_result = Some(payload);
                }
                _ => {
                    // Tolerant public-envelope reader ignores unknown event types.
                }
            }
        }

        if !saw_any_line {
            return contract_parse_failure(&mut out, "agy NDJSON stream was empty");
        }

        let Some(res) = terminal_result else {
            return contract_parse_failure(
                &mut out,
                "agy NDJSON stream ended without a terminal result frame",
            );
        };

        if out.session_id.is_none() && res.conversation_id.is_some() {
            out.session_id = res.conversation_id.clone();
        }
        out.num_turns = res.num_turns;
        out.duration_ms = res
            .duration_seconds
            .filter(|s| s.is_finite() && *s >= 0.0)
            .map(|s| (s * 1000.0).round() as u64);
        out.response_text = res.response.clone().unwrap_or_default();
        out.structured_output = res.structured_output.clone();

        if let Some(u) = &res.usage {
            let total = if u.total_tokens > 0 {
                u.total_tokens
            } else {
                u.input_tokens.saturating_add(u.output_tokens)
            };
            out.usage = UsageStats {
                input_tokens: u.input_tokens,
                output_tokens: u.output_tokens,
                thinking_tokens: u.thinking_tokens,
                cache_read_tokens: u.cache_read_tokens,
                cache_creation_tokens: 0,
                total_tokens: total,
                cost_usd: None,
            };
        }

        out.terminal_reason = res
            .finished_reason
            .clone()
            .or_else(|| saw_finish_step.then(|| "finish".to_string()));

        let stderr_err = parse_agy_stderr_error(&input.stderr);

        // Invariant 5a: PreInvocation terminate exits 0 with status=SUCCESS,
        // distinguished via Stop.terminationReason == "TERMINAL_CUSTOM_HOOK".
        if out.stop_termination_reason.as_deref() == Some("TERMINAL_CUSTOM_HOOK") {
            out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                FailureBucket::TaskFailure,
                FaultCode::TimeoutExceeded,
                "agy terminated via PreInvocation hook (TERMINAL_CUSTOM_HOOK)",
            ));
            return out;
        }

        // Invariant 5b: --print-timeout exits 3 with finished_reason == "print_timeout"
        // and stderr AGY_ERROR status == "DEADLINE_EXCEEDED".
        let is_print_timeout = res.finished_reason.as_deref() == Some("print_timeout")
            || stderr_err.as_ref().and_then(|e| e.reason.as_deref()) == Some("print_timeout")
            || stderr_err.as_ref().and_then(|e| e.status.as_deref()) == Some("DEADLINE_EXCEEDED");

        if is_print_timeout {
            out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                FailureBucket::TaskFailure,
                FaultCode::TimeoutExceeded,
                res.error
                    .clone()
                    .or_else(|| stderr_err.as_ref().and_then(|e| e.short_error.clone()))
                    .unwrap_or_else(|| "agy print_timeout deadline exceeded".to_string()),
            ));
            return out;
        }

        if res.status.as_deref() != Some("SUCCESS") {
            let err_status = stderr_err.as_ref().and_then(|e| e.status.as_deref());
            let retryable = stderr_err
                .as_ref()
                .and_then(|e| e.retryable)
                .unwrap_or(false);
            let msg = res
                .error
                .clone()
                .or_else(|| stderr_err.as_ref().and_then(|e| e.short_error.clone()))
                .unwrap_or_else(|| format!("agy returned non-SUCCESS status {:?}", res.status));

            let failure = match err_status {
                Some("UNAUTHENTICATED" | "PERMISSION_DENIED") => HarnessFailure::with_bucket(
                    FailureBucket::PolicyStop,
                    FaultCode::AuthFailed,
                    msg,
                ),
                Some("RESOURCE_EXHAUSTED") => HarnessFailure::with_bucket(
                    FailureBucket::PolicyStop,
                    FaultCode::QuotaExhausted,
                    msg,
                ),
                Some("UNAVAILABLE" | "INTERNAL") => HarnessFailure::with_bucket(
                    FailureBucket::TransientInfra,
                    FaultCode::UpstreamOverloaded,
                    msg,
                ),
                _ if retryable => HarnessFailure::with_bucket(
                    FailureBucket::TransientInfra,
                    FaultCode::UpstreamOverloaded,
                    msg,
                ),
                _ if input.deadline_exceeded => HarnessFailure::with_bucket(
                    FailureBucket::TaskFailure,
                    FaultCode::TimeoutExceeded,
                    msg,
                ),
                _ if is_agy_transient_network_error(&msg, &input.stderr, out.num_turns) => {
                    HarnessFailure::with_bucket(
                        FailureBucket::TransientInfra,
                        FaultCode::NetworkBlip,
                        msg,
                    )
                }
                _ => HarnessFailure::with_bucket(
                    FailureBucket::RunnerFault,
                    FaultCode::ContractParseFailed,
                    msg,
                ),
            };
            out.outcome = HarnessOutcome::Failure(failure);
            return out;
        }

        match input.exit_code {
            Some(0) | None => {
                out.outcome = HarnessOutcome::Success;
            }
            Some(2) => {
                out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                    FailureBucket::RunnerFault,
                    FaultCode::ContractParseFailed,
                    "agy exited with status 2 (CLI argument parse failure)",
                ));
            }
            Some(137) => {
                out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                    FailureBucket::RunnerFault,
                    FaultCode::RunnerOom,
                    "agy process killed with exit code 137 (OOM/SIGKILL)",
                ));
            }
            Some(code) => {
                out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                    FailureBucket::RunnerFault,
                    FaultCode::RunnerReaped,
                    format!("agy exited with non-zero status {code} despite SUCCESS result frame"),
                ));
            }
        }

        out
    }
}

#[derive(Debug, Deserialize)]
struct AgyUsageJsonEnvelope {
    status: String,
    #[serde(default)]
    command: Option<AgyUsageCommand>,
}

#[derive(Debug, Deserialize)]
struct AgyUsageCommand {
    name: String,
    #[serde(default)]
    data: Option<AgyUsageData>,
}

#[derive(Debug, Deserialize)]
struct AgyUsageData {
    #[serde(default)]
    groups: Vec<AgyUsageGroup>,
}

#[derive(Debug, Deserialize)]
struct AgyUsageGroup {
    name: String,
    #[serde(default)]
    buckets: Vec<AgyUsageBucket>,
}

#[derive(Debug, Deserialize)]
struct AgyUsageBucket {
    id: String,
    #[serde(default)]
    window: String,
    remaining_fraction: f64,
    #[serde(default)]
    reset_time: Option<String>,
}

fn infer_agy_pool(group_name: &str, buckets: &[AgyUsageBucket]) -> Option<QuotaPool> {
    if buckets.iter().any(|b| b.id.starts_with("gemini-"))
        || group_name.to_ascii_lowercase().contains("gemini")
    {
        return Some(QuotaPool::AgyGemini);
    }
    if buckets.iter().any(|b| b.id.starts_with("3p-"))
        || group_name.to_ascii_lowercase().contains("claude")
        || group_name.to_ascii_lowercase().contains("gpt")
    {
        return Some(QuotaPool::Agy3p);
    }
    None
}

/// Parse `agy usage --json` output into normalized `QuotaSnapshot`s for `agy:gemini` and `agy:3p`.
pub fn parse_agy_usage_json(
    raw: &str,
    observed_at_ms: u64,
) -> Result<Vec<QuotaSnapshot>, HarnessFailure> {
    let envelope: AgyUsageJsonEnvelope = serde_json::from_str(raw).map_err(|err| {
        HarnessFailure::with_bucket(
            FailureBucket::RunnerFault,
            FaultCode::ContractParseFailed,
            format!("failed to parse agy usage --json output: {err}"),
        )
    })?;

    if envelope.status != "SUCCESS" {
        return Err(HarnessFailure::with_bucket(
            FailureBucket::RunnerFault,
            FaultCode::ContractParseFailed,
            format!("agy usage --json returned status '{}'", envelope.status),
        ));
    }

    let command = envelope.command.ok_or_else(|| {
        HarnessFailure::with_bucket(
            FailureBucket::RunnerFault,
            FaultCode::ContractParseFailed,
            "agy usage --json missing command object",
        )
    })?;
    if command.name != "usage" {
        return Err(HarnessFailure::with_bucket(
            FailureBucket::RunnerFault,
            FaultCode::ContractParseFailed,
            format!(
                "unexpected agy command name '{}', expected 'usage'",
                command.name
            ),
        ));
    }
    let data = command.data.ok_or_else(|| {
        HarnessFailure::with_bucket(
            FailureBucket::RunnerFault,
            FaultCode::ContractParseFailed,
            "agy usage --json missing command.data object",
        )
    })?;

    let mut snapshots = Vec::new();
    for group in data.groups {
        let Some(pool) = infer_agy_pool(&group.name, &group.buckets) else {
            continue;
        };
        let mut windows = Vec::with_capacity(group.buckets.len());
        let mut min_remaining: Option<f64> = None;
        let mut earliest_reset_ms: Option<u64> = None;

        for bucket in group.buckets {
            if !bucket.remaining_fraction.is_finite() {
                return Err(HarnessFailure::with_bucket(
                    FailureBucket::RunnerFault,
                    FaultCode::ContractParseFailed,
                    format!(
                        "agy usage bucket '{}' had non-finite remaining_fraction",
                        bucket.id
                    ),
                ));
            }
            let frac = bucket.remaining_fraction.clamp(0.0, 1.0);
            let reset_ms = match bucket.reset_time.as_deref() {
                Some(ts) if !ts.trim().is_empty() => {
                    Some(parse_rfc3339_ms(ts).ok_or_else(|| {
                        HarnessFailure::with_bucket(
                            FailureBucket::RunnerFault,
                            FaultCode::ContractParseFailed,
                            format!(
                                "agy usage bucket '{}' had invalid RFC3339 reset_time '{}'",
                                bucket.id, ts
                            ),
                        )
                    })?)
                }
                _ => None,
            };

            min_remaining = Some(match min_remaining {
                Some(cur) => cur.min(frac),
                None => frac,
            });
            if let Some(r) = reset_ms {
                earliest_reset_ms = Some(match earliest_reset_ms {
                    Some(cur) => cur.min(r),
                    None => r,
                });
            }

            windows.push(QuotaWindowSnapshot {
                id: bucket.id,
                window: bucket.window,
                remaining_fraction: frac,
                resets_at_ms: reset_ms,
            });
        }

        let rejected = min_remaining.is_some_and(|f| f <= 0.0);
        snapshots.push(QuotaSnapshot {
            pool,
            remaining_fraction: min_remaining,
            windows,
            rejected,
            resets_at_ms: earliest_reset_ms,
            observed_at_ms,
        });
    }

    if snapshots.is_empty() {
        return Err(HarnessFailure::with_bucket(
            FailureBucket::RunnerFault,
            FaultCode::ContractParseFailed,
            "agy usage --json contained no recognizable quota groups",
        ));
    }

    Ok(snapshots)
}

/// Zero-dependency RFC3339 timestamp parser returning Unix epoch milliseconds.
///
/// Re-exported from [`crate::time::parse_rfc3339_ms`] (ADR-0010).
pub use crate::time::parse_rfc3339_ms;

#[cfg(test)]
mod tests {
    use super::parse_rfc3339_ms;

    #[test]
    fn rfc3339_parser_handles_utc_fractional_and_offsets() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2026-12-09T21:55:19Z"),
            Some(1_796_853_319_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-12-09T21:55:19.482Z"),
            Some(1_796_853_319_482)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-12-09T16:55:19-05:00"),
            Some(1_796_853_319_000)
        );
        assert_eq!(parse_rfc3339_ms("2026-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("not-a-timestamp"), None);
    }
}
