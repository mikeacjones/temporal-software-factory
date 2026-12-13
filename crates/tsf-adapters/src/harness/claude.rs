//! Tolerant public-envelope NDJSON stream & lifecycle-hook parser for `claude -p` (ADR-0006).

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::value::RawValue;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{
    HarnessFailure, HarnessKind, HarnessOutcome, HarnessResult, QuotaPool, QuotaSnapshot,
    QuotaWindowSnapshot, UsageStats,
};

use super::{Harness, HarnessRunOutput};

/// Headless `claude -p --output-format stream-json` stream and hook parser.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeHarness;

#[derive(Debug, Deserialize)]
struct EnvelopeHeader {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    subtype: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ClaudeMcpServer {
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Default, Deserialize)]
struct SystemInitFrame {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    claude_code_version: Option<String>,
    #[serde(default)]
    mcp_servers: Vec<ClaudeMcpServer>,
    #[serde(default)]
    mcp_server_errors: Vec<serde_json::Value>,
    #[serde(default)]
    plugin_errors: Vec<serde_json::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct AssistantFrame {
    #[serde(default)]
    message: Option<AssistantMessage>,
}

#[derive(Debug, Default, Deserialize)]
struct AssistantMessage {
    #[serde(default)]
    content: Vec<AssistantContentBlock>,
}

#[derive(Debug, Default, Deserialize)]
struct AssistantContentBlock {
    #[serde(rename = "type", default)]
    block_type: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct UserFrame {
    /// Polymorphic across built-in tools (JSON object) and synthetic `StructuredOutput` (JSON string).
    #[serde(default)]
    tool_use_result: Option<Box<RawValue>>,
}

#[derive(Debug, Default, Deserialize)]
struct RateLimitFrame {
    #[serde(default)]
    rate_limit_info: Option<RateLimitInfo>,
}

#[derive(Debug, Default, Deserialize)]
struct RateLimitInfo {
    #[serde(default)]
    status: Option<String>,
    #[serde(rename = "resetsAt", default)]
    resets_at: Option<u64>,
    #[serde(rename = "rateLimitType", default)]
    rate_limit_type: Option<String>,
    /// Deliberately ignored for rejection classification (Invariant 3):
    /// Max plans without pay-per-token overage emit `overageStatus: "rejected"`
    /// even while `status == "allowed"`.
    #[serde(rename = "overageStatus", default)]
    _overage_status: Option<String>,
    #[serde(rename = "unifiedWindows", default)]
    unified_windows: BTreeMap<String, UnifiedWindow>,
}

#[derive(Debug, Default, Deserialize)]
struct UnifiedWindow {
    #[serde(default)]
    utilization: Option<f64>,
    #[serde(rename = "resetsAt", default)]
    resets_at: Option<u64>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OutputTokensDetails {
    #[serde(default)]
    thinking_tokens: u64,
}

#[derive(Debug, Default, Deserialize)]
struct ClaudeUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    #[serde(default)]
    output_tokens_details: Option<OutputTokensDetails>,
}

#[derive(Debug, Default, Deserialize)]
struct ClaudeModelUsageEntry {
    #[serde(rename = "inputTokens", default)]
    input_tokens: u64,
    #[serde(rename = "outputTokens", default)]
    output_tokens: u64,
    #[serde(rename = "cacheReadInputTokens", default)]
    cache_read_input_tokens: u64,
    #[serde(rename = "cacheCreationInputTokens", default)]
    cache_creation_input_tokens: u64,
    #[serde(rename = "thinkingTokens", default)]
    thinking_tokens: u64,
    #[serde(rename = "costUSD", default)]
    cost_usd: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct ResultFrame {
    #[serde(default)]
    subtype: Option<String>,
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    num_turns: u32,
    #[serde(default)]
    duration_ms: Option<u64>,
    #[serde(default)]
    terminal_reason: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    structured_output: Option<serde_json::Value>,
    #[serde(default)]
    total_cost_usd: Option<f64>,
    #[serde(default)]
    api_error_status: Option<u16>,
    #[serde(default)]
    usage: Option<ClaudeUsage>,
    #[serde(rename = "modelUsage", default)]
    model_usage: BTreeMap<String, ClaudeModelUsageEntry>,
    #[serde(default)]
    model_usage_since_last_result: BTreeMap<String, ClaudeModelUsageEntry>,
}

/// Parsed lifecycle hook entry from Claude's `hooks.ndjson` (Invariant 2).
#[derive(Debug, Deserialize)]
pub struct ClaudeHookRecord {
    pub event: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    /// Polymorphic `PostToolUse.tool_response` (`RawValue` accepts both JSON objects and strings).
    #[serde(default)]
    pub tool_response: Option<Box<RawValue>>,
}

#[derive(Debug, Deserialize)]
struct WrappedClaudeHookLine {
    event: String,
    payload: ClaudeHookPayload,
}

#[derive(Debug, Deserialize)]
struct ClaudeHookPayload {
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_response: Option<Box<RawValue>>,
}

/// Parse `claude` lifecycle hook NDJSON (`hooks-pretool-posttool-stop.ndjson` or raw hook payloads).
pub fn parse_claude_hooks(hooks_ndjson: &str) -> Result<Vec<ClaudeHookRecord>, HarnessFailure> {
    let mut records = Vec::new();
    for (idx, raw_line) in hooks_ndjson.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(wrapped) = serde_json::from_str::<WrappedClaudeHookLine>(line) {
            records.push(ClaudeHookRecord {
                event: wrapped.event,
                tool_name: wrapped.payload.tool_name,
                tool_response: wrapped.payload.tool_response,
            });
            continue;
        }
        let payload = serde_json::from_str::<ClaudeHookPayload>(line).map_err(|err| {
            HarnessFailure::with_bucket(
                FailureBucket::RunnerFault,
                FaultCode::ContractParseFailed,
                format!("malformed claude hook NDJSON on line {}: {err}", idx + 1),
            )
        })?;
        let event = payload.hook_event_name.ok_or_else(|| {
            HarnessFailure::with_bucket(
                FailureBucket::RunnerFault,
                FaultCode::ContractParseFailed,
                format!(
                    "claude hook NDJSON on line {} missing event/hook_event_name",
                    idx + 1
                ),
            )
        })?;
        records.push(ClaudeHookRecord {
            event,
            tool_name: payload.tool_name,
            tool_response: payload.tool_response,
        });
    }
    Ok(records)
}

fn build_usage(frame: &ResultFrame) -> UsageStats {
    if let Some(u) = &frame.usage {
        let thinking = u
            .output_tokens_details
            .as_ref()
            .map(|d| d.thinking_tokens)
            .unwrap_or_else(|| frame.model_usage.values().map(|m| m.thinking_tokens).sum());
        let total = u
            .input_tokens
            .saturating_add(u.output_tokens)
            .saturating_add(u.cache_read_input_tokens)
            .saturating_add(u.cache_creation_input_tokens);
        return UsageStats {
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
            thinking_tokens: thinking,
            cache_read_tokens: u.cache_read_input_tokens,
            cache_creation_tokens: u.cache_creation_input_tokens,
            total_tokens: total,
            cost_usd: frame.total_cost_usd,
        };
    }

    let source = if !frame.model_usage.is_empty() {
        &frame.model_usage
    } else {
        &frame.model_usage_since_last_result
    };
    let mut stats = UsageStats {
        cost_usd: frame.total_cost_usd,
        ..UsageStats::default()
    };
    let mut cost_sum = 0.0;
    let mut saw_cost = false;
    for entry in source.values() {
        stats.input_tokens = stats.input_tokens.saturating_add(entry.input_tokens);
        stats.output_tokens = stats.output_tokens.saturating_add(entry.output_tokens);
        stats.thinking_tokens = stats.thinking_tokens.saturating_add(entry.thinking_tokens);
        stats.cache_read_tokens = stats
            .cache_read_tokens
            .saturating_add(entry.cache_read_input_tokens);
        stats.cache_creation_tokens = stats
            .cache_creation_tokens
            .saturating_add(entry.cache_creation_input_tokens);
        if let Some(c) = entry.cost_usd {
            cost_sum += c;
            saw_cost = true;
        }
    }
    stats.total_tokens = stats
        .input_tokens
        .saturating_add(stats.output_tokens)
        .saturating_add(stats.cache_read_tokens)
        .saturating_add(stats.cache_creation_tokens);
    if stats.cost_usd.is_none() && saw_cost {
        stats.cost_usd = Some(cost_sum);
    }
    stats
}

fn rate_limit_to_snapshot(info: &RateLimitInfo, observed_at_ms: u64) -> QuotaSnapshot {
    let rejected = info.status.as_deref() == Some("rejected");
    let mut windows = Vec::new();
    let mut min_remaining: Option<f64> = None;
    let mut earliest_reset_ms = info.resets_at.map(|s| s.saturating_mul(1000));

    for (name, win) in &info.unified_windows {
        let remaining = win
            .utilization
            .map(|u| (1.0 - u).clamp(0.0, 1.0))
            .unwrap_or_else(|| {
                if win.status.as_deref() == Some("rejected") {
                    0.0
                } else {
                    1.0
                }
            });
        let win_reset_ms = win.resets_at.map(|s| s.saturating_mul(1000));
        if let Some(reset) = win_reset_ms {
            earliest_reset_ms = Some(match earliest_reset_ms {
                Some(cur) => cur.min(reset),
                None => reset,
            });
        }
        min_remaining = Some(match min_remaining {
            Some(cur) => cur.min(remaining),
            None => remaining,
        });
        windows.push(QuotaWindowSnapshot {
            id: name.clone(),
            window: name.clone(),
            remaining_fraction: remaining,
            resets_at_ms: win_reset_ms,
        });
    }

    if windows.is_empty()
        && let Some(kind) = &info.rate_limit_type
    {
        let remaining = if rejected { 0.0 } else { 1.0 };
        min_remaining = Some(remaining);
        windows.push(QuotaWindowSnapshot {
            id: kind.clone(),
            window: kind.clone(),
            remaining_fraction: remaining,
            resets_at_ms: earliest_reset_ms,
        });
    }

    QuotaSnapshot {
        pool: QuotaPool::ClaudeMax,
        remaining_fraction: min_remaining,
        windows,
        rejected,
        resets_at_ms: earliest_reset_ms,
        observed_at_ms,
    }
}

fn contract_parse_failure(result: &mut HarnessResult, message: impl Into<String>) -> HarnessResult {
    result.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
        FailureBucket::RunnerFault,
        FaultCode::ContractParseFailed,
        message,
    ));
    result.clone()
}

impl Harness for ClaudeHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Claude
    }

    fn parse_run(&self, input: &HarnessRunOutput) -> HarnessResult {
        let mut out = HarnessResult {
            harness: HarnessKind::Claude,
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
                "claude stream contained no terminal result frame",
            )),
        };

        if let Some(hooks_raw) = &input.hooks_ndjson
            && let Err(failure) = parse_claude_hooks(hooks_raw)
        {
            out.outcome = HarnessOutcome::Failure(failure);
            return out;
        }

        let mut init_error: Option<String> = None;
        let mut terminal_result: Option<ResultFrame> = None;
        let mut rejected_quota_reset_ms: Option<Option<u64>> = None;
        let mut saw_any_line = false;

        for (idx, raw_line) in input.stdout_ndjson.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            saw_any_line = true;

            let header: EnvelopeHeader = match serde_json::from_str(line) {
                Ok(h) => h,
                Err(err) => {
                    return contract_parse_failure(
                        &mut out,
                        format!("malformed claude NDJSON on line {}: {err}", idx + 1),
                    );
                }
            };

            match (header.kind.as_str(), header.subtype.as_deref()) {
                ("system", Some("init")) => {
                    let frame: SystemInitFrame = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!(
                                    "invalid claude system/init frame on line {}: {err}",
                                    idx + 1
                                ),
                            );
                        }
                    };
                    if frame.session_id.is_some() {
                        out.session_id = frame.session_id;
                    }
                    if frame.model.is_some() {
                        out.model = frame.model;
                    }
                    if frame.claude_code_version.is_some() {
                        out.cli_version = frame.claude_code_version;
                    }

                    // Invariant 1: non-empty mcp_server_errors / plugin_errors or disconnected MCP server.
                    // Cloud `claude.ai *` org connectors report `pending` / `needs-auth` on Max accounts
                    // even under `--strict-mcp-config`; enforce `connected` strictly on all local/factory MCP servers.
                    if !frame.mcp_server_errors.is_empty() {
                        init_error = Some(format!(
                            "claude system/init reported {} mcp_server_errors",
                            frame.mcp_server_errors.len()
                        ));
                    } else if !frame.plugin_errors.is_empty() {
                        init_error = Some(format!(
                            "claude system/init reported {} plugin_errors",
                            frame.plugin_errors.len()
                        ));
                    } else if let Some(bad_mcp) = frame.mcp_servers.iter().find(|srv| {
                        srv.status != "connected"
                            && !(srv.name.starts_with("claude.ai ")
                                && matches!(srv.status.as_str(), "pending" | "needs-auth"))
                    }) {
                        init_error = Some(format!(
                            "claude system/init MCP server '{}' status '{}' != 'connected'",
                            bad_mcp.name, bad_mcp.status
                        ));
                    }
                }
                ("assistant", _) => {
                    if let Ok(frame) = serde_json::from_str::<AssistantFrame>(line)
                        && let Some(msg) = frame.message
                    {
                        for block in msg.content {
                            if block.block_type == "tool_use"
                                && let Some(name) = block.name
                            {
                                out.tool_calls.push(name);
                            }
                        }
                    }
                }
                ("user", _) => {
                    // Verify polymorphic tool_use_result parses cleanly via RawValue (Invariant 2).
                    let frame: UserFrame = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!("invalid claude user frame on line {}: {err}", idx + 1),
                            );
                        }
                    };
                    let _ = frame.tool_use_result;
                }
                ("rate_limit_event", _) => {
                    let frame: RateLimitFrame = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!(
                                    "invalid claude rate_limit_event frame on line {}: {err}",
                                    idx + 1
                                ),
                            );
                        }
                    };
                    if let Some(info) = frame.rate_limit_info {
                        let snapshot = rate_limit_to_snapshot(&info, input.observed_at_ms);
                        if snapshot.rejected {
                            rejected_quota_reset_ms = Some(snapshot.resets_at_ms);
                        }
                        out.quota_snapshots.push(snapshot);
                    }
                }
                ("result", _) => {
                    let frame: ResultFrame = match serde_json::from_str(line) {
                        Ok(f) => f,
                        Err(err) => {
                            return contract_parse_failure(
                                &mut out,
                                format!("invalid claude result frame on line {}: {err}", idx + 1),
                            );
                        }
                    };
                    terminal_result = Some(frame);
                }
                _ => {
                    // Tolerant public-envelope reader ignores unknown event types/subtypes.
                }
            }
        }

        if !saw_any_line {
            if input.deadline_exceeded {
                out.outcome = HarnessOutcome::Failure(if input.exit_code == Some(137) {
                    HarnessFailure::with_bucket(
                        FailureBucket::RunnerFault,
                        FaultCode::RunnerOom,
                        "claude process killed with exit code 137 (OOM/SIGKILL)",
                    )
                } else {
                    HarnessFailure::with_bucket(
                        FailureBucket::TaskFailure,
                        FaultCode::TimeoutExceeded,
                        "claude wall-clock deadline exceeded before emitting any output",
                    )
                });
                return out;
            }
            return contract_parse_failure(&mut out, "claude NDJSON stream was empty");
        }

        if let Some(err_msg) = init_error {
            return contract_parse_failure(&mut out, err_msg);
        }

        let Some(res_frame) = terminal_result else {
            if input.deadline_exceeded {
                out.outcome = HarnessOutcome::Failure(if input.exit_code == Some(137) {
                    HarnessFailure::with_bucket(
                        FailureBucket::RunnerFault,
                        FaultCode::RunnerOom,
                        "claude process killed with exit code 137 (OOM/SIGKILL)",
                    )
                } else {
                    HarnessFailure::with_bucket(
                        FailureBucket::TaskFailure,
                        FaultCode::TimeoutExceeded,
                        "claude wall-clock deadline exceeded before terminal result frame",
                    )
                });
                return out;
            }
            return contract_parse_failure(
                &mut out,
                "claude NDJSON stream ended without a terminal result frame",
            );
        };

        if out.session_id.is_none() {
            out.session_id = res_frame.session_id.clone();
        }
        out.num_turns = res_frame.num_turns;
        out.duration_ms = res_frame.duration_ms;
        out.terminal_reason = res_frame.terminal_reason.clone();
        out.response_text = res_frame.result.clone().unwrap_or_default();
        out.structured_output = res_frame.structured_output.clone();
        out.usage = build_usage(&res_frame);

        // Invariant 3: strict status == "rejected" quota exhaustion classification
        if let Some(resets_at_ms) = rejected_quota_reset_ms {
            out.outcome = HarnessOutcome::Failure(
                HarnessFailure::with_bucket(
                    FailureBucket::PolicyStop,
                    FaultCode::QuotaExhausted,
                    "claude rate_limit_event status == rejected",
                )
                .with_resets_at_ms(resets_at_ms),
            );
            return out;
        }

        let is_success_frame =
            !res_frame.is_error && res_frame.subtype.as_deref() == Some("success");

        if !is_success_frame {
            // Invariant 4: SIGINT exit-0 with terminal_reason == "aborted_tools" when deadline expired
            if res_frame.terminal_reason.as_deref() == Some("aborted_tools") {
                if input.deadline_exceeded {
                    out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                        FailureBucket::TaskFailure,
                        FaultCode::TimeoutExceeded,
                        "claude aborted_tools after run deadline expired",
                    ));
                } else {
                    out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                        FailureBucket::RunnerFault,
                        FaultCode::RunnerReaped,
                        "claude terminated with aborted_tools prior to deadline",
                    ));
                }
                return out;
            }

            if let Some(status) = res_frame.api_error_status {
                let failure = match status {
                    401 | 403 => HarnessFailure::with_bucket(
                        FailureBucket::PolicyStop,
                        FaultCode::AuthFailed,
                        format!("claude API authentication/authorization error HTTP {status}"),
                    ),
                    429 => HarnessFailure::with_bucket(
                        FailureBucket::PolicyStop,
                        FaultCode::QuotaExhausted,
                        "claude API rate limited (HTTP 429)",
                    ),
                    500..=599 => HarnessFailure::with_bucket(
                        FailureBucket::TransientInfra,
                        FaultCode::UpstreamOverloaded,
                        format!("claude upstream API error HTTP {status}"),
                    ),
                    other => HarnessFailure::with_bucket(
                        FailureBucket::RunnerFault,
                        FaultCode::ContractParseFailed,
                        format!("claude unexpected API error HTTP {other}"),
                    ),
                };
                out.outcome = HarnessOutcome::Failure(failure);
                return out;
            }

            if input.deadline_exceeded {
                out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                    FailureBucket::TaskFailure,
                    FaultCode::TimeoutExceeded,
                    format!(
                        "claude execution failed after deadline (subtype={:?})",
                        res_frame.subtype
                    ),
                ));
                return out;
            }

            out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                FailureBucket::RunnerFault,
                FaultCode::ContractParseFailed,
                format!(
                    "claude result indicated error (subtype={:?}, terminal_reason={:?})",
                    res_frame.subtype, res_frame.terminal_reason
                ),
            ));
            return out;
        }

        match input.exit_code {
            Some(137) => {
                out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                    FailureBucket::RunnerFault,
                    FaultCode::RunnerOom,
                    "claude process killed with exit code 137 (OOM/SIGKILL)",
                ));
            }
            Some(0) | None => {
                // #75: When the wall-clock deadline fires (SIGINT/SIGTERM), `claude -p` can trap
                // the signal and emit a graceful `subtype: "success"` summary without
                // `structured_output`. Preserve `TimeoutExceeded` rather than letting downstream
                // fallback extraction misclassify it as `SchemaProposalInvalid`.
                if input.deadline_exceeded && out.structured_output.is_none() {
                    out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                        FailureBucket::TaskFailure,
                        FaultCode::TimeoutExceeded,
                        "claude wall-clock deadline exceeded (interrupted before structured_output)",
                    ));
                } else {
                    out.outcome = HarnessOutcome::Success;
                }
            }
            Some(code) => {
                if input.deadline_exceeded {
                    out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                        FailureBucket::TaskFailure,
                        FaultCode::TimeoutExceeded,
                        format!(
                            "claude wall-clock deadline exceeded (exited with status {code} after signal)"
                        ),
                    ));
                } else {
                    out.outcome = HarnessOutcome::Failure(HarnessFailure::with_bucket(
                        FailureBucket::RunnerFault,
                        FaultCode::RunnerReaped,
                        format!("claude exited with non-zero status {code} despite success frame"),
                    ));
                }
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_claude_ai_pending_connector_is_ignored_while_local_mcp_remains_strict() {
        let ok_ndjson = concat!(
            r#"{"type":"system","subtype":"init","mcp_servers":[{"name":"claude.ai Navan","status":"pending"},{"name":"tsf","status":"connected"}]}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
        );
        let ok_res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(ok_ndjson, Some(0)));
        assert!(
            ok_res.is_success(),
            "cloud pending connector should be ignored: {:?}",
            ok_res.outcome
        );

        let bad_ndjson = concat!(
            r#"{"type":"system","subtype":"init","mcp_servers":[{"name":"claude.ai Navan","status":"pending"},{"name":"tsf","status":"pending"}]}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
        );
        let bad_res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(bad_ndjson, Some(0)));
        assert_eq!(
            bad_res.failure().unwrap().fault_code,
            FaultCode::ContractParseFailed
        );
    }
}
