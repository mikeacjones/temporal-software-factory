//! Headless `codex exec --json` stream parser, hook token-usage recovery, and ADR-0003
//! failure classifier (ADR-0006 amendment, `#91`, `#92`, `#94`).

use serde_json::Value;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessFailure, HarnessKind, HarnessOutcome, HarnessResult, UsageStats};

use super::{Harness, HarnessRunOutput};

/// Stateless parser normalizing `codex exec --json` NDJSON streams and hook logs.
#[derive(Debug, Default, Clone, Copy)]
pub struct CodexHarness;

impl Harness for CodexHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Codex
    }

    fn parse_run(&self, input: &HarnessRunOutput) -> HarnessResult {
        let mut session_id: Option<String> = None;
        let mut num_turns: u32 = 0;
        let mut final_answer_text: Option<String> = None;
        let mut last_agent_text: Option<String> = None;
        let mut usage = UsageStats::default();
        let mut saw_turn_completed = false;
        let mut saw_turn_failed: Option<String> = None;
        let mut last_top_level_error: Option<String> = None;
        let mut tool_calls: Vec<String> = Vec::new();
        let mut parsed_any_event = false;

        for raw_line in input.stdout_ndjson.lines() {
            let line = raw_line.trim();
            if line.is_empty() || !line.starts_with('{') {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(evt_type) = v.get("type").and_then(Value::as_str) else {
                continue;
            };
            parsed_any_event = true;

            match evt_type {
                "thread.started" => {
                    if let Some(tid) = v.get("thread_id").and_then(Value::as_str)
                        && !tid.is_empty()
                    {
                        session_id = Some(tid.to_string());
                    }
                }
                "turn.started" => {
                    num_turns = num_turns.saturating_add(1);
                }
                "item.completed" => {
                    if let Some(item) = v.get("item") {
                        let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                        match item_type {
                            "agent_message" => {
                                if let Some(text) = item.get("text").and_then(Value::as_str) {
                                    let phase = item
                                        .get("phase")
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    if phase == "final_answer" {
                                        final_answer_text = Some(text.to_string());
                                    }
                                    last_agent_text = Some(text.to_string());
                                }
                            }
                            "mcp_tool_call" => {
                                let server = item
                                    .get("server")
                                    .and_then(Value::as_str)
                                    .unwrap_or("mcp");
                                let tool = item
                                    .get("tool")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown");
                                tool_calls.push(format!("mcp__{server}__{tool}"));
                            }
                            "command_execution" => {
                                tool_calls.push("Bash".to_string());
                            }
                            "tool_call" => {
                                if let Some(tool) = item.get("tool").and_then(Value::as_str)
                                    && tool != "exec"
                                {
                                    tool_calls.push(tool.to_string());
                                }
                            }
                            "file_change" => {
                                tool_calls.push("apply_patch".to_string());
                            }
                            "error" => {
                                // `--dangerously-bypass-hook-trust` emits warning-severity item errors;
                                // ignore warnings cleanly (`#94`).
                                let severity = item
                                    .get("severity")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if !severity.eq_ignore_ascii_case("warning")
                                    && let Some(msg) = item.get("message").and_then(Value::as_str)
                                {
                                    last_top_level_error = Some(msg.to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "turn.completed" => {
                    saw_turn_completed = true;
                    if let Some(u) = v.get("usage") {
                        let input_tokens =
                            u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                        let cached_input_tokens = u
                            .get("cached_input_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let cache_write_input_tokens = u
                            .get("cache_write_input_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let output_tokens =
                            u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
                        let reasoning_output_tokens = u
                            .get("reasoning_output_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);

                        // OpenAI subset semantics (`#92`): cached_input_tokens ⊆ input_tokens and
                        // reasoning_output_tokens ⊆ output_tokens -> NEVER double-count!
                        usage.input_tokens = usage.input_tokens.saturating_add(input_tokens);
                        usage.output_tokens = usage.output_tokens.saturating_add(output_tokens);
                        usage.thinking_tokens =
                            usage.thinking_tokens.saturating_add(reasoning_output_tokens);
                        usage.cache_read_tokens =
                            usage.cache_read_tokens.saturating_add(cached_input_tokens);
                        usage.cache_creation_tokens = usage
                            .cache_creation_tokens
                            .saturating_add(cache_write_input_tokens);
                        usage.total_tokens = usage
                            .input_tokens
                            .saturating_add(usage.output_tokens);
                        usage.cost_usd = None;
                    }
                }
                "turn.failed" => {
                    let msg = v
                        .get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                        .or_else(|| v.get("message").and_then(Value::as_str))
                        .unwrap_or("codex turn failed")
                        .to_string();
                    saw_turn_failed = Some(msg);
                }
                "error" => {
                    if let Some(msg) = v.get("message").and_then(Value::as_str) {
                        // Ignore transient reconnect notices when turn completes later (`#92`).
                        if !msg.starts_with("Reconnecting...") {
                            last_top_level_error = Some(msg.to_string());
                        }
                    }
                }
                _ => {}
            }
        }

        // If Codex was interrupted (SIGINT/SIGTERM -> exit 1 with no `turn.completed`),
        // recover exact per-API-call token accounting from `PostModelRequest` hook logs (`#94`).
        if usage.total_tokens == 0
            && let Some(hooks_raw) = input.hooks_ndjson.as_deref()
        {
            let hook_usage = parse_codex_hook_usage(hooks_raw);
            if hook_usage.total_tokens > 0 {
                usage = hook_usage;
            }
        }

        let response_text = final_answer_text.or(last_agent_text).unwrap_or_default();
        let structured_output = serde_json::from_str::<Value>(response_text.trim()).ok();

        let outcome = if saw_turn_completed && saw_turn_failed.is_none() && input.exit_code == Some(0)
        {
            HarnessOutcome::Success
        } else if input.exit_code == Some(137) {
            HarnessOutcome::Failure(HarnessFailure::new(
                FaultCode::RunnerOom,
                "codex process killed with SIGKILL (exit 137 / OOM)",
            ))
        } else if input.deadline_exceeded && !saw_turn_completed {
            HarnessOutcome::Failure(HarnessFailure::new(
                FaultCode::TimeoutExceeded,
                "codex exec interrupted at TSF Run deadline",
            ))
        } else {
            let err_text = saw_turn_failed
                .or(last_top_level_error)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    let stderr_trim = input.stderr.trim();
                    if !stderr_trim.is_empty() {
                        stderr_trim.to_string()
                    } else if !parsed_any_event {
                        format!(
                            "codex exec produced no JSONL events (exit={:?})",
                            input.exit_code
                        )
                    } else {
                        format!(
                            "codex exec terminated without turn.completed (exit={:?})",
                            input.exit_code
                        )
                    }
                });
            HarnessOutcome::Failure(classify_codex_failure(&err_text, &input.stderr))
        };

        let terminal_reason = match &outcome {
            HarnessOutcome::Success => Some("completed".to_string()),
            HarnessOutcome::Failure(f) => Some(f.fault_code.as_str().to_string()),
        };

        HarnessResult {
            harness: HarnessKind::Codex,
            model: None,
            session_id,
            cli_version: None,
            num_turns,
            duration_ms: None,
            response_text,
            structured_output,
            usage,
            quota_snapshots: Vec::new(),
            tool_calls,
            terminal_reason,
            stop_termination_reason: None,
            outcome,
        }
    }
}

/// Recover aggregate OpenAI subset token usage from `PostModelRequest` lines written to
/// `/run/hooks.ndjson` when a Codex Run exits via `SIGINT`/`SIGTERM` before `turn.completed` (`#94`).
pub fn parse_codex_hook_usage(hooks_ndjson: &str) -> UsageStats {
    let mut usage = UsageStats::default();
    for raw in hooks_ndjson.lines() {
        let line = raw.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let payload = v.get("payload").unwrap_or(&v);
        let event = v
            .get("event")
            .and_then(Value::as_str)
            .or_else(|| payload.get("hook_event_name").and_then(Value::as_str))
            .unwrap_or("");
        if event != "PostModelRequest" {
            continue;
        }
        let Some(tu) = payload
            .get("token_usage")
            .or_else(|| payload.get("usage"))
        else {
            continue;
        };
        let inp = tu.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
        let cached = tu
            .get("cached_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache_write = tu
            .get("cache_write_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let out = tu
            .get("output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let reasoning = tu
            .get("reasoning_output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        usage.input_tokens = usage.input_tokens.saturating_add(inp);
        usage.output_tokens = usage.output_tokens.saturating_add(out);
        usage.thinking_tokens = usage.thinking_tokens.saturating_add(reasoning);
        usage.cache_read_tokens = usage.cache_read_tokens.saturating_add(cached);
        usage.cache_creation_tokens = usage.cache_creation_tokens.saturating_add(cache_write);
    }
    usage.total_tokens = usage.input_tokens.saturating_add(usage.output_tokens);
    usage.cost_usd = None;
    usage
}

fn classify_codex_failure(primary: &str, stderr: &str) -> HarnessFailure {
    let combined = if stderr.trim().is_empty() || primary.contains(stderr.trim()) {
        primary.to_string()
    } else {
        format!("{primary}; stderr: {}", stderr.trim())
    };
    let lower = combined.to_ascii_lowercase();

    // 1. Quota / rate-limit exhaustion (apostrophe-agnostic for UTF-8 U+2019 `’` in "You’ve hit your usage limit", `#92`).
    if lower.contains("hit your usage limit")
        || lower.contains("usage_limit_reached")
        || lower.contains("usagelimitexceeded")
        || lower.contains("rate_limit_exceeded")
        || lower.contains("ratelimitexceeded")
        || lower.contains("credits_depleted")
        || lower.contains("too many requests")
        || lower.contains("http 429")
        || lower.contains("status 429")
        || lower.contains("429 too many requests")
    {
        return HarnessFailure::with_bucket(
            FailureBucket::PolicyStop,
            FaultCode::QuotaExhausted,
            combined,
        );
    }

    // 2. Authentication failures.
    if lower.contains("not logged in")
        || lower.contains("could not be refreshed")
        || lower.contains("refresh_token_reused")
        || lower.contains("refresh_token_invalidated")
        || lower.contains("refresh_token_expired")
        || lower.contains("invalid_grant")
        || lower.contains("authentication required")
        || lower.contains("401 unauthorized")
        || lower.contains("403 forbidden")
        || lower.contains("http 401")
        || lower.contains("http 403")
    {
        return HarnessFailure::with_bucket(
            FailureBucket::PolicyStop,
            FaultCode::AuthFailed,
            combined,
        );
    }

    // 3. Upstream overloaded / 5xx.
    if lower.contains("server overloaded")
        || lower.contains("server_overloaded")
        || lower.contains("policy_capacity_unavailable")
        || lower.contains("502 bad gateway")
        || lower.contains("503 service unavailable")
        || lower.contains("504 gateway timeout")
        || lower.contains("500 internal server error")
        || lower.contains("status 502")
        || lower.contains("status 503")
        || lower.contains("status 504")
    {
        return HarnessFailure::with_bucket(
            FailureBucket::TransientInfra,
            FaultCode::UpstreamOverloaded,
            combined,
        );
    }

    // 4. Transient network / WebSocket disconnect.
    if lower.contains("stream disconnected")
        || lower.contains("connection failed")
        || lower.contains("error while reading the server response")
        || lower.contains("websocket connection is closed")
        || lower.contains("connection reset by peer")
        || lower.contains("dns error")
    {
        return HarnessFailure::with_bucket(
            FailureBucket::TransientInfra,
            FaultCode::NetworkBlip,
            combined,
        );
    }

    // 5. Required MCP failure or unexpected contract failure.
    HarnessFailure::with_bucket(
        FailureBucket::RunnerFault,
        FaultCode::ContractParseFailed,
        combined,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_harness_parses_subset_tokens_warnings_mcp_tools_and_final_answer() {
        let stdout = concat!(
            r#"{"type":"thread.started","thread_id":"01a27f82-3940-7bd0-8085-183076fb2e84"}"#, "\n",
            r#"{"type":"turn.started"}"#, "\n",
            r#"{"type":"item.completed","item":{"id":"w1","type":"error","severity":"warning","message":"hook trust bypassed"}}"#, "\n",
            r#"{"type":"error","message":"Reconnecting... 1/5 (stream reset)"}"#, "\n",
            r#"{"type":"item.completed","item":{"id":"m0","type":"agent_message","text":"Checking repo.","phase":"commentary"}}"#, "\n",
            r#"{"type":"item.completed","item":{"id":"t1","type":"mcp_tool_call","server":"tsf","tool":"submit_proposal"}}"#, "\n",
            r#"{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"{\"ok\":true}","phase":"final_answer"}}"#, "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":27172,"cached_input_tokens":23005,"cache_write_input_tokens":0,"output_tokens":47,"reasoning_output_tokens":40}}"#, "\n",
        );
        let res = CodexHarness.parse_run(&HarnessRunOutput::stdout_only(stdout, Some(0)));
        assert!(res.is_success(), "expected success, got {:?}", res.outcome);
        assert_eq!(
            res.session_id.as_deref(),
            Some("01a27f82-3940-7bd0-8085-183076fb2e84")
        );
        assert_eq!(res.num_turns, 1);
        assert_eq!(res.response_text, r#"{"ok":true}"#);
        assert_eq!(res.structured_output, Some(serde_json::json!({"ok": true})));
        assert_eq!(res.tool_calls, vec!["mcp__tsf__submit_proposal".to_string()]);
        // Subset semantics: total = input + output (NEVER + cached + reasoning!)
        assert_eq!(res.usage.input_tokens, 27_172);
        assert_eq!(res.usage.output_tokens, 47);
        assert_eq!(res.usage.cache_read_tokens, 23_005);
        assert_eq!(res.usage.thinking_tokens, 40);
        assert_eq!(res.usage.total_tokens, 27_219);
    }

    #[test]
    fn codex_harness_classifies_curly_apostrophe_quota_auth_timeout_and_recovers_hook_usage() {
        let quota_stdout = concat!(
            r#"{"type":"thread.started","thread_id":"t1"}"#, "\n",
            r#"{"type":"turn.started"}"#, "\n",
            "{\"type\":\"turn.failed\",\"error\":{\"message\":\"You\u{2019}ve hit your usage limit. Try again later.\"}}\n",
        );
        let q = CodexHarness.parse_run(&HarnessRunOutput::stdout_only(quota_stdout, Some(1)));
        assert_eq!(
            q.failure().map(|f| (f.bucket, f.fault_code)),
            Some((FailureBucket::PolicyStop, FaultCode::QuotaExhausted))
        );

        let auth_out = HarnessRunOutput {
            stdout_ndjson: String::new(),
            hooks_ndjson: None,
            stderr: "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.".into(),
            exit_code: Some(1),
            deadline_exceeded: false,
            observed_at_ms: 0,
        };
        let a = CodexHarness.parse_run(&auth_out);
        assert_eq!(
            a.failure().map(|f| (f.bucket, f.fault_code)),
            Some((FailureBucket::PolicyStop, FaultCode::AuthFailed))
        );

        let timeout_out = HarnessRunOutput {
            stdout_ndjson: r#"{"type":"thread.started","thread_id":"t2"}"#.into(),
            hooks_ndjson: Some(
                r#"{"event":"PostModelRequest","payload":{"token_usage":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":200,"reasoning_output_tokens":50}}}"#
                    .into(),
            ),
            stderr: String::new(),
            exit_code: Some(1),
            deadline_exceeded: true,
            observed_at_ms: 0,
        };
        let t = CodexHarness.parse_run(&timeout_out);
        assert_eq!(
            t.failure().map(|f| (f.bucket, f.fault_code)),
            Some((FailureBucket::TaskFailure, FaultCode::TimeoutExceeded))
        );
        assert_eq!(t.usage.input_tokens, 1000);
        assert_eq!(t.usage.output_tokens, 200);
        assert_eq!(t.usage.total_tokens, 1200);
        assert_eq!(t.usage.thinking_tokens, 50);
    }
}
