use std::path::PathBuf;

use serde::Deserialize;
use tsf_adapters::harness::{ClaudeHarness, Harness, HarnessRunOutput, extract_fallback_proposal};
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessKind, QuotaPool};

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/contracts")
        .canonicalize()
        .expect("testdata/contracts exists")
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct ProbeProposal {
    ok: bool,
    note: String,
}

#[test]
fn claude_golden_success_hooks_schema_verifies_invariants_1_2_3_usage_and_fallback() {
    let dir = contracts_dir().join("claude");
    let stdout = std::fs::read_to_string(dir.join("stream-json-success-hooks-schema.ndjson"))
        .expect("read claude stream fixture");
    let hooks = std::fs::read_to_string(dir.join("hooks-pretool-posttool-stop.ndjson"))
        .expect("read claude hooks fixture");

    let harness = ClaudeHarness;
    assert_eq!(harness.kind(), HarnessKind::Claude);

    let result = harness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: Some(hooks),
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: false,
        observed_at_ms: 1_796_790_000_000,
    });

    assert!(
        result.is_success(),
        "expected success, got {:?}",
        result.outcome
    );
    assert_eq!(result.harness, HarnessKind::Claude);
    assert_eq!(result.model.as_deref(), Some("claude-sonnet-5-5"));
    assert_eq!(result.cli_version.as_deref(), Some("2.1.337"));
    assert_eq!(
        result.session_id.as_deref(),
        Some("c14603b2-0876-4995-8628-f1d8ad776d07")
    );
    assert_eq!(result.num_turns, 3);
    assert_eq!(result.duration_ms, Some(1970));
    assert_eq!(result.terminal_reason.as_deref(), Some("completed"));

    // Token accounting
    assert_eq!(result.usage.input_tokens, 4);
    assert_eq!(result.usage.output_tokens, 131);
    assert_eq!(result.usage.cache_read_tokens, 24_345);
    assert_eq!(result.usage.cache_creation_tokens, 24_483);
    assert_eq!(result.usage.thinking_tokens, 0);
    assert!((result.usage.cost_usd.expect("cost_usd") - 0.1016845).abs() < 1e-6);

    // Tool calls observed (including synthetic StructuredOutput)
    assert!(result.tool_calls.contains(&"Bash".to_string()));
    assert!(result.tool_calls.contains(&"StructuredOutput".to_string()));

    // Invariant 3: overageStatus="rejected" while status="allowed" MUST NOT reject quota
    assert_eq!(result.quota_snapshots.len(), 1);
    let quota = &result.quota_snapshots[0];
    assert_eq!(quota.pool, QuotaPool::ClaudeMax);
    assert!(!quota.rejected);
    assert_eq!(quota.resets_at_ms, Some(1_796_799_600_000));
    assert!((quota.remaining_fraction.expect("remaining") - 0.28).abs() < 1e-6);

    // --json-schema post-exit fallback proposal extraction
    let proposal: ProbeProposal =
        extract_fallback_proposal(&result).expect("extract structured_output fallback");
    assert_eq!(
        proposal,
        ProbeProposal {
            ok: true,
            note: "claude_prompt_visible".into(),
        }
    );
}

#[test]
fn claude_golden_rmcp_exec_i_parses_connected_mcp_and_tool_calls() {
    let dir = contracts_dir().join("claude");
    let stdout = std::fs::read_to_string(dir.join("stream-json-rmcp-exec-i.ndjson"))
        .expect("read claude rmcp fixture");

    let result = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: None,
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: false,
        observed_at_ms: 1_797_000_000_000,
    });

    assert!(
        result.is_success(),
        "expected success, got {:?}",
        result.outcome
    );
    assert_eq!(result.num_turns, 3);
    assert_eq!(result.response_text, "OK");
    assert_eq!(result.usage.input_tokens, 6);
    assert_eq!(result.usage.output_tokens, 169);
    assert_eq!(result.usage.cache_read_tokens, 49_311);
    assert_eq!(result.usage.cache_creation_tokens, 24_939);
    assert!(
        result
            .tool_calls
            .contains(&"mcp__tsf__get_context".to_string())
    );
    assert!(
        result
            .tool_calls
            .contains(&"mcp__tsf__submit_proposal".to_string())
    );
}

#[test]
fn claude_invariant_1_classifies_mcp_or_plugin_errors_as_contract_parse_failed() {
    let init_with_mcp_err = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s1","model":"claude-opus","mcp_servers":[],"mcp_server_errors":[{"name":"tsf","error":"boom"}]}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
    );
    let r1 = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(init_with_mcp_err, Some(0)));
    let f1 = r1.failure().expect("must fail on mcp_server_errors");
    assert_eq!(f1.bucket, FailureBucket::RunnerFault);
    assert_eq!(f1.fault_code, FaultCode::ContractParseFailed);

    let init_with_plugin_err = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s2","model":"claude-opus","plugin_errors":["broken lsp"]}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
    );
    let r2 = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(
        init_with_plugin_err,
        Some(0),
    ));
    let f2 = r2.failure().expect("must fail on plugin_errors");
    assert_eq!(f2.bucket, FailureBucket::RunnerFault);
    assert_eq!(f2.fault_code, FaultCode::ContractParseFailed);

    let init_with_disconnected_mcp = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s3","model":"claude-opus","mcp_servers":[{"name":"tsf","status":"failed"}]}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
    );
    let r3 = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(
        init_with_disconnected_mcp,
        Some(0),
    ));
    let f3 = r3.failure().expect("must fail on disconnected mcp server");
    assert_eq!(f3.bucket, FailureBucket::RunnerFault);
    assert_eq!(f3.fault_code, FaultCode::ContractParseFailed);
}

#[test]
fn claude_invariant_3_classifies_rejected_rate_limit_status_as_quota_exhausted() {
    let stream = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s1","model":"claude-opus"}"#,
        "\n",
        r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1797404400,"rateLimitType":"five_hour","overageStatus":"rejected"}}"#,
        "\n",
        r#"{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":1,"result":"You hit your limit"}"#
    );

    let res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(stream, Some(1)));
    let failure = res.failure().expect("must classify as quota exhausted");
    assert_eq!(failure.bucket, FailureBucket::PolicyStop);
    assert_eq!(failure.fault_code, FaultCode::QuotaExhausted);
    assert_eq!(failure.resets_at_ms, Some(1_797_404_400_000));
    assert!(res.quota_snapshots.iter().any(|q| q.rejected));
}

#[test]
fn claude_invariant_4_sigint_exit_zero_aborted_tools_maps_to_timeout_exceeded() {
    let stream = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s-int","model":"claude-opus"}"#,
        "\n",
        r#"{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":4,"terminal_reason":"aborted_tools","duration_ms":120000,"usage":{"input_tokens":500,"output_tokens":200}}"#
    );

    let res = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stream.into(),
        hooks_ndjson: None,
        stderr: String::new(),
        exit_code: Some(0), // SIGINT mid-turn exits 0!
        deadline_exceeded: true,
        observed_at_ms: 1_797_000_000_000,
    });

    let failure = res.failure().expect("exit 0 with aborted_tools must fail");
    assert_eq!(failure.bucket, FailureBucket::TaskFailure);
    assert_eq!(failure.fault_code, FaultCode::TimeoutExceeded);
    assert_eq!(res.num_turns, 4);
    assert_eq!(res.usage.input_tokens, 500);
    assert_eq!(res.usage.output_tokens, 200);
}

#[test]
fn claude_empty_or_malformed_ndjson_fails_closed_as_contract_parse_failed() {
    for bad in [
        "",
        "   \n\t\n",
        "not json at all\n",
        r#"{"type":"system","subtype":"init","session_id":"s1"}"#, // missing terminal result
    ] {
        let res = ClaudeHarness.parse_run(&HarnessRunOutput::stdout_only(bad, Some(0)));
        let failure = res
            .failure()
            .unwrap_or_else(|| panic!("expected failure for input: {bad:?}"));
        assert_eq!(failure.bucket, FailureBucket::RunnerFault);
        assert_eq!(failure.fault_code, FaultCode::ContractParseFailed);
    }

    // Corrupt hooks.ndjson also fails closed
    let good_stream = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s1"}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}"#
    );
    let res = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: good_stream.into(),
        hooks_ndjson: Some("{corrupt hook json".into()),
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: false,
        observed_at_ms: 0,
    });
    let failure = res.failure().expect("corrupt hooks must fail");
    assert_eq!(failure.bucket, FailureBucket::RunnerFault);
    assert_eq!(failure.fault_code, FaultCode::ContractParseFailed);
}

#[test]
fn claude_wall_clock_timeout_trapped_sigterm_without_structured_output_maps_to_timeout_exceeded() {
    // Regression for #75: `claude -p` traps SIGTERM on wall-clock timeout and emits an interrupted
    // user message followed by a `subtype: "success"` summary WITHOUT `structured_output`.
    let interrupted_stream = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s-timeout","model":"claude-opus"}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"[Request interrupted by user]"}]}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"num_turns":12,"duration_ms":1505677,"stop_reason":"end_turn","result":""}"#
    );

    // Graceful exit 0 after SIGTERM trap
    let res_exit0 = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: interrupted_stream.into(),
        hooks_ndjson: None,
        stderr: String::new(),
        exit_code: Some(0),
        deadline_exceeded: true,
        observed_at_ms: 1_797_000_000_000,
    });
    let f0 = res_exit0
        .failure()
        .expect("timed-out claude without structured_output must fail");
    assert_eq!(f0.bucket, FailureBucket::TaskFailure);
    assert_eq!(f0.fault_code, FaultCode::TimeoutExceeded);
    assert_eq!(res_exit0.num_turns, 12);
    assert_eq!(res_exit0.duration_ms, Some(1_505_677));

    // Exit 143 (SIGTERM) with partial summary also maps to TimeoutExceeded (not RunnerReaped)
    let res_sigterm = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: interrupted_stream.into(),
        hooks_ndjson: None,
        stderr: String::new(),
        exit_code: Some(143),
        deadline_exceeded: true,
        observed_at_ms: 1_797_000_000_000,
    });
    let f143 = res_sigterm
        .failure()
        .expect("SIGTERM exit 143 after deadline must fail");
    assert_eq!(f143.bucket, FailureBucket::TaskFailure);
    assert_eq!(f143.fault_code, FaultCode::TimeoutExceeded);

    // Stream truncated before terminal result frame after deadline maps to TimeoutExceeded
    let truncated_stream =
        r#"{"type":"system","subtype":"init","session_id":"s-trunc","model":"claude-opus"}"#;
    let res_trunc = ClaudeHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: truncated_stream.into(),
        hooks_ndjson: None,
        stderr: String::new(),
        exit_code: Some(143),
        deadline_exceeded: true,
        observed_at_ms: 1_797_000_000_000,
    });
    let f_trunc = res_trunc
        .failure()
        .expect("truncated stream after deadline must fail");
    assert_eq!(f_trunc.bucket, FailureBucket::TaskFailure);
    assert_eq!(f_trunc.fault_code, FaultCode::TimeoutExceeded);
}

