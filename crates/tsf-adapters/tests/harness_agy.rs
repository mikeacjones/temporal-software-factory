use std::path::PathBuf;

use serde::Deserialize;
use tsf_adapters::harness::{
    AgyHarness, Harness, HarnessRunOutput, extract_fallback_proposal, parse_agy_usage_json,
};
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
fn agy_golden_success_schema_verifies_finish_step_usage_hooks_and_fallback() {
    let dir = contracts_dir().join("agy");
    let stdout = std::fs::read_to_string(dir.join("stream-json-success-schema.ndjson"))
        .expect("read agy success stream fixture");
    let hooks = std::fs::read_to_string(dir.join("hooks-session-preinvocation-stop.ndjson"))
        .expect("read agy success hooks fixture");

    let harness = AgyHarness;
    assert_eq!(harness.kind(), HarnessKind::Agy);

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
    assert_eq!(result.harness, HarnessKind::Agy);
    assert_eq!(result.model.as_deref(), Some("gemini-4-hydrogen-high"));
    assert_eq!(
        result.session_id.as_deref(),
        Some("05c4da81-b4af-4654-81e8-cc23212f04f3")
    );
    assert_eq!(result.num_turns, 1);
    assert_eq!(result.duration_ms, Some(7972));
    assert_eq!(result.terminal_reason.as_deref(), Some("finish"));
    assert_eq!(
        result.stop_termination_reason.as_deref(),
        Some("TERMINAL_STEP_TYPE")
    );

    assert_eq!(result.usage.input_tokens, 11_286);
    assert_eq!(result.usage.output_tokens, 1_544);
    assert_eq!(result.usage.thinking_tokens, 1_523);
    assert_eq!(result.usage.cache_read_tokens, 0);
    assert_eq!(result.usage.total_tokens, 12_830);

    let proposal: ProbeProposal =
        extract_fallback_proposal(&result).expect("extract structured_output fallback");
    assert_eq!(
        proposal,
        ProbeProposal {
            ok: true,
            note: "visible".into(),
        }
    );
}

#[test]
fn agy_golden_preinvocation_terminate_exit_zero_classifies_as_timeout_exceeded() {
    let dir = contracts_dir().join("agy");
    let stdout = std::fs::read_to_string(dir.join("stream-json-preinvocation-terminate.ndjson"))
        .expect("read agy preinvocation terminate stream");
    let hooks = std::fs::read_to_string(dir.join("hooks-preinvocation-terminate.ndjson"))
        .expect("read agy preinvocation terminate hooks");

    let result = AgyHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: Some(hooks),
        stderr: String::new(),
        exit_code: Some(0), // Agy PreInvocation terminate exits 0 with status=SUCCESS!
        deadline_exceeded: false,
        observed_at_ms: 1_796_790_000_000,
    });

    let failure = result
        .failure()
        .expect("TERMINAL_CUSTOM_HOOK must NOT be treated as success");
    assert_eq!(failure.bucket, FailureBucket::TaskFailure);
    assert_eq!(failure.fault_code, FaultCode::TimeoutExceeded);
    assert_eq!(
        result.stop_termination_reason.as_deref(),
        Some("TERMINAL_CUSTOM_HOOK")
    );
    assert_eq!(result.num_turns, 1);
    assert_eq!(result.usage.total_tokens, 0);
}

#[test]
fn agy_golden_print_timeout_exit_three_classifies_as_timeout_exceeded() {
    let dir = contracts_dir().join("agy");
    let stdout = std::fs::read_to_string(dir.join("stream-json-print-timeout.ndjson"))
        .expect("read agy print-timeout stream");
    let stderr = std::fs::read_to_string(dir.join("stderr-print-timeout.txt"))
        .expect("read agy print-timeout stderr");

    let result = AgyHarness.parse_run(&HarnessRunOutput {
        stdout_ndjson: stdout,
        hooks_ndjson: None, // --print-timeout skips Stop hook
        stderr,
        exit_code: Some(3),
        deadline_exceeded: true,
        observed_at_ms: 1_796_790_000_000,
    });

    let failure = result
        .failure()
        .expect("print_timeout must classify as TimeoutExceeded");
    assert_eq!(failure.bucket, FailureBucket::TaskFailure);
    assert_eq!(failure.fault_code, FaultCode::TimeoutExceeded);
    assert_eq!(result.terminal_reason.as_deref(), Some("print_timeout"));
    assert_eq!(result.num_turns, 1);
    assert_eq!(result.usage.total_tokens, 0);
}

#[test]
fn agy_golden_rmcp_exec_i_accepts_init_without_mcp_tsf_tools_and_records_step_tool_calls() {
    let dir = contracts_dir().join("agy");
    let stdout = std::fs::read_to_string(dir.join("stream-json-rmcp-exec-i.ndjson"))
        .expect("read agy rmcp stream");

    let result = AgyHarness.parse_run(&HarnessRunOutput {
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
    assert_eq!(result.model.as_deref(), Some("gemini-4-neon-high"));
    assert_eq!(result.num_turns, 1);
    assert_eq!(result.response_text, "OK\n");
    assert_eq!(result.usage.input_tokens, 15_726);
    assert_eq!(result.usage.output_tokens, 286);
    assert_eq!(result.usage.thinking_tokens, 187);
    assert_eq!(result.usage.cache_read_tokens, 18_040);
    assert_eq!(result.usage.total_tokens, 16_012);

    // Invariant 6: init.tools omits mcp_tsf_*, but step_update records them
    assert!(
        result
            .tool_calls
            .contains(&"mcp_tsf_get_context".to_string())
    );
    assert!(
        result
            .tool_calls
            .contains(&"mcp_tsf_submit_proposal".to_string())
    );
}

#[test]
fn agy_usage_json_parses_gemini_and_3p_quota_snapshots_with_rfc3339_resets() {
    let raw = r#"{
      "conversation_id": "",
      "status": "SUCCESS",
      "response": "Gemini Models\tWeekly Limit Remaining\t82%\t2026-12-13T23:19:38Z\n",
      "duration_seconds": 0,
      "num_turns": 0,
      "usage": {"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0},
      "command": {
        "name": "usage",
        "data": {
          "description": "Quota usage",
          "groups": [
            {
              "name": "Gemini Models",
              "buckets": [
                {"id": "gemini-weekly", "name": "Weekly Limit Remaining", "window": "weekly", "remaining_fraction": 0.8176, "reset_time": "2026-12-13T23:19:38Z"},
                {"id": "gemini-5h", "name": "Five Hour Limit Remaining", "window": "5h", "remaining_fraction": 0.9884, "reset_time": "2026-12-09T21:55:19Z"}
              ]
            },
            {
              "name": "Claude and GPT models",
              "buckets": [
                {"id": "3p-weekly", "name": "Weekly Limit Remaining", "window": "weekly", "remaining_fraction": 1},
                {"id": "3p-5h", "name": "Five Hour Limit Remaining", "window": "5h", "remaining_fraction": 1}
              ]
            }
          ]
        }
      }
    }"#;

    let snapshots = parse_agy_usage_json(raw, 1_796_840_000_000).expect("parse agy usage json");
    assert_eq!(snapshots.len(), 2);

    let gemini = snapshots
        .iter()
        .find(|s| s.pool == QuotaPool::AgyGemini)
        .expect("gemini pool");
    assert!(!gemini.rejected);
    assert!((gemini.remaining_fraction.expect("fraction") - 0.8176).abs() < 1e-6);
    assert_eq!(gemini.windows.len(), 2);
    // 2026-12-09T21:55:19Z in Unix epoch seconds:
    // Days from 1970-01-01 to 2026-12-09 = 20796 -> 20796 * 86400 + 21*3600 + 55*60 + 19 = 1_796_853_319
    assert_eq!(gemini.resets_at_ms, Some(1_796_853_319_000));

    let third_party = snapshots
        .iter()
        .find(|s| s.pool == QuotaPool::Agy3p)
        .expect("3p pool");
    assert!(!third_party.rejected);
    assert_eq!(third_party.remaining_fraction, Some(1.0));
    assert_eq!(third_party.resets_at_ms, None);
    assert_eq!(third_party.windows.len(), 2);

    // Invalid JSON fails closed as RunnerFault:ContractParseFailed
    let err = parse_agy_usage_json("{bad json", 0).expect_err("bad usage json must fail");
    assert_eq!(err.bucket, FailureBucket::RunnerFault);
    assert_eq!(err.fault_code, FaultCode::ContractParseFailed);
}

#[test]
fn agy_empty_or_malformed_ndjson_fails_closed_as_contract_parse_failed() {
    for bad in [
        "",
        "   \n",
        "{not json",
        r#"{"event":"init","conversation_id":"c1","init":{"model":"gemini-4-neon-high","tools":[]}}"#,
    ] {
        let res = AgyHarness.parse_run(&HarnessRunOutput::stdout_only(bad, Some(0)));
        let failure = res
            .failure()
            .unwrap_or_else(|| panic!("expected failure for input: {bad:?}"));
        assert_eq!(failure.bucket, FailureBucket::RunnerFault);
        assert_eq!(failure.fault_code, FaultCode::ContractParseFailed);
    }
}

#[test]
fn agy_offline_auth_or_network_timeout_classifies_as_retryable_network_blip() {
    let offline_result = r#"{"event":"result","result":{"conversation_id":"","status":"ERROR","response":"","error":"authentication failed or timed out","duration_seconds":0,"num_turns":0,"usage":{"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0},"finished_reason":"error"}}"#;
    let res = AgyHarness.parse_run(&HarnessRunOutput::stdout_only(offline_result, Some(1)));
    let failure = res.failure().expect("expected NetworkBlip failure");
    assert_eq!(failure.bucket, FailureBucket::TransientInfra);
    assert_eq!(failure.fault_code, FaultCode::NetworkBlip);

    // Explicit structured UNAUTHENTICATED AGY_ERROR must STILL fail closed as AuthFailed!
    let mut auth_out = HarnessRunOutput::stdout_only(offline_result, Some(1));
    auth_out.stderr =
        r#"AGY_ERROR: {"status":"UNAUTHENTICATED","short_error":"invalid token","retryable":false}"#
            .to_string();
    let auth_res = AgyHarness.parse_run(&auth_out);
    let auth_failure = auth_res.failure().expect("expected AuthFailed");
    assert_eq!(auth_failure.bucket, FailureBucket::PolicyStop);
    assert_eq!(auth_failure.fault_code, FaultCode::AuthFailed);
}
