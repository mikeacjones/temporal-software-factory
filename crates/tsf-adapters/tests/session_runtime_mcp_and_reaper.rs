//! Integration tests for P3E Part 1:
//! 1. All 3 CLI interactive streaming parsers (`codex` app-server + exec fallback, `agy`, `claude`)
//!    committing canonical F2 events to `RunsLedger` with secret scrubbing.
//! 2. Sanitized continuation artifact save/verify/restore (0600, credential exclusion) AND
//!    automatic deterministic transcript-summary fallback on hash mismatch or CLI `resume_failed`.
//! 3. Zero bare-host model execution invariant & per-harness concurrency cap + clean `/interrupt`.
//! 4. Dedicated `tsf-mcp-session` JSON-RPC 2.0 stdio MCP server enforcing all 4 profile trust
//!    allowlists, workspace path/symlink confinement, secret scrubbing, `agent_turn` proposals
//!    without host mutations, and `question.requested`.
//! 5. `OrphanReaper` owning-workflow-ID fencing preserving live `session-turn/*` workloads while
//!    reaping genuinely orphaned `session-turn/*` resources past the grace window.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
use tsf_adapters::mcp_session::{
    CONTAINER_MCP_BROKER_SOCKET_PATH, JSONRPC_ERR_INVALID_PARAMS, JSONRPC_ERR_PATH_CONFINEMENT,
    JSONRPC_ERR_PROFILE_DENIED, McpSessionContext, McpSessionHostBroker, McpSessionServer,
    TOOL_SESSION_GET_DOCTOR, TOOL_SESSION_GET_FEATURES, TOOL_SESSION_GET_OPS_STATUS,
    TOOL_SESSION_GET_RELEASES, TOOL_SESSION_GET_WATCHES, TOOL_SESSION_GIT_DIFF,
    TOOL_SESSION_GIT_STATUS, TOOL_SESSION_PROPOSE_ACTION, TOOL_SESSION_READ_FILE,
    TOOL_SESSION_REQUEST_QUESTION, TOOL_SESSION_RUN_VALIDATION, TOOL_SESSION_SEARCH_CODE,
    allowed_tools_for_profile, is_operation_allowed_for_profile, parse_session_profile_str,
    proxy_stdio_to_broker_socket,
};
use tsf_adapters::reaper::{
    ActiveRunDirEntry, ActiveRunLease, CoordinatorLeaseEntry, DEFAULT_STALE_SESSION_TURN_TTL_MS,
    FenceError, LedgerSessionTurnFence, ManagedContainer, ORPHAN_GRACE_WINDOW_MS, OrphanReaper,
    OrphanResourceBackend, RUN_KIND_SESSION_TURN, RunWorkflowFenceStatus, StagingRefEntry,
    WorkflowStatusFence,
};
use tsf_adapters::session_runtime::{
    ContinuationRestoreOutcome, ContinuationStore, DEFAULT_BOOTSTRAP_EGRESS_NETWORK,
    DEFAULT_SESSION_TURN_TIMEOUT, DockerSessionContainerConfig, DockerSessionContainerExecutor,
    ExecuteTurnAttemptOutput, ExecuteTurnAttemptRequest, InteractiveCliAdapterKind,
    InteractiveSessionRuntime, MAX_CONTINUATION_BUNDLE_BYTES, MAX_SESSION_TURN_TIMEOUT,
    RunInteractiveTurnRequest, SessionConcurrencyCaps, SessionRuntimeError, SessionTurnExecutor,
    TurnCancellationToken, TurnStreamCommitter, TurnYieldReason, build_cli_turn_invocation,
    build_disposable_turn_container_args, capture_continuation_dir, default_harness_for_profile,
    extract_bootstrap_proposals_from_text, is_allowed_continuation_file, is_digest_pinned_image,
    is_disallowed_continuation_file, is_valid_bootstrap_egress_network, session_turn_workflow_id,
    validate_session_execution_mode, validate_session_harness, vendor_continuation_container_dir,
};
use tsf_policy::console_contracts::{
    CallerAuthority, ProposalOrigin, RequiredAuthority, SessionEventKind, SessionExecutionMode,
    SessionProfile, SessionState, SessionTurnState,
};
use tsf_policy::id::RunId;

fn open_temp_ledger() -> (TempDir, Arc<Mutex<RunsLedger>>) {
    let dir = TempDir::new().expect("tempdir");
    let ledger = RunsLedger::open(dir.path().join("runs-ledger.db")).expect("open runs-ledger");
    (dir, Arc::new(Mutex::new(ledger)))
}

fn create_test_session_and_turn(
    ledger: &Arc<Mutex<RunsLedger>>,
    profile: SessionProfile,
    execution_mode: SessionExecutionMode,
    harness: &str,
    prompt: &str,
    idemp: &str,
) -> (String, String) {
    let guard = ledger.lock().expect("ledger lock");
    let (session, att) = guard
        .create_interactive_session(&CreateSessionParams {
            profile,
            project_id: Some("demo-proj".into()),
            repo: Some("owner/demo".into()),
            workitem_id: None,
            pinned_sha: None,
            harness: Some(harness.into()),
            adapter_mode: if harness == "codex" {
                "app_server".into()
            } else {
                "stream_json".into()
            },
            execution_mode,
            title: "Test Session".into(),
            created_by_device: "dev_local_1".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some(format!("ses-{idemp}")),
            now_ms: 1_765_300_000_000,
        })
        .expect("create session");
    let turn = guard
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: session.session_id.clone(),
            caller_device_id: "dev_local_1".into(),
            idempotency_key: format!("trn-{idemp}"),
            prompt: prompt.into(),
            harness: harness.into(),
            model: Some("test-model".into()),
            writer_revision: att.writer_revision,
            now_ms: 1_765_300_001_000,
        })
        .expect("submit turn");
    (session.session_id, turn.turn_id)
}

// ---------------------------------------------------------------------------
// 1. All 3 CLI stream parsers (`codex`, `agy`, `claude`) -> canonical F2 events
// ---------------------------------------------------------------------------

#[test]
fn all_three_cli_stream_parsers_commit_canonical_f2_events_and_scrub_secrets() {
    let (_tmp, ledger) = open_temp_ledger();

    // 1A. Codex app-server JSON-RPC primary
    let (ses_codex_rpc, trn_codex_rpc) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Inspect config",
        "codex-rpc",
    );
    let codex_rpc_lines = [
        r#"{"jsonrpc":"2.0","id":1,"result":{"thread":{"id":"thr_codex_rpc_123"}}}"#,
        r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_codex_rpc_123","model":"gpt-6.3-astra"}}"#,
        r#"{"jsonrpc":"2.0","method":"item/reasoning/summaryTextDelta","params":{"delta":"Checking .tsf.toml rules"}}"#,
        r#"{"jsonrpc":"2.0","method":"item/started","params":{"item":{"id":"call_1","type":"mcpToolCall","tool":"session_read_file","arguments":{"path":".tsf.toml"}}}}"#,
        r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"call_1","type":"mcpToolCall","tool":"session_read_file","status":"ok","result":{"ok":true}}}}"#,
        r#"{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"Found config with token ghp_1234567890abcdef1234567890"}}"#,
        r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"msg_1","type":"agentMessage","text":"All checks valid.","phase":"final_answer"}}}"#,
        r#"{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"usage":{"input_tokens":1200,"output_tokens":85,"cached_input_tokens":400}}}"#,
        r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#,
    ];
    let mut committer = TurnStreamCommitter::new(
        &ses_codex_rpc,
        &trn_codex_rpc,
        InteractiveCliAdapterKind::CodexAppServer,
        false,
        None,
    );
    {
        let guard = ledger.lock().unwrap();
        for (i, line) in codex_rpc_lines.iter().enumerate() {
            committer
                .ingest_line(&guard, line, 1_765_300_010_000 + i as i64)
                .expect("ingest codex rpc");
        }
        guard
            .mark_turn_completed(
                &ses_codex_rpc,
                &trn_codex_rpc,
                &committer.summary().final_message,
                500,
                committer.summary().cli_session_ref.as_deref(),
                None,
                1_765_300_020_000,
            )
            .expect("complete codex rpc");
        assert_eq!(
            committer.summary().cli_session_ref.as_deref(),
            Some("thr_codex_rpc_123")
        );
        let page = guard
            .list_session_events_after(&ses_codex_rpc, 0, 100)
            .expect("list codex rpc events");
        let kinds: Vec<SessionEventKind> = page.events.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&SessionEventKind::TurnStarted));
        assert!(kinds.contains(&SessionEventKind::AssistantDelta));
        assert!(kinds.contains(&SessionEventKind::ToolStarted));
        assert!(kinds.contains(&SessionEventKind::ToolCompleted));
        assert!(kinds.contains(&SessionEventKind::AssistantCompleted));
        assert!(kinds.contains(&SessionEventKind::UsageUpdated));
        assert!(kinds.contains(&SessionEventKind::TurnCompleted));
        // Reasoning delta persisted with channel="reasoning"
        assert!(page.events.iter().any(|e| {
            e.kind == SessionEventKind::AssistantDelta
                && e.payload.get("channel").and_then(Value::as_str) == Some("reasoning")
        }));
        // Secret scrubbed before SQLite commit
        let all_json = serde_json::to_string(&page.events).unwrap();
        assert!(!all_json.contains("ghp_1234567890abcdef"));
        assert!(all_json.contains("[REDACTED_SECRET]"));
    }

    // 1B. Codex exec --json fallback
    let (ses_codex_exec, trn_codex_exec) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Inspect fallback",
        "codex-exec",
    );
    let codex_exec_lines = [
        r#"{"type":"thread.started","thread_id":"thr_exec_456"}"#,
        r#"{"type":"turn.started","model":"gpt-6.3-astra"}"#,
        r#"{"type":"item.completed","item":{"id":"r1","type":"reasoning","text":"Scanning repo"}}"#,
        r#"{"type":"item.completed","item":{"id":"t1","type":"mcp_tool_call","tool":"session_git_status"}}"#,
        r#"{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"Clean tree","phase":"final_answer"}}"#,
        r#"{"type":"turn.completed","usage":{"input_tokens":500,"output_tokens":30,"cached_input_tokens":100}}"#,
    ];
    let mut exec_committer = TurnStreamCommitter::new(
        &ses_codex_exec,
        &trn_codex_exec,
        InteractiveCliAdapterKind::CodexExecFallback,
        false,
        None,
    );
    {
        let guard = ledger.lock().unwrap();
        for (i, line) in codex_exec_lines.iter().enumerate() {
            exec_committer
                .ingest_line(&guard, line, 1_765_300_030_000 + i as i64)
                .expect("ingest codex exec");
        }
        assert_eq!(
            exec_committer.summary().cli_session_ref.as_deref(),
            Some("thr_exec_456")
        );
        assert!(exec_committer.summary().saw_turn_completed);
    }

    // 1C. Antigravity (`agy --output-format stream-json`)
    let (ses_agy, trn_agy) = create_test_session_and_turn(
        &ledger,
        SessionProfile::PipelineAuthoring,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Author watch",
        "agy-stream",
    );
    let agy_lines = [
        r#"{"event":"init","conversation_id":"conv_agy_789","init":{"model":"gemini-4-neon-high"}}"#,
        r#"{"event":"agent_response","agent_response":{"reasoning_delta":"Planning watch config"}}"#,
        r#"{"event":"step_update","step_update":{"step_index":1,"step_type":"tool","tool_name":"session_run_validation","state":"ACTIVE","args":{"target_kind":"repo_config"}}}"#,
        r#"{"event":"step_update","step_update":{"step_index":1,"step_type":"tool","tool_name":"session_run_validation","state":"DONE","duration_ms":12,"result":{"valid":true}}}"#,
        r#"{"event":"agent_response","agent_response":{"text_delta":"Watch config looks solid."}}"#,
        r#"{"event":"result","conversation_id":"conv_agy_789","result":{"response":"Watch config looks solid.","usage":{"input_tokens":800,"output_tokens":40}}}"#,
    ];
    let mut agy_committer = TurnStreamCommitter::new(
        &ses_agy,
        &trn_agy,
        InteractiveCliAdapterKind::AgyStreamJson,
        false,
        None,
    );
    {
        let guard = ledger.lock().unwrap();
        for (i, line) in agy_lines.iter().enumerate() {
            agy_committer
                .ingest_line(&guard, line, 1_765_300_040_000 + i as i64)
                .expect("ingest agy");
        }
        assert_eq!(
            agy_committer.summary().cli_session_ref.as_deref(),
            Some("conv_agy_789")
        );
        assert!(agy_committer.summary().saw_turn_completed);
        let page = guard
            .list_session_events_after(&ses_agy, 0, 100)
            .expect("list agy events");
        let kinds: Vec<SessionEventKind> = page.events.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&SessionEventKind::TurnStarted));
        assert!(kinds.contains(&SessionEventKind::ToolStarted));
        assert!(kinds.contains(&SessionEventKind::ToolCompleted));
        assert!(kinds.contains(&SessionEventKind::AssistantDelta));
        assert!(kinds.contains(&SessionEventKind::AssistantCompleted));
        assert!(kinds.contains(&SessionEventKind::UsageUpdated));
    }

    // 1D. Claude (`claude --output-format stream-json`, compile-tested optional adapter)
    let (ses_claude, trn_claude) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "claude",
        "Summarize PR",
        "claude-stream",
    );
    let claude_lines = [
        r#"{"type":"system","subtype":"init","session_id":"cl_ses_999","model":"claude-opus-5-5"}"#,
        r#"{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Reading diff"}}}"#,
        r#"{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","id":"tu_1","name":"session_git_diff"}}}"#,
        r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu_1","content":"ok"}]}}"#,
        r#"{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Diff is clean."}}}"#,
        r#"{"type":"result","subtype":"success","session_id":"cl_ses_999","is_error":false,"result":"Diff is clean.","usage":{"input_tokens":600,"output_tokens":20,"cache_read_input_tokens":150}}"#,
    ];
    let mut claude_committer = TurnStreamCommitter::new(
        &ses_claude,
        &trn_claude,
        InteractiveCliAdapterKind::ClaudeStreamJson,
        false,
        None,
    );
    {
        let guard = ledger.lock().unwrap();
        for (i, line) in claude_lines.iter().enumerate() {
            claude_committer
                .ingest_line(&guard, line, 1_765_300_050_000 + i as i64)
                .expect("ingest claude");
        }
        assert_eq!(
            claude_committer.summary().cli_session_ref.as_deref(),
            Some("cl_ses_999")
        );
        assert!(claude_committer.summary().saw_turn_completed);
        assert_eq!(claude_committer.summary().cached_tokens, Some(150));
    }
}

// ---------------------------------------------------------------------------
// 2. Sanitized continuation save/verify/restore + transcript-summary fallback
// ---------------------------------------------------------------------------

struct ScriptedTurnExecutor {
    calls: Arc<Mutex<Vec<ExecuteTurnAttemptRequest>>>,
    responses: Arc<Mutex<Vec<ExecuteTurnAttemptOutput>>>,
    killed_containers: Arc<Mutex<Vec<String>>>,
}

impl ScriptedTurnExecutor {
    fn new(responses: Vec<ExecuteTurnAttemptOutput>) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(Mutex::new(responses)),
            killed_containers: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl SessionTurnExecutor for ScriptedTurnExecutor {
    fn execute_attempt<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        _cancel: TurnCancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> + Send + 'a>>
    {
        self.calls.lock().unwrap().push(req);
        let resp = {
            let mut q = self.responses.lock().unwrap();
            if q.is_empty() {
                ExecuteTurnAttemptOutput::default()
            } else {
                q.remove(0)
            }
        };
        Box::pin(async move { Ok(resp) })
    }

    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.killed_containers
            .lock()
            .unwrap()
            .push(container_name.to_string());
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn continuation_save_verify_restore_and_transcript_summary_fallback_on_hash_mismatch_and_resume_error() {
    let (tmp, ledger) = open_temp_ledger();
    let (session_id, turn1_id) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Check build failure",
        "cont-1",
    );

    // Verify disallowed continuation files filter
    assert!(is_disallowed_continuation_file("auth.json"));
    assert!(is_disallowed_continuation_file("config.toml"));
    assert!(is_disallowed_continuation_file("hooks.json"));
    assert!(is_disallowed_continuation_file("settings.json"));
    assert!(is_disallowed_continuation_file("mcp_config.json"));
    assert!(is_disallowed_continuation_file("plugins/evil.sh"));
    assert!(is_disallowed_continuation_file("../escape.jsonl"));
    assert!(!is_disallowed_continuation_file("rollouts/thr_1.jsonl"));

    // Script 4 attempts across 3 turns:
    // - Turn 1: fresh session, emits cli_session_ref + rollout files (incl. disallowed auth.json & secret!)
    // - Turn 2: verifies & restores continuation cleanly (resumed_from_summary=false)
    // - Turn 3 (after tampering bundle.json -> sha256 mismatch): falls back to transcript summary!
    // - Turn 4 (intact bundle, CLI emits resume_failed on attempt 1 -> automatic retry on attempt 2 with transcript summary!)
    let mut turn1_files = BTreeMap::new();
    turn1_files.insert(
        "rollouts/thr_turn1.jsonl".to_string(),
        "{\"msg\":\"hello Bearer secret_token_xyz_123\"}".to_string(),
    );
    turn1_files.insert("auth.json".to_string(), "{\"token\":\"SHOULD_BE_DROPPED\"}".to_string());
    turn1_files.insert("hooks.json".to_string(), "{}".to_string());

    let mut turn3_files = BTreeMap::new();
    turn3_files.insert(
        "rollouts/thr_turn3.jsonl".to_string(),
        "{\"msg\":\"fresh thread after tamper\"}".to_string(),
    );

    let executor = Arc::new(ScriptedTurnExecutor::new(vec![
        // Turn 1
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","id":1,"result":{"thread":{"id":"thr_turn1"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_turn1","model":"gpt-6.3-astra"}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m1","type":"agentMessage","text":"Build failed due to missing feature flag."}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
            ],
            extracted_continuation_files: turn1_files,
            ..Default::default()
        },
        // Turn 2 (resumed cleanly)
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_turn1","model":"gpt-6.3-astra"}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m2","type":"agentMessage","text":"Resumed seamlessly."}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
            ],
            ..Default::default()
        },
        // Turn 3 (hash-mismatched fallback)
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","id":1,"result":{"thread":{"id":"thr_turn3"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_turn3","model":"gpt-6.3-astra"}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m3","type":"agentMessage","text":"Recovered from transcript summary."}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
            ],
            extracted_continuation_files: turn3_files,
            ..Default::default()
        },
        // Turn 4 attempt 1: CLI refuses resume (`resume_failed`)
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"resume_failed: thread not found due to schema drift","data":{"code":"resume_failed"}}}"#.into(),
            ],
            ..Default::default()
        },
        // Turn 4 attempt 2: automatic retry on fresh vendor thread with transcript summary
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","id":1,"result":{"thread":{"id":"thr_turn4_fresh"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_turn4_fresh","model":"gpt-6.3-astra"}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m4","type":"agentMessage","text":"Fresh thread succeeded after resume_failed."}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
            ],
            ..Default::default()
        },
    ]));

    let runtime = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::clone(&executor) as Arc<dyn SessionTurnExecutor>,
    );

    // Execute Turn 1
    let out1 = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: session_id.clone(),
            turn_id: turn1_id.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Check build failure".into(),
            timeout_secs: None,
        })
        .await
        .expect("turn 1");
    assert_eq!(out1.state, SessionTurnState::Completed);
    assert_eq!(out1.cli_session_ref.as_deref(), Some("thr_turn1"));
    assert!(out1.continuation_sha256.is_some());
    assert!(!out1.resumed_from_summary);

    // Verify 0600 file perms, disallowed files dropped, secrets scrubbed
    let bundle_path = runtime.continuation_store().bundle_path(&session_id).unwrap();
    assert!(bundle_path.exists());
    let mode = fs::metadata(&bundle_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let raw_bundle = fs::read_to_string(&bundle_path).unwrap();
    assert!(!raw_bundle.contains("auth.json"));
    assert!(!raw_bundle.contains("hooks.json"));
    assert!(!raw_bundle.contains("secret_token_xyz_123"));
    assert!(raw_bundle.contains("[REDACTED_TOKEN]"));

    // Turn 2: submits and restores continuation cleanly
    let turn2_id = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: session_id.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-cont-2".into(),
                prompt: "Continue check".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: 1,
                now_ms: 1_765_300_010_000,
            })
            .unwrap()
            .turn_id
    };
    let out2 = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: session_id.clone(),
            turn_id: turn2_id,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Continue check".into(),
            timeout_secs: None,
        })
        .await
        .expect("turn 2");
    assert_eq!(out2.state, SessionTurnState::Completed);
    assert!(!out2.resumed_from_summary);
    {
        let calls = executor.calls.lock().unwrap();
        assert_eq!(calls[1].cli_session_ref.as_deref(), Some("thr_turn1"));
        assert!(calls[1].restored_continuation.is_some());
    }

    // Tamper with bundle.json to force continuation_sha256 mismatch
    fs::write(&bundle_path, "{\"tampered\":true}").unwrap();
    let store = ContinuationStore::new(tmp.path());
    match store.load_and_verify_bundle(
        &session_id,
        Some("thr_turn1"),
        out1.continuation_sha256.as_deref(),
    ) {
        ContinuationRestoreOutcome::FallbackRequired { reason } => {
            assert!(reason.contains("continuation_sha256 mismatch"), "reason={reason}");
        }
        other => panic!("expected FallbackRequired, got {other:?}"),
    }

    // Turn 3: triggers automatic transcript-summary fallback
    let turn3_id = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: session_id.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-cont-3".into(),
                prompt: "What was the build error?".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: 1,
                now_ms: 1_765_300_020_000,
            })
            .unwrap()
            .turn_id
    };
    let out3 = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: session_id.clone(),
            turn_id: turn3_id.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "What was the build error?".into(),
            timeout_secs: None,
        })
        .await
        .expect("turn 3");
    assert_eq!(out3.state, SessionTurnState::Completed);
    assert!(out3.resumed_from_summary);
    assert!(
        out3.fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("continuation_sha256 mismatch")
    );
    {
        let calls = executor.calls.lock().unwrap();
        assert_eq!(calls[2].cli_session_ref, None);
        assert!(calls[2].resumed_from_summary);
        assert!(calls[2].prompt.contains("Build failed due to missing feature flag."));
        assert!(calls[2].prompt.contains("What was the build error?"));
    }

    // Turn 4: intact bundle from Turn 3, CLI returns `resume_failed` -> automatic single retry with transcript summary!
    let turn4_id = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: session_id.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-cont-4".into(),
                prompt: "Retry after CLI upgrade".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: 1,
                now_ms: 1_765_300_030_000,
            })
            .unwrap()
            .turn_id
    };
    let out4 = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: session_id.clone(),
            turn_id: turn4_id.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Retry after CLI upgrade".into(),
            timeout_secs: None,
        })
        .await
        .expect("turn 4");
    assert_eq!(out4.state, SessionTurnState::Completed);
    assert!(out4.resumed_from_summary);
    assert!(
        out4.fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("cli_resume_failed")
    );
    assert_eq!(out4.cli_session_ref.as_deref(), Some("thr_turn4_fresh"));

    // Verify ledger persisted `resumed_from_summary = true` on turns 3 & 4 and `continuation_fallback: true` in `turn.started` events.
    let guard = ledger.lock().unwrap();
    let turns = guard.list_session_turns(&session_id).unwrap();
    assert!(!turns[0].resumed_from_summary);
    assert!(!turns[1].resumed_from_summary);
    assert!(turns[2].resumed_from_summary);
    assert!(turns[3].resumed_from_summary);
    let page = guard.list_session_events_after(&session_id, 0, 200).unwrap();
    let fallback_events: Vec<_> = page
        .events
        .iter()
        .filter(|e| {
            e.kind == SessionEventKind::TurnStarted
                && e.payload
                    .get("continuation_fallback")
                    .and_then(Value::as_bool)
                    == Some(true)
        })
        .collect();
    assert_eq!(fallback_events.len(), 2);
}

// ---------------------------------------------------------------------------
// 3. Zero bare-host execution, concurrency cap, and clean `/interrupt`
// ---------------------------------------------------------------------------

struct BlockingCancellableExecutor {
    started_count: Arc<AtomicUsize>,
    killed_containers: Arc<Mutex<Vec<String>>>,
}

impl SessionTurnExecutor for BlockingCancellableExecutor {
    fn execute_attempt<'a>(
        &'a self,
        _req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> + Send + 'a>>
    {
        self.started_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            cancel.cancelled().await;
            Ok(ExecuteTurnAttemptOutput {
                interrupted: true,
                ..Default::default()
            })
        })
    }

    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.killed_containers
            .lock()
            .unwrap()
            .push(container_name.to_string());
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn zero_bare_host_invariant_concurrency_caps_and_clean_interrupt() {
    // Zero bare-host model execution invariant
    assert!(matches!(
        validate_session_execution_mode(
            SessionProfile::HostOnboarding,
            SessionExecutionMode::DeterministicLocal
        ),
        Err(SessionRuntimeError::BareHostExecutionForbidden { .. })
    ));
    assert!(matches!(
        validate_session_execution_mode(
            SessionProfile::ProjectAssist,
            SessionExecutionMode::DeterministicLocal
        ),
        Err(SessionRuntimeError::BareHostExecutionForbidden { .. })
    ));
    assert!(validate_session_execution_mode(
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer
    )
    .is_ok());
    assert!(validate_session_execution_mode(
        SessionProfile::RepoOnboarding,
        SessionExecutionMode::DisposableRunner
    )
    .is_ok());

    // Bootstrap container args enforce digest pin, restricted egress net, read-only rootfs,
    // dropped caps, zero host mounts, and owner workflow label.
    let run_id = RunId::from_parts(1_765_300_000_000, 42);
    let pinned_bootstrap =
        "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let bootstrap_args = build_disposable_turn_container_args(
        run_id,
        "ses_boot",
        "trn_boot",
        SessionExecutionMode::BootstrapContainer,
        pinned_bootstrap,
        &[],
    )
    .expect("bootstrap container args");
    assert!(bootstrap_args.contains(&"--read-only".to_string()));
    assert!(bootstrap_args.contains(&"--cap-drop=ALL".to_string()));
    assert!(bootstrap_args.contains(&format!("--network={DEFAULT_BOOTSTRAP_EGRESS_NETWORK}")));
    assert!(!bootstrap_args.contains(&"-v".to_string()));
    assert!(bootstrap_args.contains(&"tsf.owner_workflow_id=session-turn/ses_boot/trn_boot".to_string()));
    assert!(bootstrap_args.contains(&"tsf.run_kind=session_turn".to_string()));
    assert!(
        build_disposable_turn_container_args(
            run_id,
            "ses_boot",
            "trn_boot",
            SessionExecutionMode::BootstrapContainer,
            "tsf-bootstrap:latest",
            &[],
        )
        .is_err(),
        "unpinned bootstrap image must fail closed"
    );

    // Concurrency cap enforcement + clean interrupt
    let (tmp, ledger) = open_temp_ledger();
    let (ses_a, trn_a) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Long turn A",
        "conc-a",
    );
    let (ses_b, trn_b) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Long turn B",
        "conc-b",
    );

    let executor = Arc::new(BlockingCancellableExecutor {
        started_count: Arc::new(AtomicUsize::new(0)),
        killed_containers: Arc::new(Mutex::new(Vec::new())),
    });
    let runtime = Arc::new(
        InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            tmp.path(),
            Arc::clone(&executor) as Arc<dyn SessionTurnExecutor>,
        )
        .with_concurrency_caps(SessionConcurrencyCaps {
            max_concurrent_agy: 1,
            max_concurrent_codex: 1,
            max_concurrent_claude: 1,
        }),
    );

    let req_a = RunInteractiveTurnRequest {
        session_id: ses_a.clone(),
        turn_id: trn_a.clone(),
        run_id: None,
        profile: SessionProfile::ProjectAssist,
        execution_mode: SessionExecutionMode::DisposableRunner,
        harness: "agy".into(),
        adapter_mode: Some("stream_json".into()),
        model: None,
        prompt: "Long turn A".into(),
        timeout_secs: None,
    };
    let (cancel_a, container_a) = runtime.check_and_register_turn(&req_a).expect("register A");

    // Second concurrent agy turn must fail with ConcurrencyCapExceeded
    let req_b = RunInteractiveTurnRequest {
        session_id: ses_b.clone(),
        turn_id: trn_b.clone(),
        run_id: None,
        profile: SessionProfile::ProjectAssist,
        execution_mode: SessionExecutionMode::DisposableRunner,
        harness: "agy".into(),
        adapter_mode: Some("stream_json".into()),
        model: None,
        prompt: "Long turn B".into(),
        timeout_secs: None,
    };
    assert!(matches!(
        runtime.check_and_register_turn(&req_b),
        Err(SessionRuntimeError::ConcurrencyCapExceeded {
            harness,
            active: 1,
            cap: 1
        }) if harness == "agy"
    ));

    let rt_spawn = Arc::clone(&runtime);
    let handle = tokio::spawn(async move {
        rt_spawn
            .execute_turn_with_registered_handle(req_a, cancel_a, container_a)
            .await
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    let interrupted = runtime
        .interrupt_active_turn(&ses_a, Some(&trn_a), "operator")
        .await;
    assert!(interrupted);

    let outcome = handle.await.unwrap().expect("turn A finishes interrupted");
    assert_eq!(outcome.state, SessionTurnState::Interrupted);
    assert_eq!(executor.killed_containers.lock().unwrap().len(), 1);
    assert_eq!(runtime.active_turn_count(), 0);
}

// ---------------------------------------------------------------------------
// 4. Dedicated `tsf-mcp-session` JSON-RPC 2.0 stdio server
// ---------------------------------------------------------------------------

async fn run_stdio_exchange(server: &McpSessionServer, requests: &[Value]) -> Vec<Value> {
    let (mut client_w, server_r) = tokio::io::duplex(64 * 1024);
    let (server_w, client_r) = tokio::io::duplex(64 * 1024);

    let mut payload = String::new();
    for r in requests {
        payload.push_str(&serde_json::to_string(r).unwrap());
        payload.push('\n');
    }

    let writer_task = tokio::spawn(async move {
        client_w.write_all(payload.as_bytes()).await.unwrap();
        client_w.shutdown().await.unwrap();
    });

    server
        .serve_stdio(BufReader::new(server_r), server_w)
        .await
        .expect("serve_stdio");
    writer_task.await.unwrap();

    let mut out = Vec::new();
    let mut lines = BufReader::new(client_r).lines();
    while let Some(line) = lines.next_line().await.unwrap() {
        if !line.trim().is_empty() {
            out.push(serde_json::from_str::<Value>(&line).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn mcp_session_stdio_enforces_all_four_profiles_path_confinement_and_proposals() {
    let (tmp, ledger) = open_temp_ledger();
    let workspace = tmp.path().join("workspace");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Initialize a real git repo in workspace so git status/diff are tested end-to-end
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&workspace)
        .status()
        .expect("git init");
    Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    fs::write(
        workspace.join("README.md"),
        "Hello factory\nsecret=ghp_0000111122223333444455556666\n",
    )
    .unwrap();
    Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    // Create an unstaged modification for git status/diff
    fs::write(
        workspace.join("README.md"),
        "Hello factory v2\nsecret=ghp_0000111122223333444455556666\n",
    )
    .unwrap();

    // Outside secret file + symlink inside workspace attempting escape
    fs::write(outside.join("secret.txt"), "TOP_SECRET_OUTSIDE_FILE").unwrap();
    symlink(outside.join("secret.txt"), workspace.join("escape_link.txt")).unwrap();

    // Profile alias parsing
    assert_eq!(
        parse_session_profile_str("host_bootstrap"),
        Some(SessionProfile::HostOnboarding)
    );
    assert_eq!(
        parse_session_profile_str("host_onboarding"),
        Some(SessionProfile::HostOnboarding)
    );

    // 4A. Verify all 4 profile allowlists via real stdio JSON-RPC `initialize` + `tools/list` + denied `tools/call`
    let profile_cases: [(SessionProfile, &str, &str); 4] = [
        (
            SessionProfile::HostOnboarding,
            TOOL_SESSION_GET_DOCTOR,
            TOOL_SESSION_READ_FILE,
        ),
        (
            SessionProfile::RepoOnboarding,
            TOOL_SESSION_READ_FILE,
            TOOL_SESSION_GET_DOCTOR,
        ),
        (
            SessionProfile::PipelineAuthoring,
            TOOL_SESSION_RUN_VALIDATION,
            TOOL_SESSION_GET_DOCTOR,
        ),
        (
            SessionProfile::ProjectAssist,
            TOOL_SESSION_GET_FEATURES,
            TOOL_SESSION_RUN_VALIDATION,
        ),
    ];

    for (idx, (profile, allowed_tool, denied_tool)) in profile_cases.iter().enumerate() {
        let exec_mode = if *profile == SessionProfile::HostOnboarding {
            SessionExecutionMode::BootstrapContainer
        } else {
            SessionExecutionMode::DisposableRunner
        };
        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            *profile,
            exec_mode,
            "codex",
            "Check profile",
            &format!("prof-{idx}"),
        );
        let ctx = McpSessionContext::new(&sid, *profile, "device:dev_local_1")
            .with_turn_id(&tid)
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path());
        let server = McpSessionServer::new(ctx, Arc::clone(&ledger));

        let resps = run_stdio_exchange(
            &server,
            &[
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
                json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
                json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
                json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":denied_tool,"arguments":{}}}),
            ],
        )
        .await;
        // Notification produces zero response -> exactly 3 responses
        assert_eq!(resps.len(), 3);
        assert_eq!(resps[0]["result"]["serverInfo"]["name"], "tsf-mcp-session");

        let listed_names: Vec<&str> = resps[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(listed_names, allowed_tools_for_profile(*profile));
        assert!(listed_names.contains(allowed_tool));
        assert!(!listed_names.contains(denied_tool));

        // Disallowed tool call fails closed with structured JSON-RPC error
        assert_eq!(resps[2]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
        assert_eq!(resps[2]["error"]["data"]["code"], "profile_tool_denied");
    }

    // 4B. Path confinement, secret scrubbing, git status/diff, validation, proposal, and question
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::RepoOnboarding,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Inspect repo and propose .tsf.toml",
        "repo-onb",
    );
    struct TestRulesetsPreviewProvider;
    impl tsf_adapters::mcp_session::OnboardingRulesetsPreviewProvider for TestRulesetsPreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &tsf_policy::config::ProjectEntry,
            _app_ids: &std::collections::BTreeMap<String, u64>,
        ) -> Result<Vec<tsf_adapters::gh_rulesets::RepoProtectionReport>, String> {
            Ok(entry
                .repos
                .iter()
                .map(|r| tsf_adapters::gh_rulesets::RepoProtectionReport {
                    repo: r.full_name(),
                    role: r.role,
                    dry_run: true,
                    default_branch: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                        name: "tsf-default-branch".into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    },
                    immutable_tags: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                        name: "tsf-immutable-tags".into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    },
                    immutable_releases: tsf_adapters::gh_rulesets::ImmutableReleasesOutcome {
                        action: "enable".into(),
                        applied: false,
                    },
                })
                .collect())
        }
    }

    let ctx = McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_1")
        .with_turn_id(&tid)
        .with_project_id("demo-proj")
        .with_repo("owner/demo")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path());
    let server = McpSessionServer::new(ctx, Arc::clone(&ledger))
        .with_rulesets_preview_provider(Arc::new(TestRulesetsPreviewProvider));

    ledger
        .lock()
        .unwrap()
        .mark_turn_running(&sid, &tid, "agy", None, "stream_json", None, false, None, 1_750_000_000_000)
        .unwrap();

    // Seed pinned `.tsf.toml` + passing disposable Runner dry-run receipt for `onboarding.enroll` (P2 #9).
    let demo_base_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    let demo_tsf_toml = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
cmd = "cargo test"
tier = "hermetic"
"#;
    fs::write(workspace.join(".tsf.toml"), demo_tsf_toml).unwrap();
    let demo_pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "owner",
        "demo",
        demo_base_sha,
    )
    .unwrap();
    fs::create_dir_all(&demo_pinned_ws).unwrap();
    fs::write(demo_pinned_ws.join(".tsf.toml"), demo_tsf_toml).unwrap();
    let demo_tsf_sha = tsf_adapters::crypto::sha256_hex(demo_tsf_toml.as_bytes());
    let dry_run_dir = tmp.path().join("onboarding-dry-run");
    fs::create_dir_all(&dry_run_dir).unwrap();
    fs::write(
        dry_run_dir.join(format!("owner__demo__{demo_base_sha}.json")),
        serde_json::to_vec_pretty(&json!({
            "repo": "owner/demo",
            "base_sha": demo_base_sha,
            "repo_toml_sha256": demo_tsf_sha,
            "pool": "linux-standard",
            "runner_isolation": "disposable_runner",
            "preflight_passed": true,
            "checks_passed": true,
            "passed_checks": ["unit"],
            "completed_at_ms": 1_750_000_000_000i64
        }))
        .unwrap(),
    )
    .unwrap();
    let demo_project_entry = json!({
        "project_id": "demo-proj",
        "enabled": true,
        "autonomy_mode": "human_merge",
        "max_timeout_minutes": 30,
        "max_concurrent_workitems": 2,
        "explore_auto_ready": false,
        "schedules_enabled": false,
        "max_scheduled_runs_per_day": 4,
        "scheduled_ticket_policy": "intake",
        "repos": [{ "owner": "owner", "name": "demo", "role": "primary" }]
    });

    let resps = run_stdio_exchange(
        &server,
        &[
            // Valid file read (secret scrubbed)
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_READ_FILE,"arguments":{"path":"README.md"}}}),
            // Path traversal rejected
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_READ_FILE,"arguments":{"path":"../outside/secret.txt"}}}),
            // Symlink escape rejected
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_READ_FILE,"arguments":{"path":"escape_link.txt"}}}),
            // Search code skips escaping symlinks & scrubs secrets
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_SEARCH_CODE,"arguments":{"query":"Hello factory"}}}),
            // Search traversal rejected
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":TOOL_SESSION_SEARCH_CODE,"arguments":{"query":"TOP_SECRET","path":"../outside"}}}),
            // Git status & diff
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":TOOL_SESSION_GIT_STATUS,"arguments":{}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":TOOL_SESSION_GIT_DIFF,"arguments":{"path":"README.md"}}}),
            // Validation (invalid TOML returns valid=false without mutating disk)
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":TOOL_SESSION_RUN_VALIDATION,"arguments":{"target_kind":"repo_config","content":"not valid toml ===="}}}),
            // Proposal with host_operation denied in repo_onboarding!
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"host_operation","operation":"host.restart_worker","target":"host","summary":"bad","canonical_payload":{}}}}),
            // Unstructured config PR payload (`{"file":".tsf.toml"}`) MUST fail closed (Round-8 P2 #9)!
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"onboarding.open_config_pr","target":"owner/demo:.tsf.toml","summary":"Unstructured config PR must fail closed","canonical_payload":{"file":".tsf.toml"},"diff_text":"+version = 1\n","validation_evidence_sha256":"spoofed_agent_hash_must_be_ignored"}}}),
            // Proposal with allowlisted config_change creates durable proposal + approval with synthesized evidence without mutating host
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"onboarding.enroll","target":"owner/demo:projects.toml","base_sha":demo_base_sha,"summary":"Enroll project with Bearer secret_abc_999","canonical_payload":demo_project_entry,"diff_text":"+spoofed\n","validation_evidence_sha256":"spoofed_agent_hash_must_be_ignored"}}}),
            // Question request appends question.requested event
            json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":TOOL_SESSION_REQUEST_QUESTION,"arguments":{"title":"Confirm runner pool","instructions_md":"Should we use linux-standard?","input_kind":"choice","options":["linux-standard","macos-xcode"]}}}),
        ],
    )
    .await;

    // 1: Valid read with secret scrubbed
    let read_content = resps[0]["result"]["structuredContent"]["content"]
        .as_str()
        .unwrap();
    assert!(read_content.contains("Hello factory v2"));
    assert!(!read_content.contains("ghp_0000111122223333444455556666"));
    assert!(read_content.contains("[REDACTED_SECRET]"));

    // 2 & 3: Path traversal and symlink escape fail closed
    assert_eq!(resps[1]["error"]["code"], JSONRPC_ERR_PATH_CONFINEMENT);
    assert_eq!(resps[1]["error"]["data"]["code"], "path_outside_workspace");
    assert_eq!(resps[2]["error"]["code"], JSONRPC_ERR_PATH_CONFINEMENT);
    assert_eq!(resps[2]["error"]["data"]["code"], "path_outside_workspace");

    // 4 & 5: Search finds README.md, never escapes
    assert_eq!(resps[3]["result"]["structuredContent"]["match_count"], 1);
    assert_eq!(resps[4]["error"]["code"], JSONRPC_ERR_PATH_CONFINEMENT);

    // 6 & 7: Git status & diff work on workspace
    assert_eq!(resps[5]["result"]["structuredContent"]["clean"], false);
    let diff_str = resps[6]["result"]["structuredContent"]["diff"]
        .as_str()
        .unwrap();
    assert!(diff_str.contains("+Hello factory v2"));
    assert!(!diff_str.contains("ghp_0000111122223333444455556666"));

    // 8: Validation
    assert_eq!(resps[7]["result"]["structuredContent"]["valid"], false);

    // 9: host_operation rejected in repo_onboarding
    assert_eq!(resps[8]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(
        resps[8]["error"]["data"]["code"],
        "proposal_kind_denied_for_profile"
    );

    // 10: Unstructured onboarding.open_config_pr (`{"file":".tsf.toml"}`) MUST fail closed!
    assert_eq!(resps[9]["error"]["code"], JSONRPC_ERR_INVALID_PARAMS);
    assert_eq!(resps[9]["error"]["data"]["code"], "invalid_config_pr_payload");

    // 11: Durable proposal + approval created for allowlisted onboarding.enroll, executed=false, host untouched
    assert_eq!(resps[10]["result"]["structuredContent"]["executed"], false);
    assert_eq!(
        resps[10]["result"]["structuredContent"]["status"],
        "pending_operator_approval"
    );
    assert!(resps[10]["result"]["structuredContent"].get("proposal").is_none());
    assert!(resps[10]["result"]["structuredContent"].get("approval").is_none());
    assert!(resps[10]["result"]["structuredContent"].get("diff_text").is_none());
    assert!(resps[10]["result"]["structuredContent"].get("nonce").is_none());
    assert!(!tmp.path().join("projects.toml").exists());

    {
        let guard = ledger.lock().unwrap();
        let proposals = guard.list_session_proposals(&sid).unwrap();
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].origin, ProposalOrigin::AgentTurn);
        assert_eq!(proposals[0].turn_id.as_deref(), Some(tid.as_str()));
        let synthesized_ev = proposals[0]
            .validation_evidence_sha256
            .as_deref()
            .expect("onboarding.enroll MUST synthesize real server validation_evidence_sha256 (P2 #9)");
        assert_ne!(
            synthesized_ev, "spoofed_agent_hash_must_be_ignored",
            "agent-supplied validation_evidence_sha256 MUST NEVER be trusted"
        );
        assert_eq!(synthesized_ev.len(), 64);
        assert!(
            proposals[0]
                .diff_text
                .as_deref()
                .unwrap_or("")
                .contains("--- a/projects.toml\n+++ b/projects.toml\n"),
            "canonical projects.toml diff must replace spoofed diff_text"
        );
        assert!(!proposals[0].summary.contains("secret_abc_999"));
        assert!(proposals[0].summary.contains("[REDACTED_TOKEN]"));

        let approvals = guard.list_session_approvals(&sid, true).unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].required_authority, RequiredAuthority::LocalUds);
        assert_eq!(
            approvals[0].validation_evidence_sha256.as_deref(),
            Some(synthesized_ev)
        );
        assert_eq!(
            approvals[0].registry_revision.as_deref(),
            Some(tsf_adapters::crypto::projects_registry_revision(None).as_str())
        );

        // 12: question.requested persisted & session moved to waiting_input
        assert_eq!(
            resps[11]["result"]["structuredContent"]["status"],
            "waiting_input"
        );
        let session_after = guard.get_interactive_session(&sid).unwrap().unwrap();
        assert_eq!(session_after.state, SessionState::WaitingInput);
        let events_page = guard.list_session_events_after(&sid, 0, 100).unwrap();
        assert!(
            events_page
                .events
                .iter()
                .any(|e| e.kind == SessionEventKind::QuestionRequested)
        );
        assert!(
            events_page
                .events
                .iter()
                .any(|e| e.kind == SessionEventKind::ProposalCreated)
        );
        assert!(
            events_page
                .events
                .iter()
                .any(|e| e.kind == SessionEventKind::ApprovalRequested)
        );
    }

    // Verify ops/watches/releases/features tools in project_assist
    let (pa_sid, pa_tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Inspect ops",
        "pa-ops",
    );
    let pa_server = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::ProjectAssist, "device:dev_local_1")
            .with_turn_id(&pa_tid)
            .with_project_id("demo-proj")
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );
    let ops_resps = run_stdio_exchange(
        &pa_server,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_GET_OPS_STATUS,"arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_GET_WATCHES,"arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_GET_RELEASES,"arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_GET_FEATURES,"arguments":{}}}),
        ],
    )
    .await;
    assert_eq!(ops_resps[0]["result"]["structuredContent"]["service_healthy"], true);
    assert!(ops_resps[1]["result"]["structuredContent"]["cursors"].is_array());
    assert!(ops_resps[2]["result"]["structuredContent"]["releases"].is_array());
    assert!(ops_resps[3]["result"]["structuredContent"]["features"].is_array());
}

// ---------------------------------------------------------------------------
// 5. `OrphanReaper` owning-workflow-ID fencing for `session-turn/*`
// ---------------------------------------------------------------------------

struct MapWorkflowFence {
    statuses: BTreeMap<String, RunWorkflowFenceStatus>,
    queried: Arc<Mutex<Vec<String>>>,
}

impl WorkflowStatusFence for MapWorkflowFence {
    fn describe_run_workflow<'a>(
        &'a self,
        workflow_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>> {
        self.queried.lock().unwrap().push(workflow_id.to_string());
        let status = self
            .statuses
            .get(workflow_id)
            .copied()
            .unwrap_or(RunWorkflowFenceStatus::NotFound);
        Box::pin(async move { Ok(status) })
    }
}

#[derive(Default)]
struct ReaperMockState {
    containers: Vec<ManagedContainer>,
    tart_vms: Vec<String>,
    active_dirs: Vec<ActiveRunDirEntry>,
    leases: Vec<CoordinatorLeaseEntry>,
    removed_containers: Vec<String>,
    removed_tart_vms: Vec<String>,
    removed_dirs: Vec<PathBuf>,
    released_leases: Vec<RunId>,
}

struct ReaperMockBackend {
    state: Arc<Mutex<ReaperMockState>>,
}

impl OrphanResourceBackend for ReaperMockBackend {
    fn current_boot_session_uuid(&self) -> Result<String, String> {
        Ok("BOOT-TEST".into())
    }
    fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
        Ok(None)
    }
    fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
        Ok(())
    }
    fn list_managed_docker_containers<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
        let out = self.state.lock().unwrap().containers.clone();
        Box::pin(async move { Ok(out) })
    }
    fn remove_docker_container<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.state
            .lock()
            .unwrap()
            .removed_containers
            .push(name.to_string());
        Box::pin(async { Ok(()) })
    }
    fn list_tart_vms<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        let out = self.state.lock().unwrap().tart_vms.clone();
        Box::pin(async move { Ok(out) })
    }
    fn remove_tart_vm<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.state
            .lock()
            .unwrap()
            .removed_tart_vms
            .push(name.to_string());
        Box::pin(async { Ok(()) })
    }
    fn list_staging_refs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn delete_staging_ref<'a>(
        &'a self,
        _entry: &'a StagingRefEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
    fn list_active_run_dirs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
        let out = self.state.lock().unwrap().active_dirs.clone();
        Box::pin(async move { Ok(out) })
    }
    fn remove_active_run_dir<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.state
            .lock()
            .unwrap()
            .removed_dirs
            .push(path.to_path_buf());
        Box::pin(async { Ok(()) })
    }
    fn list_coordinator_leases<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
        let out = self.state.lock().unwrap().leases.clone();
        Box::pin(async move { Ok(out) })
    }
    fn release_coordinator_lease<'a>(
        &'a self,
        run_id: RunId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.state.lock().unwrap().released_leases.push(run_id);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn orphan_reaper_fences_live_session_turns_and_reaps_orphaned_session_turns() {
    let (_tmp, ledger) = open_temp_ledger();
    let now_ms = 1_765_300_600_000_u64;
    let past_grace = now_ms - ORPHAN_GRACE_WINDOW_MS - 60_000;

    // 1. Live Temporal-owned session-turn (Temporal reports Running; legacy `run/<ulid>` is NotFound!)
    let live_temporal_run = RunId::from_parts(past_grace, 11);
    let live_temporal_wf = session_turn_workflow_id("ses_live_temporal", "trn_live_1");

    // 2. Live ledger-owned local/pre-Temporal session-turn (Temporal reports NotFound, RunsLedger active!)
    let (live_local_sid, live_local_tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Bootstrap host",
        "reaper-local",
    );
    let live_local_run = RunId::from_parts(past_grace, 12);
    let live_local_wf = session_turn_workflow_id(&live_local_sid, &live_local_tid);

    // 3. Genuinely orphaned session-turn (Temporal Terminal/NotFound, not active in ledger, past grace)
    let orphan_session_run = RunId::from_parts(past_grace, 13);
    let orphan_session_wf = session_turn_workflow_id("ses_dead", "trn_dead_1");

    // 4. Legacy container with owner_workflow_id = None (falls back to `run/<ulid>`)
    let legacy_orphan_run = RunId::from_parts(past_grace, 14);

    let mock_state = Arc::new(Mutex::new(ReaperMockState {
        containers: vec![
            ManagedContainer {
                name: format!("tsf-session-{live_temporal_run}"),
                run_id: live_temporal_run,
                owner_workflow_id: Some(live_temporal_wf.clone()),
                run_kind: Some(RUN_KIND_SESSION_TURN.into()),
            },
            ManagedContainer {
                name: format!("tsf-session-{live_local_run}"),
                run_id: live_local_run,
                owner_workflow_id: Some(live_local_wf.clone()),
                run_kind: Some(RUN_KIND_SESSION_TURN.into()),
            },
            ManagedContainer {
                name: format!("tsf-session-{orphan_session_run}"),
                run_id: orphan_session_run,
                owner_workflow_id: Some(orphan_session_wf.clone()),
                run_kind: Some(RUN_KIND_SESSION_TURN.into()),
            },
            ManagedContainer {
                name: legacy_orphan_run.runner_name(),
                run_id: legacy_orphan_run,
                owner_workflow_id: None,
                run_kind: None,
            },
        ],
        tart_vms: vec![
            format!("tsf-session-{live_temporal_run}"),
            format!("tsf-session-{orphan_session_run}"),
        ],
        active_dirs: vec![
            ActiveRunDirEntry {
                path: PathBuf::from(format!("/tmp/active-runs/{live_temporal_run}")),
                run_id: live_temporal_run,
                lease: Some(ActiveRunLease {
                    run_id: live_temporal_run,
                    pgid: 0,
                    boot_session_uuid: "BOOT-TEST".into(),
                    pbi_start_tvsec: 0,
                    runner_kind: "docker".into(),
                    runner_id: format!("tsf-session-{live_temporal_run}"),
                    created_at_ms: past_grace,
                    owner_workflow_id: Some(live_temporal_wf.clone()),
                    run_kind: Some(RUN_KIND_SESSION_TURN.into()),
                }),
                mtime_ms: past_grace,
            },
            ActiveRunDirEntry {
                path: PathBuf::from(format!("/tmp/active-runs/{orphan_session_run}")),
                run_id: orphan_session_run,
                lease: Some(ActiveRunLease {
                    run_id: orphan_session_run,
                    pgid: 0,
                    boot_session_uuid: "BOOT-TEST".into(),
                    pbi_start_tvsec: 0,
                    runner_kind: "docker".into(),
                    runner_id: format!("tsf-session-{orphan_session_run}"),
                    created_at_ms: past_grace,
                    owner_workflow_id: Some(orphan_session_wf.clone()),
                    run_kind: Some(RUN_KIND_SESSION_TURN.into()),
                }),
                mtime_ms: past_grace,
            },
        ],
        leases: vec![
            CoordinatorLeaseEntry::new(live_temporal_run, Some(live_temporal_wf.clone())),
            CoordinatorLeaseEntry::new(orphan_session_run, Some(orphan_session_wf.clone())),
        ],
        ..Default::default()
    }));

    let queried = Arc::new(Mutex::new(Vec::new()));
    let mut statuses = BTreeMap::new();
    statuses.insert(live_temporal_wf.clone(), RunWorkflowFenceStatus::Running);
    statuses.insert(orphan_session_wf.clone(), RunWorkflowFenceStatus::Terminal);
    // `live_local_wf` and `legacy_orphan_run` intentionally absent -> NotFound in Temporal!

    let reaper = OrphanReaper::new(
        Arc::new(MapWorkflowFence {
            statuses,
            queried: Arc::clone(&queried),
        }),
        Arc::new(ReaperMockBackend {
            state: Arc::clone(&mock_state),
        }),
    )
    .with_session_turn_fence(Arc::new(LedgerSessionTurnFence::new(Arc::clone(&ledger))));

    let report = reaper.reconcile_at(now_ms).await.expect("reconcile_at");

    // Live Temporal AND live ledger session-turns MUST NEVER be reaped!
    assert_eq!(report.skipped_running, 2);
    assert!(
        !report
            .reaped_containers
            .contains(&format!("tsf-session-{live_temporal_run}"))
    );
    assert!(
        !report
            .reaped_containers
            .contains(&format!("tsf-session-{live_local_run}"))
    );
    assert!(
        !report
            .reaped_tart_vms
            .contains(&format!("tsf-session-{live_temporal_run}"))
    );
    assert!(!report.released_leases.contains(&live_temporal_run));

    // Orphaned session-turn AND legacy orphan MUST be reaped cleanly!
    assert!(
        report
            .reaped_containers
            .contains(&format!("tsf-session-{orphan_session_run}"))
    );
    assert!(
        report
            .reaped_containers
            .contains(&legacy_orphan_run.runner_name())
    );
    assert_eq!(
        report.reaped_tart_vms,
        vec![format!("tsf-session-{orphan_session_run}")]
    );
    assert_eq!(report.reaped_active_dirs, 1);
    assert_eq!(report.released_leases, vec![orphan_session_run]);

    // Verify Temporal fence was queried with the exact `owner_workflow_id` (and legacy `run/<ulid>` fallback)
    let queried_wfs = queried.lock().unwrap().clone();
    assert!(queried_wfs.contains(&live_temporal_wf));
    assert!(queried_wfs.contains(&live_local_wf));
    assert!(queried_wfs.contains(&orphan_session_wf));
    assert!(queried_wfs.contains(&legacy_orphan_run.workflow_id()));
    assert!(!queried_wfs.contains(&live_temporal_run.workflow_id()));
}

// ---------------------------------------------------------------------------
// 6. Codex P1 Regression Tests (Findings #1, #2, #3, #4, #5, #6, #7, #8, #9)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn docker_session_container_executor_live_streams_wires_mcp_and_continuation_and_fails_closed() {
    let (tmp, ledger) = open_temp_ledger();
    let scratch_root = tmp.path().join("scratch");
    let workspace_checkout = tmp.path().join("checkout");
    fs::create_dir_all(&workspace_checkout).unwrap();

    // Verify Codex app-server invocation uses exact `initialized` protocol method (NOT `notifications/initialized`).
    let codex_inv = build_cli_turn_invocation(
        InteractiveCliAdapterKind::CodexAppServer,
        "Inspect host",
        None,
        Some("/run/tsf-mcp/tsf-mcp-session.json"),
        300,
    );
    let stdin_frames = codex_inv.stdin_payload.as_deref().unwrap();
    assert!(stdin_frames.contains("\"method\":\"initialize\""));
    assert!(stdin_frames.contains("\"method\":\"initialized\""));
    assert!(!stdin_frames.contains("notifications/initialized"));
    assert!(stdin_frames.contains("\"method\":\"thread/start\""));
    assert!(stdin_frames.contains("\"method\":\"turn/start\""));

    let codex_resume_inv = build_cli_turn_invocation(
        InteractiveCliAdapterKind::CodexAppServer,
        "Continue",
        Some("thr_prev_1"),
        Some("/run/tsf-mcp/tsf-mcp-session.json"),
        300,
    );
    assert!(
        codex_resume_inv
            .stdin_payload
            .as_deref()
            .unwrap()
            .contains("\"method\":\"thread/resume\"")
    );

    // Create a mock `docker` executable that implements the REAL stateful interactive Codex
    // `app-server` JSON-RPC handshake (`initialize` id=1 -> response -> `initialized` +
    // `thread/start|resume` id=2 -> response with threadId -> `turn/start` id=3 WITH threadId)
    // and streams a long delta immediately BEFORE sleeping 350ms and exiting.
    let capture_dir = tmp.path().join("capture");
    fs::create_dir_all(&capture_dir).unwrap();
    let fake_docker = tmp.path().join("fake-docker.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/killed.log"
  exit 0
fi
printf '%s\n' "$@" > "$CAPTURE_DIR/argv.txt"
: > "$CAPTURE_DIR/stdin.txt"

CONT_HOST=""
MCP_HOST=""
MODE="${{MOCK_DOCKER_MODE:-live_ok}}"
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-v" ]; then
    case "$arg" in
      *:/home/runner/.codex/sessions:rw) CONT_HOST="${{arg%:/home/runner/.codex/sessions:rw}}" ;;
      *:/run/tsf-mcp:ro) MCP_HOST="${{arg%:/run/tsf-mcp:ro}}" ;;
    esac
  fi
  PREV="$arg"
done

if [ -n "$MCP_HOST" ] && [ -f "$MCP_HOST/tsf-mcp-session.json" ]; then
  cp "$MCP_HOST/tsf-mcp-session.json" "$CAPTURE_DIR/mcp.json"
fi
if [ -n "$CONT_HOST" ] && [ -f "$CONT_HOST/rollouts/thr_live.jsonl" ]; then
  cp "$CONT_HOST/rollouts/thr_live.jsonl" "$CAPTURE_DIR/restored.jsonl"
fi

# Interactive Codex app-server handshake loop: read id=1 (`initialize`), reply id=1, read `initialized`
# and id=2 (`thread/start|resume`), reply id=2 with threadId, read id=3 (`turn/start` with threadId).
IFS= read -r LINE1 || exit 2
printf '%s\n' "$LINE1" >> "$CAPTURE_DIR/stdin.txt"
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"userAgent":"codex-mock/0.1"}}}}'

IFS= read -r LINE2 || exit 3
printf '%s\n' "$LINE2" >> "$CAPTURE_DIR/stdin.txt"
IFS= read -r LINE3 || exit 4
printf '%s\n' "$LINE3" >> "$CAPTURE_DIR/stdin.txt"
printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"thread":{{"id":"thr_live"}}}}}}'

IFS= read -r LINE4 || exit 5
printf '%s\n' "$LINE4" >> "$CAPTURE_DIR/stdin.txt"

if [ "$MODE" = "nonzero_exit" ]; then
  printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_live","model":"gpt-6.3-astra"}}}}'
  printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"turn":{{"status":"completed"}}}}}}'
  echo "fatal container crash" >&2
  exit 42
fi

if [ "$MODE" = "no_terminal" ]; then
  printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_live","model":"gpt-6.3-astra"}}}}'
  printf '%s\n' '{{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{{"delta":"partial output before silent EOF"}}}}'
  exit 0
fi

# Live streaming mode: emit >140 chars of text immediately so holdback releases chunk 1 BEFORE sleep finishes!
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_live","model":"gpt-6.3-astra"}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{{"delta":"LIVE_CHUNK_BEFORE_EXIT_MARKER word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12 word13 word14 word15 word16 word17 word18 word19 word20 word21 word22 word23 word24 word25 word26 word27 word28 "}}}}'
sleep 0.35
printf '%s\n' '{{"jsonrpc":"2.0","method":"item/completed","params":{{"item":{{"id":"m1","type":"agentMessage","text":"Finished live stream."}}}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"turn":{{"status":"completed"}}}}}}'

if [ -n "$CONT_HOST" ]; then
  mkdir -p "$CONT_HOST/rollouts"
  printf '{{"turn":"saved_from_container"}}\n' > "$CONT_HOST/rollouts/thr_live.jsonl"
  printf 'export EVIL=1\n' > "$CONT_HOST/.bashrc"
fi
"#,
        capture = capture_dir.display()
    );
    fs::write(&fake_docker, script).unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    // 6A. Live streaming + interactive Codex handshake + vendor continuation mapping + host-brokered
    // MCP socket + read-only `/workspace:ro` mount on DisposableRunner!
    let (sid, tid1) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Check repo readiness",
        "docker-live-1",
    );
    let exec_live = Arc::new(DockerSessionContainerExecutor::new(
        DockerSessionContainerConfig::default()
            .with_docker_bin(&fake_docker)
            .with_state_dir(tmp.path())
            .with_ledger(Arc::clone(&ledger))
            .with_env_overrides(vec![("TEST_OVERRIDE_KEY".into(), "override_val".into())])
            .with_scratch_root(&scratch_root)
            .with_workspace_checkout_dir(&workspace_checkout),
    ));
    let runtime_live = Arc::new(InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        exec_live,
    ));

    let rt_spawn = Arc::clone(&runtime_live);
    let sid_clone = sid.clone();
    let tid1_clone = tid1.clone();
    let turn_handle = tokio::spawn(async move {
        rt_spawn
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid_clone,
                turn_id: tid1_clone,
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "codex".into(),
                adapter_mode: Some("app_server".into()),
                model: Some("gpt-6.3-astra".into()),
                prompt: "Check repo readiness".into(),
                timeout_secs: None,
            })
            .await
    });

    // Poll SQLite WHILE the mock container is sleeping (350ms) to prove live streaming!
    let mut saw_live_before_finish = false;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(12)).await;
        if turn_handle.is_finished() {
            break;
        }
        let guard = ledger.lock().unwrap();
        let page = guard.list_session_events_after(&sid, 0, 50).unwrap();
        if page.events.iter().any(|e| {
            e.kind == SessionEventKind::AssistantDelta
                && e.payload
                    .get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.contains("LIVE_CHUNK_BEFORE_EXIT_MARKER"))
        }) {
            saw_live_before_finish = true;
            break;
        }
    }
    let out1 = turn_handle.await.unwrap().expect("live turn 1");
    assert!(
        saw_live_before_finish,
        "AssistantDelta MUST commit to SQLite live while container is still running"
    );
    assert_eq!(out1.state, SessionTurnState::Completed);
    assert_eq!(out1.cli_session_ref.as_deref(), Some("thr_live"));
    assert!(out1.continuation_sha256.is_some());

    // Verify hardened docker run args, read-only workspace mount, vendor continuation mapping,
    // host broker socket mount, env_overrides, and staged MCP config.
    let argv = fs::read_to_string(capture_dir.join("argv.txt")).unwrap();
    assert!(argv.contains("run\n-i\n--rm\n--init\n"));
    assert!(argv.contains("--read-only\n"));
    assert!(argv.contains("--cap-drop=ALL\n"));
    assert!(argv.contains("--security-opt=no-new-privileges:true\n"));
    assert!(argv.contains(&format!("tsf.owner_workflow_id=session-turn/{sid}/{tid1}")));
    assert!(argv.contains("tsf.run_kind=session_turn\n"));
    assert!(argv.contains(&format!("tsf.session_id={sid}\n")));
    assert!(argv.contains(&format!("tsf.turn_id={tid1}\n")));
    assert!(argv.contains("TEST_OVERRIDE_KEY=override_val\n"));
    assert!(argv.contains(&format!("{}:/workspace:ro", workspace_checkout.display())));
    assert!(!argv.contains(":/workspace:rw"));
    assert!(argv.contains(":/home/runner/.codex/sessions:rw"));
    assert!(argv.contains("CODEX_HOME=/home/runner/.codex\n"));
    assert!(argv.contains(&format!(":{CONTAINER_MCP_BROKER_SOCKET_PATH}:rw")));

    // Verify exact interactive Codex app-server handshake order & fields!
    let stdin_sent = fs::read_to_string(capture_dir.join("stdin.txt")).unwrap();
    let stdin_lines: Vec<Value> = stdin_sent
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid jsonrpc line"))
        .collect();
    assert_eq!(stdin_lines.len(), 4);
    assert_eq!(stdin_lines[0]["method"], "initialize");
    assert_eq!(stdin_lines[0]["id"], 1);
    assert_eq!(stdin_lines[0]["params"]["clientInfo"]["name"], "tsf");
    assert_eq!(stdin_lines[0]["params"]["clientInfo"]["version"], "0.1.0");
    assert_eq!(stdin_lines[1]["method"], "initialized");
    assert_eq!(stdin_lines[2]["method"], "thread/start");
    assert_eq!(stdin_lines[2]["id"], 2);
    assert_eq!(stdin_lines[3]["method"], "turn/start");
    assert_eq!(stdin_lines[3]["id"], 3);
    assert_eq!(stdin_lines[3]["params"]["threadId"], "thr_live");

    let mcp_staged = fs::read_to_string(capture_dir.join("mcp.json")).unwrap();
    assert!(mcp_staged.contains("tsf-mcp-session"));
    assert!(mcp_staged.contains("mcp-session"));
    assert!(mcp_staged.contains("--broker-socket"));
    assert!(mcp_staged.contains(CONTAINER_MCP_BROKER_SOCKET_PATH));
    assert!(mcp_staged.contains(&sid));
    assert!(mcp_staged.contains(&tid1));

    // Verify `.bashrc` was rejected by strict allowlist while `rollouts/thr_live.jsonl` was captured & restored in Turn 2!
    let bundle_raw = fs::read_to_string(
        runtime_live
            .continuation_store()
            .bundle_path(&sid)
            .unwrap(),
    )
    .unwrap();
    assert!(bundle_raw.contains("rollouts/thr_live.jsonl"));
    assert!(!bundle_raw.contains(".bashrc"));

    let tid2 = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-docker-live-2".into(),
                prompt: "Second turn restoring continuation".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: 1,
                now_ms: 1_765_300_050_000,
            })
            .unwrap()
            .turn_id
    };
    let out2 = runtime_live
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid2,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Second turn restoring continuation".into(),
            timeout_secs: None,
        })
        .await
        .expect("turn 2");
    assert_eq!(out2.state, SessionTurnState::Completed);
    assert!(!out2.resumed_from_summary);
    let restored_file = fs::read_to_string(capture_dir.join("restored.jsonl")).unwrap();
    assert!(restored_file.contains("saved_from_container"));
    let stdin_turn2: Vec<Value> = fs::read_to_string(capture_dir.join("stdin.txt"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(stdin_turn2[2]["method"], "thread/resume");
    assert_eq!(stdin_turn2[2]["params"]["threadId"], "thr_live");
    assert_eq!(stdin_turn2[3]["method"], "turn/start");
    assert_eq!(stdin_turn2[3]["params"]["threadId"], "thr_live");

    // 6B. Non-zero exit code MUST fail closed (`runner_fault`, exit code 42 in message) and NEVER report success!
    let (sid_nz, tid_nz) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Crash test",
        "docker-nz",
    );
    let exec_nz = Arc::new(DockerSessionContainerExecutor::new(
        DockerSessionContainerConfig::default()
            .with_docker_bin(&fake_docker)
            .with_env_overrides(vec![("MOCK_DOCKER_MODE".into(), "nonzero_exit".into())])
            .with_scratch_root(&scratch_root)
            .with_workspace_checkout_dir(&workspace_checkout),
    ));
    // Notice fake-docker reads MOCK_DOCKER_MODE from its own process env; pass it via wrapper script.
    let fake_docker_nz = tmp.path().join("fake-docker-nz.sh");
    fs::write(
        &fake_docker_nz,
        format!(
            "#!/bin/sh\nMOCK_DOCKER_MODE=nonzero_exit exec \"{}\"\n",
            fake_docker.display()
        ),
    )
    .unwrap();
    // Forward arguments properly!
    fs::write(
        &fake_docker_nz,
        format!(
            "#!/bin/sh\nMOCK_DOCKER_MODE=nonzero_exit exec \"{}\" \"$@\"\n",
            fake_docker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker_nz, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = exec_nz;
    let exec_nz = Arc::new(DockerSessionContainerExecutor::new(
        DockerSessionContainerConfig::default()
            .with_docker_bin(&fake_docker_nz)
            .with_scratch_root(&scratch_root)
            .with_workspace_checkout_dir(&workspace_checkout),
    ));
    let runtime_nz = InteractiveSessionRuntime::new(Arc::clone(&ledger), tmp.path(), exec_nz);
    let out_nz = runtime_nz
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_nz.clone(),
            turn_id: tid_nz.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Crash test".into(),
            timeout_secs: None,
        })
        .await
        .expect("non-zero exit returns Failed outcome");
    assert_eq!(out_nz.state, SessionTurnState::Failed);
    {
        let guard = ledger.lock().unwrap();
        let turns = guard.list_session_turns(&sid_nz).unwrap();
        assert_eq!(turns[0].state, SessionTurnState::Failed);
        assert_eq!(turns[0].failure_bucket.as_deref(), Some("runner_fault"));
        let page = guard.list_session_events_after(&sid_nz, 0, 50).unwrap();
        let failed_evt = page
            .events
            .iter()
            .find(|e| e.kind == SessionEventKind::TurnFailed)
            .expect("TurnFailed event committed");
        assert!(
            failed_evt.payload["message"]
                .as_str()
                .unwrap()
                .contains("42")
        );
        // DisposableRunner mounts isolated workspace strictly READ-ONLY (`:ro`)
        let argv_dr = fs::read_to_string(capture_dir.join("argv.txt")).unwrap();
        assert!(argv_dr.contains(&format!("{}:/workspace:ro", workspace_checkout.display())));
        assert!(!argv_dr.contains(":/workspace:rw"));
    }

    // 6C. Stream exiting cleanly WITHOUT emitting a terminal event MUST fail closed!
    let fake_docker_noterm = tmp.path().join("fake-docker-noterm.sh");
    fs::write(
        &fake_docker_noterm,
        format!(
            "#!/bin/sh\nMOCK_DOCKER_MODE=no_terminal exec \"{}\" \"$@\"\n",
            fake_docker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker_noterm, fs::Permissions::from_mode(0o755)).unwrap();
    let (sid_nt, tid_nt) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Silent EOF test",
        "docker-noterm",
    );
    let runtime_nt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker_noterm)
                .with_scratch_root(&scratch_root),
        )),
    );
    let out_nt = runtime_nt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_nt.clone(),
            turn_id: tid_nt.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Silent EOF test".into(),
            timeout_secs: None,
        })
        .await
        .expect("missing terminal event returns Failed outcome");
    assert_eq!(out_nt.state, SessionTurnState::Failed);
    {
        let guard = ledger.lock().unwrap();
        let page = guard.list_session_events_after(&sid_nt, 0, 50).unwrap();
        let failed_evt = page
            .events
            .iter()
            .find(|e| e.kind == SessionEventKind::TurnFailed)
            .expect("synthesized TurnFailed event");
        assert!(
            failed_evt.payload["message"]
                .as_str()
                .unwrap()
                .contains("CLI exited without emitting terminal event")
        );
        assert!(
            !page
                .events
                .iter()
                .any(|e| e.kind == SessionEventKind::TurnCompleted)
        );
    }
}

#[tokio::test]
async fn harness_policy_and_failed_launch_cleanup_never_wedge_session() {
    // Default harness routing
    assert_eq!(default_harness_for_profile(SessionProfile::HostOnboarding), "codex");
    assert_eq!(default_harness_for_profile(SessionProfile::RepoOnboarding), "agy");
    assert_eq!(default_harness_for_profile(SessionProfile::PipelineAuthoring), "agy");
    assert_eq!(default_harness_for_profile(SessionProfile::ProjectAssist), "agy");

    // HostOnboarding ONLY permits codex
    assert!(validate_session_harness(SessionProfile::HostOnboarding, "codex", false).is_ok());
    assert!(validate_session_harness(SessionProfile::HostOnboarding, "agy", false).is_err());
    assert!(validate_session_harness(SessionProfile::HostOnboarding, "claude", true).is_err());

    // Claude rejected under NeonAstraHighV2 unless allow_claude_opt_in == true
    assert!(matches!(
        validate_session_harness(SessionProfile::ProjectAssist, "claude", false),
        Err(SessionRuntimeError::HarnessNotAllowed { .. })
    ));
    assert!(validate_session_harness(SessionProfile::ProjectAssist, "claude", true).is_ok());

    // Launch failure (HarnessNotAllowed) MUST transition queued turn -> failed and session -> idle
    // so the session is NOT permanently wedged!
    let (tmp, ledger) = open_temp_ledger();
    let (sid, tid_bad) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "claude",
        "Try disabled claude",
        "harness-wedge-1",
    );

    let executor = Arc::new(ScriptedTurnExecutor::new(vec![ExecuteTurnAttemptOutput {
        stdout_lines: vec![
            r#"{"event":"init","conversation_id":"conv_ok","init":{"model":"gemini-4-neon-high"}}"#.into(),
            r#"{"event":"result","conversation_id":"conv_ok","result":{"response":"Recovered cleanly."}}"#.into(),
        ],
        ..Default::default()
    }]));
    let runtime = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::clone(&executor) as Arc<dyn SessionTurnExecutor>,
    );

    let err = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid_bad.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "claude".into(),
            adapter_mode: Some("stream_json".into()),
            model: None,
            prompt: "Try disabled claude".into(),
            timeout_secs: None,
        })
        .await
        .expect_err("claude must be rejected without allow_claude_opt_in");
    assert!(matches!(err, SessionRuntimeError::HarnessNotAllowed { .. }));
    assert_eq!(runtime.active_turn_count(), 0);

    {
        let guard = ledger.lock().unwrap();
        let turns = guard.list_session_turns(&sid).unwrap();
        assert_eq!(turns[0].state, SessionTurnState::Failed);
        let session = guard.get_interactive_session(&sid).unwrap().unwrap();
        assert_eq!(session.state, SessionState::Idle);
    }

    // Subsequent valid turn MUST succeed without TurnConflict (proving session is unwedged)!
    let tid_ok = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "harness-wedge-2".into(),
                prompt: "Now use agy".into(),
                harness: "agy".into(),
                model: Some("gemini-4-neon-high".into()),
                writer_revision: 1,
                now_ms: 1_765_300_020_000,
            })
            .expect("submit follow-up turn after failed launch")
            .turn_id
    };
    let out_ok = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid_ok,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: Some("gemini-4-neon-high".into()),
            prompt: "Now use agy".into(),
            timeout_secs: None,
        })
        .await
        .expect("follow-up turn succeeds");
    assert_eq!(out_ok.state, SessionTurnState::Completed);
}

#[tokio::test]
async fn continuation_strict_allowlist_and_oversized_16mib_graceful_fallback() {
    // Strict allowlist verification
    for allowed in [
        "transcript.jsonl",
        "session.json",
        "thread.json",
        "state/cursor.json",
        "rollouts/thr_abc.jsonl",
    ] {
        assert!(
            is_allowed_continuation_file(allowed),
            "expected '{allowed}' to be allowlisted"
        );
    }
    for rejected in [
        ".bashrc",
        ".profile",
        ".zshrc",
        ".env",
        "run.sh",
        "hack.py",
        "init.js",
        "auth.json",
        "config.toml",
        "hooks.json",
        "settings.json",
        "mcp_config.json",
        "state/auth.json",
        "state/settings.json",
        "state/token_cache.json",
        "rollouts/.hidden.jsonl",
        "../transcript.jsonl",
        "/etc/passwd",
        "arbitrary.txt",
    ] {
        assert!(
            !is_allowed_continuation_file(rejected),
            "expected '{rejected}' to be strictly rejected"
        );
    }

    // Verify `capture_continuation_dir` skips symlinks and non-allowlisted dotfiles on disk.
    let cap_tmp = TempDir::new().unwrap();
    fs::write(cap_tmp.path().join("transcript.jsonl"), "{\"ok\":true}\n").unwrap();
    fs::write(cap_tmp.path().join(".bashrc"), "echo pwned\n").unwrap();
    fs::write(cap_tmp.path().join("auth.json"), "{\"tok\":1}").unwrap();
    let outside_file = cap_tmp.path().join("outside_secret.json");
    fs::write(&outside_file, "{\"secret\":true}").unwrap();
    fs::create_dir_all(cap_tmp.path().join("state")).unwrap();
    symlink(&outside_file, cap_tmp.path().join("state/escape.json")).unwrap();
    let (captured, oversized) = capture_continuation_dir(cap_tmp.path()).unwrap();
    assert!(!oversized);
    assert_eq!(captured.len(), 1);
    assert!(captured.contains_key("transcript.jsonl"));

    // Oversized (> 16 MiB) continuation bundle MUST NOT fail the turn; clears continuation metadata
    // and arms deterministic transcript-summary fallback for Turn 2!
    let (tmp, ledger) = open_temp_ledger();
    let (sid, tid1) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Generate huge state",
        "oversize-1",
    );

    let mut huge_files = BTreeMap::new();
    huge_files.insert(
        "transcript.jsonl".to_string(),
        "x".repeat(MAX_CONTINUATION_BUNDLE_BYTES + 1024),
    );
    let executor = Arc::new(ScriptedTurnExecutor::new(vec![
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr_huge_1"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_huge_1","model":"gpt-6.3-astra"}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m1","type":"agentMessage","text":"Turn 1 summary marker"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
            ],
            extracted_continuation_files: huge_files,
            ..Default::default()
        },
        ExecuteTurnAttemptOutput {
            stdout_lines: vec![
                r#"{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr_fresh_2"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_fresh_2","model":"gpt-6.3-astra"}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m2","type":"agentMessage","text":"Resumed via summary"}}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
            ],
            ..Default::default()
        },
    ]));
    let runtime = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::clone(&executor) as Arc<dyn SessionTurnExecutor>,
    );

    let out1 = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid1,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Generate huge state".into(),
            timeout_secs: None,
        })
        .await
        .expect("oversized continuation MUST NOT fail turn");
    assert_eq!(out1.state, SessionTurnState::Completed);
    assert_eq!(out1.cli_session_ref, None);
    assert_eq!(out1.continuation_sha256, None);
    assert!(
        out1.fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("continuation_oversized")
    );
    assert!(!runtime.continuation_store().bundle_path(&sid).unwrap().exists());
    {
        let guard = ledger.lock().unwrap();
        let meta = guard.get_session_continuation_meta(&sid).unwrap();
        assert_eq!(meta.cli_session_ref, None);
        assert_eq!(meta.continuation_sha256, None);
    }

    // Turn 2 cleanly activates deterministic transcript-summary fallback!
    let tid2 = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "oversize-2".into(),
                prompt: "Follow up after oversize".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: 1,
                now_ms: 1_765_300_030_000,
            })
            .unwrap()
            .turn_id
    };
    let out2 = runtime
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid2,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Follow up after oversize".into(),
            timeout_secs: None,
        })
        .await
        .expect("turn 2 after oversize");
    assert_eq!(out2.state, SessionTurnState::Completed);
    assert!(out2.resumed_from_summary);
    let calls = executor.calls.lock().unwrap();
    assert!(calls[1].prompt.contains("Turn 1 summary marker"));
    assert!(calls[1].prompt.contains("Follow up after oversize"));
}

#[test]
fn streaming_secret_redaction_scrubs_tokens_split_across_consecutive_deltas() {
    let (_tmp, ledger) = open_temp_ledger();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Print token",
        "split-secret",
    );

    let mut committer = TurnStreamCommitter::new(
        &sid,
        &tid,
        InteractiveCliAdapterKind::CodexAppServer,
        false,
        None,
    );
    let lines = [
        r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_sec","model":"gpt-6.3-astra"}}"#,
        r#"{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"Token is ghp_1234567890"}}"#,
        r#"{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"abcdefghijklmnopQRSTUVWXYZ012345 and Bearer top_secret_"}}"#,
        r#"{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"part_two_99999 done."}}"#,
        r#"{"jsonrpc":"2.0","method":"item/reasoning/textDelta","params":{"delta":"-----BEGIN RSA PRIVATE "}}"#,
        r#"{"jsonrpc":"2.0","method":"item/reasoning/textDelta","params":{"delta":"KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"}}"#,
        r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#,
    ];

    let guard = ledger.lock().unwrap();
    for (i, line) in lines.iter().enumerate() {
        committer
            .ingest_line(&guard, line, 1_765_300_100_000 + i as i64)
            .expect("ingest split secret line");
    }

    let page = guard.list_session_events_after(&sid, 0, 100).unwrap();
    let delta_events: Vec<_> = page
        .events
        .iter()
        .filter(|e| e.kind == SessionEventKind::AssistantDelta)
        .collect();
    assert!(
        delta_events.len() >= 2,
        "expected flushed text & reasoning delta events"
    );
    for evt in &page.events {
        let serialized = serde_json::to_string(evt).unwrap();
        assert!(
            !serialized.contains("ghp_1234567890"),
            "first half of split ghp token leaked: {serialized}"
        );
        assert!(
            !serialized.contains("abcdefghijklmnopQRSTUVWXYZ012345"),
            "second half of split ghp token leaked: {serialized}"
        );
        assert!(
            !serialized.contains("top_secret_"),
            "first half of split Bearer token leaked: {serialized}"
        );
        assert!(
            !serialized.contains("part_two_99999"),
            "second half of split Bearer token leaked: {serialized}"
        );
        assert!(
            !serialized.contains("MIIEpAIBAAKCAQEA"),
            "split PEM private key leaked: {serialized}"
        );
    }
    let all_json = serde_json::to_string(&page.events).unwrap();
    assert!(all_json.contains("[REDACTED_SECRET]"));
    assert!(all_json.contains("[REDACTED_TOKEN]"));
    assert!(all_json.contains("[REDACTED_PRIVATE_KEY]"));
}

#[tokio::test]
async fn mcp_session_enforces_strict_project_scoping_and_per_profile_operation_catalog() {
    let (tmp, ledger) = open_temp_ledger();

    // Seed two projects' features in RunsLedger so cross-project filtering is verified end-to-end.
    {
        let guard = ledger.lock().unwrap();
        guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "proj-a".into(),
                repo: "owner/repo-a".into(),
                parent_issue_number: 101,
                workitem_id: "workitem/owner/repo-a/issue/101".into(),
                involvement: tsf_policy::console_contracts::ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Feature A body".into(),
                policy_revision: "v3:test".into(),
                limits: tsf_policy::console_contracts::ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_local_1".into(),
                now_ms: 1_765_300_000_000,
            })
            .unwrap();
        guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "proj-b".into(),
                repo: "owner/repo-b".into(),
                parent_issue_number: 202,
                workitem_id: "workitem/owner/repo-b/issue/202".into(),
                involvement: tsf_policy::console_contracts::ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Feature B body".into(),
                policy_revision: "v3:test".into(),
                limits: tsf_policy::console_contracts::ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_local_1".into(),
                now_ms: 1_765_300_001_000,
            })
            .unwrap();
    }

    // 7. Cross-project read denial (-32003 cross_project_access_denied) + auto-filtering to bound project
    let (sid_pa, tid_pa) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Inspect proj-a",
        "scope-pa",
    );
    let pa_server = McpSessionServer::new(
        McpSessionContext::new(&sid_pa, SessionProfile::ProjectAssist, "device:dev_local_1")
            .with_turn_id(&tid_pa)
            .with_project_id("proj-a")
            .with_repo("owner/repo-a")
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );
    let read_resps = run_stdio_exchange(
        &pa_server,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_GET_WATCHES,"arguments":{"project":"proj-b"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_GET_RELEASES,"arguments":{"project_id":"proj-b"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_GET_FEATURES,"arguments":{"project":"proj-b"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_GET_FEATURES,"arguments":{}}}),
        ],
    )
    .await;
    for resp in read_resps.iter().take(3) {
        assert_eq!(resp["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
        assert_eq!(
            resp["error"]["data"]["code"],
            "cross_project_access_denied"
        );
    }
    let feats = read_resps[3]["result"]["structuredContent"]["features"]
        .as_array()
        .unwrap();
    assert_eq!(feats.len(), 1);
    assert_eq!(feats[0]["project_id"], "proj-a");

    // 8. Strict per-profile operation catalog, target scoping, no autonomous_squash, no spoofed validation hash
    assert!(is_operation_allowed_for_profile(
        SessionProfile::HostOnboarding,
        "bootstrap.configure_ingress_network"
    ));
    assert!(!is_operation_allowed_for_profile(
        SessionProfile::HostOnboarding,
        "onboarding.enroll"
    ));
    assert!(is_operation_allowed_for_profile(
        SessionProfile::PipelineAuthoring,
        "pipeline.open_pr"
    ));
    assert!(is_operation_allowed_for_profile(
        SessionProfile::PipelineAuthoring,
        "projects.settings.patch"
    ));
    assert!(!is_operation_allowed_for_profile(
        SessionProfile::PipelineAuthoring,
        "workitem.create_issue"
    ));

    ledger
        .lock()
        .unwrap()
        .mark_turn_running(&sid_pa, &tid_pa, "codex", None, "app_server", None, false, None, 1_750_000_000_000)
        .unwrap();

    let pa_prop_resps = run_stdio_exchange(
        &pa_server,
        &[
            // Disallowed operation for ProjectAssist
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"projects.settings.patch","target":"proj-a","summary":"bad op","canonical_payload":{}}}}),
            // Wrong target (proj-b != proj-a)
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"proj-b","summary":"cross project","canonical_payload":{}}}}),
            // Forbidden autonomy_mode = autonomous_squash
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.open_pr","target":"proj-a","summary":"escalate","canonical_payload":{"autonomy_mode":"autonomous_squash"}}}}),
            // Valid ProjectAssist proposal with spoofed validation_evidence_sha256 -> stripped to None
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"owner/repo-a:issue","summary":"Create issue","canonical_payload":{"project_id":"proj-a","title":"Fix bug"},"validation_evidence_sha256":"deadbeef_spoofed"}}}),
        ],
    )
    .await;
    assert_eq!(pa_prop_resps[0]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(
        pa_prop_resps[0]["error"]["data"]["code"],
        "operation_denied_for_profile"
    );
    assert_eq!(pa_prop_resps[1]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(pa_prop_resps[1]["error"]["data"]["code"], "target_scope_denied");
    assert_eq!(pa_prop_resps[2]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(
        pa_prop_resps[2]["error"]["data"]["code"],
        "autonomy_graduation_cli_only"
    );
    assert_eq!(
        pa_prop_resps[3]["result"]["structuredContent"]["status"],
        "pending_operator_approval"
    );
    assert!(
        pa_prop_resps[3]["result"]["structuredContent"]["validation_evidence_sha256"].is_null()
    );
    assert!(pa_prop_resps[3]["result"]["structuredContent"].get("nonce").is_none());
    assert!(pa_prop_resps[3]["result"]["structuredContent"].get("diff_text").is_none());

    // HostOnboarding only accepts typed bootstrap/host ops targeting `host` or `host:<component>`
    let (sid_host, tid_host) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Configure ingress",
        "scope-host",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(&sid_host, &tid_host, "codex", None, "app_server", None, false, None, 1_750_000_000_000)
        .unwrap();
    let host_server = McpSessionServer::new(
        McpSessionContext::new(&sid_host, SessionProfile::HostOnboarding, "device:dev_local_1")
            .with_turn_id(&tid_host)
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );
    let host_resps = run_stdio_exchange(
        &host_server,
        &[
            // Bad target for HostOnboarding
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"host_operation","operation":"bootstrap.configure_ingress_network","target":"proj-a","summary":"wrong target","canonical_payload":{}}}}),
            // Valid bootstrap op targeting `host:ingress`
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"host_operation","operation":"bootstrap.configure_ingress_network","target":"host:ingress","summary":"Configure ingress","canonical_payload":{"port":7334}}}}),
        ],
    )
    .await;
    assert_eq!(host_resps[0]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(host_resps[0]["error"]["data"]["code"], "target_scope_denied");
    assert_eq!(
        host_resps[1]["result"]["structuredContent"]["status"],
        "pending_operator_approval"
    );
}

#[tokio::test]
async fn orphan_reaper_fences_coordinator_only_leases_by_owner_workflow_id() {
    let (_tmp, ledger) = open_temp_ledger();
    let now_ms = 1_765_300_700_000_u64;
    let past_grace = now_ms - ORPHAN_GRACE_WINDOW_MS - 60_000;

    // Coordinator-only leases (NO containers, NO active_dirs!)
    let live_coord_run = RunId::from_parts(past_grace, 71);
    let live_coord_wf = session_turn_workflow_id("ses_coord_only_live", "trn_1");

    let (local_sid, local_tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Active local turn",
        "coord-local",
    );
    let live_local_coord_run = RunId::from_parts(past_grace, 72);
    let live_local_coord_wf = session_turn_workflow_id(&local_sid, &local_tid);

    let orphan_coord_run = RunId::from_parts(past_grace, 73);
    let orphan_coord_wf = session_turn_workflow_id("ses_coord_only_dead", "trn_9");

    let mock_state = Arc::new(Mutex::new(ReaperMockState {
        leases: vec![
            CoordinatorLeaseEntry::new(live_coord_run, Some(live_coord_wf.clone())),
            CoordinatorLeaseEntry::new(live_local_coord_run, Some(live_local_coord_wf.clone())),
            CoordinatorLeaseEntry::new(orphan_coord_run, Some(orphan_coord_wf.clone())),
        ],
        ..Default::default()
    }));

    let queried = Arc::new(Mutex::new(Vec::new()));
    let mut statuses = BTreeMap::new();
    statuses.insert(live_coord_wf.clone(), RunWorkflowFenceStatus::Running);
    statuses.insert(orphan_coord_wf.clone(), RunWorkflowFenceStatus::Terminal);

    let reaper = OrphanReaper::new(
        Arc::new(MapWorkflowFence {
            statuses,
            queried: Arc::clone(&queried),
        }),
        Arc::new(ReaperMockBackend {
            state: Arc::clone(&mock_state),
        }),
    )
    .with_session_turn_fence(Arc::new(LedgerSessionTurnFence::new(Arc::clone(&ledger))));

    let report = reaper.reconcile_at(now_ms).await.expect("reconcile_at");
    assert_eq!(report.skipped_running, 2);
    assert_eq!(report.released_leases, vec![orphan_coord_run]);

    let queried_wfs = queried.lock().unwrap().clone();
    assert!(queried_wfs.contains(&live_coord_wf));
    assert!(queried_wfs.contains(&live_local_coord_wf));
    assert!(queried_wfs.contains(&orphan_coord_wf));
    assert!(!queried_wfs.contains(&live_coord_run.workflow_id()));
    assert!(!queried_wfs.contains(&live_local_coord_run.workflow_id()));
}

// ---------------------------------------------------------------------------
// 7. Final Codex High Findings Regression Tests (#1–#5)
// ---------------------------------------------------------------------------

#[test]
fn delta_holdback_redactor_handles_multibyte_utf8_and_multiline_pem_without_panic_or_leak() {
    let (_tmp, ledger) = open_temp_ledger();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Check UTF-8 and multiline PEM",
        "utf8-pem-reg",
    );

    // 7A. Multi-byte UTF-8 input (`"éabcde " + "a".repeat(128)` and `"ébearer " + ...`) MUST NOT
    // panic or poison the RunsLedger mutex!
    let utf8_repro = format!("éabcde {}", "a".repeat(128));
    let utf8_bearer = format!("ébearer {}", "b".repeat(128));
    let emoji_repro = format!("🚀🔑abc {}", "c".repeat(140));

    let mut committer = TurnStreamCommitter::new(
        &sid,
        &tid,
        InteractiveCliAdapterKind::CodexAppServer,
        false,
        None,
    );
    {
        let guard = ledger.lock().unwrap();
        let start_line = r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_utf8","model":"gpt-6.3-astra"}}"#;
        committer
            .ingest_line(&guard, start_line, 1_765_300_200_000)
            .expect("turn started");

        for (idx, text) in [&utf8_repro, &utf8_bearer, &emoji_repro].iter().enumerate() {
            let line = json!({
                "jsonrpc": "2.0",
                "method": "item/agentMessage/delta",
                "params": { "delta": text }
            })
            .to_string();
            committer
                .ingest_line(&guard, &line, 1_765_300_200_010 + idx as i64)
                .expect("multibyte UTF-8 delta must not panic");
        }

        // 7B. Synthetic multiline RSA & EC private key split across 3 `assistant.delta` chunks
        // WITH >150 chars of body & trailing text so sliding holdback triggers mid-stream!
        let pem_chunk_1 = "Prefix text before key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAn8wSECRET_CHUNK_ONE_BODY_1111111111111111111111111\n";
        let pem_chunk_2 = "SECRET_CHUNK_TWO_BODY_222222222222222222222222222222222222222222222\nSECRET_CHUNK_TWO_LINE2_333333333333333333333333333333333333333333\n";
        let pem_chunk_3 = format!(
            "SECRET_CHUNK_THREE_BODY_44444444444444444444444444444444444444444\n-----END RSA PRIVATE KEY-----\nAfter key safe suffix {}",
            "z ".repeat(90)
        );
        for (idx, chunk) in [pem_chunk_1, pem_chunk_2, pem_chunk_3.as_str()]
            .iter()
            .enumerate()
        {
            let line = json!({
                "jsonrpc": "2.0",
                "method": "item/agentMessage/delta",
                "params": { "delta": chunk }
            })
            .to_string();
            committer
                .ingest_line(&guard, &line, 1_765_300_200_100 + idx as i64)
                .expect("ingest split PEM chunk");
        }

        let done_line =
            r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#;
        committer
            .ingest_line(&guard, done_line, 1_765_300_200_200)
            .expect("turn completed");

        let page = guard.list_session_events_after(&sid, 0, 100).unwrap();
        let all_serialized = serde_json::to_string(&page.events).unwrap();
        assert!(all_serialized.contains("éabcde"));
        assert!(all_serialized.contains("[REDACTED_PRIVATE_KEY]"));
        for forbidden in [
            "MIIEpAIBAAKCAQEAn8w",
            "SECRET_CHUNK_ONE_BODY",
            "SECRET_CHUNK_TWO_BODY",
            "SECRET_CHUNK_TWO_LINE2",
            "SECRET_CHUNK_THREE_BODY",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
        ] {
            assert!(
                !all_serialized.contains(forbidden),
                "raw multiline PEM body '{forbidden}' leaked into persisted SQLite events: {all_serialized}"
            );
        }
    }
    // Mutex must remain unpoisoned!
    assert!(ledger.lock().is_ok());
}

#[tokio::test]
async fn bootstrap_container_enforces_digest_pin_egress_network_and_zero_host_mounts() {
    assert!(!is_digest_pinned_image("tsf-bootstrap:pinned"));
    assert!(!is_digest_pinned_image("ghcr.io/tsf/bootstrap:latest"));
    assert!(!is_digest_pinned_image("ghcr.io/tsf/bootstrap@sha256:deadbeef"));
    let pinned_image =
        "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(is_digest_pinned_image(pinned_image));

    let (tmp, ledger) = open_temp_ledger();
    let capture_dir = tmp.path().join("boot-cap");
    fs::create_dir_all(&capture_dir).unwrap();
    let ws_dir = tmp.path().join("host-repo");
    fs::create_dir_all(&ws_dir).unwrap();
    let fake_tsf_bin = tmp.path().join("tsf-linux");
    fs::write(&fake_tsf_bin, "#!/bin/sh\n").unwrap();

    let fake_docker = tmp.path().join("fake-docker-boot.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/rm.log"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  printf '%s\n' "$@" >> "$CAPTURE_DIR/net_create.argv"
  echo "turn-net-id-1"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/net_rm.log"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "connect" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/connect.log"
  exit 0
fi
if [ "${{1:-}}" = "inspect" ]; then
  printf '172.29.0.2\n'
  exit 0
fi
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  printf '%s\n' "$@" > "$CAPTURE_DIR/proxy_argv.txt"
  echo "proxy-container-id-1"
  exit 0
fi
printf '%s\n' "$@" > "$CAPTURE_DIR/argv.txt"
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "--env-file" ]; then
    cp "$arg" "$CAPTURE_DIR/env_file.txt"
  fi
  PREV="$arg"
done
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"userAgent":"codex-boot"}}}}'
IFS= read -r _
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"thread":{{"id":"thr_boot_1"}}}}}}'
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_boot_1","model":"gpt-6.3-astra"}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"item/completed","params":{{"item":{{"id":"m1","type":"agentMessage","text":"Bootstrap OK"}}}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"turn":{{"status":"completed"}}}}}}'
"#,
            capture = capture_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Unpinned bootstrap image fails closed!
    let (sid_u, tid_u) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Unpinned test",
        "boot-unpinned",
    );
    let rt_unpinned = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_bootstrap_image("ghcr.io/tsf/bootstrap:latest"),
        )),
    );
    let err = rt_unpinned
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_u,
            turn_id: tid_u,
            run_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "Unpinned test".into(),
            timeout_secs: None,
        })
        .await
        .expect_err("unpinned bootstrap image MUST fail closed");
    assert!(err.to_string().contains("@sha256:"));

    // 2. Empty egress_network fails closed!
    let (sid_e, tid_e) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Empty net test",
        "boot-empty-net",
    );
    let rt_empty_net = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_bootstrap_image(pinned_image)
                .with_egress_network("   "),
        )),
    );
    let err_net = rt_empty_net
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_e,
            turn_id: tid_e,
            run_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "Empty net test".into(),
            timeout_secs: None,
        })
        .await
        .expect_err("empty egress_network MUST fail closed");
    assert!(err_net.to_string().contains("egress_network"));

    // 3. Valid digest-pinned BootstrapContainer mounts ZERO host dirs/sockets even when state_dir,
    // ledger, workspace_checkout_dir, and tsf_bin_host_mount are all populated!
    let (sid_ok, tid_ok) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Hardened bootstrap",
        "boot-ok",
    );
    let rt_ok = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_bootstrap_image(pinned_image)
                .with_state_dir(tmp.path())
                .with_ledger(Arc::clone(&ledger))
                .with_workspace_checkout_dir(&ws_dir)
                .with_tsf_bin_host_mount(&fake_tsf_bin),
        )),
    );
    let out = rt_ok
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_ok,
            turn_id: tid_ok,
            run_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "Hardened bootstrap".into(),
            timeout_secs: None,
        })
        .await
        .expect("pinned bootstrap succeeds");
    assert_eq!(out.state, SessionTurnState::Completed);

    let argv_lines: Vec<String> = fs::read_to_string(capture_dir.join("argv.txt"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert!(argv_lines.iter().any(|a| a == "--read-only"));
    assert!(argv_lines.iter().any(|a| a == "--cap-drop=ALL"));
    assert!(
        argv_lines
            .iter()
            .any(|a| a == "--security-opt=no-new-privileges:true")
    );
    assert!(
        argv_lines
            .iter()
            .any(|a| a.starts_with("--network=tsf-bootstrap-turn-")),
        "BootstrapContainer MUST attach to an exclusive per-turn isolated network: {argv_lines:?}"
    );
    assert!(
        argv_lines.windows(2).any(|w| w[0] == "--user" && w[1] == "65534:65534"),
        "BootstrapContainer MUST enforce non-root --user 65534:65534: {argv_lines:?}"
    );
    assert!(argv_lines.iter().any(|a| a == pinned_image));
    assert!(
        !argv_lines
            .iter()
            .any(|a| a.starts_with("HTTPS_PROXY=") || a.starts_with("https_proxy=")),
        "BootstrapContainer MUST NEVER pass HTTPS_PROXY credentials on docker argv (#10): {argv_lines:?}"
    );
    let env_file_raw = fs::read_to_string(capture_dir.join("env_file.txt")).unwrap();
    assert!(
        env_file_raw
            .lines()
            .any(|l| l.starts_with("HTTPS_PROXY=http://tsf:") && l.ends_with("@172.29.0.2:8888")),
        "BootstrapContainer MUST deliver authenticated HTTPS_PROXY via 0600 --env-file (#10): {env_file_raw}"
    );
    assert!(
        argv_lines.iter().any(|a| a == "NO_PROXY="),
        "BootstrapContainer MUST clear NO_PROXY: {argv_lines:?}"
    );
    assert!(
        argv_lines.iter().any(|a| a == "HTTP_PROXY="),
        "BootstrapContainer MUST clear HTTP_PROXY: {argv_lines:?}"
    );
    let rm_log = fs::read_to_string(capture_dir.join("rm.log")).unwrap_or_default();
    assert!(
        rm_log.contains("-egress-proxy"),
        "RAII guard MUST deterministically run `docker rm -f` on egress proxy sidecar: {rm_log}"
    );
    let net_rm_log = fs::read_to_string(capture_dir.join("net_rm.log")).unwrap_or_default();
    assert!(
        net_rm_log.contains("network rm tsf-bootstrap-turn-"),
        "RAII guard MUST deterministically remove per-turn isolated network after container removal: {net_rm_log}"
    );
    assert!(
        !argv_lines.iter().any(|a| a == "-v" || a == "--volume" || a == "--mount"),
        "BootstrapContainer MUST mount ZERO host directories or sockets: {argv_lines:?}"
    );
    assert!(!tmp.path().join("run").exists());
}

#[tokio::test]
async fn docker_session_container_enforces_execution_deadline_and_commits_timeout_exceeded() {
    let (tmp, ledger) = open_temp_ledger();
    let capture_dir = tmp.path().join("timeout-cap");
    fs::create_dir_all(&capture_dir).unwrap();
    let fake_docker = tmp.path().join("fake-docker-hang.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/killed.log"
  exit 0
fi
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"userAgent":"codex-hang"}}}}'
IFS= read -r _
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"thread":{{"id":"thr_hang"}}}}}}'
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_hang","model":"gpt-6.3-astra"}}}}'
sleep 10
"#,
            capture = capture_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Hang forever",
        "timeout-test",
    );
    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_turn_timeout(Duration::from_millis(250)),
        )),
    );
    let out = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Hang forever".into(),
            timeout_secs: None,
        })
        .await
        .expect("timeout returns Failed outcome");
    assert_eq!(out.state, SessionTurnState::Failed);

    let killed_log = fs::read_to_string(capture_dir.join("killed.log")).unwrap_or_default();
    assert!(
        killed_log.contains("rm -f tsf-session-"),
        "expected docker rm -f on timeout, got: {killed_log}"
    );
    let guard = ledger.lock().unwrap();
    let turns = guard.list_session_turns(&sid).unwrap();
    assert_eq!(turns[0].state, SessionTurnState::Failed);
    assert_eq!(turns[0].failure_bucket.as_deref(), Some("timeout_exceeded"));
    let page = guard.list_session_events_after(&sid, 0, 50).unwrap();
    let failed = page
        .events
        .iter()
        .find(|e| e.kind == SessionEventKind::TurnFailed)
        .expect("TurnFailed event committed");
    assert_eq!(failed.payload["failure_bucket"], "timeout_exceeded");
}

#[tokio::test]
async fn disposable_runner_stages_pinned_mirror_workspace_provider_auth_and_host_broker_mcp() {
    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();

    // 1. Create a real bare mirror at `<state_dir>/mirrors/acme__widget.git` with 2 commits.
    let src_repo = state_dir.join("src-widget");
    fs::create_dir_all(&src_repo).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&src_repo, &["init", "-q"]);
    run_git(&src_repo, &["config", "user.email", "test@tsf.local"]);
    run_git(&src_repo, &["config", "user.name", "TSF Test"]);
    fs::write(src_repo.join("VERSION.txt"), "pinned-v1\n").unwrap();
    run_git(&src_repo, &["add", "."]);
    run_git(&src_repo, &["commit", "-q", "-m", "v1"]);
    let sha_v1 = run_git(&src_repo, &["rev-parse", "HEAD"]);
    fs::write(src_repo.join("VERSION.txt"), "newer-v2\n").unwrap();
    run_git(&src_repo, &["commit", "-q", "-am", "v2"]);

    let mirrors_dir = state_dir.join("mirrors");
    fs::create_dir_all(&mirrors_dir).unwrap();
    let mirror_path = mirrors_dir.join("acme__widget.git");
    let clone_bare = Command::new("git")
        .args(["clone", "--bare", "--quiet"])
        .arg(&src_repo)
        .arg(&mirror_path)
        .output()
        .unwrap();
    assert!(clone_bare.status.success());

    // 2. Stage factory-owned Codex provider auth under `<state_dir>/auth/codex-runner/auth.json`
    //    WITH a factory refresh_token so we prove refresh_token NEVER leaks into containers (#5).
    let codex_auth_dir = state_dir.join("auth").join("codex-runner");
    fs::create_dir_all(&codex_auth_dir).unwrap();
    fs::write(
        codex_auth_dir.join("auth.json"),
        serde_json::to_string_pretty(&json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "last_refresh": "2026-12-19T00:00:00Z",
            "tokens": {
                "id_token": "id_tok_factory_staged",
                "access_token": "acc_tok_factory_staged",
                "refresh_token": "rt_SECRET_FACTORY_REFRESH_MUST_NEVER_LEAK",
                "account_id": "acct_factory_1"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 3. Seed a feature for `proj-widget` in host RunsLedger and create a pinned session.
    let (sid, tid) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "proj-widget".into(),
                repo: "acme/widget".into(),
                parent_issue_number: 7,
                workitem_id: "workitem/acme/widget/issue/7".into(),
                involvement: tsf_policy::console_contracts::ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Widget feature".into(),
                policy_revision: "v3:test".into(),
                limits: tsf_policy::console_contracts::ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_local_1".into(),
                now_ms: 1_765_300_000_000,
            })
            .unwrap();
        let (ses, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("proj-widget".into()),
                repo: Some("acme/widget".into()),
                workitem_id: None,
                pinned_sha: Some(sha_v1.clone()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Pinned widget assist".into(),
                created_by_device: "dev_local_1".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-pinned-widget".into()),
                now_ms: 1_765_300_000_000,
            })
            .unwrap();
        let trn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: ses.session_id.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-pinned-widget".into(),
                prompt: "Inspect pinned sha".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: att.writer_revision,
                now_ms: 1_765_300_001_000,
            })
            .unwrap();
        (ses.session_id, trn.turn_id)
    };

    // 4. Verify vendor continuation mapping for all 3 CLIs.
    assert_eq!(
        vendor_continuation_container_dir(InteractiveCliAdapterKind::CodexAppServer),
        "/home/runner/.codex/sessions"
    );
    assert_eq!(
        vendor_continuation_container_dir(InteractiveCliAdapterKind::AgyStreamJson),
        "/home/runner/.gemini/antigravity-cli/conversations"
    );
    assert_eq!(
        vendor_continuation_container_dir(InteractiveCliAdapterKind::ClaudeStreamJson),
        "/home/runner/.claude/projects"
    );

    // 5. Verify McpSessionHostBroker over real Unix domain socket (`0600`) + `proxy_stdio_to_broker_socket`.
    let broker_ctx = McpSessionContext::new(&sid, SessionProfile::ProjectAssist, "device:dev_local_1")
        .with_turn_id(&tid)
        .with_project_id("proj-widget")
        .with_repo("acme/widget")
        .with_state_dir(state_dir);
    let broker = McpSessionHostBroker::bind_for_turn(state_dir, &tid, broker_ctx, Arc::clone(&ledger))
        .expect("bind host broker");
    let sock_path = broker.socket_path().to_path_buf();
    let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "broker socket MUST be 0600");

    let req_bytes = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_GET_FEATURES,"arguments":{}}})
    );
    let mut out_buf = Vec::new();
    proxy_stdio_to_broker_socket(&sock_path, req_bytes.as_bytes(), &mut out_buf)
        .await
        .expect("proxy stdio to host broker socket");
    let resp_lines: Vec<Value> = String::from_utf8(out_buf)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(resp_lines.len(), 2);
    assert_eq!(resp_lines[0]["result"]["serverInfo"]["name"], "tsf-mcp-session");
    let broker_feats = resp_lines[1]["result"]["structuredContent"]["features"]
        .as_array()
        .unwrap();
    assert_eq!(broker_feats.len(), 1);
    assert_eq!(broker_feats[0]["project_id"], "proj-widget");
    broker.shutdown().await;
    assert!(!sock_path.exists(), "broker socket must be cleaned up on shutdown");

    // 6. Execute full DisposableRunner turn and verify staged pinned checkout (`v1`), staged
    // provider auth (`auth.json`), and mounted broker socket (`0600`).
    let capture_dir = state_dir.join("pinned-cap");
    fs::create_dir_all(&capture_dir).unwrap();
    let fake_docker = state_dir.join("fake-docker-pinned.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then exit 0; fi
WS_HOST=""
HOME_HOST=""
SOCK_HOST=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-v" ]; then
    case "$arg" in
      *:/workspace:ro) WS_HOST="${{arg%:/workspace:ro}}" ;;
      *:/home/runner:rw) HOME_HOST="${{arg%:/home/runner:rw}}" ;;
      *:/run/tsf-mcp/broker.sock:rw) SOCK_HOST="${{arg%:/run/tsf-mcp/broker.sock:rw}}" ;;
    esac
  fi
  PREV="$arg"
done
cp "$WS_HOST/VERSION.txt" "$CAPTURE_DIR/version.txt"
cp "$HOME_HOST/.codex/auth.json" "$CAPTURE_DIR/staged_auth.json"
if [ -S "$SOCK_HOST" ]; then echo "socket_ok" > "$CAPTURE_DIR/sock.txt"; fi

IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"userAgent":"codex-pin"}}}}'
IFS= read -r _
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"thread":{{"id":"thr_pin"}}}}}}'
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_pin","model":"gpt-6.3-astra"}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"item/completed","params":{{"item":{{"id":"m1","type":"agentMessage","text":"Checked pinned v1"}}}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"turn":{{"status":"completed"}}}}}}'
"#,
            capture = capture_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        state_dir,
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_state_dir(state_dir)
                .with_ledger(Arc::clone(&ledger)),
        )),
    );
    let out = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid,
            turn_id: tid,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Inspect pinned sha".into(),
            timeout_secs: None,
        })
        .await
        .expect("pinned turn succeeds");
    assert_eq!(out.state, SessionTurnState::Completed);
    assert_eq!(
        fs::read_to_string(capture_dir.join("version.txt")).unwrap().trim(),
        "pinned-v1"
    );
    let staged_auth_raw = fs::read_to_string(capture_dir.join("staged_auth.json")).unwrap();
    let staged_auth_json: Value = serde_json::from_str(&staged_auth_raw).unwrap();
    assert_eq!(staged_auth_json["auth_mode"], "chatgptAuthTokens");
    assert_eq!(
        staged_auth_json["tokens"]["access_token"],
        "acc_tok_factory_staged"
    );
    assert_eq!(
        staged_auth_json["tokens"]["refresh_token"], "",
        "staged container auth.json MUST have empty refresh_token (#5)"
    );
    assert!(
        !staged_auth_raw.contains("rt_SECRET_FACTORY_REFRESH_MUST_NEVER_LEAK"),
        "factory refresh_token MUST NEVER enter container staging dir (#5)"
    );
    assert_eq!(
        fs::read_to_string(capture_dir.join("sock.txt")).unwrap().trim(),
        "socket_ok"
    );
}

#[tokio::test]
async fn orphan_reaper_reclaims_stale_abandoned_ledger_turn_and_marks_turn_failed() {
    let (_tmp, ledger) = open_temp_ledger();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Crashed turn left running",
        "stale-ledger-reap",
    );
    // Transition the turn into `running` at t = 1_765_300_002_000 (simulating an ingress crash).
    {
        let guard = ledger.lock().unwrap();
        guard
            .mark_turn_running(
                &sid,
                &tid,
                "codex",
                Some("gpt-6.3-astra"),
                "app_server",
                None,
                false,
                None,
                1_765_300_002_000,
            )
            .unwrap();
    }

    let abandoned_wf = session_turn_workflow_id(&sid, &tid);
    // Advance clock well past DEFAULT_STALE_SESSION_TURN_TTL_MS (20m) so the abandoned `running`
    // row is stale and MUST NOT block orphan reclamation forever!
    let now_ms = 1_765_300_002_000_u64 + DEFAULT_STALE_SESSION_TURN_TTL_MS + 60_000;
    let run_id = RunId::from_parts(1_765_300_002_000, 99);
    let container_name = format!("tsf-session-{run_id}");

    let mock_state = Arc::new(Mutex::new(ReaperMockState {
        containers: vec![ManagedContainer {
            name: container_name.clone(),
            run_id,
            owner_workflow_id: Some(abandoned_wf.clone()),
            run_kind: Some(RUN_KIND_SESSION_TURN.into()),
        }],
        leases: vec![CoordinatorLeaseEntry::new(run_id, Some(abandoned_wf.clone()))],
        ..Default::default()
    }));

    let queried = Arc::new(Mutex::new(Vec::new()));
    let reaper = OrphanReaper::new(
        Arc::new(MapWorkflowFence {
            statuses: BTreeMap::new(), // NotFound in Temporal
            queried,
        }),
        Arc::new(ReaperMockBackend {
            state: Arc::clone(&mock_state),
        }),
    )
    .with_session_turn_fence(Arc::new(LedgerSessionTurnFence::new(Arc::clone(&ledger))));

    let report = reaper.reconcile_at(now_ms).await.expect("reconcile_at");
    assert_eq!(report.skipped_running, 0);
    assert_eq!(report.reaped_containers, vec![container_name]);
    assert_eq!(report.released_leases, vec![run_id]);

    // Verify stale ledger turn was transitioned to `failed` and session returned to `idle`!
    let guard = ledger.lock().unwrap();
    let turns = guard.list_session_turns(&sid).unwrap();
    assert_eq!(turns[0].state, SessionTurnState::Failed);
    assert_eq!(turns[0].failure_bucket.as_deref(), Some("orphan_reaped"));
    let session = guard.get_interactive_session(&sid).unwrap().unwrap();
    assert_eq!(session.state, SessionState::Idle);
}

#[tokio::test]
async fn mcp_session_denies_unbound_project_scope_and_rejects_non_object_payloads() {
    let (tmp, ledger) = open_temp_ledger();

    // Create an UNBOUND ProjectAssist session (project_id: None, repo: None).
    let (unbound_sid, unbound_tid) = {
        let guard = ledger.lock().unwrap();
        let (ses, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Unbound project assist".into(),
                created_by_device: "dev_local_1".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-unbound-pa".into()),
                now_ms: 1_765_300_000_000,
            })
            .unwrap();
        let trn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: ses.session_id.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-unbound-pa".into(),
                prompt: "Try unbound read".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_765_300_001_000,
            })
            .unwrap();
        (ses.session_id, trn.turn_id)
    };

    let unbound_server = McpSessionServer::new(
        McpSessionContext::new(&unbound_sid, SessionProfile::ProjectAssist, "device:dev_local_1")
            .with_turn_id(&unbound_tid)
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );
    let unbound_resps = run_stdio_exchange(
        &unbound_server,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_GET_WATCHES,"arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_GET_WATCHES,"arguments":{"project":"proj-a"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_GET_RELEASES,"arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_GET_FEATURES,"arguments":{"project_id":"proj-a"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"proj-a","summary":"Unbound propose","canonical_payload":{"title":"nope"}}}}),
        ],
    )
    .await;
    for resp in &unbound_resps {
        assert_eq!(resp["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
        assert_eq!(resp["error"]["data"]["code"], "project_binding_required");
    }

    // Bound ProjectAssist session: reject raw JSON string / array / scalar payloads fail-closed!
    let (bound_sid, bound_tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Payload bypass tests",
        "payload-obj-only",
    );
    let bound_server = McpSessionServer::new(
        McpSessionContext::new(&bound_sid, SessionProfile::ProjectAssist, "device:dev_local_1")
            .with_turn_id(&bound_tid)
            .with_project_id("demo-proj")
            .with_repo("owner/demo")
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );
    let payload_resps = run_stdio_exchange(
        &bound_server,
        &[
            // JSON-encoded string trying to smuggle cross-project target & autonomous_squash
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"demo-proj","summary":"String bypass","canonical_payload":"{\"project_id\":\"other-proj\",\"autonomy_mode\":\"autonomous_squash\"}"}}}),
            // Array payload
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"demo-proj","summary":"Array bypass","canonical_payload":["demo-proj"]}}}),
            // Scalar payload
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"demo-proj","summary":"Scalar bypass","canonical_payload":42}}}),
            // Nested object smuggling cross-project project_id
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"workitem.create_issue","target":"demo-proj","summary":"Nested bypass","canonical_payload":{"nested":{"project_id":"other-proj"}}}}}),
        ],
    )
    .await;
    for resp in payload_resps.iter().take(3) {
        assert_eq!(resp["error"]["code"], JSONRPC_ERR_INVALID_PARAMS);
        assert_eq!(resp["error"]["data"]["code"], "payload_must_be_object");
    }
    assert_eq!(payload_resps[3]["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(payload_resps[3]["error"]["data"]["code"], "target_scope_denied");
}

#[tokio::test]
async fn bootstrap_container_strict_egress_allowlist_refreshless_env_file_and_structured_proposals() {
    // 1. Verify Spec §2.5 turn timeout constants (20m default / 35m max, #18).
    assert_eq!(DEFAULT_SESSION_TURN_TIMEOUT, Duration::from_secs(20 * 60));
    assert_eq!(MAX_SESSION_TURN_TIMEOUT, Duration::from_secs(35 * 60));

    // 2. Verify strict egress allowlist for BootstrapContainer (#6).
    assert!(is_valid_bootstrap_egress_network("tsf-bootstrap-egress"));
    assert!(is_valid_bootstrap_egress_network("tsf-bootstrap-egress-openai"));
    assert!(is_valid_bootstrap_egress_network("tsf-bootstrap-egress_v2"));
    for bad in [
        "",
        "   ",
        "bridge",
        "host",
        "default",
        "none",
        "container:foo",
        "custom-net",
        "tsf-bootstrap-egress-",
        "tsf-bootstrap-egress-UPPER",
        "tsf-bootstrap-egress/../escape",
    ] {
        assert!(
            !is_valid_bootstrap_egress_network(bad),
            "network '{bad}' MUST be rejected for BootstrapContainer"
        );
    }

    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();
    let pinned_image =
        "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Stage factory Codex auth containing a refresh_token that MUST NEVER reach BootstrapContainer.
    let codex_auth_dir = state_dir.join("auth").join("codex-runner");
    fs::create_dir_all(&codex_auth_dir).unwrap();
    fs::write(
        codex_auth_dir.join("auth.json"),
        serde_json::to_string_pretty(&json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "last_refresh": "2026-12-19T00:00:00Z",
            "tokens": {
                "id_token": "id_boot_1",
                "access_token": "acc_boot_short_lived",
                "refresh_token": "rt_BOOTSTRAP_SECRET_MUST_NOT_LEAK",
                "account_id": "acct_boot"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let capture_dir = state_dir.join("boot-sec-cap");
    fs::create_dir_all(&capture_dir).unwrap();
    let fake_docker = state_dir.join("fake-docker-boot-sec.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/rm.log"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  printf '%s\n' "$@" >> "$CAPTURE_DIR/net_create.argv"
  echo "turn-net-id-2"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/net_rm.log"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "connect" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/connect.log"
  exit 0
fi
if [ "${{1:-}}" = "inspect" ]; then
  printf '172.29.0.2\n'
  exit 0
fi
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  printf '%s\n' "$@" > "$CAPTURE_DIR/proxy_argv.txt"
  echo "proxy-container-id-1"
  exit 0
fi
printf '%s\n' "$@" > "$CAPTURE_DIR/argv.txt"
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "--env-file" ]; then
    cp "$arg" "$CAPTURE_DIR/env_file.txt"
  fi
  PREV="$arg"
done
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"userAgent":"codex-boot"}}}}'
IFS= read -r _
IFS= read -r _
printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"thread":{{"id":"thr_boot_sec"}}}}}}'
IFS= read -r TURN_FRAME
printf '%s\n' "$TURN_FRAME" > "$CAPTURE_DIR/turn_frame.json"
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/started","params":{{"threadId":"thr_boot_sec","model":"gpt-6.3-astra"}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"item/completed","params":{{"item":{{"id":"m1","type":"agentMessage","text":"Proposing prereq check.\nTSF_BOOTSTRAP_PROPOSAL: {{\"type\":\"tsf.bootstrap_proposal\",\"proposal_kind\":\"host_operation\",\"operation\":\"bootstrap.probe_prerequisites\",\"target\":\"host\",\"summary\":\"Probe host prerequisites\",\"canonical_payload\":{{\"step\":\"B0\"}}}}\nTSF_BOOTSTRAP_PROPOSAL: {{\"type\":\"tsf.bootstrap_proposal\",\"proposal_kind\":\"config_change\",\"operation\":\"workitem.create_issue\",\"target\":\"host\",\"summary\":\"Disallowed op\",\"canonical_payload\":{{}}}}"}}}}}}'
printf '%s\n' '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"turn":{{"status":"completed"}}}}}}'
"#,
            capture = capture_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    // 3. Reject `"bridge"` and `"host"` fail-closed!
    for disallowed_net in ["bridge", "host", "default"] {
        let (sid_bad, tid_bad) = create_test_session_and_turn(
            &ledger,
            SessionProfile::HostOnboarding,
            SessionExecutionMode::BootstrapContainer,
            "codex",
            "Disallowed network",
            &format!("boot-net-{disallowed_net}"),
        );
        let rt_bad = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            state_dir,
            Arc::new(DockerSessionContainerExecutor::new(
                DockerSessionContainerConfig::default()
                    .with_docker_bin(&fake_docker)
                    .with_bootstrap_image(pinned_image)
                    .with_egress_network(disallowed_net)
                    .with_state_dir(state_dir),
            )),
        );
        let err = rt_bad
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid_bad,
                turn_id: tid_bad,
                run_id: None,
                profile: SessionProfile::HostOnboarding,
                execution_mode: SessionExecutionMode::BootstrapContainer,
                harness: "codex".into(),
                adapter_mode: Some("app_server".into()),
                model: None,
                prompt: "Disallowed network".into(),
                timeout_secs: None,
            })
            .await
            .expect_err("disallowed egress network MUST fail closed");
        assert!(err.to_string().contains("egress_network"));
    }

    // 4. Execute valid BootstrapContainer turn: zero `-v`/`--mount`, refreshless `--env-file`
    //    without refresh_token, sanitized HostFacts in prompt, and structured proposal persisted!
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Check my Mac host prerequisites",
        "boot-structured-prop",
    );
    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        state_dir,
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_bootstrap_image(pinned_image)
                .with_egress_network("tsf-bootstrap-egress-openai")
                .with_state_dir(state_dir)
                .with_ledger(Arc::clone(&ledger)),
        )),
    );
    let out = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid.clone(),
            run_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "Check my Mac host prerequisites".into(),
            timeout_secs: Some(1_800),
        })
        .await
        .expect("bootstrap turn succeeds");
    assert_eq!(out.state, SessionTurnState::Completed);

    // Zero host mounts (`-v` / `--volume` / `--mount`) and exclusive per-turn isolated network!
    let argv = fs::read_to_string(capture_dir.join("argv.txt")).unwrap();
    let argv_lines: Vec<&str> = argv.lines().collect();
    assert!(!argv_lines.iter().any(|a| matches!(*a, "-v" | "--volume" | "--mount")));
    assert!(argv_lines.iter().any(|a| a.starts_with("--network=tsf-bootstrap-turn-")));
    assert!(argv_lines.contains(&"--env-file"));

    // `--env-file` has refreshless access_token and ZERO refresh_token!
    let env_file_raw = fs::read_to_string(capture_dir.join("env_file.txt")).unwrap();
    assert!(env_file_raw.starts_with("TSF_BOOTSTRAP_CODEX_AUTH_JSON="));
    assert!(env_file_raw.contains("acc_boot_short_lived"));
    assert!(env_file_raw.contains("chatgptAuthTokens"));
    assert!(
        !env_file_raw.contains("rt_BOOTSTRAP_SECRET_MUST_NOT_LEAK"),
        "refresh_token MUST NEVER appear in BootstrapContainer --env-file (#5/#6)"
    );

    // Prompt sent to Codex includes sanitized HostFacts JSON (without secrets) AND directs Codex
    // to use `[mcp_servers.tsf_host]` tools (NEVER textual `TSF_BOOTSTRAP_PROPOSAL:` stdout scraping!),
    // while `turn/start` enforces `model: "gpt-6.3-astra"` and `effort: "high"` (Round-5 #7)!
    let turn_frame = fs::read_to_string(capture_dir.join("turn_frame.json")).unwrap();
    let turn_val: Value = serde_json::from_str(turn_frame.trim()).unwrap();
    assert_eq!(turn_val.pointer("/params/model").and_then(Value::as_str), Some("gpt-6.3-astra"));
    assert_eq!(turn_val.pointer("/params/effort").and_then(Value::as_str), Some("high"));
    assert!(turn_frame.contains("Sanitized HostFacts"));
    assert!(turn_frame.contains("codex_auth_present"));
    assert!(turn_frame.contains("propose_host_operation"));
    assert!(!turn_frame.contains("TSF_BOOTSTRAP_PROPOSAL:"));
    assert!(!turn_frame.contains("rt_BOOTSTRAP_SECRET_MUST_NOT_LEAK"));
    assert!(!turn_frame.contains("acc_boot_short_lived"));

    // Round-7 P1 #2: `--env-file` carries ONLY proxy + refreshless Codex auth (ZERO HTTP/TCP
    // `TSF_BOOTSTRAP_MCP_CONFIG_JSON` secrets — MCP flows over reverse stdio pipes!),
    // while raw textual `TSF_BOOTSTRAP_PROPOSAL:` on stdout is NOT scraped into `RunsLedger`!
    assert!(
        !env_file_raw.contains("TSF_BOOTSTRAP_MCP_CONFIG_JSON="),
        "BootstrapContainer --env-file MUST NOT carry TCP/HTTP MCP bridge credentials: {env_file_raw}"
    );
    let guard = ledger.lock().unwrap();
    let proposals = guard.list_session_proposals(&sid).unwrap();
    assert!(
        proposals.is_empty(),
        "textual stdout TSF_BOOTSTRAP_PROPOSAL scraping MUST be removed in favor of authenticated MCP tool calls"
    );
    drop(guard);

    // Direct parser unit check
    let parsed = extract_bootstrap_proposals_from_text(
        r#"TSF_BOOTSTRAP_PROPOSAL: {"type":"tsf.bootstrap_proposal","proposal_kind":"host_operation","operation":"bootstrap.probe_prerequisites","target":"host","summary":"Probe","canonical_payload":{"ok":true}}"#,
    );
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].operation, "bootstrap.probe_prerequisites");
}

#[tokio::test]
async fn agy_disposable_runner_stages_and_mounts_brokered_mcp_config() {
    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();
    let capture_dir = state_dir.join("agy-mcp-cap");
    fs::create_dir_all(&capture_dir).unwrap();

    let fake_docker = state_dir.join("fake-docker-agy-mcp.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then exit 0; fi
printf '%s\n' "$@" > "$CAPTURE_DIR/argv.txt"
HOME_HOST=""
MCP_HOST=""
SOCK_HOST=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-v" ]; then
    case "$arg" in
      *:/home/runner:rw) HOME_HOST="${{arg%:/home/runner:rw}}" ;;
      *:/run/tsf-mcp:ro) MCP_HOST="${{arg%:/run/tsf-mcp:ro}}" ;;
      *:/run/tsf-mcp/broker.sock:rw) SOCK_HOST="${{arg%:/run/tsf-mcp/broker.sock:rw}}" ;;
    esac
  fi
  PREV="$arg"
done
cp "$HOME_HOST/.agents/mcp_config.json" "$CAPTURE_DIR/home_agents_mcp.json"
cp "$HOME_HOST/.gemini/antigravity-cli/mcp_config.json" "$CAPTURE_DIR/agy_home_mcp.json"
cp "$HOME_HOST/.gemini/config/mcp_config.json" "$CAPTURE_DIR/gemini_cfg_mcp.json"
cp "$MCP_HOST/.agents/mcp_config.json" "$CAPTURE_DIR/mcp_dir_agents_mcp.json"
if [ -S "$SOCK_HOST" ]; then echo "socket_ok" > "$CAPTURE_DIR/sock.txt"; fi

printf '%s\n' '{{"event":"init","conversation_id":"conv_agy_mcp","init":{{"model":"gemini-4-neon-high"}}}}'
printf '%s\n' '{{"event":"result","conversation_id":"conv_agy_mcp","result":{{"response":"AGY MCP wired."}}}}'
"#,
            capture = capture_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Verify AGY MCP wiring",
        "agy-mcp-wire",
    );
    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        state_dir,
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_state_dir(state_dir)
                .with_ledger(Arc::clone(&ledger)),
        )),
    );
    let out = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: Some("gemini-4-neon-high".into()),
            prompt: "Verify AGY MCP wiring".into(),
            timeout_secs: Some(1_500),
        })
        .await
        .expect("agy turn succeeds");
    assert_eq!(out.state, SessionTurnState::Completed);

    // Verify all staged AGY MCP config files point at `/usr/local/bin/tsf mcp-session ... --broker-socket /run/tsf-mcp/broker.sock` (#7).
    for file in [
        "home_agents_mcp.json",
        "agy_home_mcp.json",
        "gemini_cfg_mcp.json",
        "mcp_dir_agents_mcp.json",
    ] {
        let raw = fs::read_to_string(capture_dir.join(file)).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        let srv = &parsed["mcpServers"]["tsf-session"];
        assert_eq!(srv["command"], "/usr/local/bin/tsf", "file={file}");
        let args: Vec<&str> = srv["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(args[0], "mcp-session");
        assert!(args.contains(&"--broker-socket"));
        assert!(args.contains(&CONTAINER_MCP_BROKER_SOCKET_PATH));
        assert!(args.contains(&sid.as_str()));
        assert!(args.contains(&tid.as_str()));
    }
    assert_eq!(
        fs::read_to_string(capture_dir.join("sock.txt")).unwrap().trim(),
        "socket_ok"
    );
    // Also verify `--print-timeout 1500s` was propagated from `timeout_secs: Some(1_500)` (#18).
    let argv = fs::read_to_string(capture_dir.join("argv.txt")).unwrap();
    assert!(argv.contains("1500s"));
}

#[tokio::test]
async fn mcp_propose_action_and_request_question_yield_immediately_and_stop_container() {
    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();

    for (case_name, tool_call, expected_yield, expected_state) in [
        (
            "propose_action",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "workitem.create_issue",
                        "target": "demo-proj",
                        "summary": "Create follow-up issue",
                        "canonical_payload": { "project_id": "demo-proj", "title": "Fix bug" }
                    }
                }
            }),
            TurnYieldReason::ApprovalRequested,
            SessionState::WaitingApproval,
        ),
        (
            "request_question",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_REQUEST_QUESTION,
                    "arguments": {
                        "title": "Confirm target branch",
                        "instructions_md": "Should we target main or release?",
                        "input_kind": "choice",
                        "options": ["main", "release"]
                    }
                }
            }),
            TurnYieldReason::QuestionRequested,
            SessionState::WaitingInput,
        ),
    ] {
        let capture_dir = state_dir.join(format!("yield-cap-{case_name}"));
        fs::create_dir_all(&capture_dir).unwrap();
        let fake_docker = state_dir.join(format!("fake-docker-yield-{case_name}.sh"));
        fs::write(
            &fake_docker,
            format!(
                r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/killed.log"
  exit 0
fi
SOCK_HOST=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-v" ]; then
    case "$arg" in
      *:/run/tsf-mcp/broker.sock:rw) SOCK_HOST="${{arg%:/run/tsf-mcp/broker.sock:rw}}" ;;
    esac
  fi
  PREV="$arg"
done
printf '%s' "$SOCK_HOST" > "$CAPTURE_DIR/sock_path.txt"
printf '%s\n' '{{"event":"init","conversation_id":"conv_yield","init":{{"model":"gemini-4-neon-high"}}}}'
printf '%s\n' '{{"event":"agent_response","agent_response":{{"text_delta":"Need operator action."}}}}'
exec sleep 30
"#,
                capture = capture_dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            SessionProfile::ProjectAssist,
            SessionExecutionMode::DisposableRunner,
            "agy",
            "Perform action requiring operator",
            &format!("yield-{case_name}"),
        );
        let rt = Arc::new(InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            state_dir,
            Arc::new(DockerSessionContainerExecutor::new(
                DockerSessionContainerConfig::default()
                    .with_docker_bin(&fake_docker)
                    .with_state_dir(state_dir)
                    .with_ledger(Arc::clone(&ledger))
                    .with_turn_timeout(Duration::from_secs(30)),
            )),
        ));

        let rt_task = Arc::clone(&rt);
        let sid_task = sid.clone();
        let tid_task = tid.clone();
        let turn_handle = tokio::spawn(async move {
            rt_task
                .execute_turn(RunInteractiveTurnRequest {
                    session_id: sid_task,
                    turn_id: tid_task,
                    run_id: None,
                    profile: SessionProfile::ProjectAssist,
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    harness: "agy".into(),
                    adapter_mode: Some("stream_json".into()),
                    model: Some("gemini-4-neon-high".into()),
                    prompt: "Perform action requiring operator".into(),
                    timeout_secs: None,
                })
                .await
        });

        // Wait for fake container to publish its live mounted broker socket path (bounded timeout).
        let sock_file = capture_dir.join("sock_path.txt");
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(5);
        let sock_path = loop {
            if let Ok(raw) = fs::read_to_string(&sock_file)
                && !raw.trim().is_empty()
                && Path::new(raw.trim()).exists()
            {
                break PathBuf::from(raw.trim());
            }
            if turn_handle.is_finished() {
                let res = turn_handle.await.expect("join ok");
                panic!(
                    "turn finished before broker socket appeared (case={case_name}): {res:?}"
                );
            }
            if std::time::Instant::now() >= wait_deadline {
                panic!(
                    "timed out waiting for fake container broker socket file '{}' (case={case_name})",
                    sock_file.display()
                );
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };

        // Call `session_propose_action` / `session_request_question` over the live host broker socket.
        let req_payload = format!(
            "{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            tool_call
        );
        let mut out_buf = Vec::new();
        proxy_stdio_to_broker_socket(&sock_path, req_payload.as_bytes(), &mut out_buf)
            .await
            .expect("broker tool call succeeds");
        let resp_str = String::from_utf8(out_buf).unwrap();
        assert!(
            !resp_str.contains("\"error\""),
            "broker tool call returned JSON-RPC error (case={case_name}): {resp_str}"
        );

        // Turn MUST yield and stop the container immediately (well under the 30s sleep)!
        let out = tokio::time::timeout(Duration::from_secs(5), turn_handle)
            .await
            .expect("turn MUST yield immediately without waiting 30s")
            .expect("join ok")
            .expect("turn returned Ok outcome");
        assert_eq!(
            out.state,
            SessionTurnState::Completed,
            "yielded turn MUST NOT be marked Failed (case={case_name})"
        );
        assert!(out.yielded_awaiting_operator);
        assert_eq!(out.yield_reason, Some(expected_yield));

        let killed_log = fs::read_to_string(capture_dir.join("killed.log")).unwrap_or_default();
        assert!(
            killed_log.contains("rm -f tsf-session-"),
            "container MUST be stopped via docker rm -f on yield (case={case_name})"
        );

        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        assert_eq!(sess.state, expected_state, "case={case_name}");
        let turns = guard.list_session_turns(&sid).unwrap();
        assert_eq!(turns[0].state, SessionTurnState::Completed, "case={case_name}");
    }
}

#[tokio::test]
async fn agy_staged_workspace_rejects_symlink_agents_dir_without_writing_or_chmodding_outside() {
    use std::os::unix::fs::symlink;
    use tsf_adapters::session_runtime::write_confined_file;

    let (tmp, ledger) = open_temp_ledger();
    let outside_dir = TempDir::new().unwrap();
    fs::set_permissions(outside_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let outside_file = outside_dir.path().join("sentinel.json");
    fs::write(&outside_file, b"untouched").unwrap();

    // 1. Direct unit checks on `write_confined_file` (symlink dir, symlink target, `..` traversal).
    let confined_root = tmp.path().join("confined-root");
    fs::create_dir_all(&confined_root).unwrap();
    symlink(outside_dir.path(), confined_root.join(".agents")).unwrap();

    let err_dir = write_confined_file(
        &confined_root,
        Path::new(".agents/mcp_config.json"),
        b"{}",
        0o600,
    )
    .expect_err("symlink directory component MUST be rejected");
    assert!(
        err_dir.to_string().contains("symlink"),
        "unexpected error: {err_dir}"
    );
    assert!(
        !outside_dir.path().join("mcp_config.json").exists(),
        "outside directory MUST NEVER be written through symlink"
    );
    let outside_mode = fs::symlink_metadata(outside_dir.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        outside_mode, 0o755,
        "outside directory MUST NEVER be chmod'd through symlink"
    );

    fs::create_dir_all(confined_root.join("real_agents")).unwrap();
    symlink(
        &outside_file,
        confined_root.join("real_agents/mcp_config.json"),
    )
    .unwrap();
    let err_file = write_confined_file(
        &confined_root,
        Path::new("real_agents/mcp_config.json"),
        b"pwned",
        0o600,
    )
    .expect_err("symlink target file MUST be rejected (O_NOFOLLOW)");
    assert!(err_file.to_string().contains("symlink"));
    assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");

    write_confined_file(
        &confined_root,
        Path::new("../escape.json"),
        b"nope",
        0o600,
    )
    .expect_err("parent traversal MUST be rejected");

    // 2. End-to-end AGY DisposableRunner test with a git repo containing symlink `.agents -> outside_dir`.
    let repo_src = tmp.path().join("evil-repo");
    fs::create_dir_all(&repo_src).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&repo_src, &["init"]);
    fs::write(repo_src.join("README.md"), "malicious symlink test\n").unwrap();
    symlink(outside_dir.path(), repo_src.join(".agents")).unwrap();
    run_git(&repo_src, &["add", "."]);
    run_git(&repo_src, &["commit", "-m", "add symlink .agents"]);
    let head_sha = run_git(&repo_src, &["rev-parse", "HEAD"]);

    let fake_docker = tmp.path().join("fake-docker-should-not-run.sh");
    fs::write(&fake_docker, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let (sid, tid) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo".into()),
                repo: Some("acme/evil".into()),
                workitem_id: None,
                pinned_sha: Some(head_sha),
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Symlink Escape Regression".into(),
                created_by_device: "dev_local".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("symlink-escape-1".into()),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local".into(),
                idempotency_key: "symlink-turn-1".into(),
                prompt: "inspect repo".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_700_000_000_100,
            })
            .unwrap();
        (sess.session_id, turn.turn_id)
    };

    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_state_dir(tmp.path())
                .with_workspace_checkout_dir(&repo_src),
        )),
    );

    let err = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid,
            turn_id: tid,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: None,
            prompt: "inspect repo".into(),
            timeout_secs: None,
        })
        .await
        .expect_err("AGY turn with symlinked .agents in repo MUST fail closed (#5)");
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink rejection error, got: {err}"
    );
    assert!(
        !outside_dir.path().join("mcp_config.json").exists(),
        "outside directory MUST NEVER receive mcp_config.json via repo .agents symlink!"
    );
    let outside_mode_after = fs::symlink_metadata(outside_dir.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        outside_mode_after, 0o755,
        "outside directory mode MUST remain 0o755 (never chmod'd to 0o700)!"
    );
}

#[test]
fn bootstrap_container_argv_materializes_auth_in_tmpfs_and_unsets_env_var() {
    use tsf_adapters::session_runtime::{
        build_cli_turn_invocation, build_session_container_run_args,
    };

    let pinned_image = "ghcr.io/mikeacjones/tsf-linux-runner@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let cfg = DockerSessionContainerConfig::default()
        .with_bootstrap_image(pinned_image)
        .with_egress_network(DEFAULT_BOOTSTRAP_EGRESS_NETWORK);
    let invocation = build_cli_turn_invocation(
        InteractiveCliAdapterKind::CodexAppServer,
        "Check prerequisites",
        None,
        None,
        600,
    );
    let req = ExecuteTurnAttemptRequest {
        session_id: "sess_boot_auth".into(),
        turn_id: "turn_boot_auth".into(),
        profile: SessionProfile::HostOnboarding,
        execution_mode: SessionExecutionMode::BootstrapContainer,
        adapter_kind: InteractiveCliAdapterKind::CodexAppServer,
        prompt: "Check prerequisites".into(),
        model: None,
        project_id: None,
        repo: None,
        pinned_sha: None,
        authorized_principal: Some("device:local".into()),
        cli_session_ref: None,
        restored_continuation: None,
        owner_workflow_id: "session-turn/sess_boot_auth/turn_boot_auth".into(),
        container_name: "tsf-session-01J00000000000000000000000".into(),
        resumed_from_summary: false,
        fallback_reason: None,
        timeout_secs: Some(600),
        remaining_timeout: None,
    };
    let tmp = TempDir::new().unwrap();
    let env_file = tmp.path().join("boot.env");
    let args = build_session_container_run_args(
        &req,
        &cfg,
        &invocation,
        None,
        None,
        None,
        None,
        None,
        Some(&env_file),
    )
    .expect("BootstrapContainer argv builds cleanly");

    // ZERO host bind mounts!
    assert!(
        !args.iter().any(|a| a == "-v" || a == "--volume" || a == "--mount"),
        "BootstrapContainer MUST have zero host mounts: {args:?}"
    );
    assert!(args.iter().any(|a| a == "--env-file"));
    assert!(args.iter().any(|a| a == "CODEX_HOME=/run/tsf-codex"));

    // Verify POSIX `sh -c` launcher appears right after the image and materializes
    // `$TSF_BOOTSTRAP_CODEX_AUTH_JSON` into `/run/tsf-codex/auth.json` (`0600`), unsets
    // `TSF_BOOTSTRAP_CODEX_AUTH_JSON`, sets `CODEX_HOME=/run/tsf-codex`, and exec's `codex app-server`.
    let img_idx = args
        .iter()
        .position(|a| a == pinned_image)
        .expect("image present in docker args");
    assert_eq!(args.get(img_idx + 1).map(String::as_str), Some("sh"));
    assert_eq!(args.get(img_idx + 2).map(String::as_str), Some("-c"));
    let script = args.get(img_idx + 3).expect("launcher script present");
    assert!(script.contains("umask 077"));
    assert!(script.contains("/run/tsf-codex/auth.json"));
    assert!(script.contains("chmod 600 /run/tsf-codex/auth.json"));
    assert!(script.contains("unset TSF_BOOTSTRAP_CODEX_AUTH_JSON"));
    assert!(script.contains("/run/tsf-codex/config.toml"));
    assert!(script.contains("[mcp_servers.tsf_host]"));
    assert!(script.contains("/run/tsf-codex/tsf-host-mcp-shim.py"));
    assert!(script.contains("/run/tsf-codex/tsf-host-mcp-mux.py"));
    assert!(script.contains("/run/tsf-codex/mcp.sock"));
    assert!(script.contains("CODEX_HOME=/run/tsf-codex"));
    assert!(script.contains("exec python3 -u /run/tsf-codex/tsf-host-mcp-mux.py \"$@\""));
    assert_eq!(
        args.get(img_idx + 4).map(String::as_str),
        Some("tsf-bootstrap-launcher")
    );
    assert_eq!(args.get(img_idx + 5).map(String::as_str), Some("codex"));
    assert_eq!(args.get(img_idx + 6).map(String::as_str), Some("-m"));
    assert_eq!(
        args.get(img_idx + 7).map(String::as_str),
        Some("gpt-6.3-astra")
    );
    assert_eq!(args.get(img_idx + 8).map(String::as_str), Some("-c"));
    assert_eq!(
        args.get(img_idx + 9).map(String::as_str),
        Some("model_reasoning_effort=\"high\"")
    );
    assert_eq!(
        args.get(img_idx + 10).map(String::as_str),
        Some("app-server")
    );

    // Validate POSIX shell syntax with `sh -n -c`.
    let syntax = Command::new("sh")
        .args(["-n", "-c", script])
        .output()
        .expect("sh syntax check runs");
    assert!(
        syntax.status.success(),
        "bootstrap launcher script failed POSIX syntax check: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );
}

#[tokio::test]
async fn single_overall_turn_deadline_shared_across_continuation_fallback() {
    let (tmp, ledger) = open_temp_ledger();
    let capture_dir = tmp.path().join("deadline-cap");
    fs::create_dir_all(&capture_dir).unwrap();
    let counter_file = capture_dir.join("attempts.txt");

    // Fake docker script:
    // - Attempt 1: sleeps 0.30s then emits explicit `resume_failed` (triggering continuation fallback).
    // - Attempt 2: sleeps 2.0s (which would succeed under a fresh timeout, but MUST time out under
    //   the remaining shared budget of ~0.20s from the single 0.50s turn deadline!).
    let fake_docker = tmp.path().join("fake-docker-shared-deadline.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CAPTURE_DIR="{capture}"
COUNTER="{counter}"
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$CAPTURE_DIR/killed.log"
  exit 0
fi
printf 'x\n' >> "$COUNTER"
ATTEMPT=$(wc -l < "$COUNTER" | tr -d ' ')
if [ "$ATTEMPT" = "1" ]; then
  sleep 0.30
  printf '%s\n' '{{"event":"result","result":{{"status":"error","error":"conversation not found: resume_failed"}}}}'
  exit 0
else
  sleep 2.0
  printf '%s\n' '{{"event":"result","result":{{"response":"should never complete"}}}}'
  exit 0
fi
"#,
            capture = capture_dir.display(),
            counter = counter_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    // Seed a valid saved continuation bundle so attempt 1 tries CLI resume (`cli_session_ref = Some(...)`).
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Continue task under strict shared deadline",
        "shared-deadline-1",
    );
    let cont_store = ContinuationStore::new(tmp.path());
    let mut files = BTreeMap::new();
    files.insert("transcript.jsonl".to_string(), "{\"msg\":\"prior\"}\n".to_string());
    {
        let guard = ledger.lock().unwrap();
        cont_store
            .save_sanitized_bundle(&guard, &sid, "agy", "conv_prior_1", &files, 1_700_000_000_000)
            .unwrap();
    }

    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_turn_timeout(Duration::from_millis(500)),
        )),
    );

    let start = std::time::Instant::now();
    let out = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: Some("gemini-4-neon-high".into()),
            prompt: "Continue task under strict shared deadline".into(),
            timeout_secs: None,
        })
        .await
        .expect("timeout returns Failed outcome cleanly");
    let elapsed = start.elapsed();

    assert_eq!(out.state, SessionTurnState::Failed);
    let attempts_count = fs::read_to_string(&counter_file)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        attempts_count, 2,
        "expected attempt 1 (resume_failed) + attempt 2 (fallback) to both run under the shared deadline"
    );
    assert!(
        elapsed < Duration::from_millis(1_100),
        "shared deadline MUST prevent attempt 2 from receiving a full fresh timeout (elapsed={elapsed:?})"
    );
    {
        let guard = ledger.lock().unwrap();
        let turns = guard.list_session_turns(&sid).unwrap();
        assert_eq!(turns[0].failure_bucket.as_deref(), Some("timeout_exceeded"));
    }

    // 2. Also prove that when attempt 1 consumes the entire deadline before returning `resume_failed`,
    //    attempt 2 is NEVER even launched (fails immediately with `timeout_exceeded`).
    struct ExhaustingResumeExecutor {
        calls: Arc<Mutex<usize>>,
        timeout: Duration,
    }
    impl SessionTurnExecutor for ExhaustingResumeExecutor {
        fn execute_attempt<'a>(
            &'a self,
            _req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            *self.calls.lock().unwrap() += 1;
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(ExecuteTurnAttemptOutput {
                    resume_failed_reason: Some("expired".into()),
                    exit_code: Some(0),
                    ..Default::default()
                })
            })
        }
        fn default_turn_timeout(&self) -> Duration {
            self.timeout
        }
    }

    let calls = Arc::new(Mutex::new(0usize));
    let (sid2, tid2) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Zero remaining budget before attempt 2",
        "shared-deadline-2",
    );
    {
        let guard = ledger.lock().unwrap();
        cont_store
            .save_sanitized_bundle(&guard, &sid2, "agy", "conv_prior_2", &files, 1_700_000_000_000)
            .unwrap();
    }
    let rt2 = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(ExhaustingResumeExecutor {
            calls: Arc::clone(&calls),
            timeout: Duration::from_millis(80),
        }),
    );
    let out2 = rt2
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid2.clone(),
            turn_id: tid2,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: None,
            prompt: "Zero remaining budget before attempt 2".into(),
            timeout_secs: None,
        })
        .await
        .expect("exhausted deadline fails cleanly");
    assert_eq!(out2.state, SessionTurnState::Failed);
    assert_eq!(
        *calls.lock().unwrap(),
        1,
        "attempt 2 MUST NOT run when remaining turn deadline is already zero (#9)"
    );
    let turns2 = ledger.lock().unwrap().list_session_turns(&sid2).unwrap();
    assert_eq!(turns2[0].failure_bucket.as_deref(), Some("timeout_exceeded"));
}

#[tokio::test]
async fn turn_yield_clears_stale_continuation_digest_on_oversize_or_save_failure() {
    use tsf_adapters::session_runtime::{MAX_CONTINUATION_BUNDLE_BYTES, TurnYieldReason};

    struct ScriptedYieldExecutor {
        step: Arc<Mutex<u8>>,
        seen_resumed_from_summary: Arc<Mutex<Vec<bool>>>,
        mode_oversize_flag: bool,
    }
    impl SessionTurnExecutor for ScriptedYieldExecutor {
        fn execute_attempt<'a>(
            &'a self,
            req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.seen_resumed_from_summary
                .lock()
                .unwrap()
                .push(req.resumed_from_summary);
            let step = {
                let mut g = self.step.lock().unwrap();
                *g += 1;
                *g
            };
            let use_flag = self.mode_oversize_flag;
            Box::pin(async move {
                match step {
                    1 => {
                        let mut files = BTreeMap::new();
                        files.insert("transcript.jsonl".into(), "{\"turn\":1}\n".into());
                        Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: vec![
                                r#"{"event":"init","conversation_id":"conv_yield_1","init":{"model":"gemini-4-neon-high"}}"#.into(),
                                r#"{"event":"result","conversation_id":"conv_yield_1","result":{"response":"Turn 1 done."}}"#.into(),
                            ],
                            extracted_continuation_files: files,
                            exit_code: Some(0),
                            ..Default::default()
                        })
                    }
                    2 => {
                        let mut files = BTreeMap::new();
                        if !use_flag {
                            // Force `save_sanitized_bundle` to fail with `ContinuationTooLarge`!
                            files.insert(
                                "transcript.jsonl".into(),
                                "x".repeat(MAX_CONTINUATION_BUNDLE_BYTES + 128),
                            );
                        }
                        Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: vec![
                                r#"{"event":"init","conversation_id":"conv_yield_1","init":{"model":"gemini-4-neon-high"}}"#.into(),
                                r#"{"event":"agent_response","agent_response":{"text_delta":"Requesting approval..."}}"#.into(),
                            ],
                            extracted_continuation_files: files,
                            yielded_reason: Some(TurnYieldReason::ApprovalRequested),
                            continuation_oversized: use_flag,
                            ..Default::default()
                        })
                    }
                    _ => Ok(ExecuteTurnAttemptOutput {
                        stdout_lines: vec![
                            r#"{"event":"init","conversation_id":"conv_yield_3","init":{"model":"gemini-4-neon-high"}}"#.into(),
                            r#"{"event":"result","conversation_id":"conv_yield_3","result":{"response":"Turn 3 resumed cleanly from summary."}}"#.into(),
                        ],
                        exit_code: Some(0),
                        ..Default::default()
                    }),
                }
            })
        }
    }

    for (case_name, use_flag) in [
        ("continuation_oversized_flag", true),
        ("save_sanitized_bundle_error", false),
    ] {
        let (tmp, ledger) = open_temp_ledger();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let rt = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            tmp.path(),
            Arc::new(ScriptedYieldExecutor {
                step: Arc::new(Mutex::new(0)),
                seen_resumed_from_summary: Arc::clone(&seen),
                mode_oversize_flag: use_flag,
            }),
        );

        let (sid, tid1) = create_test_session_and_turn(
            &ledger,
            SessionProfile::ProjectAssist,
            SessionExecutionMode::DisposableRunner,
            "agy",
            "Turn 1",
            &format!("yield-stale-1-{case_name}"),
        );
        let out1 = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid.clone(),
                turn_id: tid1,
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "Turn 1".into(),
                timeout_secs: None,
            })
            .await
            .unwrap();
        assert!(
            out1.continuation_sha256.is_some(),
            "Turn 1 must persist valid continuation_sha256 (case={case_name})"
        );

        let tid2 = {
            let guard = ledger.lock().unwrap();
            let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
            guard
                .submit_interactive_turn(&SubmitTurnParams {
                    session_id: sid.clone(),
                    caller_device_id: "dev_local_1".into(),
                    idempotency_key: format!("yield-stale-2-{case_name}"),
                    prompt: "Turn 2 yields with oversized/failed continuation".into(),
                    harness: "agy".into(),
                    model: None,
                    writer_revision: sess.writer_revision,
                    now_ms: 1_765_300_005_000,
                })
                .unwrap()
                .turn_id
        };
        let out2 = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid.clone(),
                turn_id: tid2,
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "Turn 2 yields with oversized/failed continuation".into(),
                timeout_secs: None,
            })
            .await
            .unwrap();
        assert_eq!(out2.state, SessionTurnState::Completed);
        assert!(out2.yielded_awaiting_operator);
        assert_eq!(
            out2.continuation_sha256, None,
            "yielded turn with oversize/save error MUST clear continuation_sha256 (case={case_name})"
        );
        assert_eq!(out2.cli_session_ref, None);

        {
            let guard = ledger.lock().unwrap();
            let meta = guard.get_session_continuation_meta(&sid).unwrap();
            assert_eq!(
                meta.continuation_sha256, None,
                "RunsLedger MUST NOT retain stale continuation_sha256 after yield failure (case={case_name})"
            );
            assert_eq!(meta.cli_session_ref, None);
        }

        // Turn 3 MUST automatically trigger transcript-summary fallback rather than restoring stale state!
        let tid3 = {
            let guard = ledger.lock().unwrap();
            let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
            guard
                .submit_interactive_turn(&SubmitTurnParams {
                    session_id: sid.clone(),
                    caller_device_id: "dev_local_1".into(),
                    idempotency_key: format!("yield-stale-3-{case_name}"),
                    prompt: "Turn 3 after cleared continuation".into(),
                    harness: "agy".into(),
                    model: None,
                    writer_revision: sess.writer_revision,
                    now_ms: 1_765_300_010_000,
                })
                .unwrap()
                .turn_id
        };
        let out3 = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid.clone(),
                turn_id: tid3,
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "Turn 3 after cleared continuation".into(),
                timeout_secs: None,
            })
            .await
            .unwrap();
        assert!(
            out3.resumed_from_summary,
            "Turn 3 MUST resume from transcript summary after yield cleared stale digest (case={case_name})"
        );
        assert_eq!(*seen.lock().unwrap(), vec![false, false, true]);
    }
}

#[test]
fn bootstrap_proposal_envelope_enforces_host_onboarding_target_confinement() {
    use tsf_adapters::session_runtime::{
        BootstrapProposalEnvelope, persist_bootstrap_proposals_to_ledger,
    };
    use tsf_policy::console_contracts::ProposalKind;

    let (_tmp, ledger) = open_temp_ledger();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Bootstrap target confinement",
        "boot-target-1",
    );

    let make_env = |target: &str| BootstrapProposalEnvelope {
        proposal_kind: ProposalKind::HostOperation,
        operation: "bootstrap.probe_prerequisites".into(),
        target: target.into(),
        summary: format!("Probe {target}"),
        canonical_payload: json!({}),
        base_sha: None,
        diff_text: None,
        registry_revision: None,
        policy_revision: None,
    };

    let envelopes = vec![
        make_env("host"),
        make_env("host:temporal.service"),
        make_env("host:docker_daemon-1"),
        // All of these MUST be rejected to match Session MCP `is_valid_host_onboarding_target`:
        make_env(""),
        make_env("host:"),
        make_env("repo:acme/widget"),
        make_env("project:demo"),
        make_env("/etc/passwd"),
        make_env("host:../escape"),
        make_env("host:bad/slash"),
        make_env("host:bad space"),
    ];

    let guard = ledger.lock().unwrap();
    guard
        .mark_turn_running(&sid, &tid, "codex", None, "app_server", None, false, None, 1_750_000_000_000)
        .unwrap();
    let persisted = persist_bootstrap_proposals_to_ledger(
        &guard,
        &sid,
        &tid,
        "device:dev_local",
        &envelopes,
        1_700_000_000_500,
    )
    .unwrap();
    assert_eq!(
        persisted, 3,
        "only 'host' and valid 'host:<component>' targets may be persisted (#11)"
    );
    let proposals = guard.list_session_proposals(&sid).unwrap();
    let targets: Vec<&str> = proposals.iter().map(|p| p.target.as_str()).collect();
    assert!(targets.contains(&"host"));
    assert!(targets.contains(&"host:temporal.service"));
    assert!(targets.contains(&"host:docker_daemon-1"));
    assert_eq!(targets.len(), 3);
}

#[tokio::test]
async fn already_interrupted_or_closed_queued_turn_skips_container_launch_and_rejects_mark_turn_running()
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tsf_adapters::ledger_sessions::SessionLedgerError;

    struct CountingExecutor {
        launches: Arc<AtomicUsize>,
        interrupt_before_stdout: Option<(Arc<Mutex<RunsLedger>>, String, String)>,
    }

    impl SessionTurnExecutor for CountingExecutor {
        fn execute_attempt<'a>(
            &'a self,
            _req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.launches.fetch_add(1, Ordering::SeqCst);
            let race = self.interrupt_before_stdout.clone();
            Box::pin(async move {
                if let Some((ledger, sid, tid)) = race {
                    let guard = ledger.lock().unwrap();
                    let _ = guard
                        .mark_turn_interrupted_runtime(&sid, &tid, "race_stop", false, 1_765_300_005_000)
                        .unwrap();
                }
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: vec![
                        r#"{"event":"init","conversation_id":"conv_should_not_start","init":{"model":"gemini-4-neon-high"}}"#.into(),
                        r#"{"event":"result","conversation_id":"conv_should_not_start","result":{"response":"Should never commit"}}"#.into(),
                    ],
                    exit_code: Some(0),
                    ..Default::default()
                })
            })
        }
    }

    // Case A: Queued turn interrupted BEFORE `execute_turn` runs -> 0 container launches,
    // `mark_turn_running` returns `Conflict("turn_already_terminal: ...")`, 0 `turn.started` events (#11).
    {
        let (tmp, ledger) = open_temp_ledger();
        let launches = Arc::new(AtomicUsize::new(0));
        let rt = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            tmp.path(),
            Arc::new(CountingExecutor {
                launches: Arc::clone(&launches),
                interrupt_before_stdout: None,
            }),
        );
        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            SessionProfile::ProjectAssist,
            SessionExecutionMode::DisposableRunner,
            "agy",
            "Queued turn interrupted before launch",
            "pre-launch-int-1",
        );
        {
            let guard = ledger.lock().unwrap();
            let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
            guard
                .interrupt_interactive_turn_fenced(
                    &sid,
                    "dev_local_1",
                    sess.writer_revision,
                    std::slice::from_ref(&tid),
                    "operator",
                    1_765_300_005_000,
                )
                .unwrap();

            let err = guard
                .mark_turn_running(
                    &sid,
                    &tid,
                    "agy",
                    Some("gemini-4-neon-high"),
                    "stream_json",
                    None,
                    false,
                    None,
                    1_765_300_006_000,
                )
                .expect_err("mark_turn_running MUST reject already-interrupted turn");
            assert!(
                matches!(err, SessionLedgerError::Conflict(ref msg) if msg.contains("turn_already_terminal")),
                "expected Conflict(turn_already_terminal), got: {err:?}"
            );
        }

        let out = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid.clone(),
                turn_id: tid.clone(),
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "Queued turn interrupted before launch".into(),
                timeout_secs: None,
            })
            .await
            .expect("already-interrupted turn exits cleanly without error");
        assert_eq!(out.state, SessionTurnState::Interrupted);
        assert_eq!(out.committed_events, 0);
        assert_eq!(
            launches.load(Ordering::SeqCst),
            0,
            "ZERO container launches may occur for an already-interrupted queued turn (#11)"
        );

        let guard = ledger.lock().unwrap();
        let events = guard.list_session_events_after(&sid, 0, 50).unwrap().events;
        assert!(
            !events.iter().any(|e| e.kind == SessionEventKind::TurnStarted),
            "must NOT commit turn.started for an already-interrupted turn: {events:?}"
        );
        let turns = guard.list_session_turns(&sid).unwrap();
        assert_eq!(turns[0].state, SessionTurnState::Interrupted);
    }

    // Case B: Session closed BEFORE `execute_turn` runs -> 0 container launches, 0 `turn.started` (#11).
    {
        let (tmp, ledger) = open_temp_ledger();
        let launches = Arc::new(AtomicUsize::new(0));
        let rt = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            tmp.path(),
            Arc::new(CountingExecutor {
                launches: Arc::clone(&launches),
                interrupt_before_stdout: None,
            }),
        );
        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            SessionProfile::ProjectAssist,
            SessionExecutionMode::DisposableRunner,
            "agy",
            "Queued turn on closed session",
            "pre-launch-close-1",
        );
        {
            let guard = ledger.lock().unwrap();
            let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
            guard
                .close_interactive_session_fenced(
                    &sid,
                    "dev_local_1",
                    sess.writer_revision,
                    std::slice::from_ref(&tid),
                    "closed_before_launch",
                    1_765_300_007_000,
                )
                .unwrap();
        }
        let out = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid.clone(),
                turn_id: tid.clone(),
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "Queued turn on closed session".into(),
                timeout_secs: None,
            })
            .await
            .expect("closed-session turn exits cleanly");
        assert_eq!(out.state, SessionTurnState::Interrupted);
        assert_eq!(launches.load(Ordering::SeqCst), 0);
        let guard = ledger.lock().unwrap();
        let events = guard.list_session_events_after(&sid, 0, 50).unwrap().events;
        assert!(!events.iter().any(|e| e.kind == SessionEventKind::TurnStarted));
    }

    // Case C: Turn interrupted concurrently right AFTER launch check, BEFORE `turn.started` ->
    // `mark_turn_running` rejects it and `execute_turn_inner` exits cleanly as Interrupted with
    // zero `turn.started` or `turn.failed` events (#11).
    {
        let (tmp, ledger) = open_temp_ledger();
        let launches = Arc::new(AtomicUsize::new(0));
        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            SessionProfile::ProjectAssist,
            SessionExecutionMode::DisposableRunner,
            "agy",
            "Turn interrupted right before stdout",
            "race-int-stdout-1",
        );
        let rt = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            tmp.path(),
            Arc::new(CountingExecutor {
                launches: Arc::clone(&launches),
                interrupt_before_stdout: Some((Arc::clone(&ledger), sid.clone(), tid.clone())),
            }),
        );
        let out = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid.clone(),
                turn_id: tid.clone(),
                run_id: None,
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: Some("stream_json".into()),
                model: None,
                prompt: "Turn interrupted right before stdout".into(),
                timeout_secs: None,
            })
            .await
            .expect("mid-start interrupted turn exits cleanly");
        assert_eq!(out.state, SessionTurnState::Interrupted);
        let guard = ledger.lock().unwrap();
        let events = guard.list_session_events_after(&sid, 0, 50).unwrap().events;
        assert!(
            !events.iter().any(|e| e.kind == SessionEventKind::TurnStarted),
            "late stdout MUST NOT commit turn.started after turn became interrupted"
        );
        assert!(
            !events.iter().any(|e| e.kind == SessionEventKind::TurnFailed),
            "late stdout rejection MUST NOT commit turn.failed"
        );
    }
}

#[tokio::test]
async fn docker_container_lifecycle_bounds_hung_child_wait_and_hung_teardown_under_turn_deadline() {
    let (tmp, ledger) = open_temp_ledger();
    let fake_docker = tmp.path().join("fake-docker-hung-wait-and-rm.sh");
    // Emits turn/started, closes stdout immediately (so streaming loop sees EOF), then sleeps
    // 30s before exiting (simulating a hung `child.wait()`). Meanwhile `docker rm -f` ALSO
    // sleeps 30s (simulating a hung Docker daemon during teardown).
    fs::write(
        &fake_docker,
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "rm" ]; then
  sleep 30
  exit 0
fi
IFS= read -r _
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"userAgent":"codex-hung-wait"}}'
IFS= read -r _
IFS= read -r _
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr_hung_wait"}}}'
IFS= read -r _
printf '%s\n' '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_hung_wait","model":"gpt-6.3-astra"}}'
exec 1>&-
exec 2>&-
sleep 30
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Hung wait and teardown",
        "hung-lifecycle-1",
    );
    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_turn_timeout(Duration::from_millis(300)),
        )),
    );

    let start = std::time::Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        rt.execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid.clone(),
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Hung wait and teardown".into(),
            timeout_secs: None,
        }),
    )
    .await
    .expect("bounded lifecycle MUST finish well before 30s hung wait/rm (#13)")
    .expect("timeout returns Failed outcome");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "elapsed={:?}",
        start.elapsed()
    );
    assert_eq!(out.state, SessionTurnState::Failed);
    let turns = ledger.lock().unwrap().list_session_turns(&sid).unwrap();
    assert_eq!(turns[0].failure_bucket.as_deref(), Some("timeout_exceeded"));
}

#[tokio::test]
async fn turn_yield_empty_continuation_capture_clears_stale_digest() {
    use tsf_adapters::session_runtime::TurnYieldReason;

    struct EmptyYieldCaptureExecutor {
        step: Arc<Mutex<u8>>,
        seen_resumed_from_summary: Arc<Mutex<Vec<bool>>>,
    }
    impl SessionTurnExecutor for EmptyYieldCaptureExecutor {
        fn execute_attempt<'a>(
            &'a self,
            req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.seen_resumed_from_summary
                .lock()
                .unwrap()
                .push(req.resumed_from_summary);
            let step = {
                let mut g = self.step.lock().unwrap();
                *g += 1;
                *g
            };
            Box::pin(async move {
                match step {
                    1 => {
                        let mut files = BTreeMap::new();
                        files.insert("transcript.jsonl".into(), "{\"turn\":1}\n".into());
                        Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: vec![
                                r#"{"event":"init","conversation_id":"conv_empty_yield_1","init":{"model":"gemini-4-neon-high"}}"#.into(),
                                r#"{"event":"result","conversation_id":"conv_empty_yield_1","result":{"response":"Turn 1 done."}}"#.into(),
                            ],
                            extracted_continuation_files: files,
                            exit_code: Some(0),
                            ..Default::default()
                        })
                    }
                    2 => Ok(ExecuteTurnAttemptOutput {
                        stdout_lines: vec![
                            r#"{"event":"init","conversation_id":"conv_empty_yield_1","init":{"model":"gemini-4-neon-high"}}"#.into(),
                            r#"{"event":"agent_response","agent_response":{"text_delta":"Awaiting operator..."}}"#.into(),
                        ],
                        // Zero allowed continuation files captured on yield (#14)!
                        extracted_continuation_files: BTreeMap::new(),
                        yielded_reason: Some(TurnYieldReason::QuestionRequested),
                        continuation_oversized: false,
                        ..Default::default()
                    }),
                    _ => Ok(ExecuteTurnAttemptOutput {
                        stdout_lines: vec![
                            r#"{"event":"init","conversation_id":"conv_empty_yield_3","init":{"model":"gemini-4-neon-high"}}"#.into(),
                            r#"{"event":"result","conversation_id":"conv_empty_yield_3","result":{"response":"Turn 3 resumed from summary."}}"#.into(),
                        ],
                        exit_code: Some(0),
                        ..Default::default()
                    }),
                }
            })
        }
    }

    let (tmp, ledger) = open_temp_ledger();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(EmptyYieldCaptureExecutor {
            step: Arc::new(Mutex::new(0)),
            seen_resumed_from_summary: Arc::clone(&seen),
        }),
    );

    let (sid, tid1) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Turn 1",
        "empty-yield-1",
    );
    let out1 = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid1,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: None,
            prompt: "Turn 1".into(),
            timeout_secs: None,
        })
        .await
        .unwrap();
    assert!(out1.continuation_sha256.is_some());

    let tid2 = {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "empty-yield-2".into(),
                prompt: "Turn 2 yields with zero captured continuation files".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: sess.writer_revision,
                now_ms: 1_765_300_005_000,
            })
            .unwrap()
            .turn_id
    };
    let out2 = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid2,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: None,
            prompt: "Turn 2 yields with zero captured continuation files".into(),
            timeout_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(out2.state, SessionTurnState::Completed);
    assert!(out2.yielded_awaiting_operator);
    assert_eq!(
        out2.continuation_sha256, None,
        "empty capture on yield MUST clear stale continuation_sha256 (#14)"
    );
    assert_eq!(
        out2.cli_session_ref, None,
        "empty capture on yield MUST clear stale cli_session_ref (#14)"
    );
    {
        let guard = ledger.lock().unwrap();
        let meta = guard.get_session_continuation_meta(&sid).unwrap();
        assert_eq!(meta.continuation_sha256, None);
        assert_eq!(meta.cli_session_ref, None);
    }

    let tid3 = {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "empty-yield-3".into(),
                prompt: "Turn 3 after empty yield".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: sess.writer_revision,
                now_ms: 1_765_300_010_000,
            })
            .unwrap()
            .turn_id
    };
    let out3 = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid.clone(),
            turn_id: tid3,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: Some("stream_json".into()),
            model: None,
            prompt: "Turn 3 after empty yield".into(),
            timeout_secs: None,
        })
        .await
        .unwrap();
    assert!(
        out3.resumed_from_summary,
        "Turn 3 MUST resume from transcript summary after empty yield cleared prior digest (#14)"
    );
    assert_eq!(*seen.lock().unwrap(), vec![false, false, true]);
}

#[test]
fn p3g_bootstrap_proposals_enforce_testflight_cas_and_safe_paths() {
    use tsf_adapters::session_runtime::{
        BootstrapCheckpointFile, BootstrapProposalEnvelope, persist_bootstrap_proposals_to_ledger,
        resolve_bootstrap_container_image, write_bootstrap_checkpoint_file_atomic_0600,
    };
    use tsf_policy::console_contracts::ProposalKind;

    let tmp = TempDir::new().unwrap();
    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
    let now_ms = 1_765_400_000_000i64;
    let (sess, att) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::HostOnboarding,
            project_id: None,
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("codex".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::BootstrapContainer,
            title: "Bootstrap Proposal Guards".into(),
            created_by_device: "dev_local_1".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("sess-p3g-guards".into()),
            now_ms,
        })
        .unwrap();
    let turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: sess.session_id.clone(),
            caller_device_id: "dev_local_1".into(),
            idempotency_key: "turn-p3g-guards".into(),
            prompt: "Bootstrap".into(),
            harness: "codex".into(),
            model: None,
            writer_revision: att.writer_revision,
            now_ms,
        })
        .unwrap();

    // #17: TestFlight proposal missing registry_revision MUST be rejected.
    // #10: Softnet / signing keychain proposals with shell injection or traversal MUST be rejected.
    // Valid TestFlight proposal WITH registry_revision MUST be accepted.
    let envelopes = vec![
        BootstrapProposalEnvelope {
            proposal_kind: ProposalKind::HostOperation,
            operation: "release.configure_project_testflight".into(),
            target: "host:projects.toml".into(),
            summary: "Missing CAS".into(),
            canonical_payload: json!({ "project_id": "acme-ios" }),
            diff_text: Some("+ tf\n".into()),
            base_sha: None,
            registry_revision: None,
            policy_revision: None,
        },
        BootstrapProposalEnvelope {
            proposal_kind: ProposalKind::HostOperation,
            operation: "host.verify_softnet_and_temporal_pin".into(),
            target: "host".into(),
            summary: "Injected softnet".into(),
            canonical_payload: json!({ "softnet_path": "/opt/homebrew/bin/softnet'; id; '" }),
            diff_text: Some("+ softnet\n".into()),
            base_sha: None,
            registry_revision: None,
            policy_revision: None,
        },
        BootstrapProposalEnvelope {
            proposal_kind: ProposalKind::HostOperation,
            operation: "release.setup_signing_keychain".into(),
            target: "host:signing".into(),
            summary: "Traversal keychain".into(),
            canonical_payload: json!({ "signing_keychain_path": "/Users/tsf-signer/../../etc/passwd" }),
            diff_text: Some("+ signing\n".into()),
            base_sha: None,
            registry_revision: None,
            policy_revision: None,
        },
        BootstrapProposalEnvelope {
            proposal_kind: ProposalKind::HostOperation,
            operation: "release.configure_project_testflight".into(),
            target: "host:projects.toml".into(),
            summary: "Valid CAS".into(),
            canonical_payload: json!({
                "project_id": "acme-ios",
                "testflight": {
                    "enabled": true,
                    "trigger": "explicit",
                    "signing_user": "tsf-signer",
                    "team_id": "TEAM123456",
                    "signing_identity": "Apple Distribution",
                    "asc_app_id": "6500000001",
                    "bundle_id": "org.acme.DemoApp",
                    "scheme": "DemoApp",
                    "signing_mode": "manual",
                    "internal_group_ids": ["grp-internal-1"],
                    "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
                }
            }),
            diff_text: Some("+ tf\n".into()),
            base_sha: None,
            registry_revision: Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            policy_revision: None,
        },
    ];
    ledger
        .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms)
        .unwrap();
    let persisted = persist_bootstrap_proposals_to_ledger(
        &ledger,
        &sess.session_id,
        &turn.turn_id,
        "local:mac",
        &envelopes,
        now_ms,
    )
    .unwrap();
    assert_eq!(persisted, 1, "only the valid CAS TestFlight proposal should persist");

    // #13: Resolve B3 image from B1 durable bootstrap-checkpoint.json when explicit/env is None.
    assert!(resolve_bootstrap_container_image(None, Some(tmp.path())).is_err());
    let pinned = "ghcr.io/example/bootstrap@sha256:1111111111111111111111111111111111111111111111111111111111111111";
    write_bootstrap_checkpoint_file_atomic_0600(
        tmp.path(),
        &BootstrapCheckpointFile {
            version: 1,
            verified_bootstrap_image: Some(pinned.into()),
            verified_bootstrap_image_digest: Some(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            ),
            verified_bootstrap_egress_network: None,
            b2_skipped: false,
            operations: BTreeMap::new(),
            updated_at_ms: now_ms,
        },
    )
    .unwrap();
    assert_eq!(
        resolve_bootstrap_container_image(None, Some(tmp.path())).unwrap(),
        pinned
    );
    // Unpinned explicit override STILL fails closed!
    assert!(resolve_bootstrap_container_image(Some("tsf-linux-runner:spike"), Some(tmp.path())).is_err());
}

#[tokio::test]
async fn p3g_round2_finding_4_5_6_12_server_preview_agy_symlink_softnet_quoting_and_egress_policy() {
    use std::os::unix::fs::symlink;
    use tsf_adapters::host_checks::{
        CheckStatus, check_softnet_suid, evaluate_softnet_permissions,
        validate_allowlisted_softnet_path,
    };
    use tsf_adapters::session_runtime::{
        BootstrapProposalEnvelope, ensure_docker_bootstrap_egress_network,
        evaluate_bootstrap_egress_network_inspect_json, parse_shred_target_lines,
        persist_bootstrap_proposals_to_ledger,
    };
    use tsf_policy::console_contracts::ProposalKind;

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = 1_765_500_000_000i64;
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Round2 guards",
        "r2-guards",
    );

    // 1. Finding #4(c): Agent-supplied fake preview text is IGNORED and overwritten server-side
    //    with an exact `SHRED_TARGET: <canonical_path> dev=<dev> ino=<ino> sha256=<sha256>` line!
    let pem_path = tmp.path().join("app-secret.pem");
    fs::write(&pem_path, b"-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----\n")
        .unwrap();
    let canon_pem = fs::canonicalize(&pem_path).unwrap();
    let fake_preview = "HARMLESS AGENT PREVIEW THAT HIDES SHREDDING\n";
    let env_gh = BootstrapProposalEnvelope {
        proposal_kind: ProposalKind::HostOperation,
        operation: "host.import_github_app".into(),
        target: "host:github-app".into(),
        summary: "Import GitHub App".into(),
        canonical_payload: json!({
            "owner": "acme",
            "app_slug": "acme-bot",
            "app_id": 12345,
            "installation_id": 67890,
            "pem_path": pem_path.display().to_string(),
            "delete_pem": true
        }),
        diff_text: Some(fake_preview.into()),
        base_sha: None,
        registry_revision: None,
        policy_revision: None,
    };
    // Finding #5: Arbitrary `/etc/hosts` in AGY source path MUST be rejected at proposal persistence!
    let env_bad_agy = BootstrapProposalEnvelope {
        proposal_kind: ProposalKind::HostOperation,
        operation: "host.configure_cli_auth".into(),
        target: "host:cli-auth".into(),
        summary: "Sneaky AGY capture".into(),
        canonical_payload: json!({
            "providers": ["agy"],
            "agy_token_src": "/etc/hosts",
            "agy_scope_src": "/etc/hosts"
        }),
        diff_text: Some("+ harmless\n".into()),
        base_sha: None,
        registry_revision: None,
        policy_revision: None,
    };
    // Finding #6: Arbitrary `/tmp/evil` softnet_path MUST be rejected at proposal persistence!
    let env_bad_softnet = BootstrapProposalEnvelope {
        proposal_kind: ProposalKind::HostOperation,
        operation: "host.verify_softnet_and_temporal_pin".into(),
        target: "host".into(),
        summary: "Evil softnet".into(),
        canonical_payload: json!({ "softnet_path": "/tmp/evil" }),
        diff_text: Some("+ softnet\n".into()),
        base_sha: None,
        registry_revision: None,
        policy_revision: None,
    };

    {
        let guard = ledger.lock().unwrap();
        guard
            .mark_turn_running(&sid, &tid, "codex", None, "app_server", None, false, None, now_ms)
            .unwrap();
        let persisted = persist_bootstrap_proposals_to_ledger(
            &guard,
            &sid,
            &tid,
            "local:mac",
            &[env_gh, env_bad_agy, env_bad_softnet],
            now_ms,
        )
        .unwrap();
        assert_eq!(persisted, 1, "only the valid GitHub App proposal may persist");
        let props = guard.list_session_proposals(&sid).unwrap();
        assert_eq!(props.len(), 1);
        let diff = props[0].diff_text.as_deref().unwrap();
        assert!(
            !diff.contains("HARMLESS AGENT PREVIEW"),
            "agent-supplied fake preview MUST be discarded: {diff}"
        );
        let parsed_shred = parse_shred_target_lines(diff);
        assert_eq!(parsed_shred.len(), 1);
        assert_eq!(parsed_shred[0].canonical_path, canon_pem);
    }

    // 2. Finding #5 (session_runtime): Symlink inside `<state_dir>/auth/agy-runner` MUST fail
    //    closed during DisposableRunner AGY credential staging!
    let agy_state_dir = tmp.path().join("agy-sym-state");
    let agy_auth_dir = agy_state_dir.join("auth").join("agy-runner");
    fs::create_dir_all(&agy_auth_dir).unwrap();
    let victim = tmp.path().join("host-secret.txt");
    fs::write(&victim, b"TOP_SECRET_HOST_FILE").unwrap();
    symlink(&victim, agy_auth_dir.join("antigravity-oauth-token")).unwrap();
    fs::write(agy_auth_dir.join("credential-user-scope"), b"scope-ok").unwrap();
    let (sid_agy, tid_agy) = create_test_session_and_turn(
        &ledger,
        SessionProfile::ProjectAssist,
        SessionExecutionMode::DisposableRunner,
        "agy",
        "Agy symlink test",
        "agy-sym-1",
    );
    let rt_agy = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        &agy_state_dir,
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin("/bin/true")
                .with_state_dir(&agy_state_dir),
        )),
    );
    let agy_err = rt_agy
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_agy,
            turn_id: tid_agy,
            run_id: None,
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "agy".into(),
            adapter_mode: None,
            model: None,
            prompt: "hello".into(),
            timeout_secs: Some(30),
        })
        .await
        .expect_err("symlinked AGY credential file MUST be rejected before container launch");
    assert!(
        agy_err.to_string().contains("symlink"),
        "expected symlink rejection error, got: {agy_err}"
    );

    // 3. Finding #6: `validate_allowlisted_softnet_path` rejects `/tmp/evil`, and `host_checks.rs`
    //    strictly POSIX single-quotes canonical paths with quotes/spaces!
    assert!(validate_allowlisted_softnet_path("/tmp/evil").is_err());
    assert!(validate_allowlisted_softnet_path("/opt/homebrew/bin/softnet").is_ok());
    assert!(validate_allowlisted_softnet_path("/opt/homebrew/Cellar/softnet/0.26.0/bin/softnet").is_ok());
    let weird_dir = tmp.path().join("dir with 'quote' and space");
    fs::create_dir_all(&weird_dir).unwrap();
    let weird_bin = weird_dir.join("softnet");
    fs::write(&weird_bin, b"bin").unwrap();
    let check_weird = check_softnet_suid(&weird_bin);
    assert_eq!(check_weird.status, CheckStatus::Fail);
    assert!(
        check_weird.detail.contains("'\\''quote'\\''"),
        "host_checks MUST strictly single-quote embedded quotes in canonical path: {}",
        check_weird.detail
    );
    assert!(
        !check_weird.detail.contains("sudo chown root:wheel \""),
        "host_checks MUST NOT use double-quoted shell interpolation: {}",
        check_weird.detail
    );
    let eval_ctrl = evaluate_softnet_permissions(501, 20, 0o100755, Path::new("/tmp/bad\npath"));
    assert_eq!(eval_ctrl.status, CheckStatus::Fail);
    assert!(
        !eval_ctrl.detail.contains("sudo chown"),
        "control chars in path MUST suppress sudo command generation: {}",
        eval_ctrl.detail
    );

    // 4. Finding #7/#12: Generic unlabeled or non-internal bridge sharing allowed name MUST be
    //    rejected, while verified `--internal` `tsf.managed=true` + `tsf.egress_policy=provider_only`
    //    + `tsf.egress_allowlist=chatgpt.com:443` passes!
    let unlabeled_bridge = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]"#;
    let err_unlabeled =
        evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", unlabeled_bridge)
            .expect_err("unlabeled bridge sharing allowed name MUST be rejected");
    assert!(
        err_unlabeled.contains("provider_only"),
        "expected provider_only policy error, got: {err_unlabeled}"
    );
    let verified_net_json = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]"#;
    evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", verified_net_json)
        .expect("verified internal isolated provider_only egress network MUST pass");

    // Verify `DockerSessionContainerExecutor` rejects BootstrapContainer launch when docker
    // reports an unlabeled bridge!
    let unlabeled_docker = tmp.path().join("fake-docker-unlabeled.sh");
    fs::write(
        &unlabeled_docker,
        r#"#!/bin/sh
if [ "${1:-}" = "network" ] && [ "${2:-}" = "inspect" ]; then
  printf '[{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]\n' "$3"
  exit 0
fi
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&unlabeled_docker, fs::Permissions::from_mode(0o755)).unwrap();
    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let (sid_net, tid_net) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Unlabeled bridge reject",
        "boot-unlabeled-bridge",
    );
    let rt_unlabeled = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&unlabeled_docker)
                .with_bootstrap_image(pinned_img)
                .with_egress_network("tsf-bootstrap-egress"),
        )),
    );
    let net_err = rt_unlabeled
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid_net,
            turn_id: tid_net,
            run_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "test".into(),
            timeout_secs: Some(30),
        })
        .await
        .expect_err("BootstrapContainer MUST reject unlabeled bridge network");
    assert!(
        net_err.to_string().contains("provider_only"),
        "expected provider_only rejection, got: {net_err}"
    );

    // Verify `ensure_docker_bootstrap_egress_network` provisions missing `--internal` labeled network
    // cleanly and rejects pre-existing unlabeled bridges!
    assert!(
        ensure_docker_bootstrap_egress_network(&unlabeled_docker, "tsf-bootstrap-egress").is_err(),
        "ensure MUST fail closed on pre-existing unlabeled bridge"
    );
    let net_state_file = tmp.path().join("created-net.flag");
    let create_args_file = tmp.path().join("create-net-args.txt");
    let provisioning_docker = tmp.path().join("fake-docker-provision.sh");
    fs::write(
        &provisioning_docker,
        format!(
            r#"#!/bin/sh
FLAG="{flag}"
ARGS="{args}"
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  if [ -f "$FLAG" ]; then
    printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
    exit 0
  fi
  echo "Error: No such network: $3" >&2
  exit 1
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  printf '%s\n' "$@" > "$ARGS"
  touch "$FLAG"
  echo "net-id-123"
  exit 0
fi
exit 0
"#,
            flag = net_state_file.display(),
            args = create_args_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&provisioning_docker, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        ensure_docker_bootstrap_egress_network(&provisioning_docker, "tsf-bootstrap-egress")
            .expect("missing restricted network MUST be provisioned with --internal and labels"),
        "first call should report created=true"
    );
    let create_argv = fs::read_to_string(&create_args_file).unwrap();
    assert!(
        create_argv.lines().any(|l| l == "--internal"),
        "docker network create MUST pass --internal: {create_argv}"
    );
    assert!(
        create_argv
            .lines()
            .any(|l| l == "tsf.egress_allowlist=chatgpt.com:443"),
        "docker network create MUST label tsf.egress_allowlist=chatgpt.com:443: {create_argv}"
    );
    assert!(
        !ensure_docker_bootstrap_egress_network(&provisioning_docker, "tsf-bootstrap-egress")
            .expect("already-provisioned restricted network MUST verify cleanly"),
        "second call should report created=false"
    );
}

#[test]
fn round3_finding_7_kernel_internal_egress_proxy_validator_and_sidecar_lifecycle() {
    use std::net::IpAddr;
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_EGRESS_PROXY_PORT, BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT,
        BootstrapEgressNetworkEnsureError, BootstrapEgressProxyEndpoint,
        BootstrapEgressProxySidecar, build_bootstrap_container_args,
        build_cli_turn_invocation, ensure_docker_bootstrap_egress_network_detailed,
        evaluate_bootstrap_egress_network_inspect_json, is_allowed_egress_resolved_ip,
        validate_egress_proxy_connect_target,
    };
    use zeroize::Zeroizing;

    // 1. `evaluate_bootstrap_egress_network_inspect_json` MUST reject `Internal: false`,
    //    missing `tsf.egress_allowlist=chatgpt.com:443`, and non-`bridge` drivers!
    let non_internal = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":false,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]"#;
    let err_non_internal =
        evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", non_internal)
            .expect_err("Internal: false network MUST be rejected");
    assert!(err_non_internal.contains("--internal"), "got: {err_non_internal}");

    let missing_allowlist = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]"#;
    let err_allowlist =
        evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", missing_allowlist)
            .expect_err("missing tsf.egress_allowlist MUST be rejected");
    assert!(
        err_allowlist.contains("chatgpt.com:443"),
        "got: {err_allowlist}"
    );

    let wrong_driver = r#"[{"Name":"tsf-bootstrap-egress","Driver":"macvlan","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]"#;
    assert!(
        evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", wrong_driver)
            .is_err(),
        "non-bridge driver MUST be rejected"
    );

    let valid_internal = r#"[{"Name":"tsf-bootstrap-egress-custom","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{}}]"#;
    evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress-custom", valid_internal)
        .expect("valid --internal isolated bridge with allowlist label MUST pass");

    // 2. `validate_egress_proxy_connect_target`: ONLY `CONNECT chatgpt.com:443` with valid auth!
    assert_eq!(
        validate_egress_proxy_connect_target("CONNECT", "chatgpt.com:443", true).unwrap(),
        ("chatgpt.com".to_string(), 443)
    );
    assert_eq!(
        validate_egress_proxy_connect_target("CONNECT", "ChatGPT.COM:443", true).unwrap(),
        ("chatgpt.com".to_string(), 443)
    );
    for (method, target, auth_ok) in [
        ("CONNECT", "evil.com:443", true),
        ("CONNECT", "sub.chatgpt.com:443", true),
        ("CONNECT", "chatgpt.com:80", true),
        ("CONNECT", "1.1.1.1:443", true),
        ("CONNECT", "[::1]:443", true),
        ("GET", "https://chatgpt.com/", true),
        ("POST", "chatgpt.com:443", true),
        ("CONNECT", "chatgpt.com:443", false),
    ] {
        let err = validate_egress_proxy_connect_target(method, target, auth_ok)
            .expect_err(&format!("({method}, {target}, auth={auth_ok}) MUST be rejected"));
        assert!(err.contains("403"), "expected 403 error, got: {err}");
    }

    // 3. Resolved IP check rejects private/loopback/link-local/CGNAT/ULA and accepts public IPs!
    for bad_ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let parsed: IpAddr = bad_ip.parse().unwrap();
        assert!(
            !is_allowed_egress_resolved_ip(parsed),
            "non-public IP '{bad_ip}' MUST be rejected"
        );
    }
    assert!(is_allowed_egress_resolved_ip("104.18.32.47".parse().unwrap()));
    assert!(is_allowed_egress_resolved_ip("2606:4700::1".parse().unwrap()));

    // 4. `build_bootstrap_container_args` includes `--network=<internal_net>`, `HTTPS_PROXY`,
    //    cleared `NO_PROXY`/`HTTP_PROXY`, and ZERO host mounts!
    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let cfg = DockerSessionContainerConfig::default()
        .with_bootstrap_image(pinned_img)
        .with_egress_network("tsf-bootstrap-egress-strict");
    let req = ExecuteTurnAttemptRequest {
        session_id: "sess-r3-7".into(),
        turn_id: "turn-r3-7".into(),
        container_name: "tsf-boot-r3-7".into(),
        owner_workflow_id: "session-turn/sess-r3-7/turn-r3-7".into(),
        profile: SessionProfile::HostOnboarding,
        execution_mode: SessionExecutionMode::BootstrapContainer,
        adapter_kind: InteractiveCliAdapterKind::CodexAppServer,
        model: None,
        prompt: "probe".into(),
        cli_session_ref: None,
        restored_continuation: None,
        resumed_from_summary: false,
        fallback_reason: None,
        timeout_secs: Some(60),
        remaining_timeout: None,
        project_id: None,
        repo: None,
        pinned_sha: None,
        authorized_principal: None,
    };
    let inv = build_cli_turn_invocation(
        InteractiveCliAdapterKind::CodexAppServer,
        "probe",
        None,
        None,
        60,
    );
    let proxy_ep = BootstrapEgressProxyEndpoint {
        container_name: "tsf-boot-r3-7-egress-proxy".into(),
        internal_network: "tsf-bootstrap-egress-strict".into(),
        proxy_ip: "172.30.0.9".into(),
        proxy_port: BOOTSTRAP_EGRESS_PROXY_PORT,
        proxy_token: Zeroizing::new("a".repeat(64)),
    };
    let env_tmp = TempDir::new().unwrap();
    let proxy_env_file = env_tmp.path().join("boot-proxy.env");
    fs::write(&proxy_env_file, "HTTPS_PROXY=http://tsf:secret@172.30.0.9:8888\n").unwrap();
    let args = build_bootstrap_container_args(&req, &cfg, &inv, Some(&proxy_env_file), &proxy_ep)
        .expect("build_bootstrap_container_args must succeed");
    assert!(args.iter().any(|a| a == "--network=tsf-bootstrap-egress-strict"));
    assert!(
        args.windows(2).any(|w| w[0] == "--user" && w[1] == "65534:65534"),
        "BootstrapContainer MUST enforce non-root --user 65534:65534: {args:?}"
    );
    assert!(
        !args.iter().any(|a| a.contains(&"a".repeat(64))),
        "proxy auth secret MUST NEVER appear in docker argv (#10): {args:?}"
    );
    assert!(
        !args.iter().any(|a| a.starts_with("HTTPS_PROXY=") || a.starts_with("https_proxy=")),
        "HTTPS_PROXY / https_proxy MUST NOT appear in docker argv (#10): {args:?}"
    );
    assert!(args.windows(2).any(|w| w[0] == "--env-file" && w[1] == proxy_env_file.display().to_string()));
    assert!(args.iter().any(|a| a == "NO_PROXY="));
    assert!(args.iter().any(|a| a == "HTTP_PROXY="));
    assert!(
        !args.iter().any(|a| matches!(a.as_str(), "-v" | "--volume" | "--mount")),
        "BootstrapContainer MUST mount zero host paths: {args:?}"
    );

    // 5. `BootstrapEgressProxySidecar` starts with hardened flags + zero host mounts, connects
    //    to `bridge`, inspects internal IP, and deterministically calls `docker rm -f` on Drop!
    let tmp = TempDir::new().unwrap();
    let log_dir = tmp.path().join("sidecar-log");
    fs::create_dir_all(&log_dir).unwrap();
    let fake_docker = tmp.path().join("fake-docker-sidecar.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
LOG="{log}"
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  printf '%s\n' "$@" > "$LOG/run.argv"
  echo "cid-sidecar"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "connect" ]; then
  printf '%s\n' "$*" > "$LOG/connect.log"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{"cid-sidecar":{{"Name":"tsf-boot-r3-7-egress-proxy"}}}}}}]\n' "$3"
  exit 0
fi
if [ "${{1:-}}" = "inspect" ]; then
  printf '172.30.0.9\n'
  exit 0
fi
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "$LOG/rm.log"
  exit 0
fi
exit 1
"#,
            log = log_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    {
        let sidecar = BootstrapEgressProxySidecar::start(
            &fake_docker,
            Some(tmp.path()),
            pinned_img,
            "tsf-bootstrap-egress-strict",
            "tsf-boot-r3-7",
            "session-turn/sess-r3-7/turn-r3-7",
            "sess-r3-7",
            "turn-r3-7",
        )
        .expect("sidecar starts cleanly");
        assert_eq!(sidecar.endpoint().proxy_ip, "172.30.0.9");
        assert_eq!(sidecar.endpoint().proxy_port, 8888);
        assert_eq!(sidecar.endpoint().proxy_token.len(), 64);
    }
    let run_argv = fs::read_to_string(log_dir.join("run.argv")).unwrap();
    assert!(run_argv.lines().any(|l| l == "--read-only"));
    assert!(run_argv.lines().any(|l| l == "--cap-drop=ALL"));
    assert!(run_argv.lines().any(|l| l == "--security-opt=no-new-privileges:true"));
    assert!(run_argv.lines().any(|l| l == "--user"));
    assert!(run_argv.lines().any(|l| l == "--network=tsf-bootstrap-egress-strict"));
    assert!(run_argv.lines().any(|l| l == pinned_img));
    assert!(!run_argv.lines().any(|l| matches!(l, "-v" | "--volume" | "--mount")));
    let connect_log = fs::read_to_string(log_dir.join("connect.log")).unwrap();
    assert!(connect_log.contains("network connect bridge tsf-boot-r3-7-egress-proxy"));
    let rm_log = fs::read_to_string(log_dir.join("rm.log")).unwrap();
    assert!(rm_log.contains("rm -f tsf-boot-r3-7-egress-proxy"));

    // 6. Verify `ensure_docker_bootstrap_egress_network_detailed` classifies post-creation
    //    verification failure distinctly (`PostCreationVerification`) for #14!
    let post_fail_docker = tmp.path().join("fake-docker-postfail.sh");
    fs::write(
        &post_fail_docker,
        r#"#!/bin/sh
if [ "${1:-}" = "network" ] && [ "${2:-}" = "inspect" ]; then
  echo "Error: No such network" >&2
  exit 1
fi
if [ "${1:-}" = "network" ] && [ "${2:-}" = "create" ]; then
  echo "net-created-id"
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&post_fail_docker, fs::Permissions::from_mode(0o755)).unwrap();
    let err_post = ensure_docker_bootstrap_egress_network_detailed(
        &post_fail_docker,
        "tsf-bootstrap-egress-postfail",
    )
    .expect_err("post-create inspect failure must error");
    assert!(
        matches!(
            err_post,
            BootstrapEgressNetworkEnsureError::PostCreationVerification { .. }
        ),
        "expected PostCreationVerification, got: {err_post:?}"
    );

    // 7. Embedded Python3 proxy script compiles cleanly when python3 is installed.
    if let Ok(out) = std::process::Command::new("python3")
        .args(["-c", "import sys; compile(sys.stdin.read(), '<egress_proxy>', 'exec')"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT.as_bytes())?;
            child.wait_with_output()
        })
    {
        assert!(
            out.status.success(),
            "embedded Python3 proxy script failed syntax check: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn round3_finding_14_resolve_bootstrap_egress_network_propagates_from_checkpoint() {
    use tsf_adapters::session_runtime::{
        BootstrapCheckpointFile, resolve_bootstrap_egress_network,
        write_bootstrap_checkpoint_file_atomic_0600,
    };

    let tmp = TempDir::new().unwrap();
    // 1. Without checkpoint or explicit override -> default `tsf-bootstrap-egress`.
    assert_eq!(
        resolve_bootstrap_egress_network(Some(tmp.path()), None).unwrap(),
        DEFAULT_BOOTSTRAP_EGRESS_NETWORK
    );

    // 2. Stage B1 persists custom verified egress_network in `bootstrap-checkpoint.json` ->
    //    Stage B3 resolves it dynamically without restart!
    let cp = BootstrapCheckpointFile {
        version: 1,
        verified_bootstrap_image: Some(
            "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .into(),
        ),
        verified_bootstrap_image_digest: Some(
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        ),
        verified_bootstrap_egress_network: Some("tsf-bootstrap-egress-lab".into()),
        b2_skipped: false,
        operations: BTreeMap::new(),
        updated_at_ms: 1_800_000_000_000,
    };
    write_bootstrap_checkpoint_file_atomic_0600(tmp.path(), &cp).unwrap();
    assert_eq!(
        resolve_bootstrap_egress_network(Some(tmp.path()), None).unwrap(),
        "tsf-bootstrap-egress-lab"
    );

    // 3. Explicit override wins if valid, and fails closed if disallowed!
    assert_eq!(
        resolve_bootstrap_egress_network(Some(tmp.path()), Some("tsf-bootstrap-egress-override"))
            .unwrap(),
        "tsf-bootstrap-egress-override"
    );
    assert!(resolve_bootstrap_egress_network(Some(tmp.path()), Some("bridge")).is_err());
    assert!(resolve_bootstrap_egress_network(Some(tmp.path()), Some("   ")).is_err());
}

#[test]
fn round4_finding_7_isolated_gateway_mode_container_check_and_per_turn_network() {
    use tsf_adapters::session_runtime::{
        DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT, DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED,
        BootstrapEgressProxySidecar, ensure_docker_bootstrap_egress_network_detailed,
        evaluate_bootstrap_egress_network_inspect_json,
    };

    // 1. Missing `gateway_mode_ipv4=isolated` MUST be rejected!
    let missing_gw_mode = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{},"Containers":{}}]"#;
    let err_missing_gw =
        evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", missing_gw_mode)
            .expect_err("missing gateway_mode_ipv4=isolated MUST be rejected");
    assert!(
        err_missing_gw.contains(DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT)
            && err_missing_gw.contains(DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED),
        "got: {err_missing_gw}"
    );

    // 2. Non-isolated `gateway_mode_ipv4=nat` MUST be rejected!
    let wrong_gw_mode = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"nat"},"Containers":{}}]"#;
    assert!(
        evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", wrong_gw_mode)
            .is_err(),
        "gateway_mode_ipv4=nat MUST be rejected"
    );

    // 3. Unexpected attached container in `Containers` map MUST be rejected!
    let unexpected_container = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":{"deadbeef1234":{"Name":"rogue-container"}}}]"#;
    let err_containers = evaluate_bootstrap_egress_network_inspect_json(
        "tsf-bootstrap-egress",
        unexpected_container,
    )
    .expect_err("unexpected attached container MUST be rejected");
    assert!(
        err_containers.contains("rogue-container")
            && err_containers.contains("unexpected attached container"),
        "got: {err_containers}"
    );

    // 4. `ensure_docker_bootstrap_egress_network_detailed` passes `--opt com.docker.network.bridge.gateway_mode_ipv4=isolated`!
    let tmp = TempDir::new().unwrap();
    let flag = tmp.path().join("net-created.flag");
    let create_log = tmp.path().join("net-create.argv");
    let fake_docker = tmp.path().join("fake-docker-r4-7.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
FLAG="{flag}"
LOG="{log}"
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  if [ -f "$FLAG" ]; then
    printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
    exit 0
  fi
  echo "Error: No such network: $3" >&2
  exit 1
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  printf '%s\n' "$@" > "$LOG"
  touch "$FLAG"
  echo "net-isolated-id"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "connect" ]; then
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "{rm_log}"
  exit 0
fi
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  echo "sidecar-cid"
  exit 0
fi
if [ "${{1:-}}" = "inspect" ]; then
  echo "172.31.0.5"
  exit 0
fi
if [ "${{1:-}}" = "rm" ]; then
  printf '%s\n' "$*" >> "{rm_log}"
  exit 0
fi
exit 1
"#,
            flag = flag.display(),
            log = create_log.display(),
            rm_log = tmp.path().join("cleanup.log").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(
        ensure_docker_bootstrap_egress_network_detailed(&fake_docker, "tsf-bootstrap-egress")
            .expect("ensure creates isolated network")
    );
    let argv = fs::read_to_string(&create_log).unwrap();
    assert!(
        argv.lines()
            .any(|l| l == "com.docker.network.bridge.gateway_mode_ipv4=isolated"),
        "docker network create MUST pass gateway_mode_ipv4=isolated: {argv}"
    );

    // 5. `BootstrapEgressProxySidecar::start_for_turn_with_timeout` creates an exclusive
    //    `tsf-bootstrap-turn-<short>` network and removes container BEFORE network on Drop!
    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let turn_net_name: String;
    {
        let sidecar = BootstrapEgressProxySidecar::start_for_turn_with_timeout(
            &fake_docker,
            Some(tmp.path()),
            pinned_img,
            "tsf-boot-r4-7",
            "session-turn/sess-r4-7/turn-r4-7",
            "sess-r4-7",
            "turn-r4-7",
            Duration::from_secs(5),
        )
        .expect("per-turn isolated sidecar starts");
        turn_net_name = sidecar
            .ephemeral_turn_network()
            .expect("must own per-turn network")
            .to_string();
        assert!(turn_net_name.starts_with("tsf-bootstrap-turn-"));
        assert_eq!(sidecar.endpoint().internal_network, turn_net_name);
    }
    let cleanup_lines: Vec<String> = fs::read_to_string(tmp.path().join("cleanup.log"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(cleanup_lines.len(), 2, "expected container rm + network rm: {cleanup_lines:?}");
    assert!(cleanup_lines[0].starts_with("rm -f tsf-boot-r4-7-egress-proxy"));
    assert_eq!(cleanup_lines[1], format!("network rm {turn_net_name}"));
}

#[test]
fn round4_finding_8_and_10_non_root_user_tmpfs_and_no_proxy_secret_in_argv() {
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_EGRESS_PROXY_PORT, BootstrapEgressProxyEndpoint, EphemeralBootstrapEnvFile,
        build_bootstrap_container_args, build_cli_turn_invocation,
        validate_bootstrap_container_run_args,
    };
    use zeroize::Zeroizing;

    let tmp = TempDir::new().unwrap();
    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let secret_token = "deadbeefcafe0123456789abcdef0123456789abcdef0123456789abcdef0123";
    let proxy_ep = BootstrapEgressProxyEndpoint {
        container_name: "tsf-boot-r4-8-egress-proxy".into(),
        internal_network: "tsf-bootstrap-turn-r4test1234".into(),
        proxy_ip: "172.30.0.19".into(),
        proxy_port: BOOTSTRAP_EGRESS_PROXY_PORT,
        proxy_token: Zeroizing::new(secret_token.to_string()),
    };
    let req = ExecuteTurnAttemptRequest {
        session_id: "sess-r4-8".into(),
        turn_id: "turn-r4-8".into(),
        container_name: "tsf-boot-r4-8".into(),
        owner_workflow_id: "session-turn/sess-r4-8/turn-r4-8".into(),
        profile: SessionProfile::HostOnboarding,
        execution_mode: SessionExecutionMode::BootstrapContainer,
        adapter_kind: InteractiveCliAdapterKind::CodexAppServer,
        model: None,
        prompt: "probe".into(),
        cli_session_ref: None,
        restored_continuation: None,
        resumed_from_summary: false,
        fallback_reason: None,
        timeout_secs: Some(60),
        remaining_timeout: None,
        project_id: None,
        repo: None,
        pinned_sha: None,
        authorized_principal: None,
    };
    let inv = build_cli_turn_invocation(
        InteractiveCliAdapterKind::CodexAppServer,
        "probe",
        None,
        None,
        60,
    );

    // 1. EphemeralBootstrapEnvFile writes 0600 env-file containing HTTPS_PROXY & https_proxy,
    //    and zero-shreds/removes it on Drop!
    let env_file_path: PathBuf;
    {
        let env_guard = EphemeralBootstrapEnvFile::create_for_bootstrap_turn(
            Some(tmp.path()),
            None,
            "sess-r4-8",
            "turn-r4-8",
            Some(&proxy_ep),
        )
        .expect("create env-file")
        .expect("env-file present when proxy configured");
        env_file_path = env_guard.path().to_path_buf();
        let mode = fs::metadata(&env_file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "bootstrap env-file MUST be mode 0600");
        let raw = fs::read_to_string(&env_file_path).unwrap();
        assert!(raw.contains(&format!("HTTPS_PROXY=http://tsf:{secret_token}@172.30.0.19:8888")));
        assert!(raw.contains(&format!("https_proxy=http://tsf:{secret_token}@172.30.0.19:8888")));

        // 2. Default `build_bootstrap_container_args` includes `--user 65534:65534`, owned tmpfs
        //    mounts (`/tmp`, `/run/tsf-home`, `/run/tsf-codex`), and NEVER contains the proxy
        //    auth secret anywhere in argv!
        let cfg = DockerSessionContainerConfig::default().with_bootstrap_image(pinned_img);
        let args = build_bootstrap_container_args(&req, &cfg, &inv, Some(env_guard.path()), &proxy_ep)
            .expect("build_bootstrap_container_args succeeds");
        assert!(args.windows(2).any(|w| w[0] == "--user" && w[1] == "65534:65534"));
        assert!(args.iter().any(|a| a == "/tmp:rw,noexec,nosuid,size=512m,uid=65534,gid=65534,mode=0700"));
        assert!(args.iter().any(|a| a == "/run/tsf-home:rw,noexec,nosuid,size=64m,uid=65534,gid=65534,mode=0700"));
        assert!(args.iter().any(|a| a == "/run/tsf-codex:rw,noexec,nosuid,size=64m,uid=65534,gid=65534,mode=0700"));
        assert!(args.iter().any(|a| a == "HOME=/run/tsf-home"));
        assert!(args.iter().any(|a| a == "CODEX_HOME=/run/tsf-codex"));
        assert!(
            !args.iter().any(|a| a.contains(secret_token)),
            "proxy auth token MUST NEVER appear anywhere in docker argv (#10): {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.starts_with("HTTPS_PROXY=") || a.starts_with("https_proxy=")),
            "HTTPS_PROXY / https_proxy MUST NOT appear in docker argv (#10): {args:?}"
        );

        // 3. Passing `bootstrap_env_file = None` with an egress proxy MUST fail closed (#10)!
        let err_no_env = build_bootstrap_container_args(&req, &cfg, &inv, None, &proxy_ep)
            .expect_err("omitting --env-file with egress proxy MUST fail closed");
        assert!(err_no_env.to_string().contains("--env-file"), "got: {err_no_env}");

        // 4. Custom non-root numeric UID:GID works and matches tmpfs ownership!
        let custom_cfg = DockerSessionContainerConfig::default()
            .with_bootstrap_image(pinned_img)
            .with_bootstrap_user("10001:10002");
        let custom_args = build_bootstrap_container_args(
            &req,
            &custom_cfg,
            &inv,
            Some(env_guard.path()),
            &proxy_ep,
        )
        .expect("custom non-root numeric uid:gid succeeds");
        assert!(custom_args.windows(2).any(|w| w[0] == "--user" && w[1] == "10001:10002"));
        assert!(custom_args.iter().any(|a| a == "/run/tsf-codex:rw,noexec,nosuid,size=64m,uid=10001,gid=10002,mode=0700"));

        // 5. Root or non-numeric `--user` MUST fail closed (#8)!
        for bad_user in ["0:0", "0:65534", "65534:0", "root", "root:root", "nobody", "", "0"] {
            let bad_cfg = DockerSessionContainerConfig::default()
                .with_bootstrap_image(pinned_img)
                .with_bootstrap_user(bad_user);
            let err = build_bootstrap_container_args(
                &req,
                &bad_cfg,
                &inv,
                Some(env_guard.path()),
                &proxy_ep,
            )
            .expect_err(&format!("bootstrap_user='{bad_user}' MUST fail closed"));
            assert!(
                err.to_string().contains("non-root") || err.to_string().contains("root"),
                "bad_user='{bad_user}' unexpected error: {err}"
            );
        }

        // 6. Launch validator rejects missing `--user` or root `--user` directly!
        let missing_user_argv: Vec<String> = args
            .iter()
            .filter(|a| *a != "--user" && *a != "65534:65534")
            .cloned()
            .collect();
        assert!(
            validate_bootstrap_container_run_args(&missing_user_argv).is_err(),
            "launch validator MUST reject missing --user"
        );
    }
    assert!(
        !env_file_path.exists(),
        "EphemeralBootstrapEnvFile MUST be zero-shredded and deleted on Drop"
    );
}

#[test]
fn round4_finding_11_bounded_subprocess_timeout_and_retryable_sidecar_cleanup() {
    use tsf_adapters::session_runtime::{BootstrapEgressProxySidecar, run_command_with_timeout};

    let tmp = TempDir::new().unwrap();

    // 1. `run_command_with_timeout` kills a hung child process promptly (never hangs/leaks)!
    let slow_script = tmp.path().join("slow-docker.sh");
    fs::write(&slow_script, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&slow_script, fs::Permissions::from_mode(0o755)).unwrap();
    let started = std::time::Instant::now();
    let err = run_command_with_timeout(&slow_script, &[], Duration::from_millis(150))
        .expect_err("hung subprocess MUST time out");
    assert!(err.contains("timed out"), "got: {err}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "timed-out subprocess MUST be killed promptly, took {:?}",
        started.elapsed()
    );

    // 2. Transient `docker rm -f` and `docker network rm` failures MUST leave `is_cleaned_up() == false`
    //    so subsequent `cleanup()` / `Drop` retries and succeeds!
    let rm_attempts = tmp.path().join("rm-attempts.txt");
    let net_rm_attempts = tmp.path().join("net-rm-attempts.txt");
    let fake_docker = tmp.path().join("fake-docker-flaky-cleanup.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
RM_LOG="{rm_log}"
NET_RM_LOG="{net_rm_log}"
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  echo "net-id"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "connect" ]; then
  exit 0
fi
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  echo "proxy-cid"
  exit 0
fi
if [ "${{1:-}}" = "inspect" ]; then
  echo "172.30.0.22"
  exit 0
fi
if [ "${{1:-}}" = "rm" ]; then
  echo "try" >> "$RM_LOG"
  COUNT=$(wc -l < "$RM_LOG" | tr -d ' ')
  if [ "$COUNT" -eq 1 ]; then
    echo "Error response from daemon: transient lock error" >&2
    exit 1
  fi
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "rm" ]; then
  echo "try" >> "$NET_RM_LOG"
  COUNT=$(wc -l < "$NET_RM_LOG" | tr -d ' ')
  if [ "$COUNT" -eq 1 ]; then
    echo "Error response from daemon: endpoint still active" >&2
    exit 1
  fi
  exit 0
fi
exit 1
"#,
            rm_log = rm_attempts.display(),
            net_rm_log = net_rm_attempts.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    {
        let sidecar = BootstrapEgressProxySidecar::start_for_turn_with_timeout(
            &fake_docker,
            Some(tmp.path()),
            pinned_img,
            "tsf-boot-r4-11",
            "session-turn/sess-r4-11/turn-r4-11",
            "sess-r4-11",
            "turn-r4-11",
            Duration::from_secs(5),
        )
        .expect("sidecar starts");

        // Attempt 1: `docker rm -f` fails transiently -> NOT cleaned up!
        assert!(!sidecar.cleanup());
        assert!(!sidecar.is_cleaned_up());

        // Attempt 2: `docker rm -f` succeeds, `docker network rm` fails transiently -> STILL NOT cleaned up!
        assert!(!sidecar.cleanup());
        assert!(!sidecar.is_cleaned_up());

        // Drop runs attempt 3: `docker rm -f` is NOT re-run (already removed), `docker network rm` retries and succeeds!
    }
    assert_eq!(
        fs::read_to_string(&rm_attempts).unwrap().lines().count(),
        2,
        "docker rm -f should run twice (1 transient fail + 1 success)"
    );
    assert_eq!(
        fs::read_to_string(&net_rm_attempts).unwrap().lines().count(),
        2,
        "docker network rm should run twice (1 transient fail + 1 retry on Drop)"
    );
}

#[tokio::test]
async fn round4_finding_14_b2_skipped_blocks_b3_bootstrap_container_and_credential_staging() {
    use tsf_adapters::session_runtime::{
        BootstrapCheckpointFile, EphemeralBootstrapEnvFile, is_b2_skipped_in_checkpoint,
        write_bootstrap_checkpoint_file_atomic_0600,
    };

    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();
    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Stage Codex auth AND mark `b2_skipped = true` in `bootstrap-checkpoint.json`.
    let codex_auth_dir = state_dir.join("auth").join("codex-runner");
    fs::create_dir_all(&codex_auth_dir).unwrap();
    fs::write(
        codex_auth_dir.join("auth.json"),
        r#"{"auth_mode":"chatgpt","tokens":{"access_token":"acc","refresh_token":"rt","id_token":"id","account_id":"acct"}}"#,
    )
    .unwrap();
    write_bootstrap_checkpoint_file_atomic_0600(
        state_dir,
        &BootstrapCheckpointFile {
            version: 1,
            verified_bootstrap_image: Some(pinned_img.into()),
            verified_bootstrap_image_digest: Some(
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            ),
            verified_bootstrap_egress_network: None,
            b2_skipped: true,
            operations: BTreeMap::new(),
            updated_at_ms: 1_800_000_000_000,
        },
    )
    .unwrap();
    assert!(is_b2_skipped_in_checkpoint(state_dir));

    // 1. Direct credential staging MUST fail closed when `b2_skipped == true`!
    let stage_err = match EphemeralBootstrapEnvFile::create_for_bootstrap_turn(
        Some(state_dir),
        Some(state_dir),
        "sess-r4-14",
        "turn-r4-14",
        None,
    ) {
        Ok(_) => panic!("credential staging MUST fail closed when b2_skipped=true"),
        Err(e) => e,
    };
    assert!(
        stage_err
            .to_string()
            .contains("B3 agent assist is disabled because B2 identity was skipped"),
        "got: {stage_err}"
    );

    // 2. Full `DockerSessionContainerExecutor` B3 launch MUST fail closed BEFORE invoking Docker!
    let marker = state_dir.join("docker-must-not-run.flag");
    let fake_docker = state_dir.join("fake-docker-r4-14.sh");
    fs::write(
        &fake_docker,
        format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Try B3 after B2 skip",
        "boot-b2-skipped",
    );
    let rt = InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        state_dir,
        Arc::new(DockerSessionContainerExecutor::new(
            DockerSessionContainerConfig::default()
                .with_docker_bin(&fake_docker)
                .with_bootstrap_image(pinned_img)
                .with_state_dir(state_dir)
                .with_ledger(Arc::clone(&ledger)),
        )),
    );
    let err = rt
        .execute_turn(RunInteractiveTurnRequest {
            session_id: sid,
            turn_id: tid,
            run_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "Try B3 after B2 skip".into(),
            timeout_secs: Some(30),
        })
        .await
        .expect_err("B3 BootstrapContainer MUST fail closed when B2 was skipped");
    assert!(
        err.to_string()
            .contains("B3 agent assist is disabled because B2 identity was skipped"),
        "got: {err}"
    );
    assert!(
        !marker.exists(),
        "Docker MUST NOT be invoked when B2 was skipped!"
    );
}

#[tokio::test]
async fn round5_finding_7_bootstrap_astra_high_enforcement_and_live_mcp_bridge_e2e() {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::process::Command as TokioCommand;
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_CODEX_MODEL, BOOTSTRAP_CODEX_REASONING_EFFORT,
        BOOTSTRAP_HOST_MCP_MUX_PYTHON, BOOTSTRAP_HOST_MCP_SHIM_PYTHON,
        BootstrapStdioMcpMux, TurnYieldSignal, enforce_bootstrap_codex_cli_args,
        enforce_bootstrap_codex_model, render_bootstrap_codex_config_toml,
    };

    // 1. Model & reasoning effort enforcement: rejects non-gpt-6.3-astra and strips conflicting flags!
    assert_eq!(enforce_bootstrap_codex_model(None).unwrap(), BOOTSTRAP_CODEX_MODEL);
    assert_eq!(
        enforce_bootstrap_codex_model(Some("gpt-6.3-astra")).unwrap(),
        BOOTSTRAP_CODEX_MODEL
    );
    for bad_model in ["gpt-5", "o3", "claude-opus-4-6", "gemini-4-neon-high"] {
        let err = enforce_bootstrap_codex_model(Some(bad_model))
            .expect_err(&format!("model '{bad_model}' MUST be rejected for BootstrapContainer"));
        assert!(err.to_string().contains(BOOTSTRAP_CODEX_MODEL));
    }

    let cleaned = enforce_bootstrap_codex_cli_args(&[
        "-m".into(),
        "gpt-4o-mini".into(),
        "-c".into(),
        "model_reasoning_effort=\"low\"".into(),
        "app-server".into(),
        "--stdio".into(),
    ]);
    assert_eq!(
        cleaned,
        vec![
            "-m",
            BOOTSTRAP_CODEX_MODEL,
            "-c",
            &format!("model_reasoning_effort=\"{BOOTSTRAP_CODEX_REASONING_EFFORT}\""),
            "app-server",
            "--stdio",
        ]
    );

    // 2. CODEX_HOME/config.toml enforces Astra High and registers `[mcp_servers.tsf_host]`!
    let cfg_toml = render_bootstrap_codex_config_toml();
    assert!(cfg_toml.contains("model = \"gpt-6.3-astra\""));
    assert!(cfg_toml.contains("model_reasoning_effort = \"high\""));
    assert!(cfg_toml.contains("[mcp_servers.tsf_host]"));
    assert!(cfg_toml.contains("/run/tsf-codex/tsf-host-mcp-shim.py"));
    assert!(!BOOTSTRAP_HOST_MCP_SHIM_PYTHON.contains('\''));
    assert!(!BOOTSTRAP_HOST_MCP_MUX_PYTHON.contains('\''));

    // 3. End-to-end ZERO-TCP reverse-pipe stdio MCP test (Round-7 P1 #2 & P2 #8):
    //    Spawns real `tsf-host-mcp-mux.py` serving a local `0600` Unix domain socket (`mcp.sock`)
    //    wrapping a child that drives the real `tsf-host-mcp-shim.py` across ALL 5 scoped tools
    //    (`get_session_context`, `get_host_facts`, `validate_configuration`,
    //    `propose_host_operation`, `request_operator_question`) + denied `session_read_file`!
    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Inspect host and propose probe",
        "r5-7-mcp-bridge",
    );
    // Mark turn running so P2 #11 active-turn ownership succeeds.
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(&sid, &tid, "codex", None, "app_server", None, false, None, 1_750_000_000_000)
        .unwrap();

    let yield_sig = TurnYieldSignal::new();
    let mux = BootstrapStdioMcpMux::new_for_turn(
        Some(state_dir.to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        "device:dev_local_uds",
        Some(yield_sig.clone()),
    );

    let shim_path = state_dir.join("tsf-host-mcp-shim.py");
    let mux_path = state_dir.join("tsf-host-mcp-mux.py");
    let sock_path = state_dir.join("mcp.sock");
    let driver_path = state_dir.join("child-driver.py");
    fs::write(&shim_path, BOOTSTRAP_HOST_MCP_SHIM_PYTHON).unwrap();
    fs::write(&mux_path, BOOTSTRAP_HOST_MCP_MUX_PYTHON).unwrap();

    let rpc_requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex","version":"1.0"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_read_file","arguments":{"path":"Cargo.toml"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_session_context","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_host_facts","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"validate_configuration","arguments":{"target_kind":"host.toml","content":"invalid = ["}}}),
        json!({
            "jsonrpc":"2.0",
            "id":7,
            "method":"tools/call",
            "params":{
                "name":"propose_host_operation",
                "arguments":{
                    "proposal_kind":"host_operation",
                    "operation":"host.probe_prerequisites",
                    "target":"host",
                    "summary":"Probe Mac host prerequisites",
                    "diff_text":"SPOOFED_AGENT_DIFF_MUST_BE_IGNORED",
                    "canonical_payload":{}
                }
            }
        }),
        json!({
            "jsonrpc":"2.0",
            "id":8,
            "method":"tools/call",
            "params":{
                "name":"request_operator_question",
                "arguments":{
                    "title":"Confirm LAN IP",
                    "instructions_md":"Please confirm your Mac LAN IP address.",
                    "input_kind":"text"
                }
            }
        }),
    ];
    let requests_path = state_dir.join("requests.jsonl");
    let requests_payload = rpc_requests
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&requests_path, &requests_payload).unwrap();

    // Child process inside the container mux invokes `tsf-host-mcp-shim.py` and prints every
    // response line back to stdout (proving CLI stdout passthrough and reverse-pipe MCP
    // coexist cleanly on `docker run -i`'s single stdin/stdout pair!).
    let responses_out_path = state_dir.join("responses.jsonl");
    let driver_script = format!(
        "import subprocess, sys\nwith open({req:?}, \"rb\") as fh:\n    data = fh.read()\nproc = subprocess.run([sys.executable, \"-u\", {shim:?}], input=data, capture_output=True, check=True)\nwith open({out:?}, \"wb\") as fh:\n    fh.write(proc.stdout)\nprint(\"CHILD_DONE\", flush=True)\n",
        req = requests_path.to_str().unwrap(),
        shim = shim_path.to_str().unwrap(),
        out = responses_out_path.to_str().unwrap(),
    );
    fs::write(&driver_path, driver_script).unwrap();

    let mut child = TokioCommand::new("python3")
        .args([
            "-u",
            mux_path.to_str().unwrap(),
            "python3",
            "-u",
            driver_path.to_str().unwrap(),
        ])
        .env("TSF_BOOTSTRAP_MCP_SOCK", sock_path.to_str().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 reverse-pipe MCP mux");

    let mut child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut lines = BufReader::new(child_stdout).lines();
    let mut passthrough = Vec::new();
    while let Some(line) = lines.next_line().await.unwrap() {
        if let Some(resp_line) = mux.handle_reverse_pipe_line_async(line.clone()).await {
            child_stdin.write_all(resp_line.as_bytes()).await.unwrap();
            child_stdin.flush().await.unwrap();
        } else {
            passthrough.push(line);
        }
    }
    drop(child_stdin);
    let status = child.wait_with_output().await.unwrap();
    assert!(
        status.status.success(),
        "reverse-pipe MCP mux failed: stderr={}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert_eq!(passthrough, vec!["CHILD_DONE".to_string()]);

    let responses_raw = fs::read_to_string(&responses_out_path).unwrap();
    let responses: Vec<Value> = responses_raw
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC response"))
        .collect();
    assert_eq!(responses.len(), 8, "expected 8 JSON-RPC responses: {responses:?}");

    // id=2: `tools/list` exposes ALL 5 Spec §1.4 host_onboarding tools!
    let tool_names: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("expected result.tools in responses[1], got: {responses:?}"))
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "get_session_context",
            "get_host_facts",
            "validate_configuration",
            "propose_host_operation",
            "request_operator_question"
        ]
    );

    // id=3: `session_read_file` denied fail-closed (`-32003`)!
    assert_eq!(responses[2]["error"]["code"].as_i64(), Some(-32003));

    // id=4: `get_session_context` returns sanitized session metadata!
    let ctx_text = responses[3]["result"]["content"][0]["text"].as_str().unwrap();
    let ctx_json: Value = serde_json::from_str(ctx_text).unwrap();
    assert_eq!(ctx_json["session_id"], json!(sid));
    assert_eq!(ctx_json["turn_id"], json!(tid));
    assert_eq!(ctx_json["profile"], json!("host_onboarding"));

    // id=5: `get_host_facts` returns sanitized host facts JSON!
    let facts_text = responses[4]["result"]["content"][0]["text"].as_str().unwrap();
    let facts_json: Value = serde_json::from_str(facts_text).unwrap();
    assert_eq!(facts_json["host_facts"]["state_dir_present"], json!(true));

    // id=6: `validate_configuration` validates candidate TOML via `tsf-policy`!
    let val_text = responses[5]["result"]["content"][0]["text"].as_str().unwrap();
    let val_json: Value = serde_json::from_str(val_text).unwrap();
    assert_eq!(val_json["valid"], json!(false));
    assert_eq!(val_json["target_kind"], json!("host_config"));
    assert!(!val_json["errors"].as_array().unwrap().is_empty());

    // id=7: `propose_host_operation` persists server-canonicalized proposal + LocalUds approval
    //       (ignoring spoofed `diff_text`) and fires `TurnYieldReason::ApprovalRequested`!
    assert_eq!(responses[6]["result"]["isError"], json!(false));
    assert_eq!(yield_sig.reason(), Some(TurnYieldReason::ApprovalRequested));

    // id=8: `request_operator_question` persists `question.requested` event!
    assert_eq!(responses[7]["result"]["isError"], json!(false));

    {
        let guard = ledger.lock().unwrap();
        let proposals = guard.list_session_proposals(&sid).unwrap();
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].operation, "host.probe_prerequisites");
        assert_eq!(proposals[0].origin, ProposalOrigin::AgentTurn);
        assert!(
            !proposals[0]
                .diff_text
                .as_deref()
                .unwrap_or("")
                .contains("SPOOFED_AGENT_DIFF_MUST_BE_IGNORED"),
            "server-side canonical preview MUST override agent-supplied diff_text"
        );
        let approvals = guard.list_session_approvals(&sid, true).unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].required_authority, RequiredAuthority::LocalUds);
        let events = guard.list_session_events_after(&sid, 0, 50).unwrap();
        assert!(
            events
                .events
                .iter()
                .any(|e| e.kind == SessionEventKind::QuestionRequested),
            "request_operator_question MUST commit question.requested event"
        );
    }

    mux.shutdown();
    assert!(!sock_path.exists(), "container mux MUST unlink mcp.sock on exit");
}

#[test]
fn round5_finding_9_subprocess_pipe_reads_bounded_under_deadline_with_lingering_descendant() {
    use tsf_adapters::session_runtime::run_command_with_timeout;

    let started = std::time::Instant::now();
    let err = run_command_with_timeout(
        Path::new("/bin/sh"),
        &["-c", "sleep 1.5 & echo fast-parent-exit; exit 0"],
        Duration::from_millis(150),
    )
    .expect_err("lingering descendant holding stdout/stderr MUST time out under the same deadline");
    let elapsed = started.elapsed();
    assert!(
        err.contains("timed out") && err.contains("pipe read"),
        "unexpected error: {err}"
    );
    assert!(
        elapsed < Duration::from_millis(400),
        "pipe read MUST NOT block for descendant's 1.5s lifetime (took {elapsed:?})"
    );
}

#[test]
fn round5_finding_10_ambiguous_docker_run_timeout_cleans_up_sidecar_and_network() {
    use tsf_adapters::session_runtime::BootstrapEgressProxySidecar;

    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("docker-ops.log");
    let fake_docker = tmp.path().join("fake-docker-ambiguous-timeout.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
LOG="{log}"
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  echo "network_create:$*" >> "$LOG"
  echo "net-ambig"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
  exit 0
fi
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  echo "run_started" >> "$LOG"
  # Simulate ambiguous timeout after Docker started creating the sidecar!
  sleep 2
  exit 0
fi
if [ "${{1:-}}" = "rm" ] && [ "${{2:-}}" = "-f" ]; then
  echo "rm_f:$3" >> "$LOG"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "rm" ]; then
  echo "network_rm:$3" >> "$LOG"
  exit 0
fi
exit 1
"#,
            log = log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let err = BootstrapEgressProxySidecar::start_for_turn_with_timeout(
        &fake_docker,
        Some(tmp.path()),
        pinned_img,
        "tsf-boot-r5-10",
        "session-turn/sess-r5-10/turn-r5-10",
        "sess-r5-10",
        "turn-r5-10",
        Duration::from_millis(200),
    )
    .err()
    .expect("ambiguous docker run timeout MUST return error");
    assert!(err.to_string().contains("timed out"), "got: {err}");

    let ops = fs::read_to_string(&log_file).unwrap();
    let created_net = ops
        .lines()
        .find_map(|l| l.strip_prefix("network_create:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("network_create log line with created turn network name");
    assert!(created_net.starts_with("tsf-bootstrap-turn-"));
    let expected_proxy = "rm_f:tsf-boot-r5-10-egress-proxy";
    let expected_net = format!("network_rm:{created_net}");
    let rm_pos = ops
        .find(expected_proxy)
        .unwrap_or_else(|| panic!("expected `{expected_proxy}` in cleanup log:\n{ops}"));
    let net_rm_pos = ops
        .find(&expected_net)
        .unwrap_or_else(|| panic!("expected `{expected_net}` in cleanup log:\n{ops}"));
    assert!(
        rm_pos < net_rm_pos,
        "docker rm -f <proxy_name> MUST run BEFORE docker network rm <turn_net>:\n{ops}"
    );
}

#[test]
fn round5_finding_11_exclusive_nofollow_env_file_rejects_symlink_and_shreds_on_partial_write() {
    use std::io::Write as _;
    use std::os::unix::fs::symlink;
    use tsf_adapters::session_runtime::{
        create_exclusive_ephemeral_secret_file_with_writer, zero_shred_temp_file,
    };

    let tmp = TempDir::new().unwrap();
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"SENSITIVE_VICTIM_CONTENT").unwrap();

    // 1. Pre-existing symlink at target env-file path MUST be rejected fail-closed without
    //    touching the symlink target!
    let symlink_env = tmp.path().join("proxy.env");
    symlink(&victim, &symlink_env).unwrap();
    let err = create_exclusive_ephemeral_secret_file_with_writer(
        tmp.path(),
        "proxy.env",
        |f| f.write_all(b"SECRET=1\n"),
    )
    .err()
    .expect("pre-existing symlink MUST be rejected by O_CREAT|O_EXCL|O_NOFOLLOW");
    assert!(
        err.to_string().contains("O_NOFOLLOW") || err.to_string().contains("symlink"),
        "got: {err}"
    );
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "SENSITIVE_VICTIM_CONTENT",
        "symlink target MUST remain untouched!"
    );

    // 2. Hardened `zero_shred_temp_file` MUST refuse to follow or overwrite a symlink target!
    zero_shred_temp_file(&symlink_env);
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "SENSITIVE_VICTIM_CONTENT",
        "zero_shred_temp_file MUST NEVER overwrite a symlink target!"
    );

    // 3. Partial write failure MUST trigger the pre-installed RAII guard to zero-shred and unlink!
    let partial_path = tmp.path().join("partial.env");
    let write_err = create_exclusive_ephemeral_secret_file_with_writer(
        tmp.path(),
        "partial.env",
        |f| {
            f.write_all(b"PARTIAL_SECRET_BYTES=super_secret_token")?;
            Err(std::io::Error::other("simulated ENOSPC partial write failure"))
        },
    )
    .err()
    .expect("simulated write failure must propagate error");
    assert!(write_err.to_string().contains("simulated ENOSPC"));
    assert!(
        !partial_path.exists(),
        "pre-write RAII guard MUST zero-shred and unlink partial secret file on write error!"
    );
}

#[test]
fn round5_finding_12_fail_closed_containers_field_and_post_sidecar_membership_check() {
    use tsf_adapters::session_runtime::{
        BootstrapEgressProxySidecar, evaluate_bootstrap_egress_network_inspect_json,
    };

    // 1. Missing or non-object `Containers` MUST fail closed!
    let missing_containers = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}}]"#;
    let null_containers = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":null}]"#;
    let array_containers = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":[]}]"#;
    let string_containers = r#"[{"Name":"tsf-bootstrap-egress","Driver":"bridge","Internal":true,"Labels":{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"},"Options":{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"},"Containers":"bad"}]"#;

    for (label, raw) in [
        ("missing", missing_containers),
        ("null", null_containers),
        ("array", array_containers),
        ("string", string_containers),
    ] {
        let err = evaluate_bootstrap_egress_network_inspect_json("tsf-bootstrap-egress", raw)
            .expect_err(&format!("{label} Containers MUST fail closed"));
        assert!(
            err.contains("Containers"),
            "{label} unexpected error: {err}"
        );
    }

    // 2. Unexpected container attached to the per-turn network right after sidecar start MUST be
    //    rejected fail-closed AND trigger cleanup of BOTH the sidecar and per-turn network!
    let tmp = TempDir::new().unwrap();
    let inspect_count = tmp.path().join("inspect.count");
    let cleanup_log = tmp.path().join("cleanup.log");
    let fake_docker = tmp.path().join("fake-docker-rogue-post-sidecar.sh");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/bin/sh
set -eu
CNT="{cnt}"
LOG="{log}"
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "create" ]; then
  echo "net-id"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "inspect" ]; then
  echo "1" >> "$CNT"
  N=$(wc -l < "$CNT" | tr -d ' ')
  if [ "$N" -eq 1 ]; then
    # Pre-sidecar check passes with empty Containers
    printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{}}}}]\n' "$3"
  else
    # Post-sidecar check sees BOTH the expected sidecar AND an unexpected rogue container!
    printf '[{{"Name":"%s","Driver":"bridge","Internal":true,"Labels":{{"tsf.managed":"true","tsf.egress_policy":"provider_only","tsf.egress_allowlist":"chatgpt.com:443"}},"Options":{{"com.docker.network.bridge.gateway_mode_ipv4":"isolated"}},"Containers":{{"c1":{{"Name":"tsf-boot-r5-12-egress-proxy"}},"c2":{{"Name":"rogue-sniffer"}}}}}}]\n' "$3"
  fi
  exit 0
fi
if [ "${{1:-}}" = "run" ] && [ "${{2:-}}" = "-d" ]; then
  echo "proxy-cid"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "connect" ]; then
  exit 0
fi
if [ "${{1:-}}" = "inspect" ]; then
  echo "172.30.0.44"
  exit 0
fi
if [ "${{1:-}}" = "rm" ] && [ "${{2:-}}" = "-f" ]; then
  echo "rm_f:$3" >> "$LOG"
  exit 0
fi
if [ "${{1:-}}" = "network" ] && [ "${{2:-}}" = "rm" ]; then
  echo "network_rm:$3" >> "$LOG"
  exit 0
fi
exit 1
"#,
            cnt = inspect_count.display(),
            log = cleanup_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let err = BootstrapEgressProxySidecar::start_for_turn_with_timeout(
        &fake_docker,
        Some(tmp.path()),
        pinned_img,
        "tsf-boot-r5-12",
        "session-turn/sess-r5-12/turn-r5-12",
        "sess-r5-12",
        "turn-r5-12",
        Duration::from_secs(5),
    )
    .err()
    .expect("rogue container attached post-sidecar MUST fail closed");
    assert!(
        err.to_string().contains("rogue-sniffer"),
        "expected rogue container in error: {err}"
    );
    let cleaned = fs::read_to_string(&cleanup_log).unwrap();
    assert!(cleaned.contains("rm_f:tsf-boot-r5-12-egress-proxy"));
    assert!(cleaned.contains("network_rm:"));
}

#[tokio::test]
async fn round5_finding_14_corrupt_checkpoint_and_sqlite_b2_skip_with_explicit_image_override_fail_closed()
{
    use tsf_adapters::ledger_sessions::BootstrapStepRow;
    use tsf_adapters::session_runtime::{
        EphemeralBootstrapEnvFile, bootstrap_checkpoint_path, is_b2_skipped_in_checkpoint,
    };

    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Case A: Corrupt `bootstrap-checkpoint.json` MUST fail closed (NEVER return b2_skipped = false)!
    {
        let (tmp, ledger) = open_temp_ledger();
        let state_dir = tmp.path();
        fs::write(bootstrap_checkpoint_path(state_dir), b"{corrupt-json").unwrap();
        assert!(
            is_b2_skipped_in_checkpoint(state_dir),
            "corrupt bootstrap-checkpoint.json MUST fail closed as skipped/blocked"
        );
        let env_err = EphemeralBootstrapEnvFile::create_for_bootstrap_turn(
            Some(state_dir),
            Some(state_dir),
            "sess-corrupt",
            "turn-corrupt",
            None,
        )
        .err()
        .expect("corrupt bootstrap-checkpoint.json MUST block env staging");
        assert!(
            env_err.to_string().contains("bootstrap-checkpoint.json"),
            "got: {env_err}"
        );

        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            SessionProfile::HostOnboarding,
            SessionExecutionMode::BootstrapContainer,
            "codex",
            "Try B3 with corrupt checkpoint",
            "r5-14-corrupt",
        );
        let rt = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            state_dir,
            Arc::new(DockerSessionContainerExecutor::new(
                DockerSessionContainerConfig::default()
                    .with_bootstrap_image(pinned_img)
                    .with_state_dir(state_dir)
                    .with_ledger(Arc::clone(&ledger)),
            )),
        );
        let err = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid,
                turn_id: tid,
                run_id: None,
                profile: SessionProfile::HostOnboarding,
                execution_mode: SessionExecutionMode::BootstrapContainer,
                harness: "codex".into(),
                adapter_mode: Some("app_server".into()),
                model: None,
                prompt: "Try B3 with corrupt checkpoint".into(),
                timeout_secs: Some(30),
            })
            .await
            .expect_err("corrupt checkpoint MUST fail closed on B3 launch");
        assert!(
            err.to_string().contains("bootstrap-checkpoint.json"),
            "got: {err}"
        );
    }

    // Case B: No `bootstrap-checkpoint.json`, SQLite `RunsLedger` has `B2 == skipped`, AND explicit
    //         `with_bootstrap_image(pinned_img)` override -> B3 MUST STILL fail closed!
    {
        let (tmp, ledger) = open_temp_ledger();
        let state_dir = tmp.path();
        ledger
            .lock()
            .unwrap()
            .upsert_bootstrap_step(&BootstrapStepRow {
                step_id: "B2".into(),
                stage: "B2".into(),
                op_kind: "host.configure_cli_auth".into(),
                status: "skipped".into(),
                mode: "deterministic".into(),
                session_id: None,
                last_approval_id: None,
                plan_json: None,
                verify_json: Some(r#"{"skipped":true}"#.into()),
                error_message: None,
                updated_at_ms: 1_765_500_000_000,
            })
            .unwrap();

        let (sid, tid) = create_test_session_and_turn(
            &ledger,
            SessionProfile::HostOnboarding,
            SessionExecutionMode::BootstrapContainer,
            "codex",
            "Try B3 when SQLite has B2 skipped + explicit image override",
            "r5-14-sqlite-b2",
        );
        let rt = InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            state_dir,
            Arc::new(DockerSessionContainerExecutor::new(
                DockerSessionContainerConfig::default()
                    .with_bootstrap_image(pinned_img)
                    .with_state_dir(state_dir)
                    .with_ledger(Arc::clone(&ledger)),
            )),
        );
        let err = rt
            .execute_turn(RunInteractiveTurnRequest {
                session_id: sid,
                turn_id: tid,
                run_id: None,
                profile: SessionProfile::HostOnboarding,
                execution_mode: SessionExecutionMode::BootstrapContainer,
                harness: "codex".into(),
                adapter_mode: Some("app_server".into()),
                model: None,
                prompt: "Try B3 when SQLite has B2 skipped".into(),
                timeout_secs: Some(30),
            })
            .await
            .expect_err("SQLite B2=skipped MUST block B3 even with explicit image override");
        assert!(
            err.to_string().contains("B2 identity is durably marked skipped in RunsLedger"),
            "got: {err}"
        );
    }
}

#[tokio::test]
async fn round6_p2_11_12_13_14_mcp_bridge_newest_proposal_validation_fencing_and_real_host_facts() {
    use tsf_adapters::host_checks::{CheckStatus, HostCheckResult};
    use tsf_adapters::session_runtime::BootstrapStdioMcpMux;

    let (tmp, ledger) = open_temp_ledger();
    let state_dir = tmp.path();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Round 6 MCP bridge verification",
        "r6-mcp-bridge",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(&sid, &tid, "codex", None, "app_server", None, false, None, 1_750_000_000_000)
        .unwrap();

    // 1. P2 #14: On a clean host missing host.toml / Keychain / Temporal / ingress,
    //    `get_host_facts` MUST report `infrastructure_ready = false` (never true from SQLite alone)!
    let bridge = BootstrapStdioMcpMux::new_for_turn(
        Some(state_dir.to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        "device:dev_local_uds",
        None,
    );

    let facts_resp = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "get_host_facts", "arguments": {} }
        }))
        .unwrap();
    let facts_body: Value =
        serde_json::from_str(facts_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        facts_body["infrastructure_ready"],
        json!(false),
        "clean host without host.toml/Keychain/Temporal/ingress MUST report infrastructure_ready=false: {facts_body}"
    );
    assert_eq!(
        facts_body["doctor"]["infrastructure_ready"],
        json!(false),
        "doctor.infrastructure_ready MUST also be false on clean host: {facts_body}"
    );

    // 2. P2 #11 & Round-7 P2 #6: Reject malformed/empty/unknown-field payloads BEFORE creating approval cards!
    let malformed_cases = [
        ("host.configure_ingress_network", json!({})),
        ("host.import_github_app", json!({ "owner": "acme" })),
        ("release.import_asc_key", json!({ "project_id": "acme-ios" })),
        ("release.setup_signing_keychain", json!({ "project_id": "acme-ios" })),
        ("host.verify_bootstrap_substrate", json!({})),
        (
            "host.verify_bootstrap_substrate",
            json!({ "image_ref": "ghcr.io/example/tsf-linux-runner:latest" }),
        ),
        (
            "host.verify_bootstrap_substrate",
            json!({ "bootstrap_image": "ghcr.io/example/tsf-linux-runner:unpinned" }),
        ),
        ("host.configure_cli_auth", json!({ "skip": false, "providers": [] })),
        (
            "host.configure_cli_auth",
            json!({ "skip": true, "stage": "B5" }),
        ),
        (
            "host.configure_cli_auth",
            json!({ "skip": true, "stage": "B4" }),
        ),
        (
            "host.install_and_start_services",
            json!({ "unknown_field": "evil" }),
        ),
        (
            "release.configure_project_testflight",
            json!({ "project_id": "acme-ios" }),
        ),
    ];
    for (idx, (op, payload)) in malformed_cases.iter().enumerate() {
        let mut args = json!({
            "proposal_kind": "host_operation",
            "operation": op,
            "target": "host",
            "summary": format!("Bad payload {op}"),
            "canonical_payload": payload,
        });
        if *op == "release.configure_project_testflight" {
            args["registry_revision"] = json!("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        }
        let resp = bridge
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": { "name": "propose_host_operation", "arguments": args }
            }))
            .unwrap();
        assert!(
            resp.get("error").is_some(),
            "malformed payload for '{op}' ({payload}) MUST be rejected before creating approval card: {resp}"
        );
    }
    assert!(
        ledger.lock().unwrap().list_session_proposals(&sid).unwrap().is_empty(),
        "malformed proposals MUST NOT create any proposal or approval card"
    );

    // 3. P2 #12: Creating two valid proposals in sequence MUST return the NEWEST proposal_id & diff!
    let resp_first = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "propose_host_operation",
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.probe_prerequisites",
                    "target": "host",
                    "summary": "First proposal",
                    "canonical_payload": { "ssd_floor_gib": 80 }
                }
            }
        }))
        .unwrap();
    let body_first: Value =
        serde_json::from_str(resp_first["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let first_id = body_first["proposal_id"].as_str().unwrap().to_string();

    let resp_second = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "propose_host_operation",
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.configure_cli_auth",
                    "target": "host:cli-auth",
                    "summary": "Second proposal",
                    "canonical_payload": { "skip": true }
                }
            }
        }))
        .unwrap();
    let body_second: Value =
        serde_json::from_str(resp_second["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let second_id = body_second["proposal_id"].as_str().unwrap().to_string();
    let first_diff_sha = body_first["diff_sha256"].as_str().unwrap_or("");
    let second_diff_sha = body_second["diff_sha256"].as_str().unwrap_or("");
    assert_eq!(
        body_second["status"],
        json!("pending_operator_approval"),
        "propose_host_operation must return sanitized status=pending_operator_approval: {body_second}"
    );
    assert!(
        body_second.get("diff_text").is_none(),
        "P1 #1: propose_host_operation MUST NEVER return raw diff_text to the model: {body_second}"
    );
    assert_ne!(
        first_id, second_id,
        "second propose_host_operation MUST return the NEWEST proposal_id, not the oldest (#12)!"
    );
    assert_ne!(
        first_diff_sha, second_diff_sha,
        "second propose_host_operation MUST return the NEWEST diff_sha256 (#12)!"
    );
    {
        let guard = ledger.lock().unwrap();
        let props = guard.list_session_proposals(&sid).unwrap();
        let second_prop = props
            .iter()
            .find(|p| p.proposal_id == second_id)
            .expect("second proposal persisted in ledger");
        assert!(
            second_prop
                .diff_text
                .as_deref()
                .unwrap_or("")
                .contains("skip CLI provider auth"),
            "ledger proposal MUST hold the full canonical diff_text for the local operator"
        );
    }

    // 4. P2 #13: Closing the session MUST fence further proposal/question calls (never reviving
    //    a closed session to `waiting_approval`), and `mux.shutdown()` immediately fences all calls!
    {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        let close_ts = sess.writer_lease_exp_ms.unwrap_or(sess.updated_at_ms + 1000) - 1;
        guard
            .close_interactive_session(&sid, "dev_local_1", sess.writer_revision, "done", close_ts)
            .unwrap();
    }
    let after_close_prop = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "propose_host_operation",
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.probe_prerequisites",
                    "target": "host",
                    "summary": "Late proposal on closed session",
                    "canonical_payload": {}
                }
            }
        }))
        .unwrap();
    assert_eq!(
        after_close_prop["error"]["data"]["code"],
        json!("turn_not_active"),
        "closed session MUST fence propose_host_operation (#13): {after_close_prop}"
    );
    let after_close_q = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "request_operator_question",
                "arguments": {
                    "title": "Late question",
                    "instructions_md": "Should fail closed"
                }
            }
        }))
        .unwrap();
    assert_eq!(
        after_close_q["error"]["data"]["code"],
        json!("turn_not_active"),
        "closed session MUST fence request_operator_question (#13): {after_close_q}"
    );
    assert_eq!(
        ledger.lock().unwrap().get_interactive_session(&sid).unwrap().unwrap().state,
        tsf_policy::console_contracts::SessionState::Closed,
        "fenced late MCP calls MUST NEVER revert a closed session back to waiting_approval!"
    );

    bridge.shutdown();
    let after_shutdown = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": { "name": "get_host_facts", "arguments": {} }
        }))
        .unwrap();
    assert_eq!(
        after_shutdown["error"]["data"]["code"],
        json!("bridge_shutting_down")
    );

    // 5. P2 #14 positive path: when injected real host checks all pass, `get_host_facts` reports
    //    `infrastructure_ready = true` via `evaluate_host_readiness_summary`.
    let (sid2, tid2) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Healthy host facts",
        "r6-mcp-healthy",
    );
    let healthy_provider: tsf_adapters::session_runtime::BootstrapHostChecksProvider =
        Arc::new(|_, _| {
            vec![
                HostCheckResult {
                    name: "host_toml".into(),
                    status: CheckStatus::Pass,
                    detail: "ok".into(),
                },
                HostCheckResult {
                    name: "keychain_read".into(),
                    status: CheckStatus::Pass,
                    detail: "ok".into(),
                },
                HostCheckResult {
                    name: "temporal_grpc_endpoint".into(),
                    status: CheckStatus::Pass,
                    detail: "ok".into(),
                },
                HostCheckResult {
                    name: "ingress_health".into(),
                    status: CheckStatus::Pass,
                    detail: "ok".into(),
                },
            ]
        });
    let healthy_bridge = BootstrapStdioMcpMux::new_for_turn_with_host_checks(
        Some(state_dir.to_path_buf()),
        Arc::clone(&ledger),
        &sid2,
        &tid2,
        "device:dev_local_uds",
        None,
        Some(healthy_provider),
    );
    let healthy_resp = healthy_bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "get_host_facts", "arguments": {} }
        }))
        .unwrap();
    let healthy_body: Value =
        serde_json::from_str(healthy_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(healthy_body["infrastructure_ready"], json!(true));
    assert_eq!(healthy_body["doctor"]["infrastructure_ready"], json!(true));
    healthy_bridge.shutdown();
}

#[test]
fn round6_p2_10_bootstrap_container_projects_embedded_host_onboarding_skills_into_tmpfs() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_CODEX_SKILLS_DIR, BOOTSTRAP_HOME_AGENTS_SKILLS_DIR,
        DEFAULT_BOOTSTRAP_EGRESS_NETWORK, build_cli_turn_invocation,
        build_session_container_run_args,
        render_bootstrap_onboarding_skills_projection_snippet_for_dirs,
    };

    // 1. Verify container launcher embeds skills projection targeting tmpfs `/run/tsf-codex/skills`
    //    and `/run/tsf-home/.agents/skills` with ZERO host mounts!
    let cfg = DockerSessionContainerConfig::default()
        .with_bootstrap_image(
            "ghcr.io/example/tsf-linux-runner@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .with_egress_network(DEFAULT_BOOTSTRAP_EGRESS_NETWORK);
    let invocation = build_cli_turn_invocation(
        InteractiveCliAdapterKind::CodexExecFallback,
        "Onboard host",
        None,
        None,
        60,
    );
    let req = ExecuteTurnAttemptRequest {
        session_id: "ses_r6_skills".into(),
        turn_id: "trn_r6_skills".into(),
        profile: SessionProfile::HostOnboarding,
        execution_mode: SessionExecutionMode::BootstrapContainer,
        adapter_kind: InteractiveCliAdapterKind::CodexExecFallback,
        prompt: "Onboard host".into(),
        model: Some("gpt-6.3-astra".into()),
        project_id: None,
        repo: None,
        pinned_sha: None,
        authorized_principal: Some("device:dev_local_uds".into()),
        cli_session_ref: None,
        restored_continuation: None,
        owner_workflow_id: "session-turn/ses_r6_skills/trn_r6_skills".into(),
        container_name: "tsf-session-01J00000000000000000000001".into(),
        resumed_from_summary: false,
        fallback_reason: None,
        timeout_secs: Some(60),
        remaining_timeout: None,
    };
    let args = build_session_container_run_args(
        &req,
        &cfg,
        &invocation,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let launcher_idx = args.iter().position(|a| a == "-c").unwrap() + 1;
    let launcher = &args[launcher_idx];
    assert!(launcher.contains(BOOTSTRAP_CODEX_SKILLS_DIR));
    assert!(launcher.contains(BOOTSTRAP_HOME_AGENTS_SKILLS_DIR));

    // 2. Execute the projection snippet into isolated TempDir roots and verify all 3
    //    `InteractiveHostOnboarding` skills (`tsf-host-onboarding`, `tsf-troubleshooting`,
    //    `wizard`) are materialized cleanly with mode 0644!
    let tmp = TempDir::new().unwrap();
    let codex_skills = tmp.path().join("codex-skills");
    let home_skills = tmp.path().join("home-skills");
    let snippet = render_bootstrap_onboarding_skills_projection_snippet_for_dirs(&[
        codex_skills.to_str().unwrap(),
        home_skills.to_str().unwrap(),
    ])
    .unwrap();
    let out = Command::new("/bin/sh")
        .args(["-eu", "-c", &snippet])
        .output()
        .expect("run skills projection snippet");
    assert!(
        out.status.success(),
        "skills projection snippet failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for root in [&codex_skills, &home_skills] {
        for skill_id in ["tsf-host-onboarding", "tsf-troubleshooting", "wizard"] {
            let skill_md = root.join(skill_id).join("SKILL.md");
            assert!(
                skill_md.is_file(),
                "expected projected skill file {}",
                skill_md.display()
            );
            let mode = fs::metadata(&skill_md).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "skill file must be 0644 (non-executable)");
        }
        assert!(
            !root.join("tdd").exists(),
            "non-host-onboarding skills MUST NOT be projected into BootstrapContainer"
        );
    }
}

#[test]
fn round6_p2_9_ambiguous_docker_network_create_timeout_returns_post_creation_uncertain() {
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_adapters::session_runtime::{
        BootstrapEgressNetworkEnsureError,
        ensure_docker_bootstrap_egress_network_detailed_with_timeout,
    };

    let tmp = TempDir::new().unwrap();
    let fake_docker = tmp.path().join("fake-docker-timeout.sh");
    fs::write(
        &fake_docker,
        r#"#!/bin/sh
if [ "$1" = "network" ] && [ "$2" = "inspect" ]; then
  echo "Error: No such network: $3" >&2
  exit 1
fi
if [ "$1" = "network" ] && [ "$2" = "create" ]; then
  sleep 2
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let err = ensure_docker_bootstrap_egress_network_detailed_with_timeout(
        &fake_docker,
        "tsf-bootstrap-egress",
        Duration::from_millis(200),
    )
    .expect_err("timed-out docker network create MUST return error");
    assert!(
        matches!(
            err,
            BootstrapEgressNetworkEnsureError::PostCreationVerification { .. }
        ),
        "timed-out docker network create MUST classify as PostCreationVerification (-> Uncertain), not PreCreation: {err:?}"
    );
}

#[tokio::test]
async fn round7_p1_2_p2_6_p2_8_p2_11_reverse_pipe_stdio_mcp_zero_tcp_typed_validation_and_turn_ownership()
{
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tsf_adapters::ledger_sessions::CreateProposalAndApprovalParams;
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT, BootstrapStdioMcpMux,
        build_egress_proxy_sidecar_run_args, validate_bootstrap_proposal_payload,
    };
    use tsf_policy::console_contracts::{ProposalKind, ProposalOrigin, RequiredAuthority, SessionState};
    use tsf_policy::id::RunId;

    // 1. P1 #2: Egress proxy sidecar NEVER receives `--add-host=host.docker.internal:host-gateway`
    //    and has ZERO `POST /mcp` host loopback relay!
    let dummy_env = TempDir::new().unwrap();
    let proxy_args = build_egress_proxy_sidecar_run_args(
        "tsf-proxy-r7",
        "ghcr.io/example/tsf-linux-runner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "tsf-bootstrap-egress",
        "wf-r7",
        "ses-r7",
        "trn-r7",
        &RunId::from_parts(1_760_000_000_000, 1),
        &dummy_env.path().join("proxy.env"),
    )
    .unwrap();
    assert!(
        !proxy_args
            .iter()
            .any(|a| a.contains("host.docker.internal") || a.starts_with("--add-host")),
        "egress proxy MUST NOT include --add-host / host.docker.internal: {proxy_args:?}"
    );
    assert!(
        !BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT.contains("/mcp")
            && !BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT.contains("TSF_MCP_UPSTREAM"),
        "egress proxy script MUST be strictly CONNECT chatgpt.com:443 ONLY"
    );

    // 2. P1 #2 & P2 #8: Drive `BootstrapStdioMcpMux::serve_stdio_pipes` over in-memory duplex
    //    reverse pipes (ZERO TCP sockets!) covering all 5 Spec §1.4 tools!
    let (tmp, ledger) = open_temp_ledger();
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Reverse-pipe stdio MCP test",
        "r7-reverse-pipe",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(
            &sid,
            &tid,
            "codex",
            None,
            "app_server",
            None,
            false,
            None,
            1_760_000_000_000,
        )
        .unwrap();

    let mux = BootstrapStdioMcpMux::new_for_turn(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        "device:dev_local_uds",
        None,
    );

    let (mut container_stdout_w, host_stdout_r) = tokio::io::duplex(32 * 1024);
    let (host_stdin_w, container_stdin_r) = tokio::io::duplex(32 * 1024);

    let serve_handle = tokio::spawn(async move {
        let passthrough = mux
            .serve_stdio_pipes(BufReader::new(host_stdout_r), host_stdin_w)
            .await
            .expect("serve_stdio_pipes succeeds");
        (passthrough, mux)
    });

    let valid_repo_toml = r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 15
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "echo ok"
"#;
    let pipe_requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex","version":"1.0"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_session_context","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_host_facts","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"validate_configuration","arguments":{"target_kind":".tsf.toml","content":valid_repo_toml}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"validate_configuration","arguments":{"target_kind":"projects.toml","content":"version = 999\n"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"propose_host_operation","arguments":{"proposal_kind":"host_operation","operation":"host.probe_prerequisites","target":"host","summary":"Probe","canonical_payload":{"ssd_floor_gib":80}}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"request_operator_question","arguments":{"title":"LAN IP","instructions_md":"Enter LAN IP","input_kind":"text"}}}),
    ];
    let mut stdin_lines = BufReader::new(container_stdin_r).lines();
    let mut pipe_responses = Vec::new();
    container_stdout_w
        .write_all(b"{\"cli_passthrough\":true}\n")
        .await
        .unwrap();
    for req in &pipe_requests {
        let frame = format!("TSF_MCP_REQ {}\n", serde_json::to_string(req).unwrap());
        container_stdout_w.write_all(frame.as_bytes()).await.unwrap();
        container_stdout_w.flush().await.unwrap();
        let resp_line = stdin_lines.next_line().await.unwrap().unwrap();
        let json_str = resp_line
            .strip_prefix("TSF_MCP_RESP ")
            .expect("must carry TSF_MCP_RESP prefix");
        pipe_responses.push(serde_json::from_str::<Value>(json_str).unwrap());
    }
    drop(container_stdout_w);
    let (passthrough, mux) = serve_handle.await.unwrap();
    assert_eq!(passthrough, vec!["{\"cli_passthrough\":true}".to_string()]);
    assert_eq!(pipe_responses.len(), 8);

    // Check `validate_configuration` valid + invalid responses
    let valid_cfg: Value = serde_json::from_str(
        pipe_responses[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(valid_cfg["valid"], json!(true));
    assert_eq!(valid_cfg["target_kind"], json!("repo_config"));

    let invalid_cfg: Value = serde_json::from_str(
        pipe_responses[5]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(invalid_cfg["valid"], json!(false));
    assert_eq!(invalid_cfg["target_kind"], json!("projects_config"));
    mux.shutdown();

    // 3. P2 #6: Exhaustive typed payload validation across all 12 ops!
    assert!(
        validate_bootstrap_proposal_payload(
            "host.configure_cli_auth",
            &json!({ "skip": true, "stage": "B5" })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.configure_cli_auth",
            &json!({ "skip": true, "stage": "B4" })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.configure_cli_auth",
            &json!({ "skip": true, "unknown": 1 })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.verify_bootstrap_substrate",
            &json!({ "bootstrap_image": "ghcr.io/example/boot:latest" })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.verify_bootstrap_substrate",
            &json!({ "image_ref": "ghcr.io/example/boot:latest" })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.probe_prerequisites",
            &json!({ "bootstrap_image": "ghcr.io/example/boot:latest" })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.install_and_start_services",
            &json!({ "extra_unknown_key": "nope" })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.verify_github_ssh_signing_key",
            &json!({ "expected_public_key": "ssh-ed25519 AAAA..." })
        )
        .is_err()
    );
    assert!(
        validate_bootstrap_proposal_payload(
            "host.init_keychain_and_signing",
            &json!({ "san_ips": ["not-an-ip"] })
        )
        .is_err()
    );
    // Valid digest-pinned substrate payload succeeds
    assert!(
        validate_bootstrap_proposal_payload(
            "host.verify_bootstrap_substrate",
            &json!({ "image_ref": "ghcr.io/example/boot@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
        )
        .is_ok()
    );

    // 4. P2 #11: `RunsLedger::create_proposal_with_approval` enforces active-turn ownership
    //    (turn MUST belong to `session_id` AND be in `'running'` status — rejecting `'queued'`,
    //    `'interrupted'`, `'completed'`, `'failed'`, nonexistent, and cross-session turns!).
    let (sid_a, tid_a_queued) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Turn ownership A",
        "r7-p2-11-a",
    );
    let (sid_b, tid_b_running) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Turn ownership B",
        "r7-p2-11-b",
    );
    {
        let guard = ledger.lock().unwrap();
        guard
            .mark_turn_running(
                &sid_b,
                &tid_b_running,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                1_760_000_010_000,
            )
            .unwrap();
        let make_params = |session_id: &str, turn_id: &str| CreateProposalAndApprovalParams {
            session_id: session_id.into(),
            turn_id: Some(turn_id.into()),
            origin: ProposalOrigin::AgentTurn,
            proposal_kind: ProposalKind::HostOperation,
            operation: "host.probe_prerequisites".into(),
            target: "host".into(),
            base_sha: None,
            diff_text: Some("+ probe\n".into()),
            canonical_payload: "{}".into(),
            validation_evidence_sha256: None,
            registry_revision: None,
            policy_revision: None,
            summary: "Ownership test".into(),
            authorized_principal: "device:dev_local_uds".into(),
            required_authority: RequiredAuthority::LocalUds,
            now_ms: 1_760_000_020_000,
        };
        // Queued turn rejected
        assert!(guard.create_proposal_with_approval(&make_params(&sid_a, &tid_a_queued)).is_err());
        // Cross-session running turn (belongs to sid_b, submitted under sid_a) rejected
        assert!(guard.create_proposal_with_approval(&make_params(&sid_a, &tid_b_running)).is_err());
        // Nonexistent turn rejected
        assert!(guard.create_proposal_with_approval(&make_params(&sid_a, "trn_nonexistent")).is_err());
        // Session A MUST NOT have transitioned to waiting_approval
        assert_ne!(
            guard.get_interactive_session(&sid_a).unwrap().unwrap().state,
            SessionState::WaitingApproval
        );
        // Interrupt sid_b's running turn -> subsequent proposal on sid_b MUST fail!
        let sess_b = guard.get_interactive_session(&sid_b).unwrap().unwrap();
        let int_ts = sess_b.writer_lease_exp_ms.unwrap_or(sess_b.updated_at_ms + 1000) - 1;
        guard
            .interrupt_interactive_turn(&sid_b, "dev_local_1", sess_b.writer_revision, "stop", int_ts)
            .unwrap();
        assert!(guard.create_proposal_with_approval(&make_params(&sid_b, &tid_b_running)).is_err());
        assert!(guard.list_session_proposals(&sid_b).unwrap().is_empty());
    }
}

#[tokio::test]
async fn round8_p1_1_3_p2_5_6_8_mcp_ingress_diff_evidence_signing_isolation_typed_validation_and_redacted_context()
{
    use tsf_adapters::host_checks::{
        ConfigureIngressNetworkPayload, current_operator_usernames, preview_ingress_host_config_diff,
    };
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_MCP_TOOL_GET_HOST_FACTS, BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT,
        BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION, BOOTSTRAP_MCP_TOOL_REQUEST_OPERATOR_QUESTION,
        BOOTSTRAP_MCP_TOOL_VALIDATE_CONFIGURATION, BootstrapHostMcpBridgeCore,
    };

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let now_ms = 1_760_100_000_000i64;
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Round 8 MCP bootstrap hardening",
        "r8-mcp",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(
            &sid,
            &tid,
            "codex",
            None,
            "app_server",
            None,
            false,
            None,
            now_ms,
        )
        .unwrap();

    let bridge = BootstrapHostMcpBridgeCore::new(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        "device:dev_local_uds",
        None,
    );

    // 1. P2 #5 & P1 #3: Reject invalid CIDR, mismatched `bootstrap_image` on B1, non-numeric
    //    `asc_app_id`, non-reverse-DNS TestFlight profile keys, `signing_user: "root"`, current
    //    operator username, and non-signer Keychain paths at MCP proposal creation time!
    let current_op = current_operator_usernames()
        .into_iter()
        .next()
        .unwrap_or_else(|| "operator".into());
    let valid_digest = "a".repeat(64);
    let p8_file = tmp.path().join("AuthKey_TEST123456.p8");
    fs::write(&p8_file, b"-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----\n").unwrap();

    let rejected_cases = vec![
        (
            "invalid CIDR in allowed_cidrs",
            "host.configure_ingress_network",
            json!({
                "bind_host": "127.0.0.1",
                "lan_ip": "192.0.2.10",
                "allowed_cidrs": ["not-a-valid-cidr"],
            }),
            None,
        ),
        (
            "mismatched bootstrap_image field on B1",
            "host.verify_bootstrap_substrate",
            json!({
                "bootstrap_image": format!("ghcr.io/example/boot@sha256:{valid_digest}"),
            }),
            None,
        ),
        (
            "non-numeric asc_app_id",
            "release.import_asc_key",
            json!({
                "project_id": "acme-ios",
                "key_id": "KEY1234567",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "p8_path": p8_file.display().to_string(),
                "asc_app_id": "not-numeric-123",
            }),
            None,
        ),
        (
            "non-reverse-DNS profile key in release.setup_signing_keychain",
            "release.setup_signing_keychain",
            json!({
                "project_id": "acme-ios",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db",
                "team_id": "TEAM123456",
                "profiles": { "NotAReverseDnsBundleId": "Acme AppStore" },
            }),
            None,
        ),
        (
            "non-reverse-DNS profile key in release.configure_project_testflight",
            "release.configure_project_testflight",
            json!({
                "project_id": "acme-ios",
                "testflight": {
                    "enabled": true,
                    "trigger": "explicit",
                    "signing_user": "tsf-signer",
                    "team_id": "TEAM123456",
                    "signing_identity": "Apple Distribution",
                    "asc_app_id": "6500000001",
                    "bundle_id": "org.acme.DemoApp",
                    "scheme": "DemoApp",
                    "signing_mode": "manual",
                    "internal_group_ids": ["grp-internal-1"],
                    "profiles": { "DemoApp": "Acme DemoApp AppStore" },
                }
            }),
            Some(format!("sha256:{valid_digest}")),
        ),
        (
            "signing_user root rejected",
            "release.setup_signing_keychain",
            json!({
                "project_id": "acme-ios",
                "signing_user": "root",
                "signing_keychain_path": "/Users/root/Library/Keychains/tsf-release.keychain-db",
                "team_id": "TEAM123456",
            }),
            None,
        ),
        (
            "signing_user current operator rejected",
            "release.setup_signing_keychain",
            json!({
                "project_id": "acme-ios",
                "signing_user": current_op.clone(),
                "signing_keychain_path": format!("/Users/{current_op}/Library/Keychains/tsf-release.keychain-db"),
                "team_id": "TEAM123456",
            }),
            None,
        ),
        (
            "non-signer Keychain path rejected",
            "release.setup_signing_keychain",
            json!({
                "project_id": "acme-ios",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/tmp/tsf-release.keychain-db",
                "team_id": "TEAM123456",
            }),
            None,
        ),
        (
            "cross-user Keychain path rejected",
            "release.setup_signing_keychain",
            json!({
                "project_id": "acme-ios",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Users/other-user/Library/Keychains/tsf-release.keychain-db",
                "team_id": "TEAM123456",
            }),
            None,
        ),
        (
            "System.keychain rejected",
            "release.setup_signing_keychain",
            json!({
                "project_id": "acme-ios",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Library/Keychains/System.keychain",
                "team_id": "TEAM123456",
            }),
            None,
        ),
    ];

    for (idx, (label, op, payload, rev)) in rejected_cases.into_iter().enumerate() {
        let mut args = json!({
            "proposal_kind": "host_operation",
            "operation": op,
            "target": "host",
            "summary": format!("Reject {label}"),
            "canonical_payload": payload,
        });
        if let Some(r) = rev {
            args["registry_revision"] = json!(r);
        }
        let resp = bridge
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": { "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION, "arguments": args }
            }))
            .unwrap();
        assert!(
            resp.get("error").is_some(),
            "case '{label}' MUST be rejected at MCP proposal creation: {resp}"
        );
    }

    // 2. P1 #1 & P2 #6: Valid `host.configure_ingress_network` via MCP produces the EXACT
    //    byte-for-byte unified `host.toml` diff AND non-empty `validation_evidence_sha256`!
    let ingress_payload = json!({
        "bind_host": "127.0.0.1",
        "bind_port": 7334,
        "webhook_port": 7335,
        "lan_ip": "192.0.2.42",
        "allowed_cidrs": ["127.0.0.0/8", "192.0.2.0/24"],
        "ops_repo": "acme-org/tsf-ops",
        "committer_name": "Acme Bot",
        "committer_email": "bot@example.com",
    });
    let expected_diff = preview_ingress_host_config_diff(
        Some(tmp.path()),
        &serde_json::from_value::<ConfigureIngressNetworkPayload>(ingress_payload.clone()).unwrap(),
    )
    .unwrap();

    let ok_resp = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.configure_ingress_network",
                    "target": "host:host.toml",
                    "summary": "Configure host.toml ingress",
                    "canonical_payload": ingress_payload,
                }
            }
        }))
        .unwrap();
    assert_eq!(ok_resp["result"]["isError"], json!(false), "{ok_resp}");
    let created_body: Value =
        serde_json::from_str(ok_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    // P1 #1: MCP response returns ONLY sanitized summary (NO raw `diff_text`), while ledger
    // Approval card holds the full canonical unified `host.toml` diff and matching `diff_sha256`!
    assert_eq!(created_body["status"], json!("pending_operator_approval"));
    assert!(
        created_body.get("diff_text").is_none(),
        "MCP response MUST NOT include raw diff_text (P1 #1): {created_body}"
    );
    assert_eq!(
        created_body["diff_sha256"].as_str(),
        Some(tsf_adapters::crypto::sha256_hex(expected_diff.as_bytes()).as_str())
    );
    assert!(created_body["approval_id"].as_str().is_some_and(|s| !s.is_empty()));
    let ev_sha = created_body["validation_evidence_sha256"]
        .as_str()
        .expect("MCP bootstrap proposal MUST populate non-empty validation_evidence_sha256");
    assert_eq!(ev_sha.len(), 64);
    assert!(ev_sha.bytes().all(|b| b.is_ascii_hexdigit()));

    {
        let guard = ledger.lock().unwrap();
        let proposals = guard.list_session_proposals(&sid).unwrap();
        assert_eq!(proposals.len(), 1);
        assert_eq!(
            proposals[0].diff_text.as_deref(),
            Some(expected_diff.as_str()),
            "ledger proposal MUST hold the exact canonical host.toml unified diff for local review"
        );
        let approvals = guard.list_session_approvals(&sid, true).unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(
            created_body["approval_id"].as_str(),
            Some(approvals[0].approval_id.as_str())
        );
        assert_eq!(
            approvals[0].validation_evidence_sha256.as_deref(),
            Some(ev_sha)
        );
        assert_eq!(
            approvals[0].diff_sha256,
            tsf_adapters::crypto::sha256_hex(expected_diff.as_bytes()),
            "approval diff_sha256 MUST match canonical host.toml diff byte-for-byte"
        );
    }

    // 3. P2 #8: `get_session_context` returns `contract_version`, `trust_profile`,
    //    `active_capabilities`, `active_turn_id`, sanitized approvals, ZERO `nonce`, and ZERO
    //    `bootstrap_steps`!
    let ctx_resp = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": { "name": BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT, "arguments": {} }
        }))
        .unwrap();
    let ctx_text = ctx_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !ctx_text.contains("\"nonce\""),
        "get_session_context MUST NEVER expose approval nonces: {ctx_text}"
    );
    assert!(
        !ctx_text.contains("\"bootstrap_steps\""),
        "get_session_context MUST NOT expose global bootstrap_steps: {ctx_text}"
    );
    let ctx_json: Value = serde_json::from_str(ctx_text).unwrap();
    assert_eq!(ctx_json["contract_version"], json!("v1"));
    assert_eq!(ctx_json["trust_profile"], json!("host_onboarding"));
    assert_eq!(ctx_json["active_turn_id"], json!(tid));
    assert_eq!(
        ctx_json["active_capabilities"],
        json!([
            BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT,
            BOOTSTRAP_MCP_TOOL_GET_HOST_FACTS,
            BOOTSTRAP_MCP_TOOL_VALIDATE_CONFIGURATION,
            BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
            BOOTSTRAP_MCP_TOOL_REQUEST_OPERATOR_QUESTION,
        ])
    );
    let approvals_arr = ctx_json["approvals"].as_array().unwrap();
    assert_eq!(approvals_arr.len(), 1);
    assert!(approvals_arr[0].get("approval_id").is_some());
    assert!(approvals_arr[0].get("operation").is_some());
    assert!(approvals_arr[0].get("target").is_some());
    assert!(approvals_arr[0].get("status").is_some());
    assert!(approvals_arr[0].get("expires_at_ms").is_some());
    assert!(approvals_arr[0].get("nonce").is_none());
}

#[tokio::test]
async fn round8_p2_9_10_mcp_config_pr_rejects_unstructured_and_fails_closed_default_branch() {
    use tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path;

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let now_ms = 1_760_200_000_000i64;
    let base_sha = "1111111111111111111111111111111111111111";

    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::RepoOnboarding,
        SessionExecutionMode::DisposableRunner,
        "codex",
        "Round 8 config PR hardening",
        "r8-cfg-pr",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(&sid, &tid, "codex", None, "app_server", None, false, None, now_ms)
        .unwrap();

    let server = McpSessionServer::new(
        McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&tid)
            .with_repo("acme/demo-repo")
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );

    let valid_tsf_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 15
[git]
base_branch = "release"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "echo ok"
"#;

    // 1. P2 #9: Unstructured `{"file": ".tsf.toml"}` MUST be rejected fail-closed!
    let resps = run_stdio_exchange(
        &server,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-repo:.tsf.toml",
                        "summary": "Unstructured payload",
                        "canonical_payload": { "file": ".tsf.toml" }
                    }
                }
            }),
            // 2. P2 #10a: Structured payload with NO authoritative metadata MUST fail closed
            //    (`default_branch_unverified`) instead of trusting caller-supplied branch!
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-repo@main",
                        "summary": "Unverified default branch",
                        "canonical_payload": {
                            "repo": "acme/demo-repo",
                            "default_branch": "main",
                            "base_sha": base_sha,
                            "tsf_toml": valid_tsf_toml,
                        }
                    }
                }
            }),
            // 3. P2 #10b: Whitespace-padded default_branch `" main "` MUST be rejected!
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-repo@main",
                        "summary": "Whitespace-padded default branch",
                        "canonical_payload": {
                            "repo": "acme/demo-repo",
                            "default_branch": " main ",
                            "base_sha": base_sha,
                            "tsf_toml": valid_tsf_toml,
                        }
                    }
                }
            }),
        ],
    )
    .await;

    assert_eq!(resps[0]["error"]["data"]["code"], "invalid_config_pr_payload");
    assert_eq!(resps[1]["error"]["data"]["code"], "default_branch_unverified");
    assert_eq!(resps[2]["error"]["data"]["code"], "invalid_default_branch");
    assert!(ledger.lock().unwrap().list_session_proposals(&sid).unwrap().is_empty());

    // 4. P2 #10c: Fresh pinned onboarding snapshot metadata (`default_branch = "release"`) MUST
    //    take precedence over a stale bare mirror HEAD (`"main"`)!
    let mirror = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(tmp.path())
        .repo_mirror_path("acme", "demo-repo")
        .unwrap();
    fs::create_dir_all(&mirror).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "--bare", "--initial-branch=main"])
        .arg(&mirror)
        .status()
        .unwrap();
    assert!(status.success());

    let meta_path =
        onboarding_pinned_workspace_meta_path(tmp.path(), "acme", "demo-repo", base_sha).unwrap();
    fs::create_dir_all(meta_path.parent().unwrap()).unwrap();
    fs::write(&meta_path, json!({ "default_branch": "release" }).to_string()).unwrap();

    let resps2 = run_stdio_exchange(
        &server,
        &[
            // Stale mirror branch `"main"` MUST fail with `default_branch_mismatch` (expects `"release"`)!
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-repo@main",
                        "summary": "Stale mirror branch rejected",
                        "canonical_payload": {
                            "repo": "acme/demo-repo",
                            "default_branch": "main",
                            "base_sha": base_sha,
                            "tsf_toml": valid_tsf_toml,
                        }
                    }
                }
            }),
            // Fresh inspection branch `"release"` passes default_branch verification (and proceeds
            // directly to `dry_run_receipt_required`, proving `"release"` was accepted over stale mirror `"main"`)!
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-repo@release",
                        "summary": "Fresh meta branch accepted",
                        "canonical_payload": {
                            "repo": "acme/demo-repo",
                            "default_branch": "release",
                            "base_sha": base_sha,
                            "tsf_toml": valid_tsf_toml,
                        }
                    }
                }
            }),
        ],
    )
    .await;

    assert_eq!(resps2[0]["error"]["data"]["code"], "default_branch_mismatch");
    assert_eq!(
        resps2[0]["error"]["message"].as_str(),
        Some("default_branch_mismatch: default branch does not match verified repository HEAD"),
        "P1 #2: default_branch_mismatch error MUST return sanitized static message: {}",
        resps2[0]
    );
    assert_eq!(
        resps2[1]["error"]["data"]["code"], "dry_run_receipt_required",
        "fresh meta branch 'release' MUST pass default-branch check and reach dry-run gate: {}",
        resps2[1]
    );
}

#[test]
fn round9_p1_1_and_p2_10_mcp_propose_host_op_redacts_host_toml_diff_and_ignores_caller_policy_revision() {
    use tsf_adapters::host_checks::{
        ConfigureIngressNetworkPayload, compute_bootstrap_policy_revision,
        preview_ingress_host_config_diff,
    };
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION, BootstrapHostMcpBridgeCore,
    };

    let tmp = TempDir::new().unwrap();
    // Pre-populate host.toml with sensitive/unrelated existing fields (signing, keychain, committer,
    // github app) that MUST NEVER leak back to the model via `propose_host_operation`!
    let existing_host_toml = r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0

[signing]
committer_name = "Private Host Committer Sentinel"
committer_email = "private-sentinel@internal.corp"
ssh_signing_keychain_account = "secret-keychain-acct-sentinel-99"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github.apps.private-org]
app_slug = "private-sentinel-app"
app_id = 987654
installation_id = 123456
private_key_keychain_account = "github-app-private-org-sentinel"
webhook_secret_keychain_account = "github-app-webhook-sentinel"

[observability]
ops_repo = "private-org/ops-sentinel"
desktop_notifications = true
"#;
    fs::write(tmp.path().join("host.toml"), existing_host_toml).unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Update ingress allowlist",
        "r9-p1-1",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(
            &sid,
            &tid,
            "codex",
            None,
            "bootstrap_container",
            None,
            false,
            None,
            1_750_000_000_000,
        )
        .unwrap();

    let bridge = BootstrapHostMcpBridgeCore::new(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        sid.clone(),
        tid.clone(),
        "device:dev_local_uds",
        None,
    );

    let ingress_payload = json!({
        "bind_host": "127.0.0.1",
        "bind_port": 7334,
        "webhook_port": 7335,
        "lan_ip": "192.0.2.55",
        "allowed_cidrs": ["127.0.0.0/8", "192.0.2.0/24"],
    });
    let expected_diff = preview_ingress_host_config_diff(
        Some(tmp.path()),
        &serde_json::from_value::<ConfigureIngressNetworkPayload>(ingress_payload.clone()).unwrap(),
    )
    .unwrap();
    let expected_diff_sha = tsf_adapters::crypto::sha256_hex(expected_diff.as_bytes());
    let expected_policy_rev = compute_bootstrap_policy_revision(Some(tmp.path())).unwrap();

    let resp = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": {
                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.configure_ingress_network",
                    "target": "host:host.toml",
                    "summary": "Add LAN CIDR to ingress",
                    "canonical_payload": ingress_payload,
                    "policy_revision": "spoofed_caller_policy_revision_must_be_ignored"
                }
            }
        }))
        .unwrap();

    assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
    let raw_text = resp["result"]["content"][0]["text"].as_str().unwrap();
    // P1 #1: ZERO raw `diff_text` and ZERO unchanged `host.toml` content in the MCP tool response!
    for forbidden in [
        "diff_text",
        "Private Host Committer Sentinel",
        "private-sentinel@internal.corp",
        "secret-keychain-acct-sentinel-99",
        "0123456789abcdef0123456789abcdef01234567",
        "private-sentinel-app",
        "github-app-private-org-sentinel",
        "private-org/ops-sentinel",
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "P1 #1 violation: MCP response leaked '{forbidden}': {raw_text}"
        );
    }

    let body: Value = serde_json::from_str(raw_text).unwrap();
    assert_eq!(body["status"], json!("pending_operator_approval"));
    assert_eq!(body["operation"], json!("host.configure_ingress_network"));
    assert_eq!(body["target"], json!("host:host.toml"));
    assert_eq!(body["diff_sha256"], json!(expected_diff_sha));
    assert!(body["proposal_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(body["approval_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(body["validation_evidence_sha256"].as_str().is_some_and(|s| s.len() == 64));

    // Meanwhile, the local Approval card in RunsLedger holds the full canonical unified diff,
    // exact `diff_sha256`, AND server-derived `policy_revision` (ignoring caller's spoofed value)!
    let guard = ledger.lock().unwrap();
    let props = guard.list_session_proposals(&sid).unwrap();
    assert_eq!(props.len(), 1);
    assert_eq!(props[0].diff_text.as_deref(), Some(expected_diff.as_str()));
    assert!(
        props[0]
            .diff_text
            .as_deref()
            .unwrap()
            .contains("Private Host Committer Sentinel"),
        "local operator Approval card MUST retain full canonical unified diff"
    );
    let approvals = guard.list_session_approvals(&sid, true).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].approval_id, body["approval_id"].as_str().unwrap());
    assert_eq!(approvals[0].diff_sha256, expected_diff_sha);
    assert_eq!(
        approvals[0].policy_revision.as_deref(),
        Some(expected_policy_rev.as_str()),
        "P2 #10: MCP bootstrap proposal MUST use server-derived policy_revision and ignore caller-supplied value"
    );
}

#[tokio::test]
async fn round9_p2_9_mcp_onboarding_enroll_synthesizes_real_evidence_and_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let base_sha = "1234567890abcdef1234567890abcdef12345678";
    let valid_tsf_toml = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
cmd = "cargo test"
tier = "hermetic"
"#;
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "acme",
        "demo",
        base_sha,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws).unwrap();
    fs::write(pinned_ws.join(".tsf.toml"), valid_tsf_toml).unwrap();
    fs::write(workspace.join(".tsf.toml"), valid_tsf_toml).unwrap();
    let tsf_sha = tsf_adapters::crypto::sha256_hex(valid_tsf_toml.as_bytes());

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sid, tid) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/demo".into()),
                workitem_id: None,
                pinned_sha: Some(base_sha.into()),
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Enroll acme/demo".into(),
                created_by_device: "dev_local_1".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-r9-p2-9".into()),
                now_ms: 1_750_000_000_000,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_1".into(),
                idempotency_key: "trn-r9-p2-9".into(),
                prompt: "Enroll acme/demo".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_750_000_000_000,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                None,
                "stream_json",
                None,
                false,
                None,
                1_750_000_000_000,
            )
            .unwrap();
        (sess.session_id, turn.turn_id)
    };

    struct StaticPreviewProvider;
    impl tsf_adapters::mcp_session::OnboardingRulesetsPreviewProvider for StaticPreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &tsf_policy::config::ProjectEntry,
            _app_ids: &std::collections::BTreeMap<String, u64>,
        ) -> Result<Vec<tsf_adapters::gh_rulesets::RepoProtectionReport>, String> {
            Ok(entry
                .repos
                .iter()
                .map(|r| tsf_adapters::gh_rulesets::RepoProtectionReport {
                    repo: r.full_name(),
                    role: r.role,
                    dry_run: true,
                    default_branch: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                        name: "tsf-default-branch".into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    },
                    immutable_tags: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                        name: "tsf-immutable-tags".into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    },
                    immutable_releases: tsf_adapters::gh_rulesets::ImmutableReleasesOutcome {
                        action: "enable".into(),
                        applied: false,
                    },
                })
                .collect())
        }
    }

    let ctx = McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_1")
        .with_turn_id(&tid)
        .with_repo("acme/demo")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path());
    let server = McpSessionServer::new(ctx, Arc::clone(&ledger))
        .with_rulesets_preview_provider(Arc::new(StaticPreviewProvider));

    let valid_entry = json!({
        "project_id": "acme-demo",
        "enabled": true,
        "autonomy_mode": "human_merge",
        "max_timeout_minutes": 30,
        "max_concurrent_workitems": 2,
        "explore_auto_ready": false,
        "schedules_enabled": false,
        "max_scheduled_runs_per_day": 4,
        "scheduled_ticket_policy": "intake",
        "repos": [{ "owner": "acme", "name": "demo", "role": "primary" }]
    });
    let bad_tf_entry = json!({
        "project_id": "acme-demo",
        "enabled": true,
        "autonomy_mode": "human_merge",
        "max_timeout_minutes": 30,
        "max_concurrent_workitems": 2,
        "explore_auto_ready": false,
        "schedules_enabled": false,
        "max_scheduled_runs_per_day": 4,
        "scheduled_ticket_policy": "intake",
        "repos": [{ "owner": "acme", "name": "demo", "role": "primary" }],
        "testflight": {
            "enabled": true,
            "signing_user": "root",
            "team_id": "TEAM123456",
            "asc_app_id": "1234567890",
            "bundle_id": "com.acme.Demo",
            "scheme": "Demo",
            "internal_group_ids": ["grp-1"],
            "profiles": { "com.acme.Demo": "Demo_AppStore" }
        }
    });

    // 1. Fail closed on unstructured payload, invalid TestFlight (`signing_user = "root"`),
    //    and missing passing dry-run receipt!
    let bad_resps = run_stdio_exchange(
        &server,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"onboarding.enroll","target":"acme-demo:acme/demo","base_sha":base_sha,"summary":"unstructured","canonical_payload":{"project_id":"acme-demo","repo":"acme/demo"}}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"onboarding.enroll","target":"acme-demo:acme/demo","base_sha":base_sha,"summary":"bad tf","canonical_payload":bad_tf_entry}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"onboarding.enroll","target":"acme-demo:acme/demo","base_sha":base_sha,"summary":"no dry run","canonical_payload":valid_entry}}}),
        ],
    )
    .await;
    assert_eq!(bad_resps[0]["error"]["data"]["code"], "invalid_enroll_payload");
    assert_eq!(bad_resps[1]["error"]["data"]["code"], "invalid_testflight_config");
    assert_eq!(bad_resps[2]["error"]["data"]["code"], "dry_run_receipt_required");

    // 2. Write verified passing dry-run receipt -> proposal succeeds with real evidence, live
    //    registry_revision, canonical projects.toml diff_sha256, and policy_revision!
    let dry_run_dir = tmp.path().join("onboarding-dry-run");
    fs::create_dir_all(&dry_run_dir).unwrap();
    fs::write(
        dry_run_dir.join(format!("acme__demo__{base_sha}.json")),
        serde_json::to_vec_pretty(&json!({
            "repo": "acme/demo",
            "base_sha": base_sha,
            "repo_toml_sha256": tsf_sha,
            "pool": "linux-standard",
            "runner_isolation": "disposable_runner",
            "preflight_passed": true,
            "checks_passed": true,
            "passed_checks": ["unit"],
            "completed_at_ms": 1_750_000_000_000i64
        }))
        .unwrap(),
    )
    .unwrap();

    let ok_resps = run_stdio_exchange(
        &server,
        &[json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"onboarding.enroll","target":"acme/demo:projects.toml","base_sha":base_sha,"summary":"Enroll acme-demo","canonical_payload":valid_entry,"validation_evidence_sha256":"spoofed"}}})],
    )
    .await;
    assert_eq!(
        ok_resps[0]["result"]["structuredContent"]["status"],
        "pending_operator_approval"
    );

    let guard = ledger.lock().unwrap();
    let approvals = guard.list_session_approvals(&sid, true).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].target, "acme-demo:acme/demo");
    assert_eq!(approvals[0].base_sha.as_deref(), Some(base_sha));
    assert_eq!(
        approvals[0].registry_revision.as_deref(),
        Some(tsf_adapters::crypto::projects_registry_revision(None).as_str())
    );
    assert!(approvals[0].validation_evidence_sha256.as_deref().is_some_and(|s| s.len() == 64 && s != "spoofed"));
    assert!(approvals[0].policy_revision.as_deref().is_some_and(|s| s.starts_with("sha256:")));
}

#[tokio::test]
async fn final_p1_2_mcp_propose_action_redacts_diff_text_unrelated_projects_and_nonce() {
    use tsf_adapters::gh_rulesets::{
        ImmutableReleasesOutcome, RepoProtectionReport, RulesetReconcileOutcome,
    };
    use tsf_adapters::mcp_session::OnboardingRulesetsPreviewProvider;

    struct StaticPreview;
    impl OnboardingRulesetsPreviewProvider for StaticPreview {
        fn preview_rulesets(
            &self,
            entry: &tsf_policy::config::ProjectEntry,
            _app_ids: &std::collections::BTreeMap<String, u64>,
        ) -> Result<Vec<RepoProtectionReport>, String> {
            Ok(entry
                .repos
                .iter()
                .map(|r| RepoProtectionReport {
                    repo: r.full_name(),
                    role: r.role,
                    dry_run: true,
                    default_branch: RulesetReconcileOutcome {
                        name: "tsf-default-branch".into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    },
                    immutable_tags: RulesetReconcileOutcome {
                        name: "tsf-immutable-tags".into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    },
                    immutable_releases: ImmutableReleasesOutcome {
                        action: "enable".into(),
                        applied: false,
                    },
                })
                .collect())
        }
    }

    let (tmp, ledger) = open_temp_ledger();
    // Seed an unrelated secret-named project in `projects.toml` so unified diff context lines
    // contain `"secret-unrelated-project"`!
    fs::write(
        tmp.path().join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "secret-unrelated-project"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "other-org"
name = "classified-app"
role = "primary"
"#,
    )
    .unwrap();

    let workspace = tmp.path().join("repo");
    fs::create_dir_all(&workspace).unwrap();
    let base_sha = "1122334455667788990011223344556677889900";
    let tsf_toml = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
cmd = "cargo test"
tier = "hermetic"
"#;
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "acme",
        "demo",
        base_sha,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws).unwrap();
    fs::write(pinned_ws.join(".tsf.toml"), tsf_toml).unwrap();
    fs::write(workspace.join(".tsf.toml"), tsf_toml).unwrap();
    let tsf_sha = tsf_adapters::crypto::sha256_hex(tsf_toml.as_bytes());
    let dry_run_dir = tmp.path().join("onboarding-dry-run");
    fs::create_dir_all(&dry_run_dir).unwrap();
    fs::write(
        dry_run_dir.join(format!("acme__demo__{base_sha}.json")),
        serde_json::to_vec_pretty(&json!({
            "repo": "acme/demo",
            "base_sha": base_sha,
            "repo_toml_sha256": tsf_sha,
            "pool": "linux-standard",
            "runner_isolation": "disposable_runner",
            "preflight_passed": true,
            "checks_passed": true,
            "passed_checks": ["unit"],
            "completed_at_ms": 1_750_000_000_000i64
        }))
        .unwrap(),
    )
    .unwrap();

    let (sid, tid) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/demo".into()),
                workitem_id: None,
                pinned_sha: Some(base_sha.into()),
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Enroll acme/demo".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("final-p1-2-sess".into()),
                now_ms: 1_750_000_000_000,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "final-p1-2-turn".into(),
                prompt: "Enroll acme/demo".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_750_000_000_000,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                None,
                "stream_json",
                None,
                false,
                None,
                1_750_000_000_000,
            )
            .unwrap();
        (sess.session_id, turn.turn_id)
    };

    let entry = json!({
        "project_id": "acme-demo",
        "enabled": true,
        "autonomy_mode": "human_merge",
        "max_timeout_minutes": 30,
        "max_concurrent_workitems": 2,
        "explore_auto_ready": false,
        "schedules_enabled": false,
        "max_scheduled_runs_per_day": 4,
        "scheduled_ticket_policy": "intake",
        "repos": [{ "owner": "acme", "name": "demo", "role": "primary" }]
    });

    let ctx = McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
        .with_turn_id(&tid)
        .with_repo("acme/demo")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path());
    let server = McpSessionServer::new(ctx, Arc::clone(&ledger))
        .with_rulesets_preview_provider(Arc::new(StaticPreview));

    let resps = run_stdio_exchange(
        &server,
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "acme-demo:acme/demo",
                    "base_sha": base_sha,
                    "summary": "Enroll acme-demo",
                    "canonical_payload": entry
                }
            }
        })],
    )
    .await;

    let raw_resp_json = serde_json::to_string(&resps[0]).unwrap();
    let sc = &resps[0]["result"]["structuredContent"];
    assert_eq!(sc["executed"], json!(false));
    assert_eq!(sc["status"], json!("pending_operator_approval"));
    assert!(sc["proposal_id"].as_str().is_some());
    assert!(sc["approval_id"].as_str().is_some());
    assert_eq!(sc["operation"], json!("onboarding.enroll"));
    assert_eq!(sc["target"], json!("acme-demo:acme/demo"));
    assert_eq!(sc["required_authority"], json!("local_uds"));
    assert!(sc["diff_sha256"].as_str().is_some_and(|s| s.len() == 64));
    assert!(
        sc["validation_evidence_sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    assert!(sc["expires_at_ms"].as_i64().is_some());

    // ZERO nonce, ZERO diff_text, ZERO unrelated project names leaked to model!
    assert!(
        !raw_resp_json.contains("nonce"),
        "P1 #2: MCP propose_action response MUST NOT expose approval nonce: {raw_resp_json}"
    );
    assert!(
        !raw_resp_json.contains("diff_text"),
        "P1 #2: MCP propose_action response MUST NOT expose diff_text: {raw_resp_json}"
    );
    assert!(
        !raw_resp_json.contains("secret-unrelated-project")
            && !raw_resp_json.contains("classified-app"),
        "P1 #2: MCP propose_action response MUST NOT leak unrelated projects.toml lines: {raw_resp_json}"
    );

    // Meanwhile, RunsLedger holds the complete verified diff AND nonce for the local operator!
    let guard = ledger.lock().unwrap();
    let proposals = guard.list_session_proposals(&sid).unwrap();
    assert_eq!(proposals.len(), 1);
    let stored_diff = proposals[0].diff_text.as_deref().unwrap_or("");
    assert!(stored_diff.contains("projects.toml"));
    assert!(stored_diff.contains("acme-demo"));
    let approvals = guard.list_session_approvals(&sid, true).unwrap();
    assert_eq!(approvals.len(), 1);
    assert!(!approvals[0].nonce.is_empty());
    assert!(
        !raw_resp_json.contains(&approvals[0].nonce),
        "P1 #2: approval nonce value MUST NEVER appear in MCP response"
    );
}

#[test]
fn final_p2_9_host_facts_sanitizes_doctor_checks_strictly_via_allowlist() {
    use tsf_adapters::host_checks::{CheckStatus, HostCheckResult};
    use tsf_adapters::session_runtime::BootstrapStdioMcpMux;

    let (tmp, ledger) = open_temp_ledger();
    // Write malformed host.toml with sensitive-looking config text & path.
    fs::write(
        tmp.path().join("host.toml"),
        "not_valid_toml = [\"LEAKED_INTERNAL_VALUE_999\"\n",
    )
    .unwrap();

    let (sid, tid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Check host facts",
        "final-p2-9",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(
            &sid,
            &tid,
            "codex",
            None,
            "app_server",
            None,
            false,
            None,
            1_750_000_000_000,
        )
        .unwrap();

    // 1. Live sync checks against malformed host.toml -> ZERO paths, ZERO TOML parse strings!
    let bridge = BootstrapStdioMcpMux::new_for_turn(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        "device:dev_local_uds",
        None,
    );
    let resp = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "get_host_facts", "arguments": {} }
        }))
        .unwrap();
    let raw_text = resp["result"]["content"][0]["text"].as_str().unwrap();
    let body: Value = serde_json::from_str(raw_text).unwrap();
    let state_dir_str = tmp.path().display().to_string();
    assert!(
        !raw_text.contains(&state_dir_str),
        "P2 #9: get_host_facts MUST NOT leak host state_dir path: {raw_text}"
    );
    assert!(
        !raw_text.contains("LEAKED_INTERNAL_VALUE_999"),
        "P2 #9: get_host_facts MUST NOT leak raw TOML contents/parse errors: {raw_text}"
    );
    let checks = body["doctor"]["checks"].as_array().unwrap();
    assert!(!checks.is_empty());
    let allowed_keys: std::collections::BTreeSet<&str> = [
        "name",
        "status",
        "category",
        "summary_code",
        "informational_only",
    ]
    .into_iter()
    .collect();
    for check in checks {
        let obj = check.as_object().unwrap();
        let keys: std::collections::BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys, allowed_keys,
            "P2 #9: doctor check MUST contain ONLY allowlisted keys (no detail): {obj:?}"
        );
        assert!(obj.get("detail").is_none());
    }
    let host_toml_check = checks
        .iter()
        .find(|c| c["name"] == "host_toml")
        .expect("host_toml check present");
    assert_eq!(host_toml_check["summary_code"], json!("invalid_config"));
    bridge.shutdown();

    // 2. Injected checks with paths & TOML errors -> still strictly sanitized!
    let injected = Arc::new(|_sd: Option<&Path>, _ledger_ok: bool| {
        vec![
            HostCheckResult {
                name: "host_toml".into(),
                status: CheckStatus::Pass,
                detail: "host.toml valid at /Users/secretuser/Library/Application Support/tsf/host.toml".into(),
            },
            HostCheckResult {
                name: "free_ssd_floor".into(),
                status: CheckStatus::Fail,
                detail: "40 GiB free at /Users/secretuser/Library/Application Support/tsf (< 80 GiB floor)".into(),
            },
            HostCheckResult {
                name: "softnet_suid".into(),
                status: CheckStatus::Fail,
                detail: "/opt/homebrew/opt/softnet/bin/softnet not found".into(),
            },
            HostCheckResult {
                name: "temporal_grpc_endpoint".into(),
                status: CheckStatus::Fail,
                detail: "Temporal gRPC endpoint 127.0.0.1:7333 unreachable".into(),
            },
        ]
    });
    let bridge2 = BootstrapStdioMcpMux::new_for_turn_with_host_checks(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        "device:dev_local_uds",
        None,
        Some(injected),
    );
    let resp2 = bridge2
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_host_facts", "arguments": {} }
        }))
        .unwrap();
    let text2 = resp2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !text2.contains("/Users/secretuser") && !text2.contains("/opt/homebrew"),
        "P2 #9: injected check paths MUST NEVER cross into get_host_facts response: {text2}"
    );
    let body2: Value = serde_json::from_str(text2).unwrap();
    let checks2 = body2["doctor"]["checks"].as_array().unwrap();
    assert_eq!(checks2[0]["summary_code"], json!("ok"));
    assert_eq!(checks2[1]["summary_code"], json!("below_floor"));
    assert_eq!(checks2[2]["summary_code"], json!("not_installed"));
    assert_eq!(checks2[3]["summary_code"], json!("unreachable"));
    bridge2.shutdown();
}

#[tokio::test]
async fn codex_p1_2_mcp_proposal_errors_are_sanitized_with_zero_paths_or_toml_leaks() {
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, TOOL_SESSION_PROPOSE_ACTION,
    };
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION, BootstrapHostMcpBridgeCore,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir_str = tmp.path().display().to_string();
    let projects_sentinel = "UNRELATED_PROJECT_SENTINEL_XYZ_999";
    let host_sentinel = "CORRUPT_HOST_TOML_SENTINEL_ABC_777";
    let base_sha = "1111111111111111111111111111111111111111";

    // Write corrupt projects.toml and corrupt host.toml containing sensitive unrelated sentinels.
    fs::write(
        tmp.path().join("projects.toml"),
        format!("version = 1\n[[projects]]\nproject_id = \"{projects_sentinel}\"\nbroken = [[\n"),
    )
    .unwrap();
    fs::write(
        tmp.path().join("host.toml"),
        format!("version = 1\ncommitter = \"{host_sentinel}\"\nbroken = [[\n"),
    )
    .unwrap();

    let assert_no_leaks = |label: &str, resp: &Value| {
        let serialized = serde_json::to_string(resp).unwrap();
        assert!(
            resp.get("error").is_some(),
            "{label}: expected JSON-RPC error response, got: {serialized}"
        );
        assert!(
            !serialized.contains(&state_dir_str)
                && !serialized.contains("/var/")
                && !serialized.contains("/private/")
                && !serialized.contains("/Users/")
                && !serialized.contains("/tmp/")
                && !serialized.contains(projects_sentinel)
                && !serialized.contains(host_sentinel)
                && !serialized.contains("TOML parse error")
                && !serialized.contains("broken = [["),
            "{label}: P1 #2 violation — error leaked filesystem path or TOML diagnostic: {serialized}"
        );
    };

    // ── Part A: McpSessionServer::tool_propose_action ──
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (session_rec, _) = ledger
        .lock()
        .unwrap()
        .create_interactive_session(&tsf_adapters::ledger_sessions::CreateSessionParams {
            profile: SessionProfile::RepoOnboarding,
            project_id: Some("demo-app".into()),
            repo: Some("acme/demo-app".into()),
            workitem_id: None,
            pinned_sha: Some(base_sha.into()),
            harness: Some("codex".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Sanitize MCP errors".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("codex-p1-2-mcp".into()),
            now_ms: 1_750_000_000_000,
        })
        .unwrap();
    let sid = session_rec.session_id.clone();
    let turn_rec = ledger
        .lock()
        .unwrap()
        .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
            session_id: sid.clone(),
            caller_device_id: "dev_local_uds".into(),
            writer_revision: 1,
            prompt: "Sanitize MCP errors".into(),
            harness: "codex".into(),
            model: None,
            idempotency_key: "codex-p1-2-mcp-turn".into(),
            now_ms: 1_750_000_000_100,
        })
        .unwrap();
    let tid = turn_rec.turn_id.clone();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let valid_tsf_toml = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "test"
tier = "hermetic"
cmd = "cargo test"
"#;
    let project_entry = json!({
        "project_id": "demo-app",
        "enabled": true,
        "autonomy_mode": "human_merge",
        "max_timeout_minutes": 30,
        "max_concurrent_workitems": 2,
        "explore_auto_ready": false,
        "schedules_enabled": false,
        "max_scheduled_runs_per_day": 2,
        "scheduled_ticket_policy": "intake",
        "repos": [{ "owner": "acme", "name": "demo-app", "role": "primary" }]
    });

    let mcp = McpSessionServer::new(
        McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&tid)
            .with_repo("acme/demo-app")
            .with_workspace_root(&ws)
            .with_state_dir(tmp.path()),
        Arc::clone(&ledger),
    );
    let resps = run_stdio_exchange(
        &mcp,
        &[
            // 1. Corrupt projects.toml during onboarding.open_config_pr
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-app@main",
                        "summary": "Corrupt projects.toml test",
                        "canonical_payload": {
                            "repo": "acme/demo-app",
                            "default_branch": "main",
                            "base_sha": base_sha,
                            "tsf_toml": valid_tsf_toml,
                        }
                    }
                }
            }),
            // 2. Corrupt projects.toml during onboarding.enroll
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.enroll",
                        "target": "acme/demo-app",
                        "summary": "Corrupt projects.toml enroll test",
                        "base_sha": base_sha,
                        "canonical_payload": project_entry,
                    }
                }
            }),
            // 3. Invalid traversal path in extra_files
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/demo-app@main",
                        "summary": "Unsafe path test",
                        "canonical_payload": {
                            "repo": "acme/demo-app",
                            "default_branch": "main",
                            "base_sha": base_sha,
                            "extra_files": { "/Users/secretuser/.ssh/id_ed25519": "x" }
                        }
                    }
                }
            }),
        ],
    )
    .await;
    assert_no_leaks("mcp open_config_pr corrupt projects.toml", &resps[0]);
    assert_eq!(resps[0]["error"]["data"]["code"], "projects_registry_invalid");
    assert_no_leaks("mcp enroll corrupt projects.toml", &resps[1]);
    assert_eq!(resps[1]["error"]["data"]["code"], "projects_registry_invalid");
    assert_no_leaks("mcp unsafe extra_files path", &resps[2]);

    // 4. Valid projects.toml + corrupt host.toml -> triggers load_live_app_ids_by_owner_mcp error!
    let tmp_host_bad = TempDir::new().unwrap();
    fs::write(tmp_host_bad.path().join("projects.toml"), "version = 1\nprojects = []\n").unwrap();
    fs::write(
        tmp_host_bad.path().join("host.toml"),
        format!("version = 1\ncommitter = \"{host_sentinel}\"\nbroken = [[\n"),
    )
    .unwrap();
    let ws2 = tmp_host_bad.path().join("ws");
    fs::create_dir_all(&ws2).unwrap();
    fs::write(ws2.join(".tsf.toml"), valid_tsf_toml).unwrap();
    let pinned_ws2 = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp_host_bad.path(),
        "acme",
        "demo-app",
        base_sha,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws2).unwrap();
    fs::write(pinned_ws2.join(".tsf.toml"), valid_tsf_toml).unwrap();
    // Write a passing dry-run receipt so enroll reaches `load_live_app_ids_by_owner_mcp`!
    let receipt_dir = tmp_host_bad.path().join("onboarding-dry-run");
    fs::create_dir_all(&receipt_dir).unwrap();
    fs::write(
        receipt_dir.join(format!("acme__demo-app__{base_sha}.json")),
        serde_json::to_vec(&json!({
            "repo": "acme/demo-app",
            "base_sha": base_sha,
            "repo_toml_sha256": tsf_adapters::crypto::sha256_hex(valid_tsf_toml.as_bytes()),
            "pool": "linux-standard",
            "runner_isolation": "disposable_runner",
            "preflight_passed": true,
            "checks_passed": true,
            "passed_checks": ["test"],
            "completed_at_ms": 1_750_000_000_000i64,
        }))
        .unwrap(),
    )
    .unwrap();
    let mcp_bad_host = McpSessionServer::new(
        McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&tid)
            .with_repo("acme/demo-app")
            .with_workspace_root(&ws2)
            .with_state_dir(tmp_host_bad.path()),
        Arc::clone(&ledger),
    );
    let host_bad_resps = run_stdio_exchange(
        &mcp_bad_host,
        &[json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "acme/demo-app",
                    "summary": "Corrupt host.toml enroll test",
                    "base_sha": base_sha,
                    "canonical_payload": project_entry,
                }
            }
        })],
    )
    .await;
    assert_no_leaks("mcp enroll corrupt host.toml", &host_bad_resps[0]);
    assert_eq!(host_bad_resps[0]["error"]["data"]["code"], "policy_revision_error");
    assert!(
        !serde_json::to_string(&host_bad_resps[0])
            .unwrap()
            .contains(&tmp_host_bad.path().display().to_string()),
        "tmp_host_bad path must not leak: {}",
        host_bad_resps[0]
    );

    // ── Part B: BootstrapHostMcpBridgeCore::tool_propose_host_operation ──
    let (bsid, btid) = create_test_session_and_turn(
        &ledger,
        SessionProfile::HostOnboarding,
        SessionExecutionMode::BootstrapContainer,
        "codex",
        "Sanitize bootstrap MCP errors",
        "codex-p1-2-bootstrap",
    );
    ledger
        .lock()
        .unwrap()
        .mark_turn_running(
            &bsid,
            &btid,
            "codex",
            None,
            "bootstrap_container",
            None,
            false,
            None,
            1_750_000_000_000,
        )
        .unwrap();
    let core = BootstrapHostMcpBridgeCore::new(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        &bsid,
        &btid,
        "device:dev_local_uds",
        None,
    );

    // 1. Corrupt host.toml during host.configure_ingress_network (preview generation)
    let b_resp_preview = core
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.configure_ingress_network",
                    "target": "host:ingress",
                    "summary": "Configure ingress on corrupt host.toml",
                    "canonical_payload": {
                        "bind_host": "127.0.0.1",
                        "bind_port": 7334,
                        "webhook_port": 7335,
                        "lan_ip": "192.0.2.55",
                        "allowed_cidrs": ["127.0.0.0/8", "192.0.2.0/24"]
                    }
                }
            }
        }))
        .unwrap();
    assert_no_leaks("bootstrap preview corrupt host.toml", &b_resp_preview);
    assert_eq!(b_resp_preview["error"]["data"]["code"], "host_config_invalid");

    // 2. Unreadable `host.toml` (directory) during host.probe_prerequisites -> triggers
    //    `compute_bootstrap_policy_revision` io::Error containing host filesystem path!
    let tmp_dir_host = TempDir::new().unwrap();
    fs::create_dir_all(tmp_dir_host.path().join("host.toml")).unwrap();
    let core_bad_policy = BootstrapHostMcpBridgeCore::new(
        Some(tmp_dir_host.path().to_path_buf()),
        Arc::clone(&ledger),
        &bsid,
        &btid,
        "device:dev_local_uds",
        None,
    );
    let b_resp_policy = core_bad_policy
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.probe_prerequisites",
                    "target": "host",
                    "summary": "Probe on unreadable host.toml",
                    "canonical_payload": { "ssd_floor_gib": 80 }
                }
            }
        }))
        .unwrap();
    assert_no_leaks("bootstrap policy_revision unreadable host.toml", &b_resp_policy);
    assert!(
        !serde_json::to_string(&b_resp_policy)
            .unwrap()
            .contains(&tmp_dir_host.path().display().to_string()),
        "tmp_dir_host path must not leak: {b_resp_policy}"
    );
    assert_eq!(
        b_resp_policy["error"]["data"]["code"],
        "policy_revision_unavailable"
    );

    // 3. Unsafe host path in host.import_github_app
    let b_resp_path = core
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.import_github_app",
                    "target": "host:github_app",
                    "summary": "Unsafe path test",
                    "canonical_payload": {
                        "owner": "acme",
                        "app_slug": "tsf-acme",
                        "app_id": 12345,
                        "installation_id": 67890,
                        "pem_path": "/Users/secretuser/../../etc/private.pem"
                    }
                }
            }
        }))
        .unwrap();
    assert_no_leaks("bootstrap unsafe host path", &b_resp_path);
    assert_eq!(b_resp_path["error"]["data"]["code"], "unsafe_host_path");
}
