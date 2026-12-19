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
    JSONRPC_ERR_PATH_CONFINEMENT, JSONRPC_ERR_PROFILE_DENIED, McpSessionContext, McpSessionServer,
    TOOL_SESSION_GET_DOCTOR, TOOL_SESSION_GET_FEATURES, TOOL_SESSION_GET_OPS_STATUS,
    TOOL_SESSION_GET_RELEASES, TOOL_SESSION_GET_WATCHES, TOOL_SESSION_GIT_DIFF,
    TOOL_SESSION_GIT_STATUS, TOOL_SESSION_PROPOSE_ACTION, TOOL_SESSION_READ_FILE,
    TOOL_SESSION_REQUEST_QUESTION, TOOL_SESSION_RUN_VALIDATION, TOOL_SESSION_SEARCH_CODE,
    allowed_tools_for_profile, parse_session_profile_str,
};
use tsf_adapters::reaper::{
    ActiveRunDirEntry, ActiveRunLease, FenceError, LedgerSessionTurnFence, ManagedContainer,
    ORPHAN_GRACE_WINDOW_MS, OrphanReaper, OrphanResourceBackend, RUN_KIND_SESSION_TURN,
    RunWorkflowFenceStatus, StagingRefEntry, WorkflowStatusFence,
};
use tsf_adapters::session_runtime::{
    ContinuationRestoreOutcome, ContinuationStore, ExecuteTurnAttemptOutput,
    ExecuteTurnAttemptRequest, InteractiveCliAdapterKind, InteractiveSessionRuntime,
    RunInteractiveTurnRequest, SessionConcurrencyCaps, SessionRuntimeError, SessionTurnExecutor,
    TurnCancellationToken, TurnStreamCommitter, build_disposable_turn_container_args,
    is_disallowed_continuation_file, session_turn_workflow_id, validate_session_execution_mode,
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
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Check build failure".into(),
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
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Continue check".into(),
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
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "What was the build error?".into(),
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
            profile: SessionProfile::ProjectAssist,
            execution_mode: SessionExecutionMode::DisposableRunner,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: Some("gpt-6.3-astra".into()),
            prompt: "Retry after CLI upgrade".into(),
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

    // Bootstrap container args enforce read-only rootfs, dropped caps, zero host mounts, and owner workflow label
    let run_id = RunId::from_parts(1_765_300_000_000, 42);
    let bootstrap_args = build_disposable_turn_container_args(
        run_id,
        "ses_boot",
        "trn_boot",
        SessionExecutionMode::BootstrapContainer,
        "tsf-bootstrap@sha256:deadbeef",
        &[],
    )
    .expect("bootstrap container args");
    assert!(bootstrap_args.contains(&"--read-only".to_string()));
    assert!(bootstrap_args.contains(&"--cap-drop=ALL".to_string()));
    assert!(!bootstrap_args.contains(&"-v".to_string()));
    assert!(bootstrap_args.contains(&"tsf.owner_workflow_id=session-turn/ses_boot/trn_boot".to_string()));
    assert!(bootstrap_args.contains(&"tsf.run_kind=session_turn".to_string()));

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
        profile: SessionProfile::ProjectAssist,
        execution_mode: SessionExecutionMode::DisposableRunner,
        harness: "agy".into(),
        adapter_mode: Some("stream_json".into()),
        model: None,
        prompt: "Long turn A".into(),
    };
    let (cancel_a, container_a) = runtime.check_and_register_turn(&req_a).expect("register A");

    // Second concurrent agy turn must fail with ConcurrencyCapExceeded
    let req_b = RunInteractiveTurnRequest {
        session_id: ses_b.clone(),
        turn_id: trn_b.clone(),
        profile: SessionProfile::ProjectAssist,
        execution_mode: SessionExecutionMode::DisposableRunner,
        harness: "agy".into(),
        adapter_mode: Some("stream_json".into()),
        model: None,
        prompt: "Long turn B".into(),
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
    let ctx = McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, "device:dev_local_1")
        .with_turn_id(&tid)
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path());
    let server = McpSessionServer::new(ctx, Arc::clone(&ledger));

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
            // Proposal with config_change creates durable proposal + approval without mutating host
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":TOOL_SESSION_PROPOSE_ACTION,"arguments":{"proposal_kind":"config_change","operation":"config_pr.open","target":"owner/demo:.tsf.toml","summary":"Propose .tsf.toml with Bearer secret_abc_999","canonical_payload":{"file":".tsf.toml"},"diff_text":"+version = 1\n"}}}),
            // Question request appends question.requested event
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":TOOL_SESSION_REQUEST_QUESTION,"arguments":{"title":"Confirm runner pool","instructions_md":"Should we use linux-standard?","input_kind":"choice","options":["linux-standard","macos-xcode"]}}}),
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

    // 10: Durable proposal + approval created, executed=false, host untouched
    assert_eq!(resps[9]["result"]["structuredContent"]["executed"], false);
    assert_eq!(
        resps[9]["result"]["structuredContent"]["status"],
        "pending_approval"
    );
    assert!(!tmp.path().join("projects.toml").exists());

    {
        let guard = ledger.lock().unwrap();
        let proposals = guard.list_session_proposals(&sid).unwrap();
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].origin, ProposalOrigin::AgentTurn);
        assert_eq!(proposals[0].turn_id.as_deref(), Some(tid.as_str()));
        assert!(!proposals[0].summary.contains("secret_abc_999"));
        assert!(proposals[0].summary.contains("[REDACTED_TOKEN]"));

        let approvals = guard.list_session_approvals(&sid, true).unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].required_authority, RequiredAuthority::LocalUds);

        // 11: question.requested persisted & session moved to waiting_input
        assert_eq!(
            resps[10]["result"]["structuredContent"]["status"],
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
    leases: Vec<RunId>,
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
    ) -> Pin<Box<dyn Future<Output = Result<Vec<RunId>, String>> + Send + 'a>> {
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
        leases: vec![live_temporal_run, orphan_session_run],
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
