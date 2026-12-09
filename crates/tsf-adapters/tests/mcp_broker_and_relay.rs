use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tsf_adapters::ledger::{CiHealthRow, RunsLedger};
use tsf_adapters::mcp_broker::{
    BrokerContextData, ContextItem, GuestFileReader, GuestGitValidation, GuestProposalValidator,
    HostMcpBroker, HostMcpBrokerConfig, McpRelaySession,
};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, ReviewFinding, ReviewVerdictProposal,
    RunProposal, has_uint64_format,
};

struct MockGuestFiles {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MockGuestFiles {
    fn new(entries: Vec<(&str, Vec<u8>)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        Self {
            files: Mutex::new(map),
        }
    }
}

impl GuestFileReader for MockGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.files.lock().unwrap();
            let bytes = guard
                .get(guest_path)
                .ok_or_else(|| format!("guest file not found: {guest_path}"))?;
            if bytes.len() > max_bytes {
                return Err(format!(
                    "file '{guest_path}' size {} bytes exceeds maximum {} bytes",
                    bytes.len(),
                    max_bytes
                ));
            }
            Ok(bytes.clone())
        })
    }
}

struct ToggleableGitValidator {
    allow_clean: AtomicBool,
    changed_paths: Mutex<Vec<String>>,
    modified_tsf_toml: Mutex<Option<String>>,
    diff_files: Mutex<BTreeMap<String, Vec<(i64, i64)>>>,
}

impl ToggleableGitValidator {
    fn new() -> Self {
        Self {
            allow_clean: AtomicBool::new(false),
            changed_paths: Mutex::new(vec!["src/lib.rs".into()]),
            modified_tsf_toml: Mutex::new(None),
            diff_files: Mutex::new(BTreeMap::from([(
                "demo:src/lib.rs".to_string(),
                vec![(1, 50)],
            )])),
        }
    }
}

impl GuestProposalValidator for ToggleableGitValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async move {
            let clean = self.allow_clean.load(Ordering::SeqCst);
            let changed_paths = self.changed_paths.lock().unwrap().clone();
            let modified_tsf_toml = self.modified_tsf_toml.lock().unwrap().clone();
            Ok(GuestGitValidation {
                working_tree_clean: clean,
                dirty_files: if clean {
                    vec![]
                } else {
                    vec![" M src/lib.rs".into()]
                },
                has_commits_ahead_of_base: true,
                changed_paths,
                modified_tsf_toml,
            })
        })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        repo: &'a str,
        path: &'a str,
        start_line: i64,
        end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let key = format!("{repo}:{path}");
            let guard = self.diff_files.lock().unwrap();
            let Some(ranges) = guard.get(&key) else {
                return Err(format!("file '{path}' in repo '{repo}' is not in git diff --merge-base"));
            };
            if ranges
                .iter()
                .any(|&(s, e)| start_line >= s && end_line <= e)
            {
                Ok(())
            } else {
                Err(format!(
                    "anchor {repo}:{path}:{start_line}-{end_line} falls outside diff hunks"
                ))
            }
        })
    }
}

async fn send_jsonrpc<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    writer: &mut W,
    reader: &mut R,
    msg: Value,
) -> Value {
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await.unwrap();
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(&resp_line).unwrap()
}

async fn send_notification<W: AsyncWriteExt + Unpin>(writer: &mut W, msg: Value) {
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
}

async fn initialize_mcp<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    writer: &mut W,
    reader: &mut R,
    protocol_version: &str,
) -> Value {
    let resp = send_jsonrpc(
        writer,
        reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }),
    )
    .await;
    send_notification(
        writer,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
    resp
}

#[tokio::test]
async fn host_mcp_broker_enforces_five_tools_cold_grants_discovery_artifacts_and_live_validation() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    {
        let g = ledger.lock().unwrap();
        g.record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "demo".into(),
            repo: "mikeacjones/demo".into(),
            step_name: "unit".into(),
            event_kind: "pass".into(),
            duration_ms: 120,
            failure_sig_hash: None,
            fault_code: None,
            run_ulid: "01TEST".into(),
            recorded_at_ms: 1_765_300_000_000,
        })
        .unwrap();
    }

    let heartbeats = Arc::new(AtomicUsize::new(0));
    let hb_counter = Arc::clone(&heartbeats);
    let run_id = RunId::from_parts(1_765_300_000_000, 1);

    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-data".to_vec();
    let bad_bytes = b"not-an-image".to_vec();
    let files = Arc::new(MockGuestFiles::new(vec![
        ("/tmp/screen.png", png_bytes),
        ("/tmp/not_img.txt", bad_bytes),
    ]));
    let git_validator = Arc::new(ToggleableGitValidator::new());

    let context_data = BrokerContextData {
        issue_comments: vec![ContextItem {
            id: "c1".into(),
            summary: "Human comment 1".into(),
            unresolved: false,
        }],
        commits: vec![ContextItem {
            id: "sha1".into(),
            summary: "Initial commit".into(),
            unresolved: false,
        }],
        check_logs: BTreeMap::from([(
            "unit".into(),
            "line1 ok\nline2 FAIL: assertion failed\nline3 done\n".into(),
        )]),
        ..Default::default()
    };

    // 1. Test Implement role end-to-end
    let impl_broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id,
        project_id: "demo".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 2,
        immutable_globs: vec!["scripts/parity-check*.sh".into()],
        ledger: Arc::clone(&ledger),
        context_data: context_data.clone(),
        guest_files: files.clone(),
        proposal_validator: git_validator.clone(),
        on_heartbeat: Some(Arc::new(move |_msg| {
            hb_counter.fetch_add(1, Ordering::SeqCst);
        })),
    });

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let broker_for_srv = impl_broker.clone();
    let srv_task = tokio::spawn(async move {
        let running = broker_for_srv.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });

    let (client_r, mut client_w) = tokio::io::split(client_io);
    let mut client_r = BufReader::new(client_r);

    let init = initialize_mcp(&mut client_w, &mut client_r, "2026-07-28").await;
    assert!(init.get("result").is_some(), "init failed: {init}");

    // tools/list: 5 tools, zero uint64 in schemas, readOnlyHint on get_context/get_check_log
    let list_resp = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);
    assert!(
        !has_uint64_format(&list_resp["result"]),
        "tools/list schema MUST NOT emit uint64: {}",
        list_resp["result"]
    );
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        if name == "get_context" || name == "get_check_log" {
            assert_eq!(tool["annotations"]["readOnlyHint"], json!(true));
        }
    }

    // record_discovery persists immediately to RunsLedger + triggers heartbeat
    let disc_resp = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "record_discovery",
                "arguments": {
                    "kind": "root_cause",
                    "repo": "mikeacjones/demo",
                    "paths": ["src/lib.rs"],
                    "symbol": "parse_frame",
                    "summary": "Off-by-one header slice caused EOF"
                }
            }
        }),
    )
    .await;
    assert!(disc_resp.get("result").is_some(), "record_discovery failed: {disc_resp}");
    assert_eq!(heartbeats.load(Ordering::SeqCst), 1);
    {
        let g = ledger.lock().unwrap();
        let active = g
            .list_active_discoveries("demo", 0, 10)
            .expect("query discoveries");
        assert_eq!(active.len(), 1);
        assert!(active[0].summary.contains("Off-by-one"));
    }

    // Implement can read discoveries, denied ci_health
    let ctx_disc = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "discoveries", "cursor": 0, "limit": 5 }
            }
        }),
    )
    .await;
    let disc_text = ctx_disc["result"]["content"][0]["text"].as_str().unwrap();
    assert!(disc_text.contains("Off-by-one"), "got: {disc_text}");

    let ctx_ci = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "ci_health" }
            }
        }),
    )
    .await;
    assert!(
        ctx_ci.to_string().contains("PermissionDenied"),
        "Implement must be denied ci_health: {ctx_ci}"
    );

    // get_check_log filters lines
    let log_resp = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "get_check_log",
                "arguments": { "step": "unit", "regex": "FAIL", "start_line": 1, "max_lines": 10 }
            }
        }),
    )
    .await;
    let log_text = log_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(log_text.contains("FAIL: assertion failed"));

    // stage_artifact rejects non-image magic bytes and accepts valid PNG
    let bad_art = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "stage_artifact",
                "arguments": { "guest_path": "/tmp/not_img.txt", "alt": "bad" }
            }
        }),
    )
    .await;
    assert!(
        bad_art.get("error").is_some() || bad_art["result"]["isError"] == json!(true),
        "non-image must be rejected: {bad_art}"
    );

    let ok_art = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "stage_artifact",
                "arguments": { "guest_path": "/tmp/screen.png", "alt": "Simulator UI" }
            }
        }),
    )
    .await;
    let art_md = ok_art["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        art_md.starts_with("![Simulator UI](tsf-artifact://") && art_md.ends_with(".png)"),
        "unexpected artifact markdown: {art_md}"
    );

    // submit_proposal(CodeChange) fails synchronously while working tree is dirty, then succeeds when clean
    let code_change = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "feat: implement broker".into(),
        summary_md: "Adds 5-tool MCP broker.".into(),
        evidence_md: format!("Screenshot: {art_md}"),
        merge_danger_md: "Low risk.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    });

    let dirty_submit = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": { "proposal": code_change }
            }
        }),
    )
    .await;
    assert!(
        dirty_submit.to_string().contains("working tree")
            || dirty_submit["result"]["isError"] == json!(true),
        "dirty working tree must return actionable error: {dirty_submit}"
    );
    assert!(impl_broker.accepted_proposal().is_none());

    // Agent commits clean changes and retries submit_proposal -> accepted!
    git_validator.allow_clean.store(true, Ordering::SeqCst);
    let clean_submit = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": { "proposal": code_change }
            }
        }),
    )
    .await;
    assert!(
        clean_submit.get("error").is_none()
            && clean_submit["result"]["isError"] != json!(true),
        "clean submit_proposal should succeed: {clean_submit}"
    );
    assert_eq!(impl_broker.accepted_proposal(), Some(code_change));

    drop(client_w);
    drop(client_r);
    let _ = srv_task.await;

    // 2. Test Cold AutomatedReview isolation
    let review_broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id,
        project_id: "demo".into(),
        role: AgentTaskRole::AutomatedReview,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 2,
        immutable_globs: vec![],
        ledger: Arc::clone(&ledger),
        context_data,
        guest_files: files,
        proposal_validator: git_validator,
        on_heartbeat: None,
    });
    let (srv2, cli2) = tokio::io::duplex(64 * 1024);
    let review_clone = review_broker.clone();
    let srv2_task = tokio::spawn(async move {
        let running = review_clone.serve(srv2).await.unwrap();
        let _ = running.waiting().await;
    });
    let (r2, mut w2) = tokio::io::split(cli2);
    let mut r2 = BufReader::new(r2);
    let _ = initialize_mcp(&mut w2, &mut r2, "2025-11-25").await;

    for denied_stream in ["discoveries", "ci_health", "pr_prose", "prior_attempts"] {
        let resp = send_jsonrpc(
            &mut w2,
            &mut r2,
            json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "get_context",
                    "arguments": { "kind": denied_stream }
                }
            }),
        )
        .await;
        assert!(
            resp.to_string().contains("PermissionDenied"),
            "cold review must deny {denied_stream}: {resp}"
        );
    }

    let denied_disc = send_jsonrpc(
        &mut w2,
        &mut r2,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "record_discovery",
                "arguments": {
                    "kind": "invariant",
                    "repo": "mikeacjones/demo",
                    "paths": [],
                    "summary": "should fail"
                }
            }
        }),
    )
    .await;
    assert!(denied_disc.to_string().contains("PermissionDenied"));

    // Valid diff-anchored ReviewVerdict succeeds
    let verdict = RunProposal::ReviewVerdict(ReviewVerdictProposal {
        blocking: vec![ReviewFinding {
            repo: "demo".into(),
            path: "src/lib.rs".into(),
            start_line: 10,
            end_line: 12,
            message: "Fix edge case".into(),
            suggestion: None,
        }],
        judgement_calls: vec![],
    });
    let ok_verdict = send_jsonrpc(
        &mut w2,
        &mut r2,
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": { "proposal": verdict }
            }
        }),
    )
    .await;
    assert!(
        ok_verdict.get("error").is_none() && ok_verdict["result"]["isError"] != json!(true),
        "valid ReviewVerdict should succeed: {ok_verdict}"
    );
    assert_eq!(review_broker.accepted_proposal(), Some(verdict));

    drop(w2);
    drop(r2);
    let _ = srv2_task.await;
}

#[tokio::test]
async fn multiplexed_relay_session_serves_four_concurrent_streams_zero_ports() {
    // Build or locate native host tsf-mcp-relay binary and run real `serve` + 4 concurrent `connect` streams!
    let relay_bin = tsf_adapters::mcp_broker::locate_or_build_native_relay_binary()
        .expect("build or locate native tsf-mcp-relay binary");

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("tsf-mcp.sock");
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let run_id = RunId::from_parts(1_765_300_000_000, 2);

    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id,
        project_id: "demo".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: vec![],
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(MockGuestFiles::new(vec![])),
        proposal_validator: Arc::new(ToggleableGitValidator::new()),
        on_heartbeat: None,
    });

    let mut cmd = tokio::process::Command::new(&relay_bin);
    cmd.arg("serve").arg(&sock_path);

    let session = McpRelaySession::spawn_command(cmd, broker)
        .await
        .expect("start McpRelaySession with TSFMCP01 handshake");

    let mut handles = Vec::new();
    for i in 0..4 {
        let bin = relay_bin.clone();
        let sock = sock_path.clone();
        handles.push(tokio::spawn(async move {
            let mut client = tokio::process::Command::new(&bin)
                .arg("connect")
                .arg(&sock)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();

            let mut stdin = client.stdin.take().unwrap();
            let mut stdout = BufReader::new(client.stdout.take().unwrap());

            let proto = if i % 2 == 0 {
                "2026-07-28"
            } else {
                "2025-11-25"
            };
            let init = initialize_mcp(&mut stdin, &mut stdout, proto).await;
            assert!(init.get("result").is_some(), "stream {i} init failed");

            let tools = send_jsonrpc(
                &mut stdin,
                &mut stdout,
                json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            )
            .await;
            assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 5);

            drop(stdin);
            let status = client.wait().await.unwrap();
            assert!(status.success(), "relay connect exited with {status}");
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    session.shutdown().await;
}
