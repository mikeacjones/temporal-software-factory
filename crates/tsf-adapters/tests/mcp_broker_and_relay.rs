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

    for denied_stream in ["discoveries", "ci_health", "pr_threads"] {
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

    // Non-spec stream kinds (`pr_prose`, `prior_attempts`) must be rejected on the MCP wire surface!
    for non_spec_stream in ["pr_prose", "prior_attempts"] {
        let resp = send_jsonrpc(
            &mut w2,
            &mut r2,
            json!({
                "jsonrpc": "2.0",
                "id": 200,
                "method": "tools/call",
                "params": {
                    "name": "get_context",
                    "arguments": { "kind": non_spec_stream }
                }
            }),
        )
        .await;
        assert!(
            resp.get("error").is_some() || resp["result"]["isError"] == Value::Bool(true),
            "get_context must reject non-spec stream '{non_spec_stream}': {resp}"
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


#[tokio::test]
async fn docker_guest_proposal_validator_verifies_repo_name_and_pins_diff_to_head_sha() {
    use std::path::PathBuf;
    use std::process::Command;
    use tsf_adapters::mcp_broker::{
        RunnerGuestProposalValidator, RelayError, locate_or_build_native_relay_binary,
    };
    use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
    use tsf_adapters::runner::{
        ContainerExecOutput, RunnerContainerSpec, DockerOomInspect, EgressGuardStatus, Runner,
        RunnerCliExecRequest, RunnerError,
    };

    struct LocalDirRunner {
        root: PathBuf,
    }

    impl Runner for LocalDirRunner {
        fn image(&self) -> &str {
            "local-dir"
        }
        fn reconcile_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn verify_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(EgressGuardStatus::Verified) })
        }
        fn start_container<'a>(
            &'a self,
            spec: &'a RunnerContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
            let name = spec.run_id.runner_name();
            Box::pin(async move { Ok(name) })
        }
        fn stream_tar_to_workspace<'a>(
            &'a self,
            _container_name: &'a str,
            _tar_bytes: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn stream_file_to_guest<'a>(
            &'a self,
            _container_name: &'a str,
            _guest_path: &'a str,
            _bytes: &'a [u8],
            _mode: &'a str,
            _owner: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn stream_tar_to_path<'a>(
            &'a self,
            _container_name: &'a str,
            _target_dir: &'a str,
            _tar_bytes: &'a [u8],
            _owner: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn read_file_from_guest<'a>(
            &'a self,
            _container_name: &'a str,
            _guest_path: &'a str,
            _max_bytes: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn exec_shell<'a>(
            &'a self,
            _container_name: &'a str,
            workdir: Option<&'a str>,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
            let cwd = workdir
                .and_then(|w| w.strip_prefix("/workspace/"))
                .map(|rel| self.root.join(rel))
                .unwrap_or_else(|| self.root.clone());
            let script_owned = script.to_string();
            Box::pin(async move {
                let out = Command::new("/bin/sh")
                    .arg("-c")
                    .arg(&script_owned)
                    .current_dir(&cwd)
                    .output()
                    .map_err(RunnerError::Io)?;
                let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
                Ok(ContainerExecOutput {
                    exit_code: out.status.code(),
                    combined_output: combined,
                })
            })
        }
        fn exec_shell_isolated<'a>(
            &'a self,
            container_name: &'a str,
            workdir: Option<&'a str>,
            script: &'a str,
            _on_spawn: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
            self.exec_shell(container_name, workdir, script)
        }
        fn exec_cli_with_deadline<'a>(
            &'a self,
            _req: RunnerCliExecRequest<'a>,
            _on_spawn: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn spawn_mcp_relay<'a>(
            &'a self,
            _container_name: &'a str,
            _user: Option<&'a str>,
            _relay_guest_path: &'a str,
            _sock_path: &'a str,
            broker: HostMcpBroker,
        ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
            let sock = self.root.join("relay.sock");
            Box::pin(async move {
                let bin = locate_or_build_native_relay_binary()?;
                let mut cmd = tokio::process::Command::new(bin);
                cmd.arg("serve").arg(&sock);
                McpRelaySession::spawn_command(cmd, broker).await
            })
        }
        fn inspect_oom<'a>(
            &'a self,
            _container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
            Box::pin(async {
                Ok(DockerOomInspect {
                    oom_killed: false,
                    exit_code: Some(0),
                })
            })
        }
        fn remove_container<'a>(
            &'a self,
            _container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("demo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "--initial-branch=main"]);
    std::fs::write(
        repo_dir.join("lib.rs"),
        "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("pure_delete.rs"),
        "keep1\nkeep2\nkeep3\ndel4\ndel5\nkeep6\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "base"]);
    let base_sha = run_git(&["rev-parse", "HEAD"]);

    // Modify line 9 in lib.rs and delete del4..del5 in pure_delete.rs (`@@ -4,2 +3,0 @@` under --unified=0)
    std::fs::write(
        repo_dir.join("lib.rs"),
        "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9_changed\nline10\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("pure_delete.rs"),
        "keep1\nkeep2\nkeep3\nkeep6\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "pr-change"]);
    let head_sha = run_git(&["rev-parse", "HEAD"]);

    // Simulate a rogue guest stray commit adding stray.rs and editing line 2!
    std::fs::write(repo_dir.join("stray.rs"), "rogue\n").unwrap();
    std::fs::write(
        repo_dir.join("lib.rs"),
        "line1\nline2_rogue\nline3\nline4\nline5\nline6\nline7\nline8\nline9_changed\nline10\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "stray-guest-commit"]);

    let runner: Arc<dyn Runner> = Arc::new(LocalDirRunner {
        root: tmp.path().to_path_buf(),
    });
    let validator = RunnerGuestProposalValidator::new(runner, "c1", "/workspace/demo", &base_sha)
        .with_expected_repo("mikeacjones", "demo")
        .with_head_sha(&head_sha);

    // 1. Both short repo name and owner/repo slug succeed on line 9
    validator
        .validate_review_anchor("demo", "lib.rs", 9, 9)
        .await
        .expect("demo:lib.rs:9 should pass");
    validator
        .validate_review_anchor("mikeacjones/demo", "lib.rs", 9, 9)
        .await
        .expect("mikeacjones/demo:lib.rs:9 should pass");

    // 2. Wrong repo name is rejected
    let wrong_repo = validator
        .validate_review_anchor("other-repo", "lib.rs", 9, 9)
        .await
        .expect_err("wrong repo must fail");
    assert!(wrong_repo.contains("other-repo"), "got: {wrong_repo}");

    // 3. Unchanged line 1 and rogue guest commit line 2 / stray.rs are rejected because diff is pinned to head_sha!
    assert!(
        validator
            .validate_review_anchor("demo", "lib.rs", 2, 2)
            .await
            .is_err(),
        "rogue guest commit line 2 must NOT validate against pinned head_sha"
    );
    assert!(
        validator
            .validate_review_anchor("demo", "stray.rs", 1, 1)
            .await
            .is_err(),
        "rogue guest commit file stray.rs must NOT validate against pinned head_sha"
    );

    // 4. Partial-overlap ranges on `--unified=0` hunks (e.g. 8..=10 when only line 9 changed)
    //    and pure-deletion `+c,0` hunks MUST be rejected (preventing GitHub 422 on RIGHT-side reviews)!
    assert!(
        validator
            .validate_review_anchor("demo", "lib.rs", 8, 10)
            .await
            .is_err(),
        "partial overlap 8..=10 around single-line hunk 9..=9 must be rejected"
    );
    assert!(
        validator
            .validate_review_anchor("demo", "lib.rs", 9, 10)
            .await
            .is_err(),
        "partial overlap 9..=10 extending past hunk 9..=9 must be rejected"
    );
    assert!(
        validator
            .validate_review_anchor("demo", "pure_delete.rs", 3, 3)
            .await
            .is_err(),
        "pure deletion `+3,0` hunk has zero RIGHT-side added lines and must be rejected"
    );
}

#[tokio::test]
async fn macos_stage_artifact_paths_caps_and_live_require_pr_screenshots_on_globs_self_correction() {
    use tsf_adapters::mcp_broker::{
        CompanionCheckoutSpec, CompanionRepoBrokerPolicy, RunnerGuestFileReader,
        RunnerGuestProposalValidator, RelayError,
    };
    use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
    use tsf_adapters::runner::{
        ContainerExecOutput, RunnerContainerSpec, DockerOomInspect, EgressGuardStatus, Runner,
        RunnerCliExecRequest, RunnerError,
    };

    struct MapFileRunner {
        files: BTreeMap<String, Vec<u8>>,
        root: std::path::PathBuf,
    }

    impl Runner for MapFileRunner {
        fn image(&self) -> &str {
            "tsf-macos-xcode-27.2"
        }
        fn runner_kind(&self) -> &'static str {
            "tart"
        }
        fn reconcile_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn verify_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>>
        {
            Box::pin(async { Ok(EgressGuardStatus::Verified) })
        }
        fn start_container<'a>(
            &'a self,
            spec: &'a RunnerContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
            let name = spec.run_id.runner_name();
            Box::pin(async move { Ok(name) })
        }
        fn stream_tar_to_workspace<'a>(
            &'a self,
            _: &'a str,
            _: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn stream_file_to_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: &'a str,
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn stream_tar_to_path<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn read_file_from_guest<'a>(
            &'a self,
            _: &'a str,
            guest_path: &'a str,
            max_bytes: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
            let found = self.files.get(guest_path).cloned();
            let p = guest_path.to_string();
            Box::pin(async move {
                let bytes = found.ok_or_else(|| {
                    RunnerError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("missing {p}"),
                    ))
                })?;
                if bytes.len() > max_bytes {
                    return Err(RunnerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("exceeds {max_bytes}"),
                    )));
                }
                Ok(bytes)
            })
        }
        fn exec_shell<'a>(
            &'a self,
            _: &'a str,
            workdir: Option<&'a str>,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            let cwd = workdir
                .and_then(|w| w.strip_prefix("/Users/admin/workspace/"))
                .map(|rel| self.root.join(rel))
                .unwrap_or_else(|| self.root.clone());
            let s = script.to_string();
            Box::pin(async move {
                let out = std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(&s)
                    .current_dir(&cwd)
                    .output()
                    .map_err(RunnerError::Io)?;
                let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
                Ok(ContainerExecOutput {
                    exit_code: out.status.code(),
                    combined_output: combined,
                })
            })
        }
        fn exec_shell_isolated<'a>(
            &'a self,
            c: &'a str,
            wd: Option<&'a str>,
            s: &'a str,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            self.exec_shell(c, wd, s)
        }
        fn exec_cli_with_deadline<'a>(
            &'a self,
            _: RunnerCliExecRequest<'a>,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>>
        {
            unreachable!()
        }
        fn spawn_mcp_relay<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a str,
            _: HostMcpBroker,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<tsf_adapters::mcp_broker::McpRelaySession, RelayError>>
                    + Send
                    + 'a,
            >,
        > {
            unreachable!()
        }
        fn inspect_oom<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
            Box::pin(async {
                Ok(DockerOomInspect {
                    oom_killed: false,
                    exit_code: Some(0),
                })
            })
        }
        fn remove_container<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let primary_dir = tmp.path().join("audiobookshelf-ios");
    let companion_dir = tmp.path().join("abs-companion-kit");
    std::fs::create_dir_all(&primary_dir).unwrap();
    std::fs::create_dir_all(&companion_dir).unwrap();

    let init_repo = |dir: &std::path::Path, file: &str, content: &str| -> String {
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@e.com")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@e.com")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run(&["init", "--initial-branch=main"]);
        let full = dir.join(file);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&full, content).unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "base"]);
        run(&["rev-parse", "HEAD"])
    };

    let primary_base = init_repo(
        &primary_dir,
        "App/Views/NowPlayingView.swift",
        "struct NowPlayingView {}\n",
    );
    let companion_base = init_repo(
        &companion_dir,
        "Sources/CompanionKit/SyncClient.swift",
        "public struct SyncClient {}\n",
    );

    // Commit UI change in primary + companion change in companion_working
    std::fs::write(
        primary_dir.join("App/Views/NowPlayingView.swift"),
        "struct NowPlayingView { let sleepTimer = true }\n",
    )
    .unwrap();
    for (dir, msg) in [
        (&primary_dir, "feat: sleep timer view"),
        (&companion_dir, "feat: sync client timer"),
    ] {
        if dir == &companion_dir {
            std::fs::write(
                companion_dir.join("Sources/CompanionKit/SyncClient.swift"),
                "public struct SyncClient { public let timer = true }\n",
            )
            .unwrap();
        }
        let out = std::process::Command::new("git")
            .args(["commit", "-am", msg])
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-ios-sim-screen".to_vec();
    let webp_bytes = b"RIFF\x18\x00\x00\x00WEBPVP8 watch-sim-screen".to_vec();
    let svg_bytes = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\"></svg>".to_vec();
    let oversized_png = {
        let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
        b.resize(4 * 1024 * 1024 + 16, 0xAB);
        b
    };

    let mut guest_map = BTreeMap::new();
    guest_map.insert(
        "/Users/admin/workspace/audiobookshelf-ios/sim.png".into(),
        png_bytes,
    );
    guest_map.insert("/private/tmp/watch.webp".into(), webp_bytes);
    guest_map.insert("/var/folders/ab/cd/T/diagram.svg".into(), svg_bytes);
    guest_map.insert("/private/var/folders/ab/cd/T/huge.png".into(), oversized_png);
    guest_map.insert("/etc/passwd".into(), b"root:*:0:0".to_vec());

    let runner: Arc<dyn Runner> = Arc::new(MapFileRunner {
        files: guest_map,
        root: tmp.path().to_path_buf(),
    });

    let reader = RunnerGuestFileReader::new(Arc::clone(&runner), "tsf-run-macos");
    // macOS paths allowed, /etc/passwd and .. denied
    assert!(
        reader
            .read_guest_file("/Users/admin/workspace/audiobookshelf-ios/sim.png", 1024)
            .await
            .is_ok()
    );
    assert!(
        reader
            .read_guest_file("/private/tmp/watch.webp", 1024)
            .await
            .is_ok()
    );
    assert!(
        reader
            .read_guest_file("/var/folders/ab/cd/T/diagram.svg", 1024)
            .await
            .is_ok()
    );
    assert!(
        reader
            .read_guest_file("/etc/passwd", 1024)
            .await
            .unwrap_err()
            .contains("PermissionDenied")
    );
    assert!(
        reader
            .read_guest_file("/Users/admin/../etc/passwd", 1024)
            .await
            .unwrap_err()
            .contains("..")
    );

    let validator = Arc::new(
        RunnerGuestProposalValidator::new(
            Arc::clone(&runner),
            "tsf-run-macos",
            "/Users/admin/workspace/audiobookshelf-ios",
            &primary_base,
        )
        .with_expected_repo("mikeacjones", "audiobookshelf-ios")
        .with_companion_checkouts(vec![CompanionCheckoutSpec {
            owner: "mikeacjones".into(),
            repo: "abs-companion-kit".into(),
            workdir: "/Users/admin/workspace/abs-companion-kit".into(),
            base_sha: companion_base,
            head_sha: None,
        }]),
    );

    // Multi-repo review anchor validation allows primary & companion_working, rejects passive SpokenShelf
    validator
        .validate_review_anchor("audiobookshelf-ios", "App/Views/NowPlayingView.swift", 1, 1)
        .await
        .expect("primary anchor valid");
    validator
        .validate_review_anchor(
            "mikeacjones/abs-companion-kit",
            "Sources/CompanionKit/SyncClient.swift",
            1,
            1,
        )
        .await
        .expect("companion_working anchor valid");
    assert!(
        validator
            .validate_review_anchor("mikeacjones/SpokenShelf", "README.md", 1, 1)
            .await
            .is_err(),
        "public_release SpokenShelf must never be accepted as a working repo anchor"
    );

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_300_000_000, 99),
        project_id: "audiobookshelf-ios".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 2,
        immutable_globs: vec![],
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(reader),
        proposal_validator: validator,
        on_heartbeat: None,
    })
    .with_require_pr_screenshots_on_globs(vec!["**/*View.swift".into()])
    .with_companion_repo_policies(BTreeMap::from([(
        "abs-companion-kit".into(),
        CompanionRepoBrokerPolicy {
            immutable_globs: vec!["Locked/**".into()],
            require_pr_screenshots_on_globs: vec![],
        },
    )]));

    let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
    let broker_srv = broker.clone();
    let srv_task = tokio::spawn(async move {
        let running = broker_srv.serve(srv_io).await.unwrap();
        let _ = running.waiting().await;
    });
    let (cli_r, mut cli_w) = tokio::io::split(cli_io);
    let mut cli_r = BufReader::new(cli_r);
    let _ = initialize_mcp(&mut cli_w, &mut cli_r, "2026-07-28").await;

    // 1. Oversized > 4 MiB PNG is rejected by stage_artifact.
    let huge_res = send_jsonrpc(
        &mut cli_w,
        &mut cli_r,
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "stage_artifact",
                "arguments": {
                    "guest_path": "/private/var/folders/ab/cd/T/huge.png",
                    "alt": "Oversized"
                }
            }
        }),
    )
    .await;
    assert_eq!(huge_res["result"]["isError"], json!(true), "{huge_res}");

    // 2. submit_proposal(CodeChange) WITHOUT screenshot fails live in-turn because NowPlayingView.swift matches **/*View.swift!
    let no_screen_proposal = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "feat: sleep timer".into(),
        summary_md: "Adds sleep timer across app and companion kit.".into(),
        evidence_md: "`xcodebuild test` passed.".into(),
        merge_danger_md: "Low risk.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    });
    let rejected = send_jsonrpc(
        &mut cli_w,
        &mut cli_r,
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": { "proposal": no_screen_proposal }
            }
        }),
    )
    .await;
    assert_eq!(rejected["result"]["isError"], json!(true), "{rejected}");
    let rejected_text = rejected["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        rejected_text.contains("require_pr_screenshots_on_globs")
            && rejected_text.contains("stage_artifact"),
        "expected actionable screenshot error, got: {rejected_text}"
    );
    assert!(broker.accepted_proposal().is_none());

    // 3. Agent self-corrects: calls stage_artifact for iOS PNG + watchOS WebP; 3rd SVG hits max_screenshots = 2 cap.
    let art1 = send_jsonrpc(
        &mut cli_w,
        &mut cli_r,
        json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "stage_artifact",
                "arguments": {
                    "guest_path": "/Users/admin/workspace/audiobookshelf-ios/sim.png",
                    "alt": "iOS Now Playing Sleep Timer"
                }
            }
        }),
    )
    .await;
    assert_ne!(art1["result"]["isError"], json!(true), "{art1}");
    let art1_md = art1["result"]["content"][0]["text"].as_str().unwrap().to_string();
    assert!(art1_md.contains("tsf-artifact://") && art1_md.ends_with(".png)"));

    let art2 = send_jsonrpc(
        &mut cli_w,
        &mut cli_r,
        json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "stage_artifact",
                "arguments": {
                    "guest_path": "/private/tmp/watch.webp",
                    "alt": "watchOS Companion Timer"
                }
            }
        }),
    )
    .await;
    assert_ne!(art2["result"]["isError"], json!(true), "{art2}");
    let art2_md = art2["result"]["content"][0]["text"].as_str().unwrap().to_string();
    assert!(art2_md.ends_with(".webp)"));

    let art3_capped = send_jsonrpc(
        &mut cli_w,
        &mut cli_r,
        json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "stage_artifact",
                "arguments": {
                    "guest_path": "/var/folders/ab/cd/T/diagram.svg",
                    "alt": "Exceeds max_screenshots"
                }
            }
        }),
    )
    .await;
    assert_eq!(art3_capped["result"]["isError"], json!(true), "{art3_capped}");

    // 4. Agent resubmits CodeChange embedding staged tsf-artifact:// links -> ACCEPTED!
    let with_screen_proposal = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "feat: sleep timer".into(),
        summary_md: "Adds sleep timer across app and companion kit.".into(),
        evidence_md: format!("`xcodebuild test` passed.\n\n{art1_md}\n{art2_md}"),
        merge_danger_md: "Low risk.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    });
    let accepted = send_jsonrpc(
        &mut cli_w,
        &mut cli_r,
        json!({
            "jsonrpc": "2.0",
            "id": 106,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": { "proposal": with_screen_proposal }
            }
        }),
    )
    .await;
    assert_ne!(accepted["result"]["isError"], json!(true), "expected accepted, got {accepted}");
    assert_eq!(broker.accepted_proposal(), Some(with_screen_proposal));
    assert_eq!(broker.staged_artifacts().len(), 2);

    drop(cli_w);
    drop(cli_r);
    let _ = srv_task.await;
}

#[tokio::test]
async fn submit_proposal_rejects_zero_commit_and_empty_rework_diff_in_turn() {
    use rmcp::ServiceExt;
    use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
    use tsf_adapters::mcp_broker::{RelayError, RunnerGuestFileReader, RunnerGuestProposalValidator};
    use tsf_adapters::runner::{
        ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
        RunnerContainerSpec, RunnerError,
    };

    struct LocalGitShellRunner {
        workdir: std::path::PathBuf,
    }

    impl Runner for LocalGitShellRunner {
        fn image(&self) -> &str {
            "local-git-shell"
        }
        fn verify_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>>
        {
            Box::pin(async { Ok(EgressGuardStatus::Verified) })
        }
        fn reconcile_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn start_container<'a>(
            &'a self,
            _: &'a RunnerContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_tar_to_workspace<'a>(
            &'a self,
            _: &'a str,
            _: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_tar_to_path<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_file_to_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: &'a str,
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn read_file_from_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn exec_shell<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            let cwd = self.workdir.clone();
            let s = script.to_string();
            Box::pin(async move {
                let out = std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(&s)
                    .current_dir(&cwd)
                    .output()
                    .map_err(RunnerError::Io)?;
                let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
                Ok(ContainerExecOutput {
                    exit_code: out.status.code(),
                    combined_output: combined,
                })
            })
        }
        fn exec_shell_isolated<'a>(
            &'a self,
            c: &'a str,
            wd: Option<&'a str>,
            s: &'a str,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            self.exec_shell(c, wd, s)
        }
        fn exec_cli_with_deadline<'a>(
            &'a self,
            _: RunnerCliExecRequest<'a>,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>>
        {
            unreachable!()
        }
        fn spawn_mcp_relay<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a str,
            _: HostMcpBroker,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<tsf_adapters::mcp_broker::McpRelaySession, RelayError>>
                    + Send
                    + 'a,
            >,
        > {
            unreachable!()
        }
        fn inspect_oom<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn remove_container<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
    }

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "--initial-branch=main"]);
    std::fs::write(repo_dir.join("lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "base"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    let runner: Arc<dyn Runner> = Arc::new(LocalGitShellRunner {
        workdir: repo_dir.clone(),
    });
    let proposal = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "feat: rework".into(),
        summary_md: "Summary".into(),
        evidence_md: "Tests passed".into(),
        merge_danger_md: "Low".into(),
        change_kind: ChangeKind::Bugfix,
        review_replies: vec![],
    });

    // 1. Fresh Implement with ZERO commits ahead of base_sha -> rejected in-turn!
    let ledger1 = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker_impl = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_400_000_000, 1),
        project_id: "demo".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: vec![],
        ledger: ledger1,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(RunnerGuestFileReader::new(Arc::clone(&runner), "c")),
        proposal_validator: Arc::new(RunnerGuestProposalValidator::new(
            Arc::clone(&runner),
            "c",
            repo_dir.to_str().unwrap(),
            &base_sha,
        )),
        on_heartbeat: None,
    });
    let (s1, c1) = tokio::io::duplex(64 * 1024);
    let srv1 = tokio::spawn({
        let b = broker_impl.clone();
        async move {
            let svc = b.serve(s1).await.unwrap();
            let _ = svc.waiting().await;
        }
    });
    let (cr1, mut cw1) = tokio::io::split(c1);
    let mut cr1 = tokio::io::BufReader::new(cr1);
    let _ = initialize_mcp(&mut cw1, &mut cr1, "2026-07-28").await;
    let resp_zero = send_jsonrpc(
        &mut cw1,
        &mut cr1,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": proposal } }
        }),
    )
    .await;
    assert_eq!(resp_zero["result"]["isError"], json!(true), "{resp_zero}");
    let zero_text = resp_zero["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        zero_text.contains("commit your changes before calling submit_proposal"),
        "expected actionable zero-commit message, got: {zero_text}"
    );
    assert!(broker_impl.accepted_proposal().is_none());
    drop(cw1);
    drop(cr1);
    let _ = srv1.await;

    // 2. Rework with prior PR commit (`pr_tip`) + an `--allow-empty` commit on top -> rejected in-turn!
    std::fs::write(repo_dir.join("lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    git(&["commit", "-am", "feat: initial PR commit"]);
    let pr_tip = git(&["rev-parse", "HEAD"]);
    git(&["commit", "--allow-empty", "-m", "noop rework commit"]);

    let ledger2 = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker_rework = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_400_001_000, 2),
        project_id: "demo".into(),
        role: AgentTaskRole::Rework,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: vec![],
        ledger: ledger2,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(RunnerGuestFileReader::new(Arc::clone(&runner), "c")),
        proposal_validator: Arc::new(
            RunnerGuestProposalValidator::new(
                Arc::clone(&runner),
                "c",
                repo_dir.to_str().unwrap(),
                &base_sha,
            )
            .with_head_sha(&pr_tip),
        ),
        on_heartbeat: None,
    });
    let (s2, c2) = tokio::io::duplex(64 * 1024);
    let srv2 = tokio::spawn({
        let b = broker_rework.clone();
        async move {
            let svc = b.serve(s2).await.unwrap();
            let _ = svc.waiting().await;
        }
    });
    let (cr2, mut cw2) = tokio::io::split(c2);
    let mut cr2 = tokio::io::BufReader::new(cr2);
    let _ = initialize_mcp(&mut cw2, &mut cr2, "2026-07-28").await;

    let resp_empty_rework = send_jsonrpc(
        &mut cw2,
        &mut cr2,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": proposal } }
        }),
    )
    .await;
    assert_eq!(
        resp_empty_rework["result"]["isError"],
        json!(true),
        "empty-diff Rework commit must be rejected in-turn: {resp_empty_rework}"
    );
    assert!(broker_rework.accepted_proposal().is_none());

    // 3. Committing a real file change ahead of `pr_tip` -> ACCEPTED!
    std::fs::write(repo_dir.join("lib.rs"), "pub fn v() -> u32 { 3 }\n").unwrap();
    git(&["commit", "-am", "fix: real rework change"]);
    let resp_ok = send_jsonrpc(
        &mut cw2,
        &mut cr2,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": proposal } }
        }),
    )
    .await;
    assert_ne!(resp_ok["result"]["isError"], json!(true), "{resp_ok}");
    assert_eq!(broker_rework.accepted_proposal(), Some(proposal));

    drop(cw2);
    drop(cr2);
    let _ = srv2.await;
}

#[tokio::test]
async fn host_mcp_broker_enforces_simplify_net_less_code_and_zero_commit_rules() {
    use tsf_adapters::mcp_broker::{
        RunnerGuestFileReader, RunnerGuestProposalValidator, parse_git_numstat_totals,
    };
    use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
    use tsf_adapters::runner::{
        ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
        RunnerContainerSpec, RunnerError,
    };
    use tsf_policy::mcp::SimplifyOutcomeProposal;

    assert_eq!(
        parse_git_numstat_totals("2\t10\tsrc/lib.rs\n-\t-\tassets/logo.png\n1\t0\tsrc/a.rs\n"),
        (3, 10)
    );

    struct LocalGitShellRunner {
        workdir: std::path::PathBuf,
    }
    impl Runner for LocalGitShellRunner {
        fn runner_kind(&self) -> &'static str {
            "docker"
        }
        fn image(&self) -> &str {
            "test-img"
        }
        fn verify_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>>
        {
            Box::pin(async { Ok(EgressGuardStatus::Verified) })
        }
        fn reconcile_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn start_container<'a>(
            &'a self,
            _: &'a RunnerContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_tar_to_workspace<'a>(
            &'a self,
            _: &'a str,
            _: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_tar_to_path<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_file_to_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: &'a str,
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn read_file_from_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn exec_shell<'a>(
            &'a self,
            _: &'a str,
            workdir: Option<&'a str>,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            let wd = workdir
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| self.workdir.clone());
            let script = script.to_string();
            Box::pin(async move {
                let out = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&script)
                    .current_dir(&wd)
                    .output()
                    .unwrap();
                let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
                Ok(ContainerExecOutput {
                    exit_code: out.status.code(),
                    combined_output: combined,
                })
            })
        }
        fn exec_shell_isolated<'a>(
            &'a self,
            c: &'a str,
            wd: Option<&'a str>,
            s: &'a str,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            self.exec_shell(c, wd, s)
        }
        fn exec_cli_with_deadline<'a>(
            &'a self,
            _: RunnerCliExecRequest<'a>,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>>
        {
            unreachable!()
        }
        fn spawn_mcp_relay<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a str,
            _: HostMcpBroker,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            tsf_adapters::mcp_broker::McpRelaySession,
                            tsf_adapters::mcp_broker::RelayError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            unreachable!()
        }
        fn inspect_oom<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>>
        {
            unreachable!()
        }
        fn remove_container<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
    }

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "--initial-branch=main"]);
    std::fs::write(repo_dir.join("lib.rs"), "pub fn base() -> u32 { 1 }\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "base"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    // PR commit adds a verbose 6-line function
    std::fs::write(
        repo_dir.join("lib.rs"),
        "pub fn base() -> u32 { 1 }\npub fn helper(x: u32) -> u32 {\n    let a = x;\n    let b = a;\n    let c = b;\n    c + 1\n}\n",
    )
    .unwrap();
    git(&["commit", "-am", "feat: verbose helper"]);
    let head_sha = git(&["rev-parse", "HEAD"]);

    let runner: Arc<dyn Runner> = Arc::new(LocalGitShellRunner {
        workdir: repo_dir.clone(),
    });
    let make_broker = |id: u128| {
        let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
        HostMcpBroker::new(HostMcpBrokerConfig {
            run_id: RunId::from_parts(1_765_500_000_000, id),
            project_id: "demo".into(),
            role: AgentTaskRole::Simplify,
            state_dir: tmp.path().to_path_buf(),
            max_screenshots: 0,
            immutable_globs: vec![],
            ledger,
            context_data: BrokerContextData::default(),
            guest_files: Arc::new(RunnerGuestFileReader::new(Arc::clone(&runner), "c")),
            proposal_validator: Arc::new(
                RunnerGuestProposalValidator::new(
                    Arc::clone(&runner),
                    "c",
                    repo_dir.to_str().unwrap(),
                    &base_sha,
                )
                .with_head_sha(&head_sha),
            ),
            on_heartbeat: None,
        })
    };

    let broker = make_broker(1);
    let (s, c) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn({
        let b = broker.clone();
        async move {
            let svc = b.serve(s).await.unwrap();
            let _ = svc.waiting().await;
        }
    });
    let (cr, mut cw) = tokio::io::split(c);
    let mut cr = tokio::io::BufReader::new(cr);
    let _ = initialize_mcp(&mut cw, &mut cr, "2026-07-28").await;

    // 1. changed=true with 0 commits -> rejected
    let prop_changed = RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
        changed: true,
        summary: "Simplified helper".into(),
        changes_made: vec!["Inlined temporaries".into()],
    });
    let resp0 = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0", "id": 100, "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": prop_changed } }
        }),
    )
    .await;
    assert_eq!(resp0["result"]["isError"], json!(true), "{resp0}");
    assert!(resp0.to_string().contains("0 commits"));

    // 2. changed=false with 0 commits & clean tree -> accepted!
    let prop_noop = RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
        changed: false,
        summary: "No simplifications needed.".into(),
        changes_made: vec![],
    });
    let resp_noop = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0", "id": 101, "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": prop_noop } }
        }),
    )
    .await;
    assert_ne!(resp_noop["result"]["isError"], json!(true), "{resp_noop}");
    assert_eq!(broker.accepted_proposal(), Some(prop_noop.clone()));

    // 3. Commit that ADDS more lines than it deletes (+3 / -1) -> BOTH changed=false and changed=true rejected!
    std::fs::write(
        repo_dir.join("lib.rs"),
        "pub fn base() -> u32 { 1 }\npub fn helper(x: u32) -> u32 {\n    let a = x;\n    let b = a;\n    let c = b;\n    let d = c;\n    let e = d;\n    e + 1\n}\n",
    )
    .unwrap();
    git(&["commit", "-am", "chore: accidentally grew code"]);

    let resp_noop_with_commit = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0", "id": 102, "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": prop_noop } }
        }),
    )
    .await;
    assert_eq!(
        resp_noop_with_commit["result"]["isError"],
        json!(true),
        "changed=false with commits must be rejected: {resp_noop_with_commit}"
    );
    assert!(resp_noop_with_commit.to_string().contains("1 commit"));

    let resp_net_more = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0", "id": 103, "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": prop_changed } }
        }),
    )
    .await;
    assert_eq!(
        resp_net_more["result"]["isError"],
        json!(true),
        "changed=true with additions >= deletions must be rejected: {resp_net_more}"
    );
    assert!(
        resp_net_more.to_string().contains("net less code"),
        "expected actionable net-less-code message: {resp_net_more}"
    );

    // 4. Commit that strictly reduces code (deletions > additions relative to head_sha) -> ACCEPTED!
    std::fs::write(
        repo_dir.join("lib.rs"),
        "pub fn base() -> u32 { 1 }\npub fn helper(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();
    git(&["commit", "-am", "refactor: inline helper"]);

    let resp_net_less = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0", "id": 104, "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": prop_changed } }
        }),
    )
    .await;
    assert_ne!(
        resp_net_less["result"]["isError"],
        json!(true),
        "changed=true with deletions > additions must succeed: {resp_net_less}"
    );
    assert_eq!(broker.accepted_proposal(), Some(prop_changed));

    drop(cw);
    drop(cr);
    let _ = srv.await;
}

#[tokio::test]
async fn rework_merge_origin_main_ignores_main_files_in_changed_paths_and_contract() {
    use tsf_adapters::mcp_broker::{RunnerGuestFileReader, RunnerGuestProposalValidator};
    use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
    use tsf_adapters::runner::{
        ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
        RunnerContainerSpec, RunnerError,
    };
    use tsf_policy::contract::VerificationContract;

    struct LocalGitShellRunner {
        workdir: std::path::PathBuf,
    }
    impl Runner for LocalGitShellRunner {
        fn runner_kind(&self) -> &'static str {
            "docker"
        }
        fn image(&self) -> &str {
            "test-img"
        }
        fn verify_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>>
        {
            Box::pin(async { Ok(EgressGuardStatus::Verified) })
        }
        fn reconcile_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn start_container<'a>(
            &'a self,
            _: &'a RunnerContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_tar_to_workspace<'a>(
            &'a self,
            _: &'a str,
            _: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_tar_to_path<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn stream_file_to_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: &'a str,
            _: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn read_file_from_guest<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn exec_shell<'a>(
            &'a self,
            _: &'a str,
            workdir: Option<&'a str>,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            let wd = workdir
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| self.workdir.clone());
            let script = script.to_string();
            Box::pin(async move {
                let out = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&script)
                    .current_dir(&wd)
                    .output()
                    .unwrap();
                let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
                Ok(ContainerExecOutput {
                    exit_code: out.status.code(),
                    combined_output: combined,
                })
            })
        }
        fn exec_shell_isolated<'a>(
            &'a self,
            c: &'a str,
            wd: Option<&'a str>,
            s: &'a str,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>
        {
            self.exec_shell(c, wd, s)
        }
        fn exec_cli_with_deadline<'a>(
            &'a self,
            _: RunnerCliExecRequest<'a>,
            _: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>>
        {
            unreachable!()
        }
        fn spawn_mcp_relay<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a str,
            _: HostMcpBroker,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            tsf_adapters::mcp_broker::McpRelaySession,
                            tsf_adapters::mcp_broker::RelayError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            unreachable!()
        }
        fn inspect_oom<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
            unreachable!()
        }
        fn remove_container<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            unreachable!()
        }
    }

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "--initial-branch=main"]);
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::create_dir_all(repo_dir.join(".github/workflows")).unwrap();
    std::fs::write(repo_dir.join("src/workflow.zig"), "pub const w = 0;\n").unwrap();
    std::fs::write(repo_dir.join("src/client.zig"), "pub const c = 0;\n").unwrap();
    std::fs::write(repo_dir.join(".github/workflows/ci.yml"), "name: v1\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "base"]);
    let base_sha = git(&["rev-parse", "HEAD"]);

    // Feature branch touches only `src/workflow.zig`.
    git(&["checkout", "-b", "feat"]);
    std::fs::write(repo_dir.join("src/workflow.zig"), "pub const w = 1;\n").unwrap();
    git(&["commit", "-am", "feat: workflow change"]);
    let head_sha = git(&["rev-parse", "HEAD"]);

    // Advance `main` touching `src/client.zig` (in must_not_modify_globs) and `.github/workflows/ci.yml`!
    git(&["checkout", "main"]);
    std::fs::write(repo_dir.join("src/client.zig"), "pub const c = 2;\n").unwrap();
    std::fs::write(repo_dir.join(".github/workflows/ci.yml"), "name: v2\n").unwrap();
    git(&["commit", "-am", "main: sibling PR"]);
    let main_v2 = git(&["rev-parse", "HEAD"]);
    git(&["update-ref", "refs/remotes/origin/main", &main_v2]);

    // Back on feature branch: Rework merges `origin/main` cleanly.
    git(&["checkout", "feat"]);
    git(&["merge", "--no-edit", "origin/main"]);

    let runner: Arc<dyn Runner> = Arc::new(LocalGitShellRunner {
        workdir: repo_dir.clone(),
    });
    let validator = RunnerGuestProposalValidator::new(
        Arc::clone(&runner),
        "c",
        repo_dir.to_str().unwrap(),
        &base_sha,
    )
    .with_head_sha(&head_sha);

    let git_state = validator.validate_git_state().await.unwrap();
    assert!(git_state.working_tree_clean);
    assert!(git_state.has_commits_ahead_of_base);
    assert_eq!(git_state.changed_paths, vec!["src/workflow.zig".to_string()]);

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_600_100_000, 90),
        project_id: "demo".into(),
        role: AgentTaskRole::Rework,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 0,
        immutable_globs: vec![],
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(RunnerGuestFileReader::new(Arc::clone(&runner), "c")),
        proposal_validator: Arc::new(validator),
        on_heartbeat: None,
    })
    .with_verification_contract(Some(VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        must_touch_globs: vec!["src/workflow.zig".into()],
        must_not_modify_globs: vec!["src/client.zig".into()],
        verifications: vec![],
        behavioral_criteria: vec![],
    }));
    let (s, c) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn({
        let b = broker.clone();
        async move {
            let svc = b.serve(s).await.unwrap();
            let _ = svc.waiting().await;
        }
    });
    let (cr, mut cw) = tokio::io::split(c);
    let mut cr = tokio::io::BufReader::new(cr);
    let _ = initialize_mcp(&mut cw, &mut cr, "2026-07-28").await;

    let prop = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "feat: workflow change".into(),
        summary_md: "Merged origin/main cleanly".into(),
        evidence_md: "`zig build test` passed.".into(),
        merge_danger_md: "Low risk.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    });
    let resp = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0", "id": 90, "method": "tools/call",
            "params": { "name": "submit_proposal", "arguments": { "proposal": prop } }
        }),
    )
    .await;
    assert_ne!(
        resp["result"]["isError"],
        json!(true),
        "submit_proposal must accept Rework after merging origin/main: {resp}"
    );
    assert_eq!(broker.accepted_proposal(), Some(prop));

    drop(cw);
    drop(cr);
    let _ = srv.await;
}

#[tokio::test]
async fn host_mcp_broker_filters_tools_list_and_context_schema_by_role_while_failing_closed_on_direct_calls() {
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_700_000_000_000, 99),
        project_id: "proj-role-filter".into(),
        role: AgentTaskRole::AutomatedReview,
        state_dir: dir.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: vec![],
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(MockGuestFiles::new(vec![])),
        proposal_validator: Arc::new(ToggleableGitValidator::new()),
        on_heartbeat: None,
    });

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        if let Ok(svc) = broker.serve(server_io).await {
            let _ = svc.waiting().await;
        }
    });

    let (cr, mut cw) = tokio::io::split(client_io);
    let mut cr = BufReader::new(cr);
    let init = initialize_mcp(&mut cw, &mut cr, "2026-07-28").await;
    let instructions = init["result"]["instructions"]
        .as_str()
        .expect("server instructions");
    assert!(!instructions.contains("record_discovery"), "{instructions}");
    assert!(!instructions.contains("pr_threads"), "{instructions}");
    assert!(instructions.contains("issue_comments"), "{instructions}");
    assert!(instructions.contains("commits"), "{instructions}");

    let list_resp = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 2, "cold brake must only advertise get_context & submit_proposal: {names:?}");
    assert!(names.contains(&"get_context"));
    assert!(names.contains(&"submit_proposal"));
    assert!(!names.contains(&"record_discovery"));
    assert!(!names.contains(&"get_check_log"));
    assert!(!names.contains(&"stage_artifact"));

    let get_context_tool = tools
        .iter()
        .find(|t| t["name"] == "get_context")
        .expect("get_context tool");
    let desc = get_context_tool["description"].as_str().unwrap();
    assert!(desc.contains("issue_comments") && desc.contains("commits"), "{desc}");
    assert!(!desc.contains("pr_threads") && !desc.contains("discoveries") && !desc.contains("ci_health"), "{desc}");

    let schema_str = get_context_tool["inputSchema"].to_string();
    assert!(!schema_str.contains("pr_threads"), "schema leaked forbidden stream: {schema_str}");
    assert!(!schema_str.contains("discoveries"), "schema leaked forbidden stream: {schema_str}");
    assert!(!schema_str.contains("ci_health"), "schema leaked forbidden stream: {schema_str}");

    // Direct invocation of forbidden tool & stream MUST STILL fail closed with PermissionDenied!
    let denied_tool = send_jsonrpc(
        &mut cw,
        &mut cr,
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
                    "summary": "should be denied"
                }
            }
        }),
    )
    .await;
    let err_msg = denied_tool["error"]["message"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("PermissionDenied"),
        "direct call to hidden forbidden tool must still fail closed with PermissionDenied: {denied_tool}"
    );

    let denied_stream = send_jsonrpc(
        &mut cw,
        &mut cr,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "pr_threads" }
            }
        }),
    )
    .await;
    let stream_err = denied_stream["error"]["message"].as_str().unwrap_or("");
    assert!(
        stream_err.contains("PermissionDenied"),
        "direct call to forbidden stream must still fail closed with PermissionDenied: {denied_stream}"
    );

    drop(cw);
    drop(cr);
    let _ = srv.await;
}
