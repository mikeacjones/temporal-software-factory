use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, GuestGitValidation, GuestProposalValidator, HostMcpBroker,
    HostMcpBrokerConfig,
};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

struct NoopGuestFiles;
impl GuestFileReader for NoopGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move { Err(format!("not found: {guest_path}")) })
    }
}

struct MutableGitValidator {
    has_commits: Mutex<bool>,
    changed_paths: Mutex<Vec<String>>,
}

impl GuestProposalValidator for MutableGitValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async move {
            Ok(GuestGitValidation {
                working_tree_clean: true,
                dirty_files: Vec::new(),
                has_commits_ahead_of_base: *self.has_commits.lock().unwrap(),
                changed_paths: self.changed_paths.lock().unwrap().clone(),
                modified_tsf_toml: None,
            })
        })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        _repo: &'a str,
        _path: &'a str,
        _start_line: i64,
        _end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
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
    assert!(n > 0);
    serde_json::from_str(&resp_line).unwrap()
}

#[tokio::test]
async fn ratchet_broker_enforces_immutable_globs_and_accepts_candidate_and_noop() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let validator = Arc::new(MutableGitValidator {
        has_commits: Mutex::new(true),
        changed_paths: Mutex::new(vec!["scripts/bench.sh".into(), "src/fast.zig".into()]),
    });

    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_770_000_000_000, 7),
        project_id: "temporal-sdk-zig".into(),
        role: AgentTaskRole::Ratchet,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 4,
        immutable_globs: vec![".tsf.toml".into(), "scripts/bench.sh".into()],
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(NoopGuestFiles),
        proposal_validator: Arc::clone(&validator) as Arc<dyn GuestProposalValidator>,
        on_heartbeat: None,
    });

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let broker_srv = broker.clone();
    let _srv = tokio::spawn(async move {
        let running = broker_srv.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });

    let (read_half, mut writer) = tokio::io::split(client_io);
    let mut reader = BufReader::new(read_half);

    let _init = send_jsonrpc(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }),
    )
    .await;
    let mut notif = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))
    .unwrap();
    notif.push('\n');
    writer.write_all(notif.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();

    // 1. Candidate touching immutable script must be rejected in-turn with ForbiddenPath.
    let bad_resp = send_jsonrpc(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "climb_outcome",
                        "status": "candidate",
                        "hypothesis": "tune benchmark script",
                        "code_change": {
                            "pr_title": "perf: tune fast path",
                            "summary_md": "Summary",
                            "evidence_md": "Evidence",
                            "merge_danger_md": "Low",
                            "change_kind": "chore"
                        }
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(bad_resp["result"]["isError"], true);
    let err_txt = bad_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_txt.contains("ForbiddenPath"), "got: {err_txt}");

    // 2. Candidate touching only mutable paths succeeds.
    *validator.changed_paths.lock().unwrap() = vec!["src/fast.zig".into()];
    let good_resp = send_jsonrpc(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "climb_outcome",
                        "status": "candidate",
                        "hypothesis": "reuse stack buffer in fast path",
                        "code_change": {
                            "pr_title": "perf: reuse stack buffer",
                            "summary_md": "Summary",
                            "evidence_md": "Evidence",
                            "merge_danger_md": "Low",
                            "change_kind": "chore"
                        }
                    }
                }
            }
        }),
    )
    .await;
    assert_ne!(good_resp["result"]["isError"], true);
    assert!(broker.accepted_proposal().is_some());

    // 3. Noop succeeds even with zero commits ahead of base.
    *validator.has_commits.lock().unwrap() = false;
    *validator.changed_paths.lock().unwrap() = Vec::new();
    let noop_resp = send_jsonrpc(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "climb_outcome",
                        "status": "noop",
                        "hypothesis": "simd decode loop",
                        "reason": "no measurable gain above noise floor"
                    }
                }
            }
        }),
    )
    .await;
    assert_ne!(noop_resp["result"]["isError"], true);
}

#[tokio::test]
async fn github_app_client_closes_pull_request_and_posts_discard_comment() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests: Arc<Mutex<Vec<(String, String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_requests);

    let _srv = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let mut lines = req.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            seen_clone.lock().unwrap().push((method.clone(), path.clone(), body));

            let resp_body = if path.contains("/access_tokens") {
                json!({ "token": "ghs_test", "expires_at": "2099-01-01T00:00:00Z" }).to_string()
            } else if path.contains("/comments") {
                json!({ "id": 91 }).to_string()
            } else {
                json!({
                    "number": 44,
                    "title": "climb",
                    "body": "",
                    "draft": true,
                    "head": { "ref": "tsf/climb-perf-01jxyz01", "sha": "abc" },
                    "base": { "ref": "main", "sha": "base" }
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let key_dir = TempDir::new().unwrap();
    let priv_path = key_dir.path().join("app.pem");
    let status = std::process::Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa failed");
    assert!(status.success());
    let rsa_pem = std::fs::read(&priv_path).unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    store.set_secret("pem-mike", &rsa_pem).unwrap();
    let mut apps = std::collections::BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 1,
            installation_id: 2,
            private_key_keychain_account: "pem-mike".into(),
            webhook_secret_keychain_account: "sec-mike".into(),
        },
    );
    let client = GitHubAppClient::new(apps, store)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    client
        .close_pull_request("mikeacjones", "demo", 44, Some("Discarded below min_delta"))
        .await
        .unwrap();

    let reqs = seen_requests.lock().unwrap();
    assert!(reqs.iter().any(|(m, p, b)| {
        m == "PATCH" && p == "/repos/mikeacjones/demo/pulls/44" && b.contains("\"closed\"")
    }));
    assert!(reqs.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/repos/mikeacjones/demo/issues/44/comments"
            && b.contains("Discarded below min_delta")
    }));
}
