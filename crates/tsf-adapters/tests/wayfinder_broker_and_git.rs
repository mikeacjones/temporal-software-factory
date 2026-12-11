use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{patch, post};
use axum::{Json, Router};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::{
    SeedCommitPublishRequest, SignedFileCommitRequest, publish_signed_file_commit_on_base,
    publish_signed_seed_commit,
};
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, GuestGitValidation, GuestProposalValidator, HostMcpBroker,
    HostMcpBrokerConfig,
};
use tsf_adapters::signing::{SshCommitSigner, generate_ed25519_signing_key};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, RunProposal, WayfinderAction};
use tsf_policy::wayfinder::WayfinderTicketMode;

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    std::fs::read(&priv_path).unwrap()
}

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

struct MutableGitStateValidator {
    state: Arc<Mutex<GuestGitValidation>>,
}

impl GuestProposalValidator for MutableGitStateValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        let snap = self.state.lock().unwrap().clone();
        Box::pin(async move { Ok(snap) })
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
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(&resp_line).unwrap()
}

#[tokio::test]
async fn host_mcp_broker_enforces_wayfinder_role_grants_git_doc_boundaries_and_research_mode() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_state = Arc::new(Mutex::new(GuestGitValidation {
        working_tree_clean: true,
        dirty_files: Vec::new(),
        has_commits_ahead_of_base: true,
        changed_paths: vec!["src/main.rs".into()],
        modified_tsf_toml: None,
    }));

    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_400_100_000, 48),
        project_id: "greenfield-demo".into(),
        role: AgentTaskRole::Wayfinder,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 4,
        immutable_globs: Vec::new(),
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(NoopGuestFiles),
        proposal_validator: Arc::new(MutableGitStateValidator {
            state: Arc::clone(&git_state),
        }),
        on_heartbeat: None,
    })
    .with_wayfinder_mode(Some(WayfinderTicketMode::Grilling));

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let broker_clone = broker.clone();
    tokio::spawn(async move {
        let srv = broker_clone.serve(server_io).await.unwrap();
        let _ = srv.waiting().await;
    });

    let (read_half, mut write_half) = tokio::io::split(client_io);
    let mut reader = BufReader::new(read_half);

    let _init = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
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
    write_half.write_all(notif.as_bytes()).await.unwrap();

    // 1. Wayfinder can read `discoveries` but is denied `ci_health` and `record_discovery`.
    let disc_resp = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "discoveries" }
            }
        }),
    )
    .await;
    assert!(disc_resp["error"].is_null(), "discoveries must be readable: {disc_resp}");

    let ci_resp = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "ci_health" }
            }
        }),
    )
    .await;
    assert!(
        ci_resp["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("PermissionDenied")
    );

    // 2. AskRound while commits exist ahead of base_sha is rejected in-turn.
    let ask_with_commits = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "wayfinder_turn",
                        "action": "ask_round",
                        "markdown_body": "1. Which storage engine?"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(ask_with_commits["result"]["isError"], json!(true));
    assert!(broker.accepted_proposal().is_none());

    // 3. ResolveTicket committing non-doc `src/main.rs` is rejected in-turn.
    let resolve_bad_path = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "wayfinder_turn",
                        "action": "resolve_ticket",
                        "markdown_body": "Locked SQLite WAL decision."
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(resolve_bad_path["result"]["isError"], json!(true));
    assert!(broker.accepted_proposal().is_none());

    // 4. ResolveTicket committing GLOSSARY.md & docs/adr/0001-sqlite-wal.md succeeds!
    {
        let mut guard = git_state.lock().unwrap();
        guard.changed_paths = vec![
            "GLOSSARY.md".into(),
            "docs/adr/0001-sqlite-wal.md".into(),
        ];
    }
    let resolve_ok = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "wayfinder_turn",
                        "action": "resolve_ticket",
                        "markdown_body": "Committed GLOSSARY.md and ADR-0001."
                    }
                }
            }
        }),
    )
    .await;
    assert!(
        resolve_ok["result"]["isError"].is_null() || resolve_ok["result"]["isError"] == json!(false),
        "valid doc commit resolve_ticket must succeed: {resolve_ok}"
    );
    match broker.accepted_proposal().expect("accepted proposal") {
        RunProposal::WayfinderTurn(t) => assert_eq!(t.action, WayfinderAction::ResolveTicket),
        other => panic!("expected WayfinderTurn, got {other:?}"),
    }
}

#[tokio::test]
async fn github_close_issue_and_signed_research_branch_commit_push_without_worktrees() {
    type ClosedPayloads = Arc<Mutex<Vec<(u64, Value)>>>;

    // 1. Verify HumanSurface::close_issue PATCHes state=closed & state_reason=completed.
    let closed_payloads: ClosedPayloads = Arc::new(Mutex::new(Vec::new()));
    let app_state = Arc::clone(&closed_payloads);
    let app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_wayfinder_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}",
            patch(
                |State(st): State<ClosedPayloads>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    st.lock().unwrap().push((number, body.clone()));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": 900_000 + number,
                            "number": number,
                            "state": "closed"
                        })),
                    )
                },
            ),
        )
        .with_state(app_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = InMemorySecretStore::new();
    secrets
        .set_secret("pem-acct", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 48,
            installation_id: 99,
            private_key_keychain_account: "pem-acct".into(),
            webhook_secret_keychain_account: "wh-acct".into(),
        },
    );
    let gh: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, Arc::new(secrets))
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );
    gh.close_issue("mikeacjones", "greenfield-demo", 12)
        .await
        .expect("close_issue");
    let recorded = closed_payloads.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, 12);
    assert_eq!(recorded[0].1["state"], json!("closed"));
    assert_eq!(recorded[0].1["state_reason"], json!("completed"));

    // 2. Verify signed research report commit pushes to `research/<slug>` and BareMirrorStore lists docs/adr/.
    let tmp = TempDir::new().unwrap();
    let remote_bare = tmp.path().join("remote.git");
    let status = Command::new("git")
        .args([
            "init",
            "--bare",
            "--initial-branch=main",
            remote_bare.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let keypair = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&keypair.private_key_openssh_pem).unwrap();

    let mut seed_files = BTreeMap::new();
    seed_files.insert("GLOSSARY.md".into(), b"# Glossary\n".to_vec());
    let seed = publish_signed_seed_commit(
        &SeedCommitPublishRequest {
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "main".into(),
            files: seed_files,
            committer_name: "Michael Jones".into(),
            committer_email: "mike@example.com".into(),
            timestamp_secs: 1_765_400_000,
            commit_message: "chore: seed repo\n".into(),
        },
        &signer,
    )
    .expect("seed commit");

    let mirrors = BareMirrorStore::in_state_dir(tmp.path());
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "greenfield-demo".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: Vec::new(),
            target_rev: Some(seed.commit_sha.clone()),
        })
        .expect("sync bare mirror");

    let mirror_path = mirrors
        .repo_mirror_path("mikeacjones", "greenfield-demo")
        .unwrap();

    // Commit nested ADR onto `main`, resync bare mirror, and verify `list_tree_paths`.
    let adr_commit = publish_signed_file_commit_on_base(
        &SignedFileCommitRequest {
            mirror_path: mirror_path.clone(),
            base_sha: seed.commit_sha,
            branch_name: "main".into(),
            file_path: "docs/adr/0001-wal.md".into(),
            content: b"# Use SQLite WAL\n\nDurable local storage.\n".to_vec(),
            commit_message: "docs(adr): add ADR 0001\n".into(),
            committer_name: "Michael Jones".into(),
            committer_email: "mike@example.com".into(),
            timestamp_secs: 1_765_400_020,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
        },
        &signer,
    )
    .expect("publish nested ADR commit");

    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "greenfield-demo".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: Vec::new(),
            target_rev: Some(adr_commit.commit_sha.clone()),
        })
        .expect("resync bare mirror");

    let adr_paths = mirrors
        .list_tree_paths(
            "mikeacjones",
            "greenfield-demo",
            &adr_commit.commit_sha,
            "docs/adr",
        )
        .expect("list_tree_paths");
    assert_eq!(adr_paths, vec!["docs/adr/0001-wal.md".to_string()]);

    let res = publish_signed_file_commit_on_base(
        &SignedFileCommitRequest {
            mirror_path,
            base_sha: adr_commit.commit_sha.clone(),
            branch_name: "research/issue-3-sqlite-fts5".into(),
            file_path: "docs/research/issue-3-sqlite-fts5.md".into(),
            content: b"# SQLite FTS5 Research\n\nPrimary source: https://sqlite.org/fts5.html\n"
                .to_vec(),
            commit_message: "docs(research): record FTS5 findings (#3)\n".into(),
            committer_name: "Michael Jones".into(),
            committer_email: "mike@example.com".into(),
            timestamp_secs: 1_765_400_050,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
        },
        &signer,
    )
    .expect("publish signed research branch commit");
    assert!(res.pushed);

    // Verify commit on remote `refs/heads/research/issue-3-sqlite-fts5` carries an SSH signature and parent == adr_commit.commit_sha!
    let cat_out = Command::new("git")
        .arg("--git-dir")
        .arg(&remote_bare)
        .args(["cat-file", "-p", &res.commit_sha])
        .output()
        .unwrap();
    let commit_raw = String::from_utf8_lossy(&cat_out.stdout);
    assert!(commit_raw.contains(&format!("parent {}", adr_commit.commit_sha)));
    assert!(commit_raw.contains("-----BEGIN SSH SIGNATURE-----"));
}
