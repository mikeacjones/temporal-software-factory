use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tsf_adapters::github::{GitHubAppClient, GitHubError, HumanSurface};
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, GuestGitValidation, GuestProposalValidator, HostMcpBroker,
    HostMcpBrokerConfig,
};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, RunProposal};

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

#[derive(Default)]
struct MockSubIssueServerState {
    next_number: u64,
    issues: BTreeMap<u64, SubIssueSummary>,
    sub_issues_by_parent: BTreeMap<u64, Vec<u64>>,
    blocked_by_ids: BTreeMap<u64, Vec<u64>>,
    sub_issue_post_payloads: Vec<(u64, Value)>,
    blocked_by_post_payloads: Vec<(u64, Value)>,
    fail_next_sub_issue_rate_limit: bool,
}

async fn start_mock_subissue_github(state: Arc<Mutex<MockSubIssueServerState>>) -> String {
    let app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_subissues_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>| async move {
                    let guard = st.lock().unwrap();
                    let mut items: Vec<Value> = guard
                        .issues
                        .values()
                        .map(|iss| {
                            json!({
                                "id": iss.id,
                                "number": iss.number,
                                "title": iss.title,
                                "body": iss.body,
                                "state": iss.state,
                                "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    // Inject a synthetic PR row to verify PRs are filtered out of repo issues!
                    items.push(json!({
                        "id": 999_999u64,
                        "number": 888u64,
                        "title": "PR disguised in /issues",
                        "body": "",
                        "state": "open",
                        "labels": [],
                        "pull_request": { "url": "https://api.github.com/repos/o/r/pulls/888" }
                    }));
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    if guard.next_number < 101 {
                        guard.next_number = 101;
                    }
                    let number = guard.next_number;
                    guard.next_number += 1;
                    // Distinct database ID (`900_000 + number`) so tests fail immediately if `number` is passed as `id`!
                    let db_id = 900_000 + number;
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    let issue_body = body["body"].as_str().unwrap_or("").to_string();
                    let labels: Vec<String> = body["labels"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let summary = SubIssueSummary {
                        id: db_id,
                        number,
                        title: title.clone(),
                        body: issue_body.clone(),
                        state: "open".into(),
                        labels: labels.clone(),
                    };
                    guard.issues.insert(number, summary);
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": db_id,
                            "number": number,
                            "title": title,
                            "body": issue_body,
                            "state": "open",
                            "labels": labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}",
            patch(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let Some(entry) = guard.issues.get_mut(&number) else {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "not found"})),
                        );
                    };
                    if let Some(t) = body["title"].as_str() {
                        entry.title = t.to_string();
                    }
                    if let Some(b) = body["body"].as_str() {
                        entry.body = b.to_string();
                    }
                    let cloned = entry.clone();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": cloned.id,
                            "number": cloned.number,
                            "title": cloned.title,
                            "body": cloned.body,
                            "state": cloned.state,
                            "labels": cloned.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{parent}/sub_issues",
            get(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>,
                 AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let sub_ids = guard
                        .sub_issues_by_parent
                        .get(&parent)
                        .cloned()
                        .unwrap_or_default();
                    let items: Vec<Value> = sub_ids
                        .into_iter()
                        .filter_map(|db_id| guard.issues.values().find(|i| i.id == db_id))
                        .map(|iss| {
                            json!({
                                "id": iss.id,
                                "number": iss.number,
                                "title": iss.title,
                                "body": iss.body,
                                "state": iss.state,
                                "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>,
                 AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    if guard.fail_next_sub_issue_rate_limit {
                        guard.fail_next_sub_issue_rate_limit = false;
                        return (
                            StatusCode::FORBIDDEN,
                            [(header::RETRY_AFTER, HeaderValue::from_static("7"))],
                            Json(json!({"message": "You have exceeded a secondary rate limit"})),
                        )
                            .into_response();
                    }
                    guard.sub_issue_post_payloads.push((parent, body.clone()));
                    let sub_id = body["sub_issue_id"].as_u64().unwrap_or(0);
                    if !guard.issues.values().any(|i| i.id == sub_id) {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "sub_issue_id database ID not found (did caller pass issue.number instead of issue.id?)"})),
                        )
                            .into_response();
                    }
                    let list = guard.sub_issues_by_parent.entry(parent).or_default();
                    if list.contains(&sub_id) {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"message": "Issue is already a sub-issue of this parent"})),
                        )
                            .into_response();
                    }
                    list.push(sub_id);
                    (StatusCode::CREATED, Json(json!({"sub_issue_id": sub_id}))).into_response()
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{child}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>,
                 AxumPath((_o, _r, child)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let blocker_ids = guard
                        .blocked_by_ids
                        .get(&child)
                        .cloned()
                        .unwrap_or_default();
                    let items: Vec<Value> = blocker_ids
                        .into_iter()
                        .filter_map(|db_id| guard.issues.values().find(|i| i.id == db_id))
                        .map(|iss| {
                            json!({
                                "id": iss.id,
                                "number": iss.number,
                                "title": iss.title,
                                "body": iss.body,
                                "state": iss.state,
                                "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockSubIssueServerState>>>,
                 AxumPath((_o, _r, child)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    guard.blocked_by_post_payloads.push((child, body.clone()));
                    let blocker_db_id = body["issue_id"].as_u64().unwrap_or(0);
                    if !guard.issues.values().any(|i| i.id == blocker_db_id) {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "issue_id database ID not found (did caller pass issue.number instead of issue.id?)"})),
                        )
                            .into_response();
                    }
                    let list = guard.blocked_by_ids.entry(child).or_default();
                    if list.contains(&blocker_db_id) {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"message": "Dependency already exists"})),
                        )
                            .into_response();
                    }
                    list.push(blocker_db_id);
                    (
                        StatusCode::CREATED,
                        Json(json!({"issue_id": blocker_db_id})),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn github_subissues_adapter_uses_database_issue_ids_handles_idempotent_422_and_maps_secondary_rate_limit()
{
    let state = Arc::new(Mutex::new(MockSubIssueServerState::default()));
    let base_url = start_mock_subissue_github(Arc::clone(&state)).await;

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_id: 1,
            app_slug: "tsf-factory".into(),
            installation_id: 2,
            private_key_keychain_account: "gh-pem".into(),
            webhook_secret_keychain_account: "wh-sec".into(),
        },
    );
    let client = GitHubAppClient::new(apps, secrets)
        .unwrap()
        .with_api_base_url(&base_url);

    // 1. Create two child issues; verify distinct database `id` (`900_101`, `900_102`) vs `number` (`101`, `102`).
    let child_a = client
        .create_sub_issue_ticket(
            "mikeacjones",
            "demo",
            "Slice A",
            "<!-- tsf-decompose: parent=49 node=slice-a -->\nBody A",
            &["tsf:intake".to_string()],
        )
        .await
        .expect("create child A");
    assert_eq!(child_a.number, 101);
    assert_eq!(child_a.id, 900_101);

    let child_b = client
        .create_sub_issue_ticket(
            "mikeacjones",
            "demo",
            "Slice B",
            "<!-- tsf-decompose: parent=49 node=slice-b -->\nBody B",
            &["tsf:intake".to_string()],
        )
        .await
        .expect("create child B");
    assert_eq!(child_b.number, 102);
    assert_eq!(child_b.id, 900_102);

    // 2. Secondary rate-limit HTTP 403 + Retry-After: 7 maps to GitHubError::RateLimited.
    state.lock().unwrap().fail_next_sub_issue_rate_limit = true;
    let err = client
        .add_sub_issue_link("mikeacjones", "demo", 49, child_a.id)
        .await
        .expect_err("expected secondary rate limit");
    match err {
        GitHubError::RateLimited { retry_after, .. } => {
            assert_eq!(retry_after, Duration::from_secs(7));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // 3. Link Sub-issues using numeric database `issue.id` (900_101 & 900_102); repeat call is 422-idempotent!
    client
        .add_sub_issue_link("mikeacjones", "demo", 49, child_a.id)
        .await
        .expect("link sub-issue A");
    client
        .add_sub_issue_link("mikeacjones", "demo", 49, child_a.id)
        .await
        .expect("idempotent re-link sub-issue A (422 already exists)");
    client
        .add_sub_issue_link("mikeacjones", "demo", 49, child_b.id)
        .await
        .expect("link sub-issue B");

    let listed_subs = client
        .list_sub_issues("mikeacjones", "demo", 49)
        .await
        .expect("list sub-issues");
    assert_eq!(listed_subs.len(), 2);
    assert_eq!(listed_subs[0].id, 900_101);
    assert_eq!(listed_subs[1].id, 900_102);

    // 4. Wire native `blocked_by` edge (`#102` blocked by `900_101`); repeat call is 422-idempotent!
    client
        .add_blocked_by_dependency("mikeacjones", "demo", child_b.number, child_a.id)
        .await
        .expect("wire blocked_by edge");
    client
        .add_blocked_by_dependency("mikeacjones", "demo", child_b.number, child_a.id)
        .await
        .expect("idempotent re-wire blocked_by edge (422 already exists)");

    let blockers = client
        .list_blocked_by_dependencies("mikeacjones", "demo", child_b.number)
        .await
        .expect("list blocked_by dependencies");
    assert_eq!(blockers.len(), 1);
    assert_eq!(blockers[0].id, 900_101);
    assert_eq!(blockers[0].number, 101);

    // 5. Update issue ticket & list repo issues (filtering out PR rows!).
    let updated = client
        .update_issue_ticket(
            "mikeacjones",
            "demo",
            child_a.number,
            "Slice A (Updated)",
            "<!-- tsf-decompose: parent=49 node=slice-a -->\nUpdated Body A",
        )
        .await
        .expect("update child A");
    assert_eq!(updated.title, "Slice A (Updated)");

    let repo_issues = client
        .list_repo_issues_detailed("mikeacjones", "demo")
        .await
        .expect("list repo issues detailed");
    assert_eq!(repo_issues.len(), 2, "must exclude pull_request rows");

    let guard = state.lock().unwrap();
    assert_eq!(
        guard.sub_issue_post_payloads[0].1["sub_issue_id"],
        json!(900_101u64)
    );
    assert_eq!(
        guard.blocked_by_post_payloads[0].1["issue_id"],
        json!(900_101u64)
    );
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

struct ReadOnlyProposalValidator;
impl GuestProposalValidator for ReadOnlyProposalValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(GuestGitValidation {
                working_tree_clean: true,
                dirty_files: Vec::new(),
                has_commits_ahead_of_base: false,
                changed_paths: Vec::new(),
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
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(&resp_line).unwrap()
}

#[tokio::test]
async fn host_mcp_broker_submit_proposal_validates_decompose_plan_in_turn() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_400_000_000, 49),
        project_id: "tsf".into(),
        role: AgentTaskRole::Decompose,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 4,
        immutable_globs: Vec::new(),
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(NoopGuestFiles),
        proposal_validator: Arc::new(ReadOnlyProposalValidator),
        on_heartbeat: None,
    });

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

    // 1. Missing VerificationContract / empty checks rejected in-turn with `isError: true`.
    let bad_resp = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "decompose_plan",
                        "children": [
                            {
                                "id": "slice-1",
                                "title": "Slice 1",
                                "body_md": "Missing contract",
                                "depends_on": []
                            }
                        ]
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(bad_resp["result"]["isError"], json!(true));
    assert!(broker.accepted_proposal().is_none());

    // 2. Valid contract-stamped acyclic DAG accepted in-turn.
    let ok_resp = send_jsonrpc(
        &mut write_half,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "decompose_plan",
                        "rationale_md": "Two vertical slices",
                        "children": [
                            {
                                "id": "slice-1",
                                "title": "Slice 1",
                                "body_md": "Define public seam",
                                "depends_on": [],
                                "contract": {
                                    "expected_change_kind": "new_feature",
                                    "verifications": [
                                        { "name": "test-1", "cmd": "cargo test slice_1", "tier": "hermetic" }
                                    ],
                                    "must_touch_globs": ["src/slice1.rs"],
                                    "behavioral_criteria": ["Positive: exports seam", "Negative: zero panics"]
                                }
                            },
                            {
                                "id": "slice-2",
                                "title": "Slice 2",
                                "body_md": "Wire consumer",
                                "depends_on": ["slice-1"],
                                "contract": {
                                    "expected_change_kind": "new_feature",
                                    "verifications": [
                                        { "name": "test-2", "cmd": "cargo test slice_2", "tier": "hermetic" }
                                    ],
                                    "must_touch_globs": ["src/slice2.rs"],
                                    "behavioral_criteria": ["Positive: consumes slice-1", "Negative: preserves backwards compat"]
                                }
                            }
                        ]
                    }
                }
            }
        }),
    )
    .await;
    assert!(ok_resp["result"]["isError"].is_null() || ok_resp["result"]["isError"] == json!(false));
    match broker.accepted_proposal().expect("accepted proposal") {
        RunProposal::DecomposePlan(plan) => assert_eq!(plan.children.len(), 2),
        other => panic!("expected DecomposePlan, got {other:?}"),
    }
}
