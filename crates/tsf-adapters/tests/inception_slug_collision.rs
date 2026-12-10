use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github_inception::{InceptionGitHubSurface, LiveInceptionProposalValidator};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, HostMcpBroker, HostMcpBrokerConfig,
};
use tsf_policy::config::{GitHubAppConfig, ProjectsConfig};
use tsf_policy::id::RunId;
use tsf_policy::inception::{InceptionOwner, build_inception_project_entry};
use tsf_policy::mcp::{AgentTaskRole, InceptionSlugsProposal, RunProposal, SlugOption};

struct EmptyGuestFiles;

impl GuestFileReader for EmptyGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        Box::pin(async move { Err(format!("unexpected guest file read: {guest_path}")) })
    }
}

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

#[derive(Default)]
struct MockInceptionGitHubState {
    existing_repos: BTreeSet<String>,
    probed_repos: Vec<String>,
    token_requests_with_repo_filter: usize,
}

#[tokio::test]
async fn live_inception_validator_rejects_github_and_registry_collisions_in_turn_then_accepts_3_available_slugs()
 {
    let state = Arc::new(Mutex::new(MockInceptionGitHubState {
        existing_repos: BTreeSet::from(["existing-on-github".to_string()]),
        probed_repos: Vec::new(),
        token_requests_with_repo_filter: 0,
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(
                |State(st): State<Arc<Mutex<MockInceptionGitHubState>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if let Some(repos) = body.get("repositories").and_then(Value::as_array)
                        && !repos.is_empty()
                    {
                        g.token_requests_with_repo_filter += 1;
                        // Simulate real GitHub 422 when downscoping an installation token to a nonexistent repo!
                        for r in repos.iter().filter_map(Value::as_str) {
                            if !g.existing_repos.contains(r) {
                                return (
                                    StatusCode::UNPROCESSABLE_ENTITY,
                                    Json(json!({
                                        "message": "There is at least one repository that does not exist or is not accessible to the parent installation."
                                    })),
                                );
                            }
                        }
                    }
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "token": "ghs_inception_probe_token",
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(
                |State(st): State<Arc<Mutex<MockInceptionGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let mut g = st.lock().unwrap();
                    g.probed_repos.push(format!("{owner}/{repo}"));
                    if g.existing_repos.contains(&repo) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id": 1,
                                "name": repo,
                                "full_name": format!("{owner}/{repo}"),
                                "private": true
                            })),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "Not Found"})),
                        )
                    }
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::default());
    secrets
        .set_secret("gh-app-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 99,
            app_slug: "tsf-factory".into(),
            installation_id: 777,
            private_key_keychain_account: "gh-app-mikeacjones".into(),
            webhook_secret_keychain_account: "wh-mikeacjones".into(),
        },
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    // Verify direct `repo_exists` seam first.
    assert!(
        gh_client
            .repo_exists("mikeacjones", "existing-on-github")
            .await
            .unwrap()
    );
    assert!(
        !gh_client
            .repo_exists("mikeacjones", "fresh-slug-a")
            .await
            .unwrap()
    );
    assert_eq!(
        state.lock().unwrap().token_requests_with_repo_filter,
        0,
        "repo_exists must use installation-wide token scope so nonexistent slugs never trigger 422"
    );

    // Write `projects.toml` with an already-enrolled local repo `enrolled-locally`.
    let state_dir = TempDir::new().unwrap();
    let mut projects_cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    projects_cfg
        .upsert_project(build_inception_project_entry(
            InceptionOwner::Mikeacjones,
            "enrolled-locally",
        ))
        .unwrap();
    std::fs::write(
        state_dir.path().join("projects.toml"),
        projects_cfg.to_toml_string().unwrap(),
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let validator = Arc::new(LiveInceptionProposalValidator::new(
        InceptionOwner::Mikeacjones,
        state_dir.path().to_path_buf(),
        gh_client as Arc<dyn InceptionGitHubSurface>,
    ));

    let run_id = RunId::from_parts(1_765_000_000_000, 42);
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id,
        project_id: "_inception".into(),
        role: AgentTaskRole::Inception,
        state_dir: state_dir.path().to_path_buf(),
        max_screenshots: 0,
        immutable_globs: Vec::new(),
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(EmptyGuestFiles),
        proposal_validator: validator,
        on_heartbeat: None,
    });

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let broker_clone = broker.clone();
    let server_task = tokio::spawn(async move {
        let srv = broker_clone.serve(server_io).await.unwrap();
        let _ = srv.waiting().await;
    });
    let (read_half, mut writer) = tokio::io::split(client_io);
    let mut reader = BufReader::new(read_half);

    let _ = send_jsonrpc(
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
    let init_notif = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    );
    writer.write_all(init_notif.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();

    // 1. First attempt has collisions both on GitHub (`existing-on-github`) and in `projects.toml` (`enrolled-locally`).
    let first_res = send_jsonrpc(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": RunProposal::InceptionSlugs(InceptionSlugsProposal {
                        candidates: vec![
                            SlugOption {
                                slug: "existing-on-github".into(),
                                rationale: "Collides with live GitHub repository.".into(),
                            },
                            SlugOption {
                                slug: "enrolled-locally".into(),
                                rationale: "Collides with enrolled projects.toml project.".into(),
                            },
                            SlugOption {
                                slug: "fresh-slug-a".into(),
                                rationale: "Available candidate A.".into(),
                            },
                        ],
                        summary_md: "Initial candidates with collisions.".into(),
                    })
                }
            }
        }),
    )
    .await;
    assert_eq!(first_res["result"]["isError"], json!(true));
    let err_text = first_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        err_text.contains("existing-on-github"),
        "expected GitHub collision details, got: {err_text}"
    );
    assert!(
        err_text.contains("enrolled-locally"),
        "expected projects.toml collision details, got: {err_text}"
    );
    assert!(broker.accepted_proposal().is_none());

    // 2. Agent replaces colliding slugs in-turn and resubmits 3 available candidates.
    let second_res = send_jsonrpc(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": RunProposal::InceptionSlugs(InceptionSlugsProposal {
                        candidates: vec![
                            SlugOption {
                                slug: "fresh-slug-a".into(),
                                rationale: "Available candidate A.".into(),
                            },
                            SlugOption {
                                slug: "fresh-slug-b".into(),
                                rationale: "Available candidate B.".into(),
                            },
                            SlugOption {
                                slug: "fresh-slug-c".into(),
                                rationale: "Available candidate C.".into(),
                            },
                        ],
                        summary_md: "Three verified collision-free candidates.".into(),
                    })
                }
            }
        }),
    )
    .await;
    assert_ne!(
        second_res["result"]["isError"],
        json!(true),
        "expected clean 3-slug proposal to succeed, got: {second_res}"
    );

    match broker.accepted_proposal() {
        Some(RunProposal::InceptionSlugs(p)) => {
            let slugs: Vec<&str> = p.candidates.iter().map(|c| c.slug.as_str()).collect();
            assert_eq!(slugs, vec!["fresh-slug-a", "fresh-slug-b", "fresh-slug-c"]);
        }
        other => panic!("expected accepted InceptionSlugs proposal, got: {other:?}"),
    }

    let probed = state.lock().unwrap().probed_repos.clone();
    assert!(probed.contains(&"mikeacjones/fresh-slug-a".to_string()));
    assert!(probed.contains(&"mikeacjones/fresh-slug-b".to_string()));
    assert!(probed.contains(&"mikeacjones/fresh-slug-c".to_string()));

    drop(writer);
    server_task.abort();
    server_handle.abort();
}
