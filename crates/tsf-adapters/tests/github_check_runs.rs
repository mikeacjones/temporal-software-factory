use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::github::{
    CheckPublishSurface, CreateCheckRunRequest, GitHubAppClient, GitHubError,
    pinned_status_comment_marker,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::fault::CheckRunConclusion;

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
struct MockGitHubState {
    token_scopes: Vec<Value>,
    check_runs: Vec<Value>,
    comments: Vec<(u64, String)>,
    patched_comments: Vec<(u64, String)>,
    added_labels: Vec<Vec<String>>,
    rate_limit_next_check_run: bool,
}

#[tokio::test]
async fn github_client_creates_fresh_check_runs_upserts_pinned_comment_and_maps_429() {
    let state = Arc::new(Mutex::new(MockGitHubState::default()));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|State(st): State<Arc<Mutex<MockGitHubState>>>, Json(body): Json<Value>| async move {
                st.lock().unwrap().token_scopes.push(body);
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_test_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(|State(st): State<Arc<Mutex<MockGitHubState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                if g.rate_limit_next_check_run {
                    g.rate_limit_next_check_run = false;
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "17")],
                        Json(json!({"message": "secondary rate limit"})),
                    );
                }
                let id = 1000 + g.check_runs.len() as u64 + 1;
                g.check_runs.push(body);
                (
                    StatusCode::CREATED,
                    [("retry-after", "")],
                    Json(json!({
                        "id": id,
                        "html_url": format!("https://github.com/mikeacjones/demo/runs/{id}")
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<MockGitHubState>>>| async move {
                let comments: Vec<Value> = st
                    .lock()
                    .unwrap()
                    .comments
                    .iter()
                    .map(|(id, body)| json!({"id": id, "body": body}))
                    .collect();
                (StatusCode::OK, Json(json!(comments)))
            })
            .post(|State(st): State<Arc<Mutex<MockGitHubState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let id = 500 + g.comments.len() as u64 + 1;
                let text = body["body"].as_str().unwrap_or("").to_string();
                g.comments.push((id, text));
                (StatusCode::CREATED, Json(json!({"id": id})))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{comment_id}",
            patch(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_owner, _repo, comment_id)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    g.patched_comments.push((comment_id, text.clone()));
                    if let Some((_, existing)) = g.comments.iter_mut().find(|(id, _)| *id == comment_id) {
                        *existing = text;
                    }
                    (StatusCode::OK, Json(json!({"id": comment_id})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(|State(st): State<Arc<Mutex<MockGitHubState>>>, Json(body): Json<Value>| async move {
                let labels: Vec<String> = body["labels"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                st.lock().unwrap().added_labels.push(labels);
                (StatusCode::OK, Json(json!([])))
            }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let store = Arc::new(InMemorySecretStore::new());
    store
        .set_secret("pem-mike", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 42,
            installation_id: 99,
            private_key_keychain_account: "pem-mike".into(),
            webhook_secret_keychain_account: "wh-mike".into(),
        },
    );

    let client = GitHubAppClient::new(apps, store)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    // 1. Fresh Check Run creation (POST) + rerequested creates a SECOND distinct Check Run
    let r1 = client
        .create_check_run(
            "mikeacjones",
            "demo",
            &CreateCheckRunRequest {
                name: "tsf/check".into(),
                head_sha: "abc123".into(),
                status: "completed".into(),
                conclusion: Some(CheckRunConclusion::ActionRequired),
                external_id: Some("run/01AAA".into()),
                output_title: "Gate-0 CIRefused".into(),
                output_summary: "egress guard missing".into(),
                output_text: None,
            },
        )
        .await
        .expect("create first check run");
    assert_eq!(r1.id, 1001);

    let r2 = client
        .create_check_run(
            "mikeacjones",
            "demo",
            &CreateCheckRunRequest {
                name: "tsf/check".into(),
                head_sha: "abc123".into(),
                status: "completed".into(),
                conclusion: Some(CheckRunConclusion::Success),
                external_id: Some("run/01BBB".into()),
                output_title: "All checks passed".into(),
                output_summary: "2/2 steps passed".into(),
                output_text: None,
            },
        )
        .await
        .expect("create second check run on rerequest");
    assert_eq!(r2.id, 1002);

    // 2. HTTP 429 Retry-After maps to GitHubError::RateLimited(17s)
    state.lock().unwrap().rate_limit_next_check_run = true;
    let err = client
        .create_check_run(
            "mikeacjones",
            "demo",
            &CreateCheckRunRequest {
                name: "tsf/check".into(),
                head_sha: "abc123".into(),
                status: "completed".into(),
                conclusion: Some(CheckRunConclusion::Failure),
                external_id: None,
                output_title: "Fail".into(),
                output_summary: "fail".into(),
                output_text: None,
            },
        )
        .await
        .expect_err("expected rate limit");
    match err {
        GitHubError::RateLimited {
            status,
            retry_after,
            ..
        } => {
            assert_eq!(status, 429);
            assert_eq!(retry_after.as_secs(), 17);
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // 3. Pinned status comment: first call creates (POST), second call updates in place (PATCH)
    let wi_id = "workitem/mikeacjones/demo/pr/7";
    let c1 = client
        .upsert_pinned_status_comment("mikeacjones", "demo", 7, wi_id, "Running check...")
        .await
        .expect("create pinned comment");
    let c2 = client
        .upsert_pinned_status_comment("mikeacjones", "demo", 7, wi_id, "Check passed.")
        .await
        .expect("patch pinned comment");
    assert_eq!(c1, c2);

    // 4. Add labels
    client
        .add_labels(
            "mikeacjones",
            "demo",
            7,
            &["needs-human".into(), "tsf:fault".into()],
        )
        .await
        .expect("add labels");

    let st = state.lock().unwrap();
    assert_eq!(st.check_runs.len(), 2);
    assert_eq!(st.check_runs[0]["conclusion"], "action_required");
    assert_eq!(st.check_runs[1]["conclusion"], "success");
    assert_eq!(st.comments.len(), 1);
    assert!(st.comments[0].1.contains(&pinned_status_comment_marker(wi_id)));
    assert!(st.comments[0].1.contains("Check passed."));
    assert_eq!(st.patched_comments.len(), 1);
    assert_eq!(
        st.added_labels,
        vec![vec!["needs-human".to_string(), "tsf:fault".to_string()]]
    );
}
