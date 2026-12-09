use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::github::{
    CreatePullRequestRequest, GitHubAppClient, ImplementGitHubSurface,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_policy::config::GitHubAppConfig;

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
struct MockImplementGitHubState {
    blocked_by_items: Vec<Value>,
    blocked_by_returns_404: bool,
    summary_blocked_by: u32,
    branch_shas: BTreeMap<String, String>,
    prs: Vec<Value>,
    comments: Vec<Value>,
    added_labels: Vec<String>,
    removed_labels: Vec<String>,
    requested_reviewers_calls: u32,
}

#[tokio::test]
async fn github_implement_surface_reads_issues_blockers_opens_silent_draft_pr_and_manages_labels() {
    let state = Arc::new(Mutex::new(MockImplementGitHubState {
        blocked_by_items: vec![
            json!({"number": 10, "state": "open"}),
            json!({"number": 11, "state": "closed"}),
            json!({"number": 12, "state": "open"}),
        ],
        blocked_by_returns_404: false,
        summary_blocked_by: 2,
        branch_shas: BTreeMap::from([("main".into(), "1111111111111111111111111111111111111111".into())]),
        comments: vec![
            json!({
                "id": 101,
                "body": "<!-- tsf-status-comment: workitem=workitem/mikeacjones/demo/issue/42 -->\n\nold status",
                "user": {"login": "tsf-factory[bot]", "type": "Bot"}
            }),
            json!({
                "id": 102,
                "body": "Clarification from human",
                "user": {"login": "mikeacjones", "type": "User"}
            }),
        ],
        ..Default::default()
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_impl_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                let g = st.lock().unwrap();
                (
                    StatusCode::OK,
                    Json(json!({
                        "number": num,
                        "title": "Add widget validator",
                        "body": "Validate widget inputs.",
                        "state": "open",
                        "labels": [{"name": "tsf:ready"}],
                        "issue_dependencies_summary": {
                            "blocked_by": g.summary_blocked_by,
                            "blocking": 0
                        }
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>| async move {
                let g = st.lock().unwrap();
                if g.blocked_by_returns_404 {
                    return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})));
                }
                (StatusCode::OK, Json(json!(g.blocked_by_items)))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.comments)))
            })
            .post(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let id = 200 + g.comments.len() as u64;
                g.comments.push(json!({
                    "id": id,
                    "body": body["body"],
                    "user": {"login": "tsf-factory[bot]", "type": "Bot"}
                }));
                (StatusCode::CREATED, Json(json!({"id": id})))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{cid}",
            patch(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, AxumPath((_o, _r, cid)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                for c in &mut g.comments {
                    if c["id"].as_u64() == Some(cid) {
                        c["body"] = body["body"].clone();
                    }
                }
                (StatusCode::OK, Json(json!({"id": cid})))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{*branch}",
            get(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                let g = st.lock().unwrap();
                if let Some(sha) = g.branch_shas.get(&branch) {
                    (StatusCode::OK, Json(json!({"ref": format!("refs/heads/{branch}"), "object": {"sha": sha}})))
                } else {
                    (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, Query(q): Query<BTreeMap<String, String>>| async move {
                let g = st.lock().unwrap();
                let head_filter = q.get("head").cloned().unwrap_or_default();
                let matching: Vec<Value> = g
                    .prs
                    .iter()
                    .filter(|pr| {
                        let br = pr["head"]["ref"].as_str().unwrap_or("");
                        head_filter.ends_with(&format!(":{br}"))
                    })
                    .cloned()
                    .collect();
                (StatusCode::OK, Json(json!(matching)))
            })
            .post(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let num = 19 + g.prs.len() as u64;
                let pr = json!({
                    "number": num,
                    "title": body["title"],
                    "body": body["body"],
                    "draft": body["draft"].as_bool().unwrap_or(false),
                    "html_url": format!("https://github.com/mikeacjones/demo/pull/{num}"),
                    "head": {
                        "ref": body["head"],
                        "sha": "2222222222222222222222222222222222222222"
                    },
                    "base": {
                        "ref": body["base"],
                        "sha": "1111111111111111111111111111111111111111"
                    },
                    "requested_reviewers": []
                });
                g.prs.push(pr.clone());
                (StatusCode::CREATED, Json(pr))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}",
            patch(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, AxumPath((_o, _r, pr_num)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                for pr in &mut g.prs {
                    if pr["number"].as_u64() == Some(pr_num) {
                        if let Some(t) = body.get("title") {
                            pr["title"] = t.clone();
                        }
                        if let Some(b) = body.get("body") {
                            pr["body"] = b.clone();
                        }
                        return (StatusCode::OK, Json(pr.clone()));
                    }
                }
                (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/requested_reviewers",
            post(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>| async move {
                st.lock().unwrap().requested_reviewers_calls += 1;
                (StatusCode::CREATED, Json(json!({})))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                if let Some(arr) = body["labels"].as_array() {
                    for l in arr {
                        if let Some(s) = l.as_str() {
                            g.added_labels.push(s.to_string());
                        }
                    }
                }
                (StatusCode::OK, Json(json!([])))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels/{label}",
            delete(|State(st): State<Arc<Mutex<MockImplementGitHubState>>>, AxumPath((_o, _r, _n, label)): AxumPath<(String, String, u64, String)>| async move {
                let mut g = st.lock().unwrap();
                if label == "already-gone" {
                    return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})));
                }
                g.removed_labels.push(label);
                (StatusCode::OK, Json(json!([])))
            }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 123,
            app_slug: "tsf-factory".into(),
            installation_id: 456,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    let client = GitHubAppClient::new(apps, secrets)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    // 1. Issue & open blockers check (2 open out of 3 dependencies)
    let issue = client.get_issue("mikeacjones", "demo", 42).await.unwrap();
    assert_eq!(issue.title, "Add widget validator");
    assert_eq!(issue.labels, vec!["tsf:ready".to_string()]);
    assert_eq!(
        client.count_open_blockers("mikeacjones", "demo", 42).await.unwrap(),
        2
    );

    // Fallback to issue_dependencies_summary when dependencies endpoint returns 404
    state.lock().unwrap().blocked_by_returns_404 = true;
    assert_eq!(
        client.count_open_blockers("mikeacjones", "demo", 42).await.unwrap(),
        2
    );

    // 2. Comments listing (preserves bot vs human flag)
    let comments = client
        .list_issue_comments("mikeacjones", "demo", 42)
        .await
        .unwrap();
    assert_eq!(comments.len(), 2);
    assert!(comments[0].is_bot);
    assert!(!comments[1].is_bot);

    // 3. Branch tip SHA lookup
    assert_eq!(
        client
            .get_branch_sha("mikeacjones", "demo", "main")
            .await
            .unwrap()
            .as_deref(),
        Some("1111111111111111111111111111111111111111")
    );
    assert_eq!(
        client
            .get_branch_sha("mikeacjones", "demo", "tsf/issue-42-new")
            .await
            .unwrap(),
        None
    );

    // 4. Silent Draft PR creation + idempotent lookup + body update (zero requested_reviewers!)
    assert!(
        client
            .find_open_pr_for_branch("mikeacjones", "demo", "tsf/issue-42-add-widget")
            .await
            .unwrap()
            .is_none()
    );
    let created_pr = client
        .create_draft_pull_request(
            "mikeacjones",
            "demo",
            &CreatePullRequestRequest {
                title: "feat: add widget validator".into(),
                head: "tsf/issue-42-add-widget".into(),
                base: "main".into(),
                body: "<!-- tsf-workitem: issue/42 -->\nCloses #42\n".into(),
                draft: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(created_pr.number, 19);
    assert!(created_pr.draft);

    let found_pr = client
        .find_open_pr_for_branch("mikeacjones", "demo", "tsf/issue-42-add-widget")
        .await
        .unwrap()
        .expect("must find created PR");
    assert_eq!(found_pr.number, 19);

    let updated = client
        .update_pull_request_body("mikeacjones", "demo", 19, None, "updated body with raw url")
        .await
        .unwrap();
    assert_eq!(updated.body, "updated body with raw url");
    assert_eq!(state.lock().unwrap().requested_reviewers_calls, 0);

    // 5. Pinned status comment edits in place (id 101) & label removal is 404-idempotent
    let cid = client
        .upsert_pinned_status_comment(
            "mikeacjones",
            "demo",
            42,
            "workitem/mikeacjones/demo/issue/42",
            "Draft PR #19 opened.",
        )
        .await
        .unwrap();
    assert_eq!(cid, 101);

    client
        .add_labels("mikeacjones", "demo", 42, &["tsf:paused-quota".into()])
        .await
        .unwrap();
    client
        .remove_label("mikeacjones", "demo", 42, "tsf:paused-quota")
        .await
        .unwrap();
    client
        .remove_label("mikeacjones", "demo", 42, "already-gone")
        .await
        .unwrap();

    let st = state.lock().unwrap();
    assert_eq!(st.added_labels, vec!["tsf:paused-quota".to_string()]);
    assert_eq!(st.removed_labels, vec!["tsf:paused-quota".to_string()]);

    srv.abort();
}
