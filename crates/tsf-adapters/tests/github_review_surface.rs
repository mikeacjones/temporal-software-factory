use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::github_review::{
    InlinePullRequestReviewComment, SubmitPullRequestReviewRequest,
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
struct MockReviewGitHubState {
    is_draft: bool,
    requested_reviewers: Vec<String>,
    reviews: Vec<Value>,
    call_order: Vec<String>,
    graphql_return_error: bool,
}

#[tokio::test]
async fn github_review_surface_posts_comment_reviews_undrafts_via_graphql_before_requesting_reviewers() {
    let state = Arc::new(Mutex::new(MockReviewGitHubState {
        is_draft: true,
        ..Default::default()
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_review_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}",
            get(
                |State(st): State<Arc<Mutex<MockReviewGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    let reviewers: Vec<Value> = g
                        .requested_reviewers
                        .iter()
                        .map(|r| json!({"login": r}))
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "node_id": "PR_kwDOExampleNode42",
                            "title": "feat: add cold review brake",
                            "body": "<!-- tsf-workitem: issue/42 -->\nAgent body",
                            "state": "open",
                            "draft": g.is_draft,
                            "html_url": format!("https://github.com/mikeacjones/demo/pull/{num}"),
                            "user": { "login": "tsf-factory[bot]", "type": "Bot" },
                            "labels": [{ "name": "tsf:review" }],
                            "requested_reviewers": reviewers,
                            "head": { "ref": "tsf/issue-42-review", "sha": "bbbb2222bbbb2222" },
                            "base": { "ref": "main", "sha": "aaaa1111aaaa1111" }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/reviews",
            get(|State(st): State<Arc<Mutex<MockReviewGitHubState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.reviews)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockReviewGitHubState>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.call_order.push("submit_review".into());
                    let id = 700 + g.reviews.len() as u64;
                    let mut stored = body.clone();
                    stored["id"] = json!(id);
                    stored["state"] = json!("COMMENTED");
                    g.reviews.push(stored);
                    (StatusCode::OK, Json(json!({ "id": id })))
                },
            ),
        )
        .route(
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<MockReviewGitHubState>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if g.graphql_return_error {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "errors": [{ "message": "Pull request could not be resolved" }]
                            })),
                        );
                    }
                    let query = body["query"].as_str().unwrap_or("");
                    assert!(
                        query.contains("markPullRequestReadyForReview"),
                        "unexpected GraphQL query: {query}"
                    );
                    assert_eq!(
                        body["variables"]["pullRequestId"],
                        json!("PR_kwDOExampleNode42")
                    );
                    g.call_order.push("graphql_mark_ready".into());
                    g.is_draft = false;
                    (
                        StatusCode::OK,
                        Json(json!({
                            "data": {
                                "markPullRequestReadyForReview": {
                                    "pullRequest": { "isDraft": false }
                                }
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/requested_reviewers",
            post(
                |State(st): State<Arc<Mutex<MockReviewGitHubState>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    assert!(
                        !g.is_draft,
                        "PR MUST already be undrafted via GraphQL before requested_reviewers!"
                    );
                    g.call_order.push("request_reviewers".into());
                    for rev in body["reviewers"].as_array().unwrap() {
                        g.requested_reviewers
                            .push(rev.as_str().unwrap().to_string());
                    }
                    (StatusCode::CREATED, Json(json!({})))
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 12345,
            installation_id: 67890,
            private_key_keychain_account: "gh-pem".into(),
            webhook_secret_keychain_account: "gh-hook".into(),
        },
    );
    let client: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    // 1. Fetch PR metadata including GraphQL node_id, draft flag, author_is_bot, and labels
    let pr = client
        .get_pull_request("mikeacjones", "demo", 17)
        .await
        .expect("get_pull_request");
    assert_eq!(pr.number, 17);
    assert_eq!(pr.node_id, "PR_kwDOExampleNode42");
    assert!(pr.draft);
    assert!(pr.author_is_bot);
    assert_eq!(pr.labels, vec!["tsf:review".to_string()]);
    assert_eq!(pr.head_sha, "bbbb2222bbbb2222");
    assert_eq!(pr.base_sha, "aaaa1111aaaa1111");

    // 2. Submit inline anchored COMMENT review (1 single-line + 1 multi-line)
    let review_id = client
        .submit_pull_request_review(
            "mikeacjones",
            "demo",
            17,
            &SubmitPullRequestReviewRequest {
                commit_id: pr.head_sha.clone(),
                body: "<!-- tsf-review-run: 01JTEST -->\nCold review summary".into(),
                comments: vec![
                    InlinePullRequestReviewComment {
                        path: "src/single.rs".into(),
                        start_line: None,
                        line: 12,
                        body: "**[Judgement call]** single line note".into(),
                    },
                    InlinePullRequestReviewComment {
                        path: "src/multi.rs".into(),
                        start_line: Some(30),
                        line: 35,
                        body: "**[Blocking]** multi line note".into(),
                    },
                ],
            },
        )
        .await
        .expect("submit_pull_request_review");
    assert_eq!(review_id, 700);

    let existing = client
        .list_pull_request_reviews("mikeacjones", "demo", 17)
        .await
        .expect("list_pull_request_reviews");
    assert_eq!(existing.len(), 1);
    assert!(existing[0].body.contains("<!-- tsf-review-run: 01JTEST -->"));

    {
        let g = state.lock().unwrap();
        let posted = &g.reviews[0];
        assert_eq!(posted["event"], json!("COMMENT"));
        assert_eq!(posted["commit_id"], json!("bbbb2222bbbb2222"));
        let comments = posted["comments"].as_array().unwrap();
        assert_eq!(comments.len(), 2);
        // Single-line comment MUST NOT carry start_line
        assert!(comments[0].get("start_line").is_none());
        assert_eq!(comments[0]["line"], json!(12));
        assert_eq!(comments[0]["side"], json!("RIGHT"));
        // Multi-line comment carries start_line + start_side + line + side
        assert_eq!(comments[1]["start_line"], json!(30));
        assert_eq!(comments[1]["start_side"], json!("RIGHT"));
        assert_eq!(comments[1]["line"], json!(35));
        assert_eq!(comments[1]["side"], json!("RIGHT"));
    }

    // 3. Undraft via GraphQL strictly before requesting reviewers
    client
        .mark_pull_request_ready_for_review("mikeacjones", "demo", &pr.node_id)
        .await
        .expect("mark_pull_request_ready_for_review");
    client
        .request_pull_request_reviewers(
            "mikeacjones",
            "demo",
            17,
            &["mikeacjones".to_string()],
        )
        .await
        .expect("request_pull_request_reviewers");

    {
        let g = state.lock().unwrap();
        assert!(!g.is_draft);
        assert_eq!(g.requested_reviewers, vec!["mikeacjones".to_string()]);
        assert_eq!(
            g.call_order,
            vec!["submit_review", "graphql_mark_ready", "request_reviewers"]
        );
    }

    // 4. GraphQL 200 OK with `errors` array must fail cleanly as GitHubError::Api
    state.lock().unwrap().graphql_return_error = true;
    let err = client
        .mark_pull_request_ready_for_review("mikeacjones", "demo", &pr.node_id)
        .await
        .expect_err("GraphQL errors array must fail");
    assert!(err.to_string().contains("Pull request could not be resolved"));
}

#[derive(Default)]
struct MockThreadGraphQlState {
    replied: Vec<(String, String)>,
    resolved: Vec<String>,
    return_error: bool,
}

#[tokio::test]
async fn github_review_threads_graphql_fetch_reply_resolve_and_error_handling() {
    let state = Arc::new(Mutex::new(MockThreadGraphQlState::default()));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_threads_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<MockThreadGraphQlState>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if g.return_error {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "errors": [{ "message": "Thread mutation forbidden" }]
                            })),
                        );
                    }
                    let query = body["query"].as_str().unwrap_or("");
                    if query.contains("reviewThreads") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "reviewThreads": {
                                                "pageInfo": { "hasNextPage": false, "endCursor": null },
                                                "nodes": [
                                                    {
                                                        "id": "PRRT_jc_1",
                                                        "isResolved": false,
                                                        "path": "src/lib.rs",
                                                        "line": 42,
                                                        "comments": {
                                                            "nodes": [
                                                                {
                                                                    "author": { "login": "tsf-factory" },
                                                                    "body": "**[Judgement call]** Consider extracting helper."
                                                                }
                                                            ]
                                                        }
                                                    },
                                                    {
                                                        "id": "PRRT_blk_old",
                                                        "isResolved": false,
                                                        "path": "src/auth.rs",
                                                        "line": 15,
                                                        "comments": {
                                                            "nodes": [
                                                                {
                                                                    "author": { "login": "tsf-factory[bot]" },
                                                                    "body": "**[Blocking]** Superseded finding."
                                                                }
                                                            ]
                                                        }
                                                    }
                                                ]
                                            }
                                        }
                                    }
                                }
                            })),
                        );
                    }
                    if query.contains("addPullRequestReviewThreadReply") {
                        let tid = body["variables"]["threadId"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let reply = body["variables"]["body"].as_str().unwrap().to_string();
                        g.replied.push((tid, reply));
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "addPullRequestReviewThreadReply": {
                                        "comment": { "id": "PRRC_reply_1" }
                                    }
                                }
                            })),
                        );
                    }
                    if query.contains("resolveReviewThread") {
                        let tid = body["variables"]["threadId"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        g.resolved.push(tid);
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "resolveReviewThread": {
                                        "thread": { "id": "PRRT_jc_1", "isResolved": true }
                                    }
                                }
                            })),
                        );
                    }
                    panic!("unexpected GraphQL query: {query}");
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 12345,
            installation_id: 67890,
            private_key_keychain_account: "gh-pem".into(),
            webhook_secret_keychain_account: "gh-hook".into(),
        },
    );
    let client: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let threads = client
        .fetch_pull_request_review_threads("mikeacjones", "demo", 17)
        .await
        .expect("fetch_pull_request_review_threads");
    assert_eq!(threads.len(), 2);
    assert_eq!(threads[0].thread_id, "PRRT_jc_1");
    assert_eq!(threads[0].path, "src/lib.rs");
    assert_eq!(threads[0].line, Some(42));
    assert_eq!(threads[0].author_login, "tsf-factory");
    assert!(!threads[0].is_resolved);
    assert_eq!(threads[1].thread_id, "PRRT_blk_old");

    client
        .reply_pull_request_review_thread("mikeacjones", "demo", "PRRT_jc_1", "Accepted rationale")
        .await
        .expect("reply_pull_request_review_thread");
    client
        .resolve_pull_request_review_thread("mikeacjones", "demo", "PRRT_jc_1")
        .await
        .expect("resolve_pull_request_review_thread");

    {
        let g = state.lock().unwrap();
        assert_eq!(
            g.replied,
            vec![("PRRT_jc_1".to_string(), "Accepted rationale".to_string())]
        );
        assert_eq!(g.resolved, vec!["PRRT_jc_1".to_string()]);
    }

    // GraphQL errors array fails cleanly across all 3 operations
    state.lock().unwrap().return_error = true;
    let err_fetch = client
        .fetch_pull_request_review_threads("mikeacjones", "demo", 17)
        .await
        .expect_err("GraphQL error must fail fetch");
    assert!(err_fetch.to_string().contains("Thread mutation forbidden"));
    let err_reply = client
        .reply_pull_request_review_thread("mikeacjones", "demo", "PRRT_jc_1", "hi")
        .await
        .expect_err("GraphQL error must fail reply");
    assert!(err_reply.to_string().contains("Thread mutation forbidden"));
    let err_resolve = client
        .resolve_pull_request_review_thread("mikeacjones", "demo", "PRRT_jc_1")
        .await
        .expect_err("GraphQL error must fail resolve");
    assert!(err_resolve.to_string().contains("Thread mutation forbidden"));
}
