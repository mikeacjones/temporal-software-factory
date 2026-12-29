//! Phase 4 / P4B (`#129`) Wave 2.1 integration test suite covering:
//! 1. `GitHubGitHost` (`inspect`, `prepare_checkout`, `resolve_verification_target`,
//!    idempotent `publish_brake` by `external_id`, `reconcile_protections` authority split,
//!    `open_or_update_pr`, `merge_pr`, and provider-generated `web_url` helpers).
//! 2. `GitHubTicketTracker` (`read`, `reconcile_plan`, `reconcile_dependencies`, `publish_update`
//!    under `Factory` and `Operator` authorities, and `ticket_web_url`).
//! 3. `github_rulesets` + `tsf_policy::protection::evaluate_protection_floor` (missing
//!    `integration_id` rejected fail-closed for `autonomous_squash`, acknowledged `human_merge`).
//! 4. `github_webhook` decoding + `tsf_policy::webhook::route_normalized_trigger` parity and
//!    non-default provider `workitem/v2/...` workflow IDs.
//! 5. Durable `brake_publications` SQLite ledger idempotency & retry state transitions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::gh_rulesets::GhCliRulesetClient;
use tsf_adapters::git_host::{
    BrakePublicationRequest, ConditionalMergeRequest, GitHost, GitHostError, PullRequestMutation,
};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github_git_host::GitHubGitHost;
use tsf_adapters::github_rulesets::{
    DEFAULT_BRANCH_RULESET_NAME, ExistingGitHubRuleset, IMMUTABLE_TAGS_RULESET_NAME,
    REPOSITORY_ADMIN_ROLE_ID, build_github_protection_report, desired_github_rulesets_from_intent,
};
use tsf_adapters::github_ticket_tracker::GitHubTicketTracker;
use tsf_adapters::github_webhook::{
    GitHubWebhookDecoded, decode_and_route_github_webhook, decode_github_webhook,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ticket_tracker::{
    AuthorizedTicketPlan, PlannedTicketItem, TicketTracker, TicketTrackerError, TicketUpdate,
    TicketUpdateKind,
};
use tsf_policy::config::{AutonomyMode, GitHubAppConfig, MergeMethod, ProjectsConfig};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
};
use tsf_policy::protection::{
    NativeGuaranteeLevel, ProtectionCapability, ProtectionIntent, evaluate_protection_floor,
};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationIntent, BrakePublicationPolicy, BrakePublicationStatus,
    CheckoutTarget, NormalizedTrigger, PublicationReceipt, TicketChangeKind,
    TriggerDeliveryMetadata, deterministic_brake_external_id,
};
use tsf_policy::webhook::{
    RoutedWebhookDetail, WebhookDropReason, WebhookRouteDecision, route_normalized_trigger,
};
use tsf_policy::workitem::{SlashCommand, WorkItemKind};

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    fs::read(&priv_path).unwrap()
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[derive(Default)]
struct MockServerState {
    check_runs: Vec<(u64, Value)>,
    check_run_posts: usize,
    pr_mergeable: Option<bool>,
    pr_merge_commit_sha: Option<String>,
    merge_outcome_mode: String,
    created_prs: Vec<Value>,
    updated_prs: Vec<(u64, Value)>,
    issues: Vec<Value>,
    sub_issue_links: Vec<(u64, u64)>,
    blocked_by_links: Vec<(u64, u64)>,
    comments: Vec<(u64, String)>,
    labels_added: Vec<Vec<String>>,
    labels_removed: Vec<String>,
    closed_issues: Vec<u64>,
}

async fn spawn_mock_github_api(
    state: Arc<Mutex<MockServerState>>,
) -> (String, Arc<GitHubAppClient>) {
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_p4b_test_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(|AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "default_branch": "main",
                        "private": true,
                        "html_url": format!("https://github.com/{owner}/{repo}"),
                        "clone_url": format!("https://github.com/{owner}/{repo}.git")
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{branch}",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "ref": "refs/heads/main",
                        "object": { "type": "commit", "sha": "1111111111111111111111111111111111111111" }
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(|State(st): State<Arc<Mutex<MockServerState>>>| async move {
                let g = st.lock().unwrap();
                let runs: Vec<Value> = g
                    .check_runs
                    .iter()
                    .map(|(id, body)| {
                        json!({
                            "id": id,
                            "name": body["name"],
                            "external_id": body["external_id"],
                            "head_sha": body["head_sha"],
                            "status": body["status"],
                            "conclusion": body["conclusion"],
                        })
                    })
                    .collect();
                (StatusCode::OK, Json(json!({ "check_runs": runs })))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(|State(st): State<Arc<Mutex<MockServerState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                g.check_run_posts += 1;
                let id = 9000 + g.check_runs.len() as u64 + 1;
                g.check_runs.push((id, body));
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": id,
                        "html_url": format!("https://github.com/mikeacjones/shelfarr/runs/{id}")
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(|State(st): State<Arc<Mutex<MockServerState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.created_prs)))
            })
            .post(|State(st): State<Arc<Mutex<MockServerState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let num = 200 + g.created_prs.len() as u64 + 1;
                let pr = json!({
                    "number": num,
                    "title": body["title"],
                    "body": body["body"],
                    "draft": body["draft"].as_bool().unwrap_or(false),
                    "html_url": format!("https://github.com/mikeacjones/shelfarr/pull/{num}"),
                    "head": { "ref": body["head"], "sha": "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222" },
                    "base": { "ref": body["base"], "sha": "1111111111111111111111111111111111111111" }
                });
                g.created_prs.push(pr.clone());
                (StatusCode::CREATED, Json(pr))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}",
            get(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                let g = st.lock().unwrap();
                (
                    StatusCode::OK,
                    Json(json!({
                        "number": num,
                        "title": "Feature PR",
                        "body": "Body",
                        "state": "open",
                        "draft": false,
                        "merged": false,
                        "html_url": format!("https://github.com/mikeacjones/shelfarr/pull/{num}"),
                        "merge_commit_sha": g.pr_merge_commit_sha,
                        "mergeable": g.pr_mergeable,
                        "head": { "ref": "tsf/issue-42", "sha": "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222" },
                        "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
                    })),
                )
            })
            .patch(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                g.updated_prs.push((num, body.clone()));
                (
                    StatusCode::OK,
                    Json(json!({
                        "number": num,
                        "title": body.get("title").and_then(Value::as_str).unwrap_or("Updated"),
                        "body": body.get("body").and_then(Value::as_str).unwrap_or(""),
                        "draft": false,
                        "html_url": format!("https://github.com/mikeacjones/shelfarr/pull/{num}"),
                        "head": { "ref": "tsf/issue-42", "sha": "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222" },
                        "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/merge",
            put(|State(st): State<Arc<Mutex<MockServerState>>>| async move {
                let mode = st.lock().unwrap().merge_outcome_mode.clone();
                match mode.as_str() {
                    "sha_mismatch" => (
                        StatusCode::CONFLICT,
                        Json(json!({"message": "Head branch was modified. Review and try the merge again."})),
                    ),
                    "not_mergeable" => (
                        StatusCode::METHOD_NOT_ALLOWED,
                        Json(json!({"message": "Pull Request is not mergeable"})),
                    ),
                    _ => (
                        StatusCode::OK,
                        Json(json!({
                            "sha": "9999888899998888999988889999888899998888",
                            "merged": true,
                            "message": "Pull Request successfully merged"
                        })),
                    ),
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(|State(st): State<Arc<Mutex<MockServerState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.issues)))
            })
            .post(|State(st): State<Arc<Mutex<MockServerState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let num = 100 + g.issues.len() as u64 + 1;
                let db_id = 500_000 + num;
                let labels: Vec<Value> = body["labels"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|l| json!({"name": l}))
                    .collect();
                let item = json!({
                    "id": db_id,
                    "number": num,
                    "title": body["title"],
                    "body": body["body"],
                    "state": "open",
                    "labels": labels
                });
                g.issues.push(item.clone());
                (StatusCode::CREATED, Json(item))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                let g = st.lock().unwrap();
                if let Some(found) = g.issues.iter().find(|i| i["number"].as_u64() == Some(num)) {
                    return (StatusCode::OK, Json(found.clone()));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": 500_000 + num,
                        "number": num,
                        "title": format!("Issue #{num}"),
                        "body": "Body text",
                        "state": "open",
                        "labels": [{ "name": "tsf:ready" }]
                    })),
                )
            })
            .patch(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                if body.get("state").and_then(Value::as_str) == Some("closed") {
                    g.closed_issues.push(num);
                }
                if let Some(found) = g.issues.iter_mut().find(|i| i["number"].as_u64() == Some(num)) {
                    if let Some(t) = body.get("title") {
                        found["title"] = t.clone();
                    }
                    if let Some(b) = body.get("body") {
                        found["body"] = b.clone();
                    }
                    return (StatusCode::OK, Json(found.clone()));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": 500_000 + num,
                        "number": num,
                        "title": body.get("title").and_then(Value::as_str).unwrap_or("Updated"),
                        "body": body.get("body").and_then(Value::as_str).unwrap_or(""),
                        "state": body.get("state").and_then(Value::as_str).unwrap_or("open"),
                        "labels": []
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<MockServerState>>>| async move {
                let g = st.lock().unwrap();
                let list: Vec<Value> = g
                    .comments
                    .iter()
                    .map(|(id, body)| {
                        json!({
                            "id": id,
                            "body": body,
                            "user": { "login": "tsf-factory[bot]", "type": "Bot" }
                        })
                    })
                    .collect();
                (StatusCode::OK, Json(json!(list)))
            })
            .post(|State(st): State<Arc<Mutex<MockServerState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let id = 700 + g.comments.len() as u64 + 1;
                g.comments
                    .push((id, body["body"].as_str().unwrap_or("").to_string()));
                (StatusCode::CREATED, Json(json!({ "id": id })))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{cid}",
            patch(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, cid)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                if let Some((_, existing)) = g.comments.iter_mut().find(|(id, _)| *id == cid) {
                    *existing = body["body"].as_str().unwrap_or("").to_string();
                }
                (StatusCode::OK, Json(json!({ "id": cid })))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(|State(st): State<Arc<Mutex<MockServerState>>>, Json(body): Json<Value>| async move {
                let labels: Vec<String> = body["labels"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                st.lock().unwrap().labels_added.push(labels);
                (StatusCode::OK, Json(json!([])))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels/{label}",
            delete(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, _num, label)): AxumPath<(String, String, u64, String)>| async move {
                st.lock().unwrap().labels_removed.push(label);
                (StatusCode::OK, Json(json!([])))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{parent}/sub_issues",
            get(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>| async move {
                let g = st.lock().unwrap();
                let child_ids: Vec<u64> = g
                    .sub_issue_links
                    .iter()
                    .filter(|(p, _)| *p == parent)
                    .map(|(_, sub_id)| *sub_id)
                    .collect();
                let subs: Vec<Value> = g
                    .issues
                    .iter()
                    .filter(|iss| iss["id"].as_u64().is_some_and(|id| child_ids.contains(&id)))
                    .cloned()
                    .collect();
                (StatusCode::OK, Json(json!(subs)))
            })
            .post(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let sub_id = body["sub_issue_id"].as_u64().unwrap();
                let mut g = st.lock().unwrap();
                if !g.sub_issue_links.contains(&(parent, sub_id)) {
                    g.sub_issue_links.push((parent, sub_id));
                }
                (StatusCode::CREATED, Json(json!({})))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                let g = st.lock().unwrap();
                let blocker_ids: Vec<u64> = g
                    .blocked_by_links
                    .iter()
                    .filter(|(child, _)| *child == num)
                    .map(|(_, b)| *b)
                    .collect();
                let blockers: Vec<Value> = g
                    .issues
                    .iter()
                    .filter(|iss| iss["id"].as_u64().is_some_and(|id| blocker_ids.contains(&id)))
                    .cloned()
                    .collect();
                (StatusCode::OK, Json(json!(blockers)))
            })
            .post(|State(st): State<Arc<Mutex<MockServerState>>>, AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>, Json(body): Json<Value>| async move {
                let blocker_id = body["issue_id"].as_u64().unwrap();
                let mut g = st.lock().unwrap();
                if !g.blocked_by_links.contains(&(num, blocker_id)) {
                    g.blocked_by_links.push((num, blocker_id));
                }
                (StatusCode::CREATED, Json(json!({})))
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let base_url = format!("http://{addr}");
    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 77777,
            installation_id: 88888,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    let client = Arc::new(
        GitHubAppClient::new(apps, secret_store)
            .unwrap()
            .with_api_base_url(&base_url),
    );
    (base_url, client)
}

#[tokio::test]
async fn github_git_host_checkout_inspect_verify_publish_brake_pr_and_merge() {
    let state = Arc::new(Mutex::new(MockServerState {
        pr_mergeable: Some(true),
        pr_merge_commit_sha: Some("5555666655556666555566665555666655556666".into()),
        merge_outcome_mode: "merged".into(),
        ..Default::default()
    }));
    let (_url, app_client) = spawn_mock_github_api(Arc::clone(&state)).await;

    // Create a mock operator `gh` CLI for Operator-authority PR + ruleset calls.
    let tmp = TempDir::new().unwrap();
    let fake_gh = write_executable_script(
        tmp.path(),
        "fake-gh",
        r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
    echo 'https://github.com/mikeacjones/shelfarr-public/pull/77'
    exit 0
fi
if [ "$1" = "api" ]; then
    # Shift past api --method METHOD endpoint
    endpoint=""
    method="GET"
    while [ $# -gt 0 ]; do
        case "$1" in
            --method) shift; method="$1" ;;
            --input) shift ;;
            api) ;;
            -*) ;;
            *) endpoint="$1" ;;
        esac
        shift
    done
    case "$endpoint" in
        user) echo '{"login":"mikeacjones"}' ;;
        repos/*/rulesets)
            if [ "$method" = "POST" ]; then
                echo '{"id":42}'
            else
                echo '[{"id":10,"name":"tsf-default-branch"},{"id":11,"name":"tsf-immutable-tags"}]'
            fi
            ;;
        repos/*/rulesets/10)
            echo '{"id":10,"name":"tsf-default-branch","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"pull_request"}],"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"pull_request","parameters":{"required_approving_review_count":1,"required_review_thread_resolution":true}},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"tsf/check","integration_id":77777},{"context":"tsf/automated-review","integration_id":77777}]}}]}'
            ;;
        repos/*/rulesets/11)
            echo '{"id":11,"name":"tsf-immutable-tags","target":"tag","enforcement":"active","conditions":{"ref_name":{"include":["~ALL"],"exclude":[]}},"bypass_actors":[],"rules":[{"type":"update"},{"type":"deletion"},{"type":"non_fast_forward"}]}'
            ;;
        repos/*/immutable-releases)
            echo '{"enabled":true}'
            ;;
        repos/*/pulls/*/merge)
            echo '{"sha":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef","merged":true,"message":"Operator merged"}'
            ;;
        *) echo '{}' ;;
    esac
    exit 0
fi
exit 1
"#,
    );

    let mut integration_ids = BTreeMap::new();
    integration_ids.insert("mikeacjones".into(), 77777);

    let host = GitHubGitHost::new(app_client)
        .with_operator_client(Arc::new(GhCliOperatorClient::new(&fake_gh, "mikeacjones")))
        .with_rulesets_client(GhCliRulesetClient::new(&fake_gh))
        .with_app_integration_ids(integration_ids)
        .with_dry_run_protections(true);

    let repo_ref = RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap();
    let pr_ref = PullRequestRef {
        repository: repo_ref.clone(),
        pull_request_id: "17".into(),
        display_key: "#17".into(),
        web_url: None,
    };

    // 1. Web URL helpers.
    assert_eq!(
        host.repository_web_url("mikeacjones/shelfarr"),
        "https://github.com/mikeacjones/shelfarr"
    );
    assert_eq!(
        host.pull_request_web_url("mikeacjones/shelfarr", "17"),
        "https://github.com/mikeacjones/shelfarr/pull/17"
    );
    assert_eq!(
        host.commit_web_url("mikeacjones/shelfarr", "abc123"),
        "https://github.com/mikeacjones/shelfarr/commit/abc123"
    );

    // 2. inspect().
    let snap = host.inspect(&repo_ref).await.expect("inspect");
    assert_eq!(snap.default_branch, "main");
    assert_eq!(
        snap.default_branch_head_sha.as_deref(),
        Some("1111111111111111111111111111111111111111")
    );
    assert!(snap.is_private);
    assert_eq!(
        snap.repository.web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr")
    );

    // 3. prepare_checkout() translates provider-agnostic CheckoutTarget strictly inside GitHubGitHost.
    let pr_checkout = host
        .prepare_checkout(&CheckoutTarget::PullRequestHead {
            pull_request: pr_ref.clone(),
            expected_sha: Some("aaaa".into()),
        })
        .await
        .expect("pr head checkout");
    assert_eq!(
        pr_checkout.fetch_refspecs,
        vec!["+refs/pull/17/head:refs/tsf/pr/17/head"]
    );
    assert_eq!(pr_checkout.target_rev, "aaaa");

    let merge_checkout = host
        .prepare_checkout(&CheckoutTarget::ProposedMerge {
            pull_request: pr_ref.clone(),
            expected_sha: None,
        })
        .await
        .expect("proposed merge checkout");
    assert_eq!(
        merge_checkout.fetch_refspecs,
        vec!["+refs/pull/17/merge:refs/tsf/pr/17/merge"]
    );
    assert_eq!(merge_checkout.target_rev, "refs/tsf/pr/17/merge");

    // 4. resolve_verification_target() supports PullRequestHead, ProposedMerge, BaseBranch, and conflict fail-closed.
    let head_rev = host
        .resolve_verification_target(&pr_ref, VerificationTarget::PullRequestHead)
        .await
        .unwrap();
    assert_eq!(head_rev.resolved_sha, "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222");

    let merge_rev = host
        .resolve_verification_target(&pr_ref, VerificationTarget::ProposedMerge)
        .await
        .unwrap();
    assert_eq!(merge_rev.resolved_sha, "5555666655556666555566665555666655556666");

    state.lock().unwrap().pr_mergeable = Some(false);
    let conflict_err = host
        .resolve_verification_target(&pr_ref, VerificationTarget::ProposedMerge)
        .await
        .unwrap_err();
    assert!(matches!(conflict_err, GitHostError::Conflict(_)));

    // 5. publish_brake() reconciles by deterministic external_id without duplicating check runs!
    let ext_id = deterministic_brake_external_id("shelfarr", "workitem/mikeacjones/shelfarr/pr/17", "run-01");
    let pub_req = BrakePublicationRequest {
        external_id: ext_id.clone(),
        repository: repo_ref.clone(),
        head_sha: "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222".into(),
        context_name: "tsf/check".into(),
        conclusion: CheckRunConclusion::Success,
        summary_title: "Checks passed".into(),
        summary_markdown: "All groups green".into(),
        details_text: None,
        policy: BrakePublicationPolicy::PullRequest,
    };
    let receipt1 = host.publish_brake(&pub_req).await.expect("first publish");
    assert_eq!(receipt1.external_check_id.as_deref(), Some("9001"));
    assert_eq!(state.lock().unwrap().check_run_posts, 1);

    // Retry with same external_id reconciles existing Check Run 9001 without POSTing a duplicate!
    let receipt2 = host.publish_brake(&pub_req).await.expect("reconciled retry");
    assert_eq!(receipt2.external_check_id.as_deref(), Some("9001"));
    assert_eq!(
        state.lock().unwrap().check_run_posts,
        1,
        "retry must reconcile by external_id instead of creating a duplicate check run"
    );

    // LedgerOnly performs zero external POSTs.
    let mut ledger_only_req = pub_req.clone();
    ledger_only_req.policy = BrakePublicationPolicy::LedgerOnly;
    let lo_receipt = host.publish_brake(&ledger_only_req).await.unwrap();
    assert!(lo_receipt.external_check_id.is_none());
    assert_eq!(state.lock().unwrap().check_run_posts, 1);

    // 6. reconcile_protections() strictly rejects Factory authority and succeeds under Operator.
    let intent = ProtectionIntent::for_working_repository(AutonomyMode::HumanMerge);
    let auth_err = host
        .reconcile_protections(&repo_ref, &intent, AuthorityContext::Factory)
        .await
        .unwrap_err();
    assert!(matches!(
        auth_err,
        GitHostError::UnauthorizedAuthority {
            expected: AuthorityContext::Operator,
            actual: AuthorityContext::Factory,
            ..
        }
    ));
    let report = host
        .reconcile_protections(&repo_ref, &intent, AuthorityContext::Operator)
        .await
        .expect("operator reconcile_protections");
    assert!(report.integration_id_verified);
    assert_eq!(report.default_branch_protection, NativeGuaranteeLevel::VerifiedNative);
    assert_eq!(report.immutable_tags, NativeGuaranteeLevel::VerifiedNative);
    assert_eq!(report.immutable_releases, NativeGuaranteeLevel::VerifiedNative);

    // 7. open_or_update_pr() works for both Factory and Operator authorities.
    let factory_pr = host
        .open_or_update_pr(
            &PullRequestMutation {
                repository: repo_ref.clone(),
                base_branch: "main".into(),
                head_branch: "tsf/issue-42".into(),
                title: "Implement #42".into(),
                body: "Body".into(),
                draft: true,
                existing_pull_request_id: None,
            },
            AuthorityContext::Factory,
        )
        .await
        .expect("factory PR open");
    assert_eq!(factory_pr.pull_request.pull_request_id, "201");
    assert!(factory_pr.is_draft);

    let pub_repo = RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr-public", None).unwrap();
    let op_pr = host
        .open_or_update_pr(
            &PullRequestMutation {
                repository: pub_repo,
                base_branch: "main".into(),
                head_branch: "release/v1.0.0".into(),
                title: "Release v1.0.0".into(),
                body: "Sanitized release".into(),
                draft: true,
                existing_pull_request_id: None,
            },
            AuthorityContext::Operator,
        )
        .await
        .expect("operator PR open");
    assert_eq!(op_pr.pull_request.pull_request_id, "77");

    // 8. merge_pr() under Factory (Merged + HeadShaMismatch) and Operator.
    let merge_ok = host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: pr_ref.clone(),
            expected_head_sha: "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222".into(),
            merge_method: MergeMethod::Squash,
            commit_title: Some("feat: ship".into()),
            commit_message: None,
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("factory merge");
    assert!(merge_ok.merged);
    assert!(!merge_ok.head_sha_mismatch);

    state.lock().unwrap().merge_outcome_mode = "sha_mismatch".into();
    let merge_mismatch = host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: pr_ref.clone(),
            expected_head_sha: "stale".into(),
            merge_method: MergeMethod::Squash,
            commit_title: None,
            commit_message: None,
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("sha mismatch classified");
    assert!(!merge_mismatch.merged);
    assert!(merge_mismatch.head_sha_mismatch);

    let op_merge = host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: pr_ref,
            expected_head_sha: "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222".into(),
            merge_method: MergeMethod::Rebase,
            commit_title: None,
            commit_message: None,
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .expect("operator merge");
    assert!(op_merge.merged);
    assert_eq!(
        op_merge.merge_commit_sha.as_deref(),
        Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
    );
}

#[tokio::test]
async fn github_ticket_tracker_reads_reconciles_plan_dependencies_and_updates() {
    let state = Arc::new(Mutex::new(MockServerState::default()));
    let (_url, app_client) = spawn_mock_github_api(Arc::clone(&state)).await;

    let repo_ref = RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap();
    let tracker = GitHubTicketTracker::new(app_client).with_default_repository(repo_ref.clone());

    assert_eq!(
        tracker.ticket_web_url("mikeacjones/shelfarr", "42"),
        "https://github.com/mikeacjones/shelfarr/issues/42"
    );

    let parent_ref = TicketRef {
        tracker: TicketTrackerId::github(),
        ticket_id: "42".into(),
        display_key: "#42".into(),
        web_url: None,
    };

    // 1. read() populates provider web_url.
    let snap = tracker.read(&parent_ref).await.expect("read ticket");
    assert_eq!(snap.title, "Issue #42");
    assert_eq!(
        snap.ticket.web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr/issues/42")
    );

    // 2. reconcile_plan() creates tickets, attaches sub-issues, links blocked_by edges, and is idempotent on retry!
    let plan = AuthorizedTicketPlan {
        repository: repo_ref.clone(),
        parent: parent_ref.clone(),
        items: vec![
            PlannedTicketItem {
                stable_key: "step-1".into(),
                title: "Step 1: core seam".into(),
                body: "Build seam".into(),
                labels: vec!["tsf:ready".into()],
                blocked_by_keys: vec![],
            },
            PlannedTicketItem {
                stable_key: "step-2".into(),
                title: "Step 2: wire adapter".into(),
                body: "Wire adapter".into(),
                labels: vec!["tsf:ready".into()],
                blocked_by_keys: vec!["step-1".into()],
            },
        ],
        authority: AuthorityContext::Factory,
    };
    let receipt1 = tracker.reconcile_plan(&plan).await.expect("plan pass 1");
    assert_eq!(receipt1.created_tickets.len(), 2);
    assert_eq!(receipt1.updated_tickets.len(), 0);
    assert_eq!(receipt1.linked_dependencies, 1);

    let receipt2 = tracker.reconcile_plan(&plan).await.expect("plan pass 2 idempotent");
    assert_eq!(receipt2.created_tickets.len(), 0);
    assert_eq!(receipt2.updated_tickets.len(), 2);

    // 3. reconcile_dependencies() returns native sub_tickets + blocked_by edges.
    let deps = tracker
        .reconcile_dependencies(&parent_ref)
        .await
        .expect("reconcile_dependencies");
    assert!(deps.native_dependencies_supported);
    assert_eq!(deps.sub_tickets.len(), 2);
    assert_eq!(deps.edges.len(), 1);
    assert!(deps.edges[0].blocker_open);

    // 4. publish_update(): PinnedStatusComment works under Factory, rejected under Operator!
    let pinned_ok = tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: parent_ref.clone(),
            kind: TicketUpdateKind::PinnedStatusComment {
                workitem_id: "workitem/mikeacjones/shelfarr/issue/42".into(),
                body: "Status: green".into(),
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("factory pinned comment");
    assert!(pinned_ok.external_check_id.is_some());

    let pinned_denied = tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: parent_ref.clone(),
            kind: TicketUpdateKind::PinnedStatusComment {
                workitem_id: "workitem/mikeacjones/shelfarr/issue/42".into(),
                body: "Nope".into(),
            },
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        pinned_denied,
        TicketTrackerError::UnauthorizedAuthority {
            expected: AuthorityContext::Factory,
            actual: AuthorityContext::Operator,
            ..
        }
    ));

    // Labels + Close under Factory.
    tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: parent_ref.clone(),
            kind: TicketUpdateKind::AddLabels {
                labels: vec!["tsf:in-progress".into()],
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .unwrap();
    tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: parent_ref.clone(),
            kind: TicketUpdateKind::RemoveLabel {
                label: "tsf:in-progress".into(),
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .unwrap();
    tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref,
            ticket: parent_ref,
            kind: TicketUpdateKind::Close { reason: None },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .unwrap();
    assert_eq!(state.lock().unwrap().closed_issues, vec![42]);
}

#[test]
fn github_rulesets_and_protection_floor_reject_missing_integration_id_for_autonomous_squash() {
    let auto_intent = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);

    // 1. Full native rulesets WITH integration_id=77777 pass autonomous_squash.
    let (branch_spec, tags_spec) =
        desired_github_rulesets_from_intent(&auto_intent, Some(77777), MergeMethod::Squash);
    let pr_gate_spec = tsf_adapters::github_rulesets::desired_github_pr_gate_ruleset(
        &auto_intent,
        Some(77777),
        MergeMethod::Squash,
    )
    .expect("companion tsf-default-branch-pr spec");
    assert_eq!(branch_spec.name, DEFAULT_BRANCH_RULESET_NAME);
    assert_eq!(branch_spec.bypass_actors.len(), 1);
    assert_eq!(branch_spec.bypass_actors[0].actor_id, REPOSITORY_ADMIN_ROLE_ID);
    assert_eq!(branch_spec.bypass_actors[0].actor_type, "RepositoryRole");
    let tags_spec = tags_spec.expect("immutable tags spec");
    assert_eq!(tags_spec.name, IMMUTABLE_TAGS_RULESET_NAME);
    assert!(tags_spec.bypass_actors.is_empty());

    let installed_full = vec![
        ExistingGitHubRuleset {
            id: 1,
            name: branch_spec.name.clone(),
            target: branch_spec.target.clone(),
            enforcement: branch_spec.enforcement.clone(),
            conditions: branch_spec.conditions.clone(),
            bypass_actors: branch_spec.bypass_actors.clone(),
            rules: branch_spec.rules.clone(),
        },
        ExistingGitHubRuleset {
            id: 2,
            name: tags_spec.name.clone(),
            target: tags_spec.target.clone(),
            enforcement: tags_spec.enforcement.clone(),
            conditions: tags_spec.conditions.clone(),
            bypass_actors: tags_spec.bypass_actors.clone(),
            rules: tags_spec.rules.clone(),
        },
        ExistingGitHubRuleset {
            id: 3,
            name: pr_gate_spec.name.clone(),
            target: pr_gate_spec.target.clone(),
            enforcement: pr_gate_spec.enforcement.clone(),
            conditions: pr_gate_spec.conditions.clone(),
            bypass_actors: pr_gate_spec.bypass_actors.clone(),
            rules: pr_gate_spec.rules.clone(),
        },
    ];
    let full_report =
        build_github_protection_report(&auto_intent, &installed_full, Some(true), Some(77777));
    let full_eval =
        evaluate_protection_floor(&auto_intent, &full_report, AutonomyMode::AutonomousSquash, false);
    assert!(full_eval.eligible, "blocking: {:?}", full_eval.blocking_reasons);

    // 2. Rulesets WITHOUT integration_id MUST fail closed for autonomous_squash (even if acknowledged)!
    let (unpinned_branch, _) =
        desired_github_rulesets_from_intent(&auto_intent, None, MergeMethod::Squash);
    let installed_unpinned = vec![
        ExistingGitHubRuleset {
            id: 1,
            name: unpinned_branch.name.clone(),
            target: unpinned_branch.target.clone(),
            enforcement: unpinned_branch.enforcement.clone(),
            conditions: unpinned_branch.conditions.clone(),
            bypass_actors: unpinned_branch.bypass_actors.clone(),
            rules: unpinned_branch.rules.clone(),
        },
        installed_full[1].clone(),
    ];
    let unpinned_report =
        build_github_protection_report(&auto_intent, &installed_unpinned, Some(true), Some(77777));
    assert!(!unpinned_report.integration_id_verified);
    let auto_eval = evaluate_protection_floor(
        &auto_intent,
        &unpinned_report,
        AutonomyMode::AutonomousSquash,
        true,
    );
    assert!(!auto_eval.eligible);
    assert!(
        auto_eval
            .degraded_guarantees
            .iter()
            .any(|d| d.capability == ProtectionCapability::SourcePinnedRequiredChecks)
    );

    // 3. Same unpinned/reduced report is rejected under unacknowledged human_merge, permitted when acknowledged.
    let human_intent = ProtectionIntent::for_working_repository(AutonomyMode::HumanMerge);
    let unacked =
        evaluate_protection_floor(&human_intent, &unpinned_report, AutonomyMode::HumanMerge, false);
    assert!(!unacked.eligible);
    let acked =
        evaluate_protection_floor(&human_intent, &unpinned_report, AutonomyMode::HumanMerge, true);
    assert!(acked.eligible);
    assert!(!acked.degraded_guarantees.is_empty());
}

#[test]
fn github_webhook_decoder_and_normalized_trigger_routing_preserve_parity_and_v2_ids() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-companion"
role = "companion_working"

[[projects]]
project_id = "forgejo-demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "forgejo_local"
repository = "mike/demo"
role = "primary"
"#,
    )
    .unwrap();

    // 1. Full GitHub webhook decoding + routing across issues, PR, slash command, check_run, push.
    let cases = [
        (
            "issues",
            json!({
                "action": "labeled",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
                "sender": { "login": "mikeacjones" },
                "label": { "name": "tsf:ready" },
                "issue": {
                    "number": 42,
                    "state": "open",
                    "body": "Build feature",
                    "labels": [{ "name": "tsf:ready" }]
                }
            }),
        ),
        (
            "pull_request",
            json!({
                "action": "synchronize",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr-companion" },
                "sender": { "login": "tsf-factory[bot]" },
                "pull_request": {
                    "number": 88,
                    "draft": false,
                    "body": "<!-- tsf-workitem: issue/42 -->",
                    "head": { "ref": "tsf/issue-42-sync", "sha": "cccc3333" },
                    "base": { "ref": "main", "sha": "dddd4444" },
                    "labels": []
                }
            }),
        ),
        (
            "issue_comment",
            json!({
                "action": "created",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
                "sender": { "login": "mikeacjones" },
                "issue": { "number": 42, "state": "open", "body": "Spec", "labels": [] },
                "comment": { "id": 501, "body": "/tsf retry", "user": { "login": "mikeacjones", "type": "User" } }
            }),
        ),
        (
            "check_run",
            json!({
                "action": "rerequested",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
                "sender": { "login": "mikeacjones" },
                "check_run": {
                    "name": "tsf/check",
                    "head_sha": "eeee5555",
                    "check_suite": { "head_branch": "feat/human" },
                    "pull_requests": [{ "number": 17, "head": { "ref": "feat/human" }, "base": { "sha": "bbbb2222" } }]
                }
            }),
        ),
        (
            "push",
            json!({
                "ref": "refs/heads/main",
                "before": "00001111",
                "after": "22223333",
                "deleted": false,
                "repository": {
                    "owner": { "login": "mikeacjones" },
                    "name": "shelfarr",
                    "default_branch": "main"
                },
                "sender": { "login": "mikeacjones" },
                "commits": [{ "added": ["src/a.rs"], "modified": ["Cargo.toml"], "removed": [] }]
            }),
        ),
    ];

    for (idx, (event_type, payload)) in cases.iter().enumerate() {
        let decoded_routed = decode_and_route_github_webhook(
            event_type,
            "deliv-parity-1",
            1_770_000_000_000,
            payload,
            &projects,
            "mikeacjones",
            None,
        )
        .unwrap();
        match (idx, decoded_routed) {
            (0, WebhookRouteDecision::Dispatch(d)) => {
                assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
                assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            }
            (1, WebhookRouteDecision::Dispatch(d)) => {
                assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
                assert!(d.is_companion_source());
            }
            (2, WebhookRouteDecision::Dispatch(d)) => {
                assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
            }
            (3, WebhookRouteDecision::Dispatch(d)) => {
                assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/pr/17");
                assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
            }
            (4, WebhookRouteDecision::BaseBranchPush(p)) => {
                assert_eq!(p.branch, "main");
                assert_eq!(
                    p.modified_paths,
                    vec!["Cargo.toml".to_string(), "src/a.rs".to_string()]
                );
            }
            other => panic!("unexpected route decision for '{event_type}': {other:?}"),
        }
    }

    // Verify slash command detail explicitly.
    match decode_and_route_github_webhook(
        "issue_comment",
        "deliv-slash",
        1_770_000_000_000,
        &cases[2].1,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::IssueComment {
                    slash_command: Some(SlashCommand::Retry),
                    ..
                }
            ));
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    // 2. Pure NormalizedTrigger decoding emits provider web_urls.
    let decoded_pr = decode_github_webhook(
        "pull_request",
        "deliv-pr",
        1_770_000_000_000,
        &cases[1].1,
        &GitHostId::github(),
        &TicketTrackerId::github(),
        None,
    )
    .unwrap();
    assert!(matches!(
        decoded_pr,
        GitHubWebhookDecoded::Trigger(ref t) if matches!(**t, NormalizedTrigger::PullRequestHeadChanged { .. })
    ));

    // 3. Non-default provider NormalizedTrigger emits lossless `workitem/v2/...` workflow IDs!
    let forgejo_trigger = NormalizedTrigger::TicketChanged {
        repository: RepositoryRef::new(
            GitHostId::new("forgejo_local").unwrap(),
            "mike/demo",
            Some("https://forgejo.local/mike/demo".into()),
        )
        .unwrap(),
        ticket: TicketRef {
            tracker: TicketTrackerId::new("forgejo_local").unwrap(),
            ticket_id: "9".into(),
            display_key: "#9".into(),
            web_url: Some("https://forgejo.local/mike/demo/issues/9".into()),
        },
        change_kind: TicketChangeKind::Labeled,
        labels: BTreeSet::from(["tsf:decompose".to_string()]),
        comment_id: None,
        body_sha256: Some("abc".into()),
        delivery: TriggerDeliveryMetadata {
            provider_delivery_id: "fg-deliv-1".into(),
            received_at_ms: 1_770_000_000_000,
            actor: Some("mike".into()),
            replayed: false,
        },
    };
    match route_normalized_trigger(&forgejo_trigger, &projects) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.project_id, "forgejo-demo");
            assert_eq!(d.workitem_kind, WorkItemKind::Planning);
            assert!(
                d.workflow_id
                    .starts_with("workitem/v2/ticket/forgejo_local/forgejo_local/"),
                "expected lossless v2 workflow ID, got '{}'",
                d.workflow_id
            );
        }
        other => panic!("expected Dispatch for Forgejo normalized trigger, got {other:?}"),
    }

    // Unenrolled repository drops cleanly.
    let unknown_trigger = NormalizedTrigger::BaseBranchAdvanced {
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/unknown", None).unwrap(),
        branch: "main".into(),
        before_sha: None,
        after_sha: "abcd".into(),
        delivery: TriggerDeliveryMetadata {
            provider_delivery_id: "deliv-x".into(),
            received_at_ms: 1_770_000_000_000,
            actor: None,
            replayed: false,
        },
    };
    assert_eq!(
        route_normalized_trigger(&unknown_trigger, &projects),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        }
    );
}

#[test]
fn durable_brake_publications_ledger_enforces_idempotency_and_retry_state_transitions() {
    let ledger = RunsLedger::open_in_memory().expect("open ledger");
    let tables = ledger.list_tables().unwrap();
    assert!(
        tables.iter().any(|t| t == "brake_publications"),
        "missing brake_publications table in {tables:?}"
    );

    let ext_id_1 =
        deterministic_brake_external_id("shelfarr", "workitem/mikeacjones/shelfarr/pr/17", "run-1");
    let intent_1 = BrakePublicationIntent {
        external_id: ext_id_1.clone(),
        project_id: "shelfarr".into(),
        workitem_id: "workitem/mikeacjones/shelfarr/pr/17".into(),
        run_id: "run-1".into(),
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        head_sha: "1111222233334444555566667777888899990000".into(),
        policy: BrakePublicationPolicy::PullRequest,
        conclusion: CheckRunConclusion::Success,
        summary_title: "Checks passed".into(),
        summary_markdown: "All groups green".into(),
        created_at_ms: 1_770_000_000_000,
        pr_number: Some(17),
        verification_target: None,
        context_name: None,
    };

    // 1. Atomic intent insert before external call -> pending, attempt_count = 0.
    let rec = ledger
        .upsert_brake_publication_intent(&intent_1)
        .expect("insert intent");
    assert_eq!(rec.status, BrakePublicationStatus::Pending);
    assert_eq!(rec.attempt_count, 0);
    assert!(rec.receipt.is_none());

    // 2. Transient outage -> attempt_count = 1, still pending, last_error recorded, listed as pending.
    let after_fail = ledger
        .record_brake_publication_attempt_result(
            &ext_id_1,
            Err("HTTP 503 GitHub unavailable"),
            1_770_000_010_000,
            false,
        )
        .expect("record transient fail");
    assert_eq!(after_fail.status, BrakePublicationStatus::Pending);
    assert_eq!(after_fail.attempt_count, 1);
    assert_eq!(
        after_fail.last_error.as_deref(),
        Some("HTTP 503 GitHub unavailable")
    );
    let pending = ledger.list_pending_brake_publications(10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].external_id, ext_id_1);

    // 3. Re-upserting the same intent is strictly idempotent (never resets attempt_count/last_error).
    let idempotent = ledger.upsert_brake_publication_intent(&intent_1).unwrap();
    assert_eq!(idempotent.attempt_count, 1);
    assert_eq!(idempotent.status, BrakePublicationStatus::Pending);

    // 4. Subsequent retry succeeds -> published, attempt_count = 2, receipt stored, last_error cleared.
    let receipt = PublicationReceipt {
        external_id: ext_id_1.clone(),
        external_check_id: Some("9001".into()),
        published_sha: intent_1.head_sha.clone(),
        context_name: "tsf/check".into(),
        published_at_ms: 1_770_000_020_000,
    };
    let published = ledger
        .record_brake_publication_attempt_result(&ext_id_1, Ok(&receipt), 1_770_000_020_000, false)
        .expect("record success");
    assert_eq!(published.status, BrakePublicationStatus::Published);
    assert_eq!(published.attempt_count, 2);
    assert_eq!(published.receipt.as_ref(), Some(&receipt));
    assert!(published.last_error.is_none());
    assert!(ledger.list_pending_brake_publications(10).unwrap().is_empty());

    // 5. Idempotent upsert or stray error after Published NEVER downgrades Published!
    let still_published = ledger.upsert_brake_publication_intent(&intent_1).unwrap();
    assert_eq!(still_published.status, BrakePublicationStatus::Published);
    assert_eq!(still_published.receipt.as_ref(), Some(&receipt));
    let after_stray_err = ledger
        .record_brake_publication_attempt_result(&ext_id_1, Err("late error"), 1_770_000_030_000, true)
        .unwrap();
    assert_eq!(after_stray_err.status, BrakePublicationStatus::Published);
    assert_eq!(after_stray_err.receipt.as_ref(), Some(&receipt));

    // 6. Exhaustion path: second intent exhausts retries -> status = Exhausted, removed from pending.
    let ext_id_2 =
        deterministic_brake_external_id("shelfarr", "workitem/mikeacjones/shelfarr/main", "run-2");
    let mut intent_2 = intent_1;
    intent_2.external_id = ext_id_2.clone();
    intent_2.run_id = "run-2".into();
    intent_2.policy = BrakePublicationPolicy::BaseBranch;
    ledger.upsert_brake_publication_intent(&intent_2).unwrap();
    let exhausted = ledger
        .record_brake_publication_attempt_result(&ext_id_2, Err("502 Bad Gateway"), 1_770_000_040_000, true)
        .unwrap();
    assert_eq!(exhausted.status, BrakePublicationStatus::Exhausted);
    assert_eq!(exhausted.attempt_count, 1);
    assert_eq!(
        ledger.get_brake_publication(&ext_id_2).unwrap().map(|r| r.status),
        Some(BrakePublicationStatus::Exhausted)
    );
    assert!(ledger.list_pending_brake_publications(10).unwrap().is_empty());

    // 7. P2 #2: LedgerOnly policy is stored with BrakePublicationStatus::NotRequired and
    //    NEVER appears in list_pending_brake_publications!
    let ext_id_lo =
        deterministic_brake_external_id("shelfarr", "workitem/mikeacjones/shelfarr/base", "run-lo");
    let mut intent_lo = intent_2;
    intent_lo.external_id = ext_id_lo.clone();
    intent_lo.run_id = "run-lo".into();
    intent_lo.policy = BrakePublicationPolicy::LedgerOnly;
    let lo_rec = ledger.upsert_brake_publication_intent(&intent_lo).unwrap();
    assert_eq!(lo_rec.status, BrakePublicationStatus::NotRequired);
    assert!(
        ledger.list_pending_brake_publications(10).unwrap().is_empty(),
        "P2 #2: LedgerOnly intent must NEVER appear in list_pending_brake_publications"
    );
}

#[tokio::test]
async fn codex_p4b_p1_1_operator_reconcile_plan_makes_zero_app_client_calls() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Mock HTTP server that counts EVERY request sent to `app_client`.
    let app_hits = Arc::new(AtomicUsize::new(0));
    let app_hits_srv = Arc::clone(&app_hits);
    let counting_app = Router::new().fallback(move || {
        let hits = Arc::clone(&app_hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "app_client must not be called" })))
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, counting_app).await.unwrap();
    });

    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 77777,
            installation_id: 88888,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    let app_client = Arc::new(
        GitHubAppClient::new(apps, secret_store)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let repo_ref = RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap();
    let parent_ref = TicketRef {
        tracker: TicketTrackerId::github(),
        ticket_id: "42".into(),
        display_key: "#42".into(),
        web_url: None,
    };
    let plan = AuthorizedTicketPlan {
        repository: repo_ref.clone(),
        parent: parent_ref,
        items: vec![
            PlannedTicketItem {
                stable_key: "op-step-1".into(),
                title: "Operator Step 1".into(),
                body: "First step".into(),
                labels: vec!["tsf:ready".into()],
                blocked_by_keys: vec![],
            },
            PlannedTicketItem {
                stable_key: "op-step-2".into(),
                title: "Operator Step 2".into(),
                body: "Second step".into(),
                labels: vec!["tsf:ready".into()],
                blocked_by_keys: vec!["op-step-1".into()],
            },
        ],
        authority: AuthorityContext::Operator,
    };

    // 1. Missing operator_client MUST fail closed with TicketTrackerError::Configuration and ZERO app_client calls!
    let tracker_no_op =
        GitHubTicketTracker::new(Arc::clone(&app_client)).with_default_repository(repo_ref.clone());
    let cfg_err = tracker_no_op
        .reconcile_plan(&plan)
        .await
        .expect_err("Operator reconcile_plan without operator_client must fail closed");
    assert!(
        matches!(cfg_err, TicketTrackerError::Configuration(_)),
        "expected Configuration error, got {cfg_err:?}"
    );
    assert_eq!(app_hits.load(Ordering::SeqCst), 0);

    // 2. Stateful fake operator `gh` CLI handling GET issues, POST issues, PATCH issues, labels,
    //    sub_issues, and blocked_by strictly via operator_client!
    let tmp = TempDir::new().unwrap();
    let state_file = tmp.path().join("op_issues_state.json");
    std::fs::write(
        &state_file,
        r#"{"next_num": 101, "issues": [], "sub_links": [], "blocked_by": [], "label_adds": []}"#,
    )
    .unwrap();
    let fake_gh = write_executable_script(
        tmp.path(),
        "fake-gh-op-tracker",
        &format!(
            r#"#!/usr/bin/env python3
import json, sys

STATE = {state:?}
def load():
    with open(STATE) as f:
        return json.load(f)
def save(st):
    with open(STATE, "w") as f:
        json.dump(st, f)

args = sys.argv[1:]
method = "GET"
read_stdin = False
endpoint = ""
i = 1
while i < len(args):
    a = args[i]
    if a in ("-X", "--method"):
        method = args[i + 1].upper()
        i += 2
    elif a == "--input":
        read_stdin = (args[i + 1] == "-")
        i += 2
    elif a in ("-H", "--header"):
        i += 2
    elif a.startswith("-"):
        i += 1
    else:
        endpoint = a.lstrip("/")
        i += 1

body = None
if read_stdin:
    raw = sys.stdin.read()
    body = json.loads(raw) if raw.strip() else None

if endpoint == "user" and method == "GET":
    print(json.dumps({{"login": "mikeacjones"}}))
    sys.exit(0)

st = load()
ep_path = endpoint.split("?")[0]
if ep_path == "repos/mikeacjones/shelfarr/issues" and method == "GET":
    print(json.dumps([st["issues"]]))
    sys.exit(0)
if ep_path == "repos/mikeacjones/shelfarr/issues" and method == "POST":
    num = st["next_num"]
    st["next_num"] += 1
    iss = {{"id": 800000 + num, "number": num, "title": body["title"], "body": body["body"], "state": "open"}}
    st["issues"].append(iss)
    save(st)
    print(json.dumps(iss))
    sys.exit(0)
if ep_path.startswith("repos/mikeacjones/shelfarr/issues/") and ep_path.endswith("/sub_issues") and method == "POST":
    st["sub_links"].append(body["sub_issue_id"])
    save(st)
    print("{{}}")
    sys.exit(0)
if ep_path.startswith("repos/mikeacjones/shelfarr/issues/") and ep_path.endswith("/dependencies/blocked_by") and method == "POST":
    st["blocked_by"].append(body["issue_id"])
    save(st)
    print("{{}}")
    sys.exit(0)
if ep_path.startswith("repos/mikeacjones/shelfarr/issues/") and ep_path.endswith("/labels") and method == "POST":
    st["label_adds"].append(body["labels"])
    save(st)
    print("[]")
    sys.exit(0)
if ep_path.startswith("repos/mikeacjones/shelfarr/issues/") and method == "PATCH":
    num = int(ep_path.rsplit("/", 1)[1])
    for iss in st["issues"]:
        if iss["number"] == num:
            iss["title"] = body["title"]
            iss["body"] = body["body"]
            save(st)
            print(json.dumps(iss))
            sys.exit(0)

sys.stderr.write(f"unhandled: {{method}} {{endpoint}}\n")
sys.exit(1)
"#,
            state = state_file.to_str().unwrap(),
        ),
    );

    let tracker = GitHubTicketTracker::new(app_client)
        .with_default_repository(repo_ref)
        .with_operator_client(Arc::new(GhCliOperatorClient::new(&fake_gh, "mikeacjones")));

    let pass1 = tracker
        .reconcile_plan(&plan)
        .await
        .expect("operator reconcile_plan pass 1");
    assert_eq!(pass1.created_tickets.len(), 2);
    assert_eq!(pass1.updated_tickets.len(), 0);
    assert_eq!(pass1.linked_dependencies, 1);

    let pass2 = tracker
        .reconcile_plan(&plan)
        .await
        .expect("operator reconcile_plan pass 2 idempotent update");
    assert_eq!(pass2.created_tickets.len(), 0);
    assert_eq!(pass2.updated_tickets.len(), 2);
    assert_eq!(pass2.linked_dependencies, 1);

    assert_eq!(
        app_hits.load(Ordering::SeqCst),
        0,
        "P1 #1: AuthorityContext::Operator reconcile_plan MUST make ZERO calls to app_client!"
    );
}

#[tokio::test]
async fn codex_p4b_p1_7_find_check_run_by_external_id_uses_filter_all_and_paginates() {
    use axum::extract::Query;

    #[derive(Clone, Debug)]
    struct RecordedCheckRunQuery {
        check_name: Option<String>,
        filter: Option<String>,
        per_page: Option<String>,
        page: Option<String>,
    }

    #[derive(Default)]
    struct PaginationState {
        queries: Vec<RecordedCheckRunQuery>,
    }

    let pag_state = Arc::new(Mutex::new(PaginationState::default()));
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_test_paginated_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(
                |State(st): State<Arc<Mutex<PaginationState>>>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    let check_name = q.get("check_name").cloned();
                    let filter = q.get("filter").cloned();
                    let per_page = q.get("per_page").cloned();
                    let page = q.get("page").cloned();
                    st.lock()
                        .unwrap()
                        .queries
                        .push(RecordedCheckRunQuery {
                            check_name,
                            filter,
                            per_page,
                            page: page.clone(),
                        });

                    if page.as_deref() == Some("1") {
                        let page1: Vec<Value> = (1..=100u64)
                            .map(|i| {
                                json!({
                                    "id": 1000 + i,
                                    "name": "tsf/check",
                                    "external_id": format!("tsf/shelfarr/other/run-{i}"),
                                    "head_sha": "deadbeef",
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            })
                            .collect();
                        (StatusCode::OK, Json(json!({ "check_runs": page1 })))
                    } else {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "check_runs": [
                                    {
                                        "id": 2042,
                                        "name": "tsf/check",
                                        "external_id": "tsf/shelfarr/workitem/pr/17/run-target",
                                        "head_sha": "deadbeef",
                                        "status": "completed",
                                        "conclusion": "success"
                                    }
                                ]
                            })),
                        )
                    }
                },
            ),
        )
        .with_state(Arc::clone(&pag_state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 77777,
            installation_id: 88888,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    let client = GitHubAppClient::new(apps, secret_store)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    let found = client
        .find_check_run_by_external_id(
            "mikeacjones",
            "shelfarr",
            "deadbeef",
            "tsf/check",
            "tsf/shelfarr/workitem/pr/17/run-target",
        )
        .await
        .expect("paginated lookup succeeds")
        .expect("must find matching check run on page 2");
    assert_eq!(found.id, 2042);

    let queries = pag_state.lock().unwrap().queries.clone();
    assert_eq!(queries.len(), 2, "must fetch page 1 then page 2: {queries:?}");
    for (idx, q) in queries.iter().enumerate() {
        assert_eq!(q.check_name.as_deref(), Some("tsf/check"));
        assert_eq!(q.filter.as_deref(), Some("all"), "must pass filter=all");
        assert_eq!(q.per_page.as_deref(), Some("100"), "must pass per_page=100");
        assert_eq!(q.page.as_deref(), Some(if idx == 0 { "1" } else { "2" }));
    }
}

#[test]
fn codex_p4b_p1_5_and_p2_2_atomic_check_outcome_persistence_rollback_and_idempotency() {
    use tsf_adapters::ledger::{
        BaseCheckCacheRow, CheckOutcomePersistence, CiHealthRow, EventInsert, LedgerError,
        RunFtsEntry, RunRecord,
    };

    let ledger = RunsLedger::open_in_memory().expect("open ledger");
    let run_id = "01JCHECKATOMIC000000000001";
    let ext_id =
        deterministic_brake_external_id("shelfarr", "workitem/mikeacjones/shelfarr/pr/17", run_id);

    let run_record = RunRecord {
        run_ulid: run_id.into(),
        workitem_id: "workitem/mikeacjones/shelfarr/pr/17".into(),
        project_id: "shelfarr".into(),
        repo: "mikeacjones/shelfarr".into(),
        task: "check".into(),
        tier: "deterministic".into(),
        runner_pool: "linux-standard".into(),
        harness: None,
        model: None,
        effort: None,
        epoch_id: 1,
        base_sha: Some("aaaa1111".into()),
        head_sha: Some("bbbb2222".into()),
        failure_bucket: Some("code".into()),
        fault_code: Some("check_failed".into()),
        failure_sig_hash: Some("sig-123".into()),
        duration_ms: Some(1500),
        turns: None,
        input_tokens: None,
        output_tokens: None,
        cache_read_tokens: None,
        thinking_tokens: None,
        landed_at_ms: None,
        archive_pruned_stage: 0,
        started_at_ms: 1_780_000_000_000,
        finished_at_ms: Some(1_780_000_001_500),
    };
    let fts = RunFtsEntry {
        summary_text: "unit tests failed".into(),
        findings_text: "Check failed".into(),
        check_excerpt: "assertion failed".into(),
        tool_signatures: String::new(),
    };
    let ci_rows = vec![CiHealthRow {
        sighting_id: 0,
        project_id: "shelfarr".into(),
        repo: "mikeacjones/shelfarr".into(),
        step_name: "unit".into(),
        event_kind: "fail".into(),
        duration_ms: 1500,
        failure_sig_hash: Some("sig-123".into()),
        fault_code: Some("check_failed".into()),
        run_ulid: run_id.into(),
        recorded_at_ms: 1_780_000_001_500,
    }];
    let base_cache = BaseCheckCacheRow {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: "bbbb2222".into(),
        check_config_sha: "cfg-sha-1".into(),
        passed: false,
        failing_step: Some("unit".into()),
        failure_sig_hash: Some("sig-123".into()),
        run_ulid: run_id.into(),
        recorded_at_ms: 1_780_000_001_500,
        platform_fingerprint: None,
    };
    let intent = BrakePublicationIntent {
        external_id: ext_id.clone(),
        project_id: "shelfarr".into(),
        workitem_id: "workitem/mikeacjones/shelfarr/pr/17".into(),
        run_id: run_id.into(),
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        head_sha: "bbbb2222".into(),
        policy: BrakePublicationPolicy::PullRequest,
        conclusion: CheckRunConclusion::Failure,
        summary_title: "Checks failed".into(),
        summary_markdown: "Unit step failed".into(),
        created_at_ms: 1_780_000_001_500,
        pr_number: Some(17),
        verification_target: None,
        context_name: None,
    };

    // 1. Atomic rollback: invalid event block_schema AFTER runs/ci_health/base_cache/brake_publications
    //    MUST roll back the ENTIRE transaction so ZERO partial rows exist!
    let bad_event = EventInsert {
        project_id: "shelfarr".into(),
        channel_path: "shelfarr/prs".into(),
        thread_id: "workitem/mikeacjones/shelfarr/pr/17".into(),
        workitem_id: Some("workitem/mikeacjones/shelfarr/pr/17".into()),
        run_ulid: Some(run_id.into()),
        block_schema: "nonexistent-schema@99".into(),
        actionable: false,
        prompt_rev: None,
        issue_body_sha256: None,
        payload_json: "{}".into(),
        created_at_ms: 1_780_000_001_500,
    };
    let rb_err = ledger
        .record_check_outcome_and_publication_intent(&CheckOutcomePersistence {
            run_record: &run_record,
            fts: Some(&fts),
            ci_health_rows: &ci_rows,
            base_check_cache: Some(&base_cache),
            event: Some(&bad_event),
            post_merge_base_break_at_ms: Some(1_780_000_001_500),
            brake_intent: Some(&intent),
            companion_brake_intents: &[],
            is_base_comparison: false,
        })
        .expect_err("invalid event schema must fail and roll back entire transaction");
    assert!(matches!(rb_err, LedgerError::UnsupportedBlockSchema(_)));
    assert!(ledger.get_run(run_id).unwrap().is_none(), "runs must roll back");
    assert!(
        ledger.get_brake_publication(&ext_id).unwrap().is_none(),
        "brake_publications must roll back"
    );
    assert!(
        ledger.list_ci_health("shelfarr", "mikeacjones/shelfarr", 10).unwrap().is_empty(),
        "ci_health must roll back"
    );
    assert!(
        ledger
            .get_base_check_cache("mikeacjones/shelfarr", "bbbb2222", "cfg-sha-1")
            .unwrap()
            .is_none(),
        "base_check_cache must roll back"
    );
    assert!(
        ledger.get_project_rollup("shelfarr").unwrap().is_none(),
        "project_rollups must roll back"
    );

    // 2. Atomic commit with valid event persists all 6 artifacts in ONE transaction.
    let valid_event = EventInsert {
        block_schema: "check-failure@1".into(),
        ..bad_event
    };
    let persistence = CheckOutcomePersistence {
        run_record: &run_record,
        fts: Some(&fts),
        ci_health_rows: &ci_rows,
        base_check_cache: Some(&base_cache),
        event: Some(&valid_event),
        post_merge_base_break_at_ms: Some(1_780_000_001_500),
        brake_intent: Some(&intent),
        companion_brake_intents: &[],
        is_base_comparison: false,
    };
    let committed = ledger
        .record_check_outcome_and_publication_intent(&persistence)
        .expect("atomic commit succeeds")
        .expect("returns brake publication record");
    assert_eq!(committed.status, BrakePublicationStatus::Pending);
    assert!(ledger.get_run(run_id).unwrap().is_some());
    assert_eq!(
        ledger
            .list_ci_health("shelfarr", "mikeacjones/shelfarr", 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(ledger.list_events_after(0, 10).unwrap().len(), 1);
    assert_eq!(
        ledger
            .get_project_rollup("shelfarr")
            .unwrap()
            .and_then(|r| r.last_post_merge_break_at_ms),
        Some(1_780_000_001_500)
    );

    // 3. Idempotent redelivery with the same run_id + external_id MUST NOT duplicate
    //    ci_health sightings or events and MUST preserve existing brake_publications state!
    let receipt = PublicationReceipt {
        external_id: ext_id.clone(),
        external_check_id: Some("555".into()),
        published_sha: "bbbb2222".into(),
        context_name: "tsf/check".into(),
        published_at_ms: 1_780_000_002_000,
    };
    ledger
        .record_brake_publication_attempt_result(&ext_id, Ok(&receipt), 1_780_000_002_000, false)
        .unwrap();
    let redelivered = ledger
        .record_check_outcome_and_publication_intent(&persistence)
        .expect("idempotent redelivery succeeds")
        .expect("returns existing brake publication record");
    assert_eq!(redelivered.status, BrakePublicationStatus::Published);
    assert_eq!(redelivered.receipt.as_ref(), Some(&receipt));
    assert_eq!(
        ledger
            .list_ci_health("shelfarr", "mikeacjones/shelfarr", 10)
            .unwrap()
            .len(),
        1,
        "redelivery must NOT duplicate ci_health rows"
    );
    assert_eq!(
        ledger.list_events_after(0, 10).unwrap().len(),
        1,
        "redelivery must NOT duplicate event rows"
    );

    // 4. LedgerOnly policy via atomic method -> NotRequired and never listed as pending!
    let lo_run_id = "01JCHECKATOMIC000000000002";
    let mut lo_run = run_record;
    lo_run.run_ulid = lo_run_id.into();
    let mut lo_intent = intent;
    lo_intent.external_id = deterministic_brake_external_id(
        "shelfarr",
        "workitem/mikeacjones/shelfarr/pr/17",
        lo_run_id,
    );
    lo_intent.run_id = lo_run_id.into();
    lo_intent.policy = BrakePublicationPolicy::LedgerOnly;
    let lo_rec = ledger
        .record_check_outcome_and_publication_intent(&CheckOutcomePersistence {
            run_record: &lo_run,
            fts: None,
            ci_health_rows: &[],
            base_check_cache: None,
            event: None,
            post_merge_base_break_at_ms: None,
            brake_intent: Some(&lo_intent),
            companion_brake_intents: &[],
            is_base_comparison: false,
        })
        .unwrap()
        .unwrap();
    assert_eq!(lo_rec.status, BrakePublicationStatus::NotRequired);
    assert!(ledger.list_pending_brake_publications(10).unwrap().is_empty());
}

#[tokio::test]
async fn r2_p1_6_reconcile_plan_adopts_legacy_tsf_decompose_marker_and_paginates_past_100() {
    use axum::extract::{Path as AxumPath, Query};

    #[derive(Default)]
    struct PaginatedIssuesState {
        pages_requested: Vec<String>,
        updated_issues: Vec<(u64, String, String)>,
        created_issues: Vec<(String, String)>,
        sub_issue_links: Vec<(u64, u64)>,
        blocked_by_links: Vec<(u64, u64)>,
        next_num: u64,
    }

    let st = Arc::new(Mutex::new(PaginatedIssuesState {
        next_num: 300,
        ..Default::default()
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_test_r2_p1_6_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(
                |State(st): State<Arc<Mutex<PaginatedIssuesState>>>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    let page = q.get("page").cloned().unwrap_or_else(|| "1".into());
                    st.lock().unwrap().pages_requested.push(page.clone());
                    if page == "1" {
                        let page1: Vec<Value> = (1..=100u64)
                            .map(|i| {
                                json!({
                                    "id": 10_000 + i,
                                    "number": i,
                                    "title": format!("Older issue #{i}"),
                                    "body": "unrelated",
                                    "state": "closed",
                                    "labels": []
                                })
                            })
                            .collect();
                        (StatusCode::OK, Json(Value::Array(page1)))
                    } else {
                        // Page 2 contains the pre-upgrade child carrying ONLY the legacy
                        // `<!-- tsf-decompose: parent=50 node=step-a -->` marker!
                        let page2 = vec![json!({
                            "id": 99_205,
                            "number": 205,
                            "title": "Legacy Step A",
                            "body": "<!-- tsf-decompose: parent=50 node=step-a -->\n\nLegacy pre-upgrade body",
                            "state": "open",
                            "labels": [{"name": "tsf:intake"}]
                        })];
                        (StatusCode::OK, Json(Value::Array(page2)))
                    }
                },
            )
            .post(
                |State(st): State<Arc<Mutex<PaginatedIssuesState>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let num = g.next_num;
                    g.next_num += 1;
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    g.created_issues.push((title.clone(), text.clone()));
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": 99_000 + num,
                            "number": num,
                            "title": title,
                            "body": text,
                            "state": "open",
                            "labels": []
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            axum::routing::patch(
                |State(st): State<Arc<Mutex<PaginatedIssuesState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    st.lock()
                        .unwrap()
                        .updated_issues
                        .push((num, title.clone(), text.clone()));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": 99_000 + num,
                            "number": num,
                            "title": title,
                            "body": text,
                            "state": "open",
                            "labels": []
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{parent}/sub_issues",
            post(
                |State(st): State<Arc<Mutex<PaginatedIssuesState>>>,
                 AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let sub_id = body["sub_issue_id"].as_u64().unwrap();
                    st.lock().unwrap().sub_issue_links.push((parent, sub_id));
                    (StatusCode::CREATED, Json(json!({"id": sub_id})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{child}/dependencies/blocked_by",
            post(
                |State(st): State<Arc<Mutex<PaginatedIssuesState>>>,
                 AxumPath((_o, _r, child)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let blocker_id = body["issue_id"].as_u64().unwrap();
                    st.lock()
                        .unwrap()
                        .blocked_by_links
                        .push((child, blocker_id));
                    (StatusCode::CREATED, Json(json!({"id": blocker_id})))
                },
            ),
        )
        .with_state(Arc::clone(&st));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 77777,
            installation_id: 88888,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-app-webhook-secret-mikeacjones".into(),
        },
    );
    let app_client = Arc::new(
        GitHubAppClient::new(apps, secret_store)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );
    let tracker = GitHubTicketTracker::new(app_client);

    let repo_ref = RepositoryRef {
        git_host: GitHostId::github(),
        repository: "mikeacjones/shelfarr".into(),
        web_url: None,
    };
    let plan = AuthorizedTicketPlan {
        repository: repo_ref,
        parent: TicketRef {
            tracker: TicketTrackerId::github(),
            ticket_id: "mikeacjones/shelfarr#50".into(),
            display_key: "#50".into(),
            web_url: None,
        },
        items: vec![
            PlannedTicketItem {
                stable_key: "decompose:50:step-a".into(),
                title: "Step A Updated".into(),
                body: "<!-- tsf-decompose: parent=50 node=step-a -->\n\nUpdated body".into(),
                labels: vec!["tsf:intake".into()],
                blocked_by_keys: vec![],
            },
            PlannedTicketItem {
                stable_key: "decompose:50:step-b".into(),
                title: "Step B".into(),
                body: "<!-- tsf-decompose: parent=50 node=step-b -->\n\nDepends on A".into(),
                labels: vec!["tsf:intake".into()],
                blocked_by_keys: vec!["decompose:50:step-a".into()],
            },
        ],
        authority: AuthorityContext::Factory,
    };

    let receipt = tracker
        .reconcile_plan(&plan)
        .await
        .expect("reconcile_plan must adopt legacy page-2 issue without duplicating");

    assert_eq!(
        receipt.updated_tickets.len(),
        1,
        "pre-upgrade page-2 child #205 MUST be adopted via legacy tsf-decompose marker"
    );
    assert_eq!(receipt.updated_tickets[0].ticket_id, "205");
    assert_eq!(
        receipt.created_tickets.len(),
        1,
        "only genuinely new step-b should be created"
    );
    assert_eq!(receipt.linked_dependencies, 1);

    let g = st.lock().unwrap();
    assert_eq!(
        g.pages_requested,
        vec!["1".to_string(), "2".to_string()],
        "list_repo_issues_detailed MUST paginate across page 1 and page 2"
    );
    assert_eq!(g.updated_issues.len(), 1);
    assert_eq!(g.updated_issues[0].0, 205);
    assert_eq!(g.created_issues.len(), 1);
    assert_eq!(g.blocked_by_links, vec![(300, 99_205)]);
}

#[tokio::test]
async fn r2_p2_3_find_check_run_by_external_id_errors_when_20_page_cap_is_exceeded() {
    use axum::extract::Query;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pages_hit = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_test_r2_p2_3_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(
                |State(hits): State<Arc<AtomicUsize>>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    let page_num: u64 = q
                        .get("page")
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(1);
                    hits.fetch_add(1, Ordering::SeqCst);
                    let page_items: Vec<Value> = (1..=100u64)
                        .map(|i| {
                            json!({
                                "id": page_num * 1000 + i,
                                "name": "tsf/check",
                                "external_id": format!("other-p{page_num}-{i}"),
                                "head_sha": "deadbeef",
                                "status": "completed",
                                "conclusion": "success"
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(json!({ "check_runs": page_items })))
                },
            ),
        )
        .with_state(Arc::clone(&pages_hit));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 77777,
            installation_id: 88888,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-app-webhook-secret-mikeacjones".into(),
        },
    );
    let client = GitHubAppClient::new(apps, secret_store)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    let err = client
        .find_check_run_by_external_id(
            "mikeacjones",
            "shelfarr",
            "deadbeef",
            "tsf/check",
            "never-found-external-id",
        )
        .await
        .expect_err("hitting 20-page cap with full last page MUST return Err instead of Ok(None)");

    assert_eq!(pages_hit.load(Ordering::SeqCst), 20);
    assert!(
        err.to_string().contains("pagination limit"),
        "expected pagination limit error, got: {err}"
    );
}

#[tokio::test]
async fn r3_p2_3_reconcile_plan_prefers_exact_plan_item_marker_over_earlier_legacy_decompose_issue() {
    use axum::extract::{Path, Query};

    #[derive(Default)]
    struct TwoPassState {
        updated_issues: Vec<(u64, String, String)>,
        created_issues: Vec<String>,
    }

    let st = Arc::new(Mutex::new(TwoPassState::default()));
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_test_r3_p2_3_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(|Query(_q): Query<BTreeMap<String, String>>| async move {
                // Issue #10 (LISTED FIRST) has ONLY the legacy `tsf-decompose` marker.
                // Issue #20 (LISTED SECOND) has the exact `tsf-plan-item` marker.
                // Two-pass lookup MUST pick #20 (exact marker) over #10 (legacy marker)!
                (
                    StatusCode::OK,
                    Json(json!([
                        {
                            "id": 10010,
                            "number": 10,
                            "title": "Legacy Step A",
                            "body": "<!-- tsf-decompose: parent=50 node=step-a -->\n\nLegacy pre-upgrade issue",
                            "state": "open",
                            "labels": []
                        },
                        {
                            "id": 10020,
                            "number": 20,
                            "title": "Exact Plan Item Step A",
                            "body": "<!-- tsf-plan-item: decompose:50:step-a -->\n\n<!-- tsf-decompose: parent=50 node=step-a -->\n\nExact issue",
                            "state": "open",
                            "labels": []
                        }
                    ])),
                )
            })
            .post(
                |State(st): State<Arc<Mutex<TwoPassState>>>, Json(body): Json<Value>| async move {
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    st.lock().unwrap().created_issues.push(title.clone());
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": 10999,
                            "number": 999,
                            "title": title,
                            "body": body["body"].as_str().unwrap_or(""),
                            "state": "open",
                            "labels": []
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            axum::routing::patch(
                |State(st): State<Arc<Mutex<TwoPassState>>>,
                 Path((_o, _r, num)): Path<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    let body_str = body["body"].as_str().unwrap_or("").to_string();
                    st.lock()
                        .unwrap()
                        .updated_issues
                        .push((num, title.clone(), body_str.clone()));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": 10000 + num,
                            "number": num,
                            "title": title,
                            "body": body_str,
                            "state": "open",
                            "labels": []
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{parent}/sub_issues",
            post(|| async { (StatusCode::CREATED, Json(json!({ "ok": true }))) }),
        )
        .with_state(Arc::clone(&st));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 77777,
            installation_id: 88888,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-app-webhook-secret-mikeacjones".into(),
        },
    );
    let app_client = Arc::new(
        GitHubAppClient::new(apps, secret_store)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );
    let tracker = GitHubTicketTracker::new(app_client);

    let plan = AuthorizedTicketPlan {
        repository: RepositoryRef {
            git_host: GitHostId::github(),
            repository: "mikeacjones/shelfarr".into(),
            web_url: None,
        },
        parent: TicketRef {
            tracker: TicketTrackerId::github(),
            ticket_id: "mikeacjones/shelfarr#50".into(),
            display_key: "#50".into(),
            web_url: None,
        },
        items: vec![PlannedTicketItem {
            stable_key: "decompose:50:step-a".into(),
            title: "Step A Updated".into(),
            body: "<!-- tsf-decompose: parent=50 node=step-a -->\n\nUpdated body".into(),
            labels: vec!["tsf:intake".into()],
            blocked_by_keys: vec![],
        }],
        authority: AuthorityContext::Factory,
    };

    let receipt = tracker
        .reconcile_plan(&plan)
        .await
        .expect("reconcile_plan succeeds");

    assert!(receipt.created_tickets.is_empty());
    assert_eq!(receipt.updated_tickets.len(), 1);
    assert_eq!(
        receipt.updated_tickets[0].ticket_id, "20",
        "exact `tsf-plan-item` marker on issue #20 MUST beat earlier-listed legacy issue #10"
    );
    let g = st.lock().unwrap();
    assert!(g.created_issues.is_empty());
    assert_eq!(g.updated_issues.len(), 1);
    assert_eq!(g.updated_issues[0].0, 20);
}

#[test]
fn existing_pre_phase4f_runs_ledger_db_migrates_idempotently_preserving_brake_publications() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("legacy-runs.sqlite");

    // 1. Seed a real pre-Phase-4F (`92f2f0a`-format) SQLite DB whose `brake_publications` table
    //    has `not_required` in its CHECK constraint, but LACKS `pr_number` and `verification_target`
    //    (the exact existing DB shape that previously failed with `no such column: pr_number`).
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
        conn.execute_batch(
            "CREATE TABLE brake_publications (
                external_id       TEXT PRIMARY KEY,
                project_id        TEXT NOT NULL,
                workitem_id       TEXT NOT NULL,
                run_id            TEXT NOT NULL,
                git_host          TEXT NOT NULL,
                repository        TEXT NOT NULL,
                head_sha          TEXT NOT NULL,
                policy            TEXT NOT NULL CHECK (policy IN ('ledger_only','pull_request','base_branch')),
                conclusion        TEXT NOT NULL CHECK (conclusion IN ('success','failure','action_required','neutral')),
                summary_title     TEXT NOT NULL,
                summary_markdown  TEXT NOT NULL,
                status            TEXT NOT NULL CHECK (status IN ('pending','published','exhausted','not_required')),
                attempt_count     INTEGER NOT NULL DEFAULT 0,
                external_check_id TEXT,
                published_sha     TEXT,
                context_name      TEXT,
                published_at_ms   INTEGER,
                last_error        TEXT,
                created_at_ms     INTEGER NOT NULL,
                updated_at_ms     INTEGER NOT NULL
            );
            INSERT INTO brake_publications (
                external_id, project_id, workitem_id, run_id, git_host, repository,
                head_sha, policy, conclusion, summary_title, summary_markdown,
                status, attempt_count, context_name, created_at_ms, updated_at_ms
            ) VALUES (
                'tsf-legacy-pending-1',
                'shelfarr',
                'workitem/mikeacjones/shelfarr/pr/17',
                '01JLEGACY00000000000000001',
                'github',
                'mikeacjones/shelfarr',
                '1111222233334444555566667777888899990000',
                'pull_request',
                'success',
                'Checks passed',
                'Legacy pending publication',
                'pending',
                1,
                'tsf/adversarial-verify',
                1770000000000,
                1770000005000
            );",
        )
        .expect("seed legacy brake_publications");
    }

    // 2. Open via `RunsLedger::open` TWICE to prove migration succeeds cleanly and is idempotent!
    {
        let ledger = RunsLedger::open(&db_path).expect("first migration open must succeed");
        let pending = ledger
            .list_pending_brake_publications(10)
            .expect("list pending after first open");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].external_id, "tsf-legacy-pending-1");
        assert_eq!(
            pending[0].context_name.as_deref(),
            Some("tsf/adversarial-verify")
        );
        assert_eq!(pending[0].pr_number, None);
        assert_eq!(pending[0].verification_target, None);
    }
    {
        let ledger = RunsLedger::open(&db_path).expect("second idempotent open must succeed");
        let rec = ledger
            .get_brake_publication("tsf-legacy-pending-1")
            .expect("query preserved row")
            .expect("legacy pending row must be preserved");
        assert_eq!(rec.status, BrakePublicationStatus::Pending);
        assert_eq!(rec.attempt_count, 1);
        assert_eq!(rec.context_name.as_deref(), Some("tsf/adversarial-verify"));

        // 3. Standards P1-1: Re-persisting the migrated legacy row on retry with newly populated
        //    nullable metadata (`pr_number`, `verification_target`) MUST succeed and backfill
        //    without throwing a conflict error!
        let mut retry_intent = BrakePublicationIntent {
            external_id: "tsf-legacy-pending-1".into(),
            project_id: "shelfarr".into(),
            workitem_id: "workitem/mikeacjones/shelfarr/pr/17".into(),
            run_id: "01JLEGACY00000000000000001".into(),
            repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                .unwrap(),
            head_sha: "1111222233334444555566667777888899990000".into(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            summary_title: "Checks passed".into(),
            summary_markdown: "Legacy pending publication".into(),
            created_at_ms: 1_770_000_000_000,
            pr_number: Some(17),
            verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            context_name: Some("tsf/adversarial-verify".into()),
        };
        let backfilled = ledger
            .upsert_brake_publication_intent(&retry_intent)
            .expect("migrated legacy row retry MUST reconcile nullable metadata without conflict");
        assert_eq!(backfilled.pr_number, Some(17));
        assert_eq!(
            backfilled.verification_target,
            Some(tsf_policy::identity::VerificationTarget::PullRequestHead)
        );
        assert_eq!(
            backfilled.context_name.as_deref(),
            Some("tsf/adversarial-verify")
        );

        // 4. Subsequent contradictory non-NULL `pr_number` MUST STILL fail closed with conflict!
        retry_intent.pr_number = Some(99);
        let err = ledger
            .upsert_brake_publication_intent(&retry_intent)
            .expect_err("contradictory non-NULL pr_number must reject with conflict");
        assert!(
            matches!(
                err,
                tsf_adapters::ledger::LedgerError::BrakePublicationIntentConflict { .. }
            ),
            "expected BrakePublicationIntentConflict, got {err:?}"
        );

        // 5. Standards P2-3: Bare short repo payload (`"repo": "app"`) linked to a conflicting
        //    full slug (`"second/app"`) MUST NOT match `"org/app"`!
        ledger
            .upsert_run(
                &tsf_adapters::ledger::RunRecord {
                    run_ulid: "01JSHORTREPO00000000000001".into(),
                    workitem_id: "workitem/second/app/issue/5".into(),
                    project_id: "multi".into(),
                    repo: "second/app".into(),
                    task: "review".into(),
                    tier: "standard".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: None,
                    head_sha: None,
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: None,
                    turns: None,
                    input_tokens: None,
                    output_tokens: None,
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: 1_770_000_010_000,
                    finished_at_ms: None,
                },
                None,
            )
            .unwrap();
        ledger
            .append_event(&tsf_adapters::ledger::EventInsert {
                project_id: "multi".into(),
                channel_path: "multi/prs".into(),
                thread_id: "workitem/second/app/issue/5".into(),
                workitem_id: Some("workitem/second/app/issue/5".into()),
                run_ulid: Some("01JSHORTREPO00000000000001".into()),
                block_schema: "review-finding@1".into(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({ "pr_number": 5, "repo": "app" }).to_string(),
                created_at_ms: 1_770_000_011_000,
            })
            .unwrap();
        let org_app_items = ledger
            .list_workitem_ids_for_pr("multi", "github", "org/app", 5, 10)
            .unwrap();
        assert!(
            org_app_items.is_empty(),
            "bare short repo 'app' for run on 'second/app' must NOT match 'org/app': {org_app_items:?}"
        );

        // 6. Standards P2-2: Even with ZERO `runs` row, a `workitem/v2/...` ticket for Forgejo
        //    `second/app` on a bare `"repo": "app"` event MUST NOT match GitHub `org/app`!
        ledger
            .append_event(&tsf_adapters::ledger::EventInsert {
                project_id: "multi".into(),
                channel_path: "multi/prs".into(),
                thread_id: "workitem/v2/ticket/forgejo-local/forgejo-local/second%2Fapp/8".into(),
                workitem_id: Some(
                    "workitem/v2/ticket/forgejo-local/forgejo-local/second%2Fapp/8".into(),
                ),
                run_ulid: None,
                block_schema: "review-finding@1".into(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({ "pr_number": 8, "repo": "app" }).to_string(),
                created_at_ms: 1_770_000_012_000,
            })
            .unwrap();
        let org_app_v2_items = ledger
            .list_workitem_ids_for_pr("multi", "github", "org/app", 8, 10)
            .unwrap();
        assert!(
            org_app_v2_items.is_empty(),
            "Forgejo v2 ticket on 'second/app' with no Run row must NOT match GitHub 'org/app': {org_app_v2_items:?}"
        );
    }
}
