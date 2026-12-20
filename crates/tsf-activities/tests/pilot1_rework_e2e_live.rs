use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::task::LocalSet;
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::check::{
    LiveCheckEffectsPublisher, RunnerCheckRunConfig, RunnerCheckRunExecutor,
    RunnerReapOrphanExecutor,
};
use tsf_activities::implement::{
    ImplementPublisherConfig, LiveImplementEffectsPublisher, LiveWorkItemContextFetcher,
};
use tsf_activities::prune::{CacheArchivePruneExecutor, LiveCacheArchivePruneExecutor};
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher, ReviewPublisherConfig,
};
use tsf_activities::rework::LiveReworkContextFetcher;
use tsf_activities::webhook::{
    IncomingWebhookDelivery, LiveBlockerDependencyResolver, StaticProjectsProvider,
    TemporalTriggerClient, WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{CheckPublishSurface, GitHubAppClient, HumanSurface};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{DiscoveryRow, RunListFilter, RunsLedger};
use tsf_adapters::prune::FilesystemRunnerCacheBackend;
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{GitHubAppConfig, ProjectsConfig};
use tsf_policy::fault::CheckRunConclusion;
use tsf_workflows::activities::PruneCachesAndArchivesInput;
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemWorkflow, WorkItemWorkflowSnapshot, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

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

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Seed")
        .env("GIT_AUTHOR_EMAIL", "seed@example.com")
        .env("GIT_COMMITTER_NAME", "Seed")
        .env("GIT_COMMITTER_EMAIL", "seed@example.com")
        .output()
        .unwrap_or_else(|e| panic!("git {args:?} failed: {e}"));
    assert!(
        out.status.success(),
        "git -C {} {:?} failed: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn try_git_rev(bare_dir: &Path, rev: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["rev-parse", "--verify", rev])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[derive(Default)]
struct Pilot1GitHubState {
    remote_bare: PathBuf,
    base_sha: String,
    issue_title: String,
    issue_body: String,
    blocking_by_issue: BTreeMap<u64, Vec<Value>>,
    blocked_by_issue: BTreeMap<u64, Vec<Value>>,
    comments: Vec<Value>,
    prs: Vec<Value>,
    reviews: Vec<Value>,
    human_reviews: BTreeMap<u64, Value>,
    human_review_comments: BTreeMap<u64, Vec<Value>>,
    review_comment_replies: Vec<(u64, String)>,
    check_runs: Vec<Value>,
    added_labels: Vec<String>,
    removed_labels: Vec<String>,
    mutation_order: Vec<String>,
    deleted_refs: Vec<String>,
}

async fn start_pilot1_mock_github(
    state: Arc<Mutex<Pilot1GitHubState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_pilot1_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    let open_blockers = g
                        .blocked_by_issue
                        .get(&num)
                        .map_or(0, std::vec::Vec::len);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "title": g.issue_title,
                            "body": g.issue_body,
                            "state": "open",
                            "labels": [{"name": "tsf:ready"}],
                            "issue_dependencies_summary": {
                                "blocked_by": open_blockers,
                                "blocking": 0
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocking",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let list = st
                        .lock()
                        .unwrap()
                        .blocking_by_issue
                        .get(&num)
                        .cloned()
                        .unwrap_or_default();
                    (StatusCode::OK, Json(Value::Array(list)))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let list = st
                        .lock()
                        .unwrap()
                        .blocked_by_issue
                        .get(&num)
                        .cloned()
                        .unwrap_or_default();
                    (StatusCode::OK, Json(Value::Array(list)))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<Pilot1GitHubState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.comments)))
            })
            .post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let id = 1000 + g.comments.len() as u64 + 1;
                    g.comments.push(json!({
                        "id": id,
                        "body": body["body"],
                        "user": {"login": "tsf-factory[bot]", "type": "Bot"}
                    }));
                    (StatusCode::CREATED, Json(json!({"id": id})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{cid}",
            patch(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, cid)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    for c in &mut g.comments {
                        if c["id"].as_u64() == Some(cid) {
                            c["body"] = body["body"].clone();
                        }
                    }
                    (StatusCode::OK, Json(json!({"id": cid})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{*branch}",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    let g = st.lock().unwrap();
                    if let Some(sha) = try_git_rev(&g.remote_bare, &format!("refs/heads/{branch}"))
                    {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ref": format!("refs/heads/{branch}"),
                                "object": {"sha": sha}
                            })),
                        )
                    } else if branch == "main" {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ref": "refs/heads/main",
                                "object": {"sha": g.base_sha}
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/matching-refs/heads/_tsf-artifacts/pr-",
            get(|State(st): State<Arc<Mutex<Pilot1GitHubState>>>| async move {
                let bare = st.lock().unwrap().remote_bare.clone();
                let out = Command::new("git")
                    .arg("--git-dir")
                    .arg(&bare)
                    .args([
                        "for-each-ref",
                        "--format=%(refname)",
                        "refs/heads/_tsf-artifacts/pr-*",
                    ])
                    .output()
                    .unwrap();
                let items: Vec<Value> = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|r| json!({ "ref": r.trim() }))
                    .collect();
                (StatusCode::OK, Json(Value::Array(items)))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/refs/heads/{*branch}",
            delete(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    st.lock().unwrap().deleted_refs.push(branch);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    let g = st.lock().unwrap();
                    let head_filter = q.get("head").cloned().unwrap_or_default();
                    let matching: Vec<Value> = g
                        .prs
                        .iter()
                        .filter(|pr| {
                            let br = pr["head"]["ref"].as_str().unwrap_or("");
                            pr["state"].as_str() == Some("open")
                                && head_filter.ends_with(&format!(":{br}"))
                        })
                        .map(|pr| {
                            let mut hydrated = pr.clone();
                            if let Some(br) = pr["head"]["ref"].as_str()
                                && let Some(sha) =
                                    try_git_rev(&g.remote_bare, &format!("refs/heads/{br}"))
                            {
                                hydrated["head"]["sha"] = json!(sha);
                            }
                            hydrated
                        })
                        .collect();
                    (StatusCode::OK, Json(json!(matching)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let num = 12 + g.prs.len() as u64;
                    let head_br = body["head"].as_str().unwrap_or("").to_string();
                    let head_sha = try_git_rev(&g.remote_bare, &format!("refs/heads/{head_br}"))
                        .unwrap_or_default();
                    let pr = json!({
                        "number": num,
                        "node_id": format!("PR_kwDOPilot1Node{num}"),
                        "title": body["title"],
                        "body": body["body"],
                        "state": "open",
                        "draft": body["draft"].as_bool().unwrap_or(false),
                        "mergeable": true,
                        "html_url": format!("https://github.com/mikeacjones/temporal-sdk-zig/pull/{num}"),
                        "user": {"login": "tsf-factory[bot]", "type": "Bot"},
                        "labels": [],
                        "head": {
                            "ref": head_br,
                            "sha": head_sha
                        },
                        "base": {
                            "ref": body["base"],
                            "sha": g.base_sha
                        },
                        "requested_reviewers": []
                    });
                    g.prs.push(pr.clone());
                    (StatusCode::CREATED, Json(pr))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, pr_num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    if let Some(pr) = g.prs.iter().find(|p| p["number"].as_u64() == Some(pr_num)) {
                        let mut hydrated = pr.clone();
                        if let Some(br) = pr["head"]["ref"].as_str()
                            && let Some(sha) =
                                try_git_rev(&g.remote_bare, &format!("refs/heads/{br}"))
                        {
                            hydrated["head"]["sha"] = json!(sha);
                        }
                        (StatusCode::OK, Json(hydrated))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            )
            .patch(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, pr_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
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
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/reviews",
            get(|State(st): State<Arc<Mutex<Pilot1GitHubState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.reviews)))
            })
            .post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.mutation_order.push("submit_review".into());
                    let id = 800 + g.reviews.len() as u64 + 1;
                    let mut rev = body.clone();
                    rev["id"] = json!(id);
                    rev["state"] = json!("COMMENTED");
                    g.reviews.push(rev);
                    (StatusCode::OK, Json(json!({"id": id})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/reviews/{review_id}",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, _pr, review_id)): AxumPath<(String, String, u64, u64)>| async move {
                    let g = st.lock().unwrap();
                    if let Some(rev) = g.human_reviews.get(&review_id) {
                        (StatusCode::OK, Json(rev.clone()))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/reviews/{review_id}/comments",
            get(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, _pr, review_id)): AxumPath<(String, String, u64, u64)>| async move {
                    let list = st
                        .lock()
                        .unwrap()
                        .human_review_comments
                        .get(&review_id)
                        .cloned()
                        .unwrap_or_default();
                    (StatusCode::OK, Json(Value::Array(list)))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/comments/{cid}/replies",
            post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, _pr, cid)): AxumPath<(String, String, u64, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    g.review_comment_replies.push((cid, text));
                    let reply_id = 9500 + g.review_comment_replies.len() as u64;
                    (StatusCode::CREATED, Json(json!({ "id": reply_id })))
                },
            ),
        )
        .route(
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if body["query"]
                        .as_str()
                        .unwrap_or("")
                        .contains("markPullRequestReadyForReview")
                    {
                        g.mutation_order.push("graphql_undraft".into());
                        for pr in &mut g.prs {
                            pr["draft"] = json!(false);
                        }
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "data": {
                                "markPullRequestReadyForReview": {
                                    "pullRequest": {"isDraft": false}
                                }
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/requested_reviewers",
            post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, pr_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.mutation_order.push("request_reviewers".into());
                    if let Some(arr) = body["reviewers"].as_array() {
                        let revs: Vec<Value> = arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .map(|s| json!({"login": s}))
                            .collect();
                        for pr in &mut g.prs {
                            if pr["number"].as_u64() == Some(pr_num) {
                                pr["requested_reviewers"] = json!(revs);
                            }
                        }
                    }
                    (StatusCode::CREATED, Json(json!({})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let id = 9000 + g.check_runs.len() as u64 + 1;
                    g.check_runs.push(body);
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "html_url": format!("https://github.com/mikeacjones/temporal-sdk-zig/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if let Some(arr) = body["labels"].as_array() {
                        for l in arr {
                            if let Some(s) = l.as_str() {
                                g.added_labels.push(s.to_string());
                            }
                        }
                    }
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels/{label}",
            delete(
                |State(st): State<Arc<Mutex<Pilot1GitHubState>>>,
                 AxumPath((_o, _r, _n, label)): AxumPath<(String, String, u64, String)>| async move {
                    st.lock().unwrap().removed_labels.push(label);
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pilot1_temporal_sdk_zig_e2e_blocker_wakeup_implement_check_rework_review_rework_undraft_human_review_and_prune()
 {
    if !docker_available() {
        eprintln!("skipping live Pilot-1 OrbStack E2E test: docker not available");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remotes");
    let remote_bare = remote_root.join("mikeacjones").join("temporal-sdk-zig.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    fs::create_dir_all(seed.join("src")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    fs::write(
        seed.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "zig-poll-check"
tier = "hermetic"
cmd = "if [ -f src/poll.zig ] && ! grep -q 'POLL_TIMEOUT_HANDLED' src/poll.zig; then echo 'FAIL: missing POLL_TIMEOUT_HANDLED in src/poll.zig' >&2; exit 1; fi"
"#,
    )
    .unwrap();
    fs::write(seed.join("README.md"), "# temporal-sdk-zig\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "seed temporal-sdk-zig"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("host-home");
    fs::create_dir_all(host_home.join(".claude").join("skills")).unwrap();
    fs::create_dir_all(host_home.join(".gemini").join("config").join("skills")).unwrap();
    fs::create_dir_all(state_dir.join("auth").join("agy-runner")).unwrap();
    fs::write(
        state_dir
            .join("auth")
            .join("agy-runner")
            .join("antigravity-oauth-token"),
        "dummy-oauth",
    )
    .unwrap();
    fs::write(
        state_dir
            .join("auth")
            .join("agy-runner")
            .join("credential-user-scope"),
        "dummy-scope",
    )
    .unwrap();

    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_concurrent_workitems = 2
max_timeout_minutes = 30
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();
    fs::write(
        state_dir.join("projects.toml"),
        projects.to_toml_string().unwrap(),
    )
    .unwrap();

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    ledger
        .lock()
        .unwrap()
        .upsert_discovery(&DiscoveryRow {
            discovery_id: "disc-zig-1".into(),
            project_id: "temporal-sdk-zig".into(),
            kind: "invariant".into(),
            repo: "mikeacjones/temporal-sdk-zig".into(),
            paths_json: r#"["src/poll.zig"]"#.into(),
            symbol: Some("pollWorkflowTask".into()),
            anchor_hash: "bbbb".into(),
            summary: "pollWorkflowTask must emit POLL_TIMEOUT_HANDLED on empty poll".into(),
            created_at_ms: 1_765_400_000_000,
            expires_at_ms: 1_999_999_999_999,
            status: "active".into(),
            source_run_ulid: "seed-run".into(),
        })
        .unwrap();

    let gh_state = Arc::new(Mutex::new(Pilot1GitHubState {
        remote_bare: remote_bare.clone(),
        base_sha: base_sha.clone(),
        issue_title: "Add Zig workflow poll client".into(),
        issue_body: "Implement `src/poll.zig` handling gRPC long-poll timeouts cleanly.".into(),
        blocking_by_issue: BTreeMap::from([(
            10,
            vec![json!({
                "number": 11,
                "title": "Add Zig workflow poll client",
                "body": "Implement `src/poll.zig` handling gRPC long-poll timeouts cleanly.",
                "state": "open",
                "labels": [{ "name": "tsf:ready" }]
            })],
        )]),
        blocked_by_issue: BTreeMap::from([(11, vec![])]),
        human_reviews: BTreeMap::from([(
            501,
            json!({
                "id": 501,
                "state": "CHANGES_REQUESTED",
                "body": "One arena cleanup guard needed before merge.",
                "user": { "login": "mikeacjones", "type": "User" }
            }),
        )]),
        human_review_comments: BTreeMap::from([(
            501,
            vec![json!({
                "id": 701,
                "path": "src/poll.zig",
                "line": 2,
                "diff_hunk": "@@ -1,2 +1,2 @@\n-// seed poll stub\n+pub const POLL_TIMEOUT_HANDLED = true;",
                "body": "Please add `ARENA_DEINIT_OK` guard on error return.",
                "user": { "login": "mikeacjones", "type": "User" }
            })],
        )]),
        ..Default::default()
    }));
    let (api_url, srv) = start_pilot1_mock_github(gh_state.clone()).await;

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    secrets
        .set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"dummy-claude-token")
        .unwrap();
    // Stage factory Codex runner auth (exp = 2100-01-01) for CrossFamilyBrake (`codex` Astra 6.3 Medium).
    {
        let codex_auth_path = tsf_adapters::codex_auth::codex_runner_auth_path(&state_dir);
        fs::create_dir_all(codex_auth_path.parent().unwrap()).unwrap();
        fs::write(
            &codex_auth_path,
            r#"{"auth_mode":"chatgpt","tokens":{"access_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InRlc3QifQ.sig","refresh_token":"rt-test","id_token":"id-test","account_id":"acct-test"}}"#,
        )
        .unwrap();
    }
    let ssh_key = generate_ed25519_signing_key("tsf-pilot1-signing").unwrap();
    secrets
        .set_secret(
            "github-ssh-signing-ed25519",
            ssh_key.private_key_openssh_pem.as_bytes(),
        )
        .unwrap();

    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 1,
            app_slug: "tsf-factory".into(),
            installation_id: 2,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(apps, secrets.clone())
            .unwrap()
            .with_api_base_url(api_url),
    );

    let docker = DockerRunner::new(DockerRunnerConfig::default());
    docker.reconcile_egress_guard().await.unwrap();

    // Multi-role guest script running inside real OrbStack Linux Runner containers:
    // - Implement: authors initial `src/poll.zig` (intentionally missing `POLL_TIMEOUT_HANDLED` so
    //   `tsf/check` fails!) + stages a screenshot artifact to `_tsf-artifacts/pr-12`.
    // - Rework #1 (CheckFailed): calls MCP `get_check_log`, verifies decompressed `check.log.zst`
    //   output, appends commit adding `POLL_TIMEOUT_HANDLED` + `TODO_BLOCKING_SLICE_LEAK`.
    // - AutomatedReview #1: catches `TODO_BLOCKING_SLICE_LEAK` as 1 diff-anchored `blocking` finding.
    // - Rework #2 (AutomatedReviewBlocking): verifies `prior_attempts` is capped `<= 3` and
    //   active packet excludes earlier `CheckFailed`, appends commit fixing `TODO_BLOCKING_SLICE_LEAK`.
    // - AutomatedReview #2: passes with 0 blocking findings -> Undraft + request review!
    // - Rework #3 (HumanChangesRequested #501, epoch 2): verifies coalesced inline `diff_hunk` &
    //   thread `701`, appends commit adding `ARENA_DEINIT_OK`, and submits `review_replies`!
    // - AutomatedReview #3: passes with 0 blocking findings!
    let guest_script = r#"
set -e

if grep -q "Automated review Brake" /run/system.md; then
    python3 - <<'PY'
import json, pathlib, subprocess

def mcp_exchange(messages):
    proc = subprocess.Popen(
        ["/usr/local/bin/tsf-mcp-relay", "connect", "/tmp/tsf-mcp.sock"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out = []
    for m in messages:
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        if "id" in m:
            out.append(json.loads(proc.stdout.readline()))
    proc.stdin.close()
    proc.wait(timeout=10)
    return out

poll_src = pathlib.Path("src/poll.zig").read_text()
blocking = []
if "TODO_BLOCKING_SLICE_LEAK" in poll_src:
    for idx, line in enumerate(poll_src.splitlines(), start=1):
        if "TODO_BLOCKING_SLICE_LEAK" in line:
            blocking.append({
                "repo": "temporal-sdk-zig",
                "path": "src/poll.zig",
                "start_line": idx,
                "end_line": idx,
                "message": "Free leaked poll slice before returning."
            })
            break

res = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pilot1-rev","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
        "kind":"review_verdict",
        "blocking": blocking,
        "judgement_calls":[]
    }}}}
])
assert not res[1].get("result", {}).get("isError", False), f"ReviewVerdict rejected: {res[1]}"
PY
    printf '{"type":"thread.started","thread_id":"s-rev"}\n'
    printf '{"type":"turn.started"}\n'
    printf '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"reviewed"}}\n'
    printf '{"type":"turn.completed","usage":{"input_tokens":60,"cached_input_tokens":0,"output_tokens":25}}\n'
    exit 0
fi

git config user.name "Runner Agent"
git config user.email "runner@local"

if grep -q "executing the Rework Task" /run/system.md; then
    if grep -q "Active Failure Packet: \`tsf/check\` Brake Failed" /run/context/workitem.md; then
        # Rework #1: inspect live failing check log via `get_check_log` over tsf-mcp-relay!
        python3 - <<'PY'
import json, subprocess

def mcp_exchange(messages):
    proc = subprocess.Popen(
        ["/usr/local/bin/tsf-mcp-relay", "connect", "/tmp/tsf-mcp.sock"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out = []
    for m in messages:
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        if "id" in m:
            out.append(json.loads(proc.stdout.readline()))
    proc.stdin.close()
    proc.wait(timeout=10)
    return out

log_res = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pilot1-rw1","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_check_log","arguments":{"regex":"POLL_TIMEOUT_HANDLED"}}}
])
assert "missing POLL_TIMEOUT_HANDLED" in json.dumps(log_res[1]), f"expected check.log.zst content via get_check_log: {log_res[1]}"
PY
        cat > src/poll.zig <<'ZIG'
pub const POLL_TIMEOUT_HANDLED = true;
// TODO_BLOCKING_SLICE_LEAK
ZIG
        git add src/poll.zig
        git commit -q -m "fix(poll): handle empty gRPC poll timeout" >/dev/null
        REPLY_JSON='[]'
    elif grep -q "Active Failure Packet: Blocking Automated Review Findings" /run/context/workitem.md; then
        # Rework #2: verify strictly active failure packet (no stale CheckFailed) & <= 3 prior_attempts cap!
        if grep -q "Brake Failed" /run/context/workitem.md; then echo "STALE CHECK PACKET LEAKED" >&2; exit 1; fi
        cat > src/poll.zig <<'ZIG'
pub const POLL_TIMEOUT_HANDLED = true;
pub fn pollWorkflowTask() void {}
ZIG
        git add src/poll.zig
        git commit -q -m "fix(poll): release slice buffer after poll" >/dev/null
        REPLY_JSON='[]'
    elif grep -q "Active Failure Packet: Human Review Changes Requested" /run/context/workitem.md; then
        # Rework #3 (Epoch 2): verify coalesced inline diff_hunk & thread 701!
        grep -q "Thread \`701\`" /run/context/workitem.md
        grep -q "ARENA_DEINIT_OK" /run/context/workitem.md
        cat > src/poll.zig <<'ZIG'
pub const POLL_TIMEOUT_HANDLED = true;
pub const ARENA_DEINIT_OK = true;
pub fn pollWorkflowTask() void {}
ZIG
        git add src/poll.zig
        git commit -q -m "fix(poll): add arena deinit guard on error path" >/dev/null
        REPLY_JSON='[{"thread_id":"701","body_md":"Added `ARENA_DEINIT_OK` guard on error return."}]'
    else
        echo "UNEXPECTED REWORK PACKET" >&2
        cat /run/context/workitem.md >&2
        exit 1
    fi

    REPLY_ENV="$REPLY_JSON" python3 - <<'PY'
import json, os, subprocess

def mcp_exchange(messages):
    proc = subprocess.Popen(
        ["/usr/local/bin/tsf-mcp-relay", "connect", "/tmp/tsf-mcp.sock"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out = []
    for m in messages:
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        if "id" in m:
            out.append(json.loads(proc.stdout.readline()))
    proc.stdin.close()
    proc.wait(timeout=10)
    return out

prior_res = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pilot1-rw","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_context","arguments":{"kind":"discoveries"}}}
])
assert "result" in prior_res[1], f"Rework get_context(discoveries) failed: {prior_res}"
with open("/run/context/workitem.md", "r", encoding="utf-8") as wf:
    workitem_md = wf.read()
assert workitem_md.count('### Attempt ') <= 3, "Rework prior_attempts in workitem.md exceeded <= 3 cap"

replies = json.loads(os.environ["REPLY_ENV"])
prop_res = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pilot1-rw","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
        "kind":"code_change",
        "pr_title":"feat(poll): add Zig workflow poll client",
        "summary_md":"Updated `src/poll.zig` for active rework packet.",
        "evidence_md":"Verified check and review findings.",
        "merge_danger_md":"Low.",
        "change_kind":"bugfix",
        "review_replies": replies
    }}}}
])
assert not prop_res[1]["result"].get("isError", False), f"Rework submit_proposal rejected: {prop_res[1]}"
PY

    printf '{"event":"init","conversation_id":"conv-rw","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
    printf '{"event":"step_update","conversation_id":"conv-rw","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
    printf '{"event":"result","conversation_id":"conv-rw","result":{"conversation_id":"conv-rw","status":"SUCCESS","response":"reworked","duration_seconds":0.4,"num_turns":2,"usage":{"input_tokens":90,"output_tokens":40,"thinking_tokens":5,"cache_read_tokens":0,"total_tokens":130}}}\n'
    printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> /run/hooks.ndjson
    exit 0
fi

# Initial Implement Run: create `src/poll.zig` v1 (missing `POLL_TIMEOUT_HANDLED`) + stage screenshot!
mkdir -p src
cat > src/poll.zig <<'ZIG'
pub fn pollWorkflowTask() void {}
ZIG
git add src/poll.zig
git commit -q -m "feat(poll): initial Zig workflow poll client" >/dev/null

printf '\x89PNG\r\n\x1a\nPILOT1_ZIG_PNG' > /tmp/zig-shot.png
python3 - <<'PY'
import json, subprocess

def mcp_exchange(messages):
    proc = subprocess.Popen(
        ["/usr/local/bin/tsf-mcp-relay", "connect", "/tmp/tsf-mcp.sock"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    out = []
    for m in messages:
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        if "id" in m:
            out.append(json.loads(proc.stdout.readline()))
    proc.stdin.close()
    proc.wait(timeout=10)
    return out

art = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pilot1-impl","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stage_artifact","arguments":{"guest_path":"/tmp/zig-shot.png","alt":"zig poll trace"}}}
])[1]["result"]["content"][0]["text"]

prop = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pilot1-impl","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
        "kind":"code_change",
        "pr_title":"feat(poll): add Zig workflow poll client",
        "summary_md":"Implements `src/poll.zig`.",
        "evidence_md":"Trace:\n" + art,
        "merge_danger_md":"Isolated module.",
        "change_kind":"new_feature"
    }}}}
])
assert not prop[1]["result"].get("isError", False), f"Implement submit_proposal rejected: {prop[1]}"
PY

printf '{"event":"init","conversation_id":"conv-impl","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
printf '{"event":"step_update","conversation_id":"conv-impl","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
printf '{"event":"result","conversation_id":"conv-impl","result":{"conversation_id":"conv-impl","status":"SUCCESS","response":"implemented","duration_seconds":0.5,"num_turns":2,"usage":{"input_tokens":100,"output_tokens":50,"thinking_tokens":10,"cache_read_tokens":0,"total_tokens":150}}}\n'
printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> /run/hooks.ndjson
"#;

    struct HealthyAgyUsageRunner;
    impl AgyUsageRunner for HealthyAgyUsageRunner {
        fn run_usage_json<'a>(
            &'a self,
            _auth_dir: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
        {
            Box::pin(async {
                Ok(r#"{
                    "conversation_id": "",
                    "status": "SUCCESS",
                    "response": "",
                    "duration_seconds": 0,
                    "num_turns": 0,
                    "usage": {"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0},
                    "command": {
                        "name": "usage",
                        "data": {
                            "description": "Quota usage",
                            "groups": [
                                {
                                    "name": "Gemini Models",
                                    "buckets": [
                                        {"id": "gemini-5h", "name": "5h", "window": "5h", "remaining_fraction": 0.90, "reset_time": "2099-01-01T00:00:00Z"}
                                    ]
                                }
                            ]
                        }
                    }
                }"#
                .to_string())
            })
        }
    }

    let mut agent_cfg = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        host_home,
        docker.clone(),
        ledger.clone(),
    );
    agent_cfg.sync_mirror_before_checkout = false;
    agent_cfg.secret_store = Some(secrets.clone());
    agent_cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);
    agent_cfg.override_guest_cli_script = Some(guest_script.to_string());
    let agent_exec = Arc::new(RunnerAgentRunExecutor::new(agent_cfg));

    let mut check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), docker.clone());
    check_cfg.sync_mirror_before_checkout = false;
    let check_exec = Arc::new(RunnerCheckRunExecutor::new(check_cfg));
    let reap_exec = Arc::new(RunnerReapOrphanExecutor::new(docker, cache_dir.clone()));

    let runner_impl = RunnerActivitiesImpl::default()
        .with_agent_executor(agent_exec)
        .with_check_executor(check_exec)
        .with_reap_executor(reap_exec);

    let ctx_fetcher = Arc::new(LiveWorkItemContextFetcher::new(
        state_dir.clone(),
        ledger.clone(),
        gh_client.clone() as Arc<dyn HumanSurface>,
    ));
    let rework_gh: Arc<dyn HumanSurface> = gh_client.clone();
    let rework_fetcher = Arc::new(LiveReworkContextFetcher::new(
        state_dir.clone(),
        ledger.clone(),
        Arc::clone(&rework_gh),
    ));
    let impl_pub = Arc::new(LiveImplementEffectsPublisher::new(
        ImplementPublisherConfig {
            state_dir: state_dir.clone(),
            ledger: ledger.clone(),
            github: gh_client.clone() as Arc<dyn HumanSurface>,
            secret_store: secrets.clone(),
            signing_key_account: "github-ssh-signing-ed25519".into(),
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            git_remote_base_url: Some(remote_root.display().to_string()),
            raw_artifact_url_base: None,
            ops_sink: None,
        },
    ));
    let review_gh: Arc<dyn HumanSurface> = gh_client.clone();
    let review_fetcher = Arc::new(LiveReviewContextFetcher::new(
        state_dir.clone(),
        Arc::clone(&review_gh),
    ));
    let review_pub = Arc::new(LiveReviewEffectsPublisher::new(ReviewPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: ledger.clone(),
        github: review_gh,
        ops_sink: None,
    }));
    let check_pub = Arc::new(
        LiveCheckEffectsPublisher::new(
            ledger.clone(),
            Some(gh_client.clone() as Arc<dyn CheckPublishSurface>),
            None,
        )
        .with_state_dir(state_dir.clone()),
    );

    let orch_impl = OrchestratorActivitiesImpl::default()
        .with_context_fetcher(ctx_fetcher)
        .with_rework_context_fetcher(rework_fetcher)
        .with_implement_publisher(impl_pub)
        .with_review_context_fetcher(review_fetcher)
        .with_review_publisher(review_pub)
        .with_check_publisher(check_pub);

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(orch_impl)
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(runner_impl)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let webhook_processor = WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(projects)),
        Arc::new(
            TemporalTriggerClient::new(client.clone())
                .with_timing(WorkflowTimingConfig {
                    run_timeout_secs: 120,
                    heartbeat_timeout_secs: 30,
                    stall_deadline_secs: 60,
                    max_quota_pause_secs: 10,
                    drain_lease_ttl_secs: 10,
                })
                .with_coordinator(COORDINATOR_WORKFLOW_ID)
                .with_explore_execution(false),
        ),
    )
    .with_dependency_resolver(Arc::new(LiveBlockerDependencyResolver::new(Arc::clone(
        &rework_gh,
    ))));

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::production(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // ── Phase 1: Blocker #10 closes as `completed` -> auto-starts dependent #11 (`tsf:ready`)!
            //    Runs Implement (`sha_1`) -> Check fails -> Rework #1 (`sha_2`) -> Check passes ->
            //    AutomatedReview #1 (1 blocking) -> Rework #2 (`sha_3`) -> Check + AutomatedReview #2 pass ->
            //    GraphQL undraft BEFORE requested_reviewers -> `awaiting_human_review`!
            webhook_processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "pilot1-close-blocker-10".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    payload: json!({
                        "action": "closed",
                        "repository": {
                            "name": "temporal-sdk-zig",
                            "owner": { "login": "mikeacjones" }
                        },
                        "issue": {
                            "number": 10,
                            "title": "Bootstrap Zig proto codegen",
                            "body": "Proto prerequisite",
                            "state": "closed",
                            "state_reason": "completed",
                            "labels": []
                        },
                        "sender": { "login": "mikeacjones" }
                    }),
                    received_at_ms: 1_765_500_000_000,
                })
                .await
                .expect("process blocker #10 closed");

            let wf_id = workitem_issue_workflow_id("mikeacjones", "temporal-sdk-zig", 11);
            let handle = client.get_workflow_handle::<WorkItemWorkflow>(wf_id);

            for _ in 0..400 {
                if let Ok(snap) = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    && (snap.phase_label == "awaiting_human_review" || snap.halted)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }

            let snap_ep1: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            if snap_ep1.halted {
                let comments = gh_state.lock().unwrap().comments.clone();
                panic!(
                    "Pilot-1 halted unexpectedly in epoch 1: {:?}; comments={comments:?}",
                    snap_ep1.last_fault_code
                );
            }
            assert_eq!(snap_ep1.phase_label, "awaiting_human_review");
            assert_eq!(snap_ep1.epoch_id, 1);
            assert_eq!(snap_ep1.rework_attempts_in_epoch, 2);
            assert_eq!(snap_ep1.completed_implement_runs, 1);
            assert_eq!(snap_ep1.completed_rework_runs, 2);
            assert_eq!(snap_ep1.completed_check_runs, 3);
            assert_eq!(snap_ep1.completed_review_runs, 2);
            assert_eq!(snap_ep1.pr_number, Some(12));
            let sha_3 = snap_ep1.active_head_sha.clone().expect("sha_3");

            // Verify GraphQL `markPullRequestReadyForReview` executed strictly BEFORE `requested_reviewers`!
            {
                let st = gh_state.lock().unwrap();
                let undraft_pos = st
                    .mutation_order
                    .iter()
                    .position(|m| m == "graphql_undraft")
                    .expect("graphql_undraft called");
                let req_rev_pos = st
                    .mutation_order
                    .iter()
                    .position(|m| m == "request_reviewers")
                    .expect("request_reviewers called");
                assert!(
                    undraft_pos < req_rev_pos,
                    "GraphQL undraft MUST precede requested_reviewers: {:?}",
                    st.mutation_order
                );
                assert_eq!(st.prs[0]["draft"], json!(false));
            }
            // Verify `_tsf-artifacts/pr-12` branch exists on remote_bare before PR merge!
            assert!(
                try_git_rev(&remote_bare, "refs/heads/_tsf-artifacts/pr-12").is_some(),
                "expected _tsf-artifacts/pr-12 orphan screenshot branch on remote"
            );

            // ── Phase 2: Human `pull_request_review.submitted` (`changes_requested`, review #501)
            //    resets to `epoch 2` (`0` strikes), coalesces inline `diff_hunk` #701 into Rework #3,
            //    pushes append-only `sha_4` on parent `sha_3`, replies to thread #701, and passes Check + Review!
            webhook_processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "pilot1-human-changes-requested-501".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "pull_request_review".into(),
                    payload: json!({
                        "action": "submitted",
                        "repository": {
                            "name": "temporal-sdk-zig",
                            "owner": { "login": "mikeacjones" }
                        },
                        "pull_request": {
                            "number": 12,
                            "title": "feat(poll): add Zig workflow poll client",
                            "body": "<!-- tsf-workitem: issue/11 -->\n\nCloses #11",
                            "state": "open",
                            "draft": false,
                            "head": {
                                "ref": "tsf/issue-11-add-zig-workflow-poll-client",
                                "sha": sha_3
                            },
                            "base": {
                                "ref": "main",
                                "sha": base_sha
                            }
                        },
                        "review": {
                            "id": 501,
                            "state": "changes_requested",
                            "body": "One arena cleanup guard needed before merge.",
                            "user": { "login": "mikeacjones", "type": "User" }
                        },
                        "sender": { "login": "mikeacjones" }
                    }),
                    received_at_ms: 1_765_500_050_000,
                })
                .await
                .expect("process human changes_requested review");

            for _ in 0..300 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if (snap.epoch_id == 2
                    && snap.completed_rework_runs == 3
                    && snap.phase_label == "awaiting_human_review")
                    || snap.halted
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }

            let snap_ep2: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert!(!snap_ep2.halted, "unexpected halt in epoch 2: {snap_ep2:?}");
            assert_eq!(snap_ep2.epoch_id, 2);
            assert_eq!(snap_ep2.rework_attempts_in_epoch, 0);
            assert_eq!(
                snap_ep2.completed_rework_runs, 3,
                "epoch 2 rework did not complete; snap_ep2={snap_ep2:?}"
            );
            assert_eq!(snap_ep2.completed_check_runs, 4);
            assert_eq!(snap_ep2.completed_review_runs, 3);
            assert_eq!(
                snap_ep2.last_check_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert_eq!(
                snap_ep2.last_review_conclusion,
                Some(CheckRunConclusion::Success)
            );
            let sha_4 = snap_ep2.active_head_sha.clone().expect("sha_4");
            assert_ne!(sha_3, sha_4);

            // Verify inline review thread reply was posted to comment #701!
            {
                let st = gh_state.lock().unwrap();
                assert_eq!(st.review_comment_replies.len(), 1);
                assert_eq!(st.review_comment_replies[0].0, 701);
                assert!(st.review_comment_replies[0].1.contains("ARENA_DEINIT_OK"));
            }

            // ── Phase 3: Verify linear append-only signed commit ancestry `base -> sha_1 -> sha_2 -> sha_3 -> sha_4`!
            let branch = snap_ep2.branch_name.expect("delivery branch");
            let rev_list_raw = run_git(
                &remote_bare,
                &[
                    "rev-list",
                    "--reverse",
                    &format!("{base_sha}..refs/heads/{branch}"),
                ],
            );
            let chain: Vec<&str> = rev_list_raw.lines().collect();
            assert_eq!(
                chain.len(),
                4,
                "expected 4 append-only commits (Implement + 3 Reworks) on top of base_sha; got {chain:?}"
            );
            assert_eq!(chain[2], sha_3);
            assert_eq!(chain[3], sha_4);

            let allowed = tmp.path().join("allowed_signers");
            fs::write(
                &allowed,
                format!(
                    "25686778+mikeacjones@users.noreply.github.com namespaces=\"git\" {}\n",
                    ssh_key.public_key_openssh
                ),
            )
            .unwrap();
            run_git(&remote_bare, &["config", "gpg.format", "ssh"]);
            run_git(
                &remote_bare,
                &[
                    "config",
                    "gpg.ssh.allowedSignersFile",
                    allowed.to_str().unwrap(),
                ],
            );
            for sha in &chain {
                let verify = Command::new("git")
                    .arg("-C")
                    .arg(&remote_bare)
                    .args(["verify-commit", "--raw", sha])
                    .output()
                    .unwrap();
                assert!(
                    verify.status.success(),
                    "commit {sha} must pass git verify-commit: {}",
                    String::from_utf8_lossy(&verify.stderr)
                );
            }

            // ── Phase 4: Human merges PR #12 -> closes PR #12 & issue #11 -> daily pruner deletes `_tsf-artifacts/pr-12`!
            gh_state.lock().unwrap().prs[0]["state"] = json!("closed");
            webhook_processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "pilot1-human-merge-close-11".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    payload: json!({
                        "action": "closed",
                        "repository": {
                            "name": "temporal-sdk-zig",
                            "owner": { "login": "mikeacjones" }
                        },
                        "issue": {
                            "number": 11,
                            "title": "Add Zig workflow poll client",
                            "body": "Done",
                            "state": "closed",
                            "state_reason": "completed",
                            "labels": [{"name": "tsf:ready"}]
                        },
                        "sender": { "login": "mikeacjones" }
                    }),
                    received_at_ms: 1_765_500_100_000,
                })
                .await
                .expect("process issue #11 closed on merge");

            let closed_snap = handle.get_result(Default::default()).await.unwrap();
            assert!(closed_snap.closed);

            let pruner = LiveCacheArchivePruneExecutor::new(
                state_dir.clone(),
                ledger.clone(),
                Arc::new(FilesystemRunnerCacheBackend::new(
                    cache_dir.join("runner-caches"),
                )),
                Some(rework_gh),
            )
            .with_git_remote_base_url(remote_root.display().to_string());
            let prune_out = pruner
                .prune(PruneCachesAndArchivesInput::default())
                .await
                .expect("prune closed-PR artifact branch");
            assert_eq!(
                prune_out.deleted_artifact_branches,
                vec!["mikeacjones/temporal-sdk-zig:_tsf-artifacts/pr-12".to_string()]
            );
            assert!(
                try_git_rev(&remote_bare, "refs/heads/_tsf-artifacts/pr-12").is_none(),
                "merged PR #12 _tsf-artifacts/pr-12 branch must be deleted from remote"
            );

            // Verify RunsLedger persisted `implement`, `rework`, `check`, and `automated_review` rows!
            let all_runs = ledger
                .lock()
                .unwrap()
                .list_runs(&RunListFilter {
                    project_id: Some("temporal-sdk-zig".into()),
                    limit: Some(50),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(
                all_runs.iter().filter(|r| r.task == "implement").count(),
                1
            );
            assert_eq!(all_runs.iter().filter(|r| r.task == "rework").count(), 3);
            assert!(
                all_runs.iter().filter(|r| r.task == "check").count() >= 4,
                "expected >= 4 check runs (4 PR head checks + Gate-5 base_sha check)"
            );
            assert_eq!(
                all_runs
                    .iter()
                    .filter(|r| r.task == "automated_review")
                    .count(),
                3
            );

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
    srv.abort();
}
