use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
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
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher, ReviewPublisherConfig,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{CheckPublishSurface, GitHubAppClient, HumanSurface};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{DiscoveryRow, RunsLedger};
use tsf_adapters::runner::{
    AgentArchiveInput, DockerRunner, DockerRunnerConfig, RunArchiveManifest,
    write_agent_archive_atomic,
};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, GitHubAppConfig, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::UsageStats;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{ChangeKind, CodeChangeProposal, RunProposal};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ImplementEffectKind, PublishImplementEffectsInput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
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
        .expect("run git");
    assert!(
        out.status.success(),
        "git -C {} {:?} failed: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[derive(Default)]
struct MockGitHubServerState {
    base_sha: String,
    issue_title: String,
    issue_body: String,
    open_blockers: Vec<Value>,
    comments: Vec<Value>,
    prs: Vec<Value>,
    reviews: Vec<Value>,
    check_runs: Vec<Value>,
    added_labels: Vec<String>,
    removed_labels: Vec<String>,
    undrafted_calls: usize,
    requested_reviewers_calls: usize,
    mutation_order: Vec<String>,
    fail_next_pr_create_503: usize,
    pr_create_attempts: usize,
    pinned_patch_count: usize,
}

async fn start_mock_github(
    state: Arc<Mutex<MockGitHubServerState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_e2e_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "title": g.issue_title,
                            "body": g.issue_body,
                            "state": "open",
                            "labels": [{"name": "tsf:ready"}],
                            "issue_dependencies_summary": {
                                "blocked_by": g.open_blockers.len(),
                                "blocking": 0
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(|State(st): State<Arc<Mutex<MockGitHubServerState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.open_blockers)))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<MockGitHubServerState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.comments)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>, Json(body): Json<Value>| async move {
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
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
                 AxumPath((_o, _r, cid)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.pinned_patch_count += 1;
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
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
                 AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    let g = st.lock().unwrap();
                    if branch == "main" {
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
            "/repos/{owner}/{repo}/pulls",
            get(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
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
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.pr_create_attempts += 1;
                    if g.fail_next_pr_create_503 > 0 {
                        g.fail_next_pr_create_503 -= 1;
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"message": "transient GitHub 503"})),
                        );
                    }
                    let num = 10 + g.prs.len() as u64;
                    let pr = json!({
                        "number": num,
                        "node_id": format!("PR_kwDOE2ENode{num}"),
                        "title": body["title"],
                        "body": body["body"],
                        "state": "open",
                        "draft": body["draft"].as_bool().unwrap_or(false),
                        "html_url": format!("https://github.com/mikeacjones/e2e-demo/pull/{num}"),
                        "user": {"login": "tsf-factory[bot]", "type": "Bot"},
                        "labels": [],
                        "head": {
                            "ref": body["head"],
                            "sha": ""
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
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
                 AxumPath((_o, _r, pr_num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    if let Some(pr) = g.prs.iter().find(|p| p["number"].as_u64() == Some(pr_num)) {
                        (StatusCode::OK, Json(pr.clone()))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            )
            .patch(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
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
            get(|State(st): State<Arc<Mutex<MockGitHubServerState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.reviews)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>, Json(body): Json<Value>| async move {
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
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if body["query"]
                        .as_str()
                        .unwrap_or("")
                        .contains("markPullRequestReadyForReview")
                    {
                        g.undrafted_calls += 1;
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
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
                 AxumPath((_o, _r, pr_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.requested_reviewers_calls += 1;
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
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let id = 9000 + g.check_runs.len() as u64 + 1;
                    g.check_runs.push(body);
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "html_url": format!("https://github.com/mikeacjones/e2e-demo/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>, Json(body): Json<Value>| async move {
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
                |State(st): State<Arc<Mutex<MockGitHubServerState>>>,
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

#[tokio::test]
async fn live_implement_publisher_rejects_forbidden_path_and_empty_checks_without_push_or_pr() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remotes");
    let remote_bare = remote_root.join("mikeacjones").join("e2e-demo.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let work = tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "--initial-branch=main"]);
    fs::write(
        work.join(".tsf.toml"),
        "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 5\ncaches = []\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"test -f README.md\"\n",
    )
    .unwrap();
    fs::write(work.join("README.md"), "# E2E Demo\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "initial commit"]);
    let base_sha = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(
        &work,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&work, &["push", "origin", "main"]);

    // Create bundle that modifies forbidden `.github/workflows/ci.yml`
    fs::create_dir_all(work.join(".github/workflows")).unwrap();
    fs::write(work.join(".github/workflows/ci.yml"), "name: bad\n").unwrap();
    run_git(&work, &["add", ".github/workflows/ci.yml"]);
    run_git(&work, &["commit", "-m", "forbidden workflow edit"]);
    let bundle_bytes = {
        let bp = tmp.path().join("bad.bundle");
        run_git(
            &work,
            &[
                "bundle",
                "create",
                bp.to_str().unwrap(),
                &format!("{base_sha}..HEAD"),
            ],
        );
        fs::read(&bp).unwrap()
    };

    let state_dir = tmp.path().join("state");
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "e2e-demo".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .unwrap();

    let run_id = RunId::from_parts(1_765_450_000_000, 33);
    let proposal = CodeChangeProposal {
        pr_title: "chore: touch workflow".into(),
        summary_md: "summary".into(),
        evidence_md: "evidence".into(),
        merge_danger_md: "danger".into(),
        change_kind: ChangeKind::Chore,
        review_replies: vec![],
    };
    let proposal_bytes = serde_json::to_vec(&RunProposal::CodeChange(proposal.clone())).unwrap();
    write_agent_archive_atomic(
        &state_dir,
        &AgentArchiveInput {
            run_id,
            repo_name: "e2e-demo",
            transcript_ndjson: b"{}",
            hooks_ndjson: b"",
            proposal_json: Some(&proposal_bytes),
            bundle_bytes: Some(&bundle_bytes),
            manifest: &RunArchiveManifest {
                run_id: run_id.to_string(),
                workitem_id: Some("workitem/mikeacjones/e2e-demo/issue/7".into()),
                project_id: "e2e-demo".into(),
                task: "implement".into(),
                head_sha: None,
                base_sha: Some(base_sha.clone()),
                passed: true,
                fault_code: None,
                duration_ms: 50,
                started_at_ms: 1_765_450_000_000,
                finished_at_ms: 1_765_450_000_050,
            },
        },
    )
    .unwrap();

    let gh_state = Arc::new(Mutex::new(MockGitHubServerState {
        base_sha: base_sha.clone(),
        issue_title: "Forbidden test".into(),
        issue_body: "Test".into(),
        ..Default::default()
    }));
    let (api_url, srv) = start_mock_github(gh_state.clone()).await;

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let ssh_key = generate_ed25519_signing_key("tsf-e2e").unwrap();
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
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir,
        ledger: ledger.clone(),
        github: gh_client as Arc<dyn HumanSurface>,
        secret_store: secrets,
        signing_key_account: "github-ssh-signing-ed25519".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        git_remote_base_url: Some(remote_root.display().to_string()),
        raw_artifact_url_base: None,
        ops_sink: None,
    });

    let out = tsf_activities::implement::ImplementEffectsPublisher::publish_implement_effects(
        &publisher,
        PublishImplementEffectsInput {
            run_id,
            workitem_id: "workitem/mikeacjones/e2e-demo/issue/7".into(),
            project_id: "e2e-demo".into(),
            owner: "mikeacjones".into(),
            repo: "e2e-demo".into(),
            issue_number: 7,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: None,
            harness: None,
            model: None,
            duration_ms: 50,
            started_at_ms: 1_765_450_000_000,
            finished_at_ms: 1_765_450_000_050,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(proposal),
                base_branch: "main".into(),
                base_sha,
                branch_name: "tsf/issue-7-forbidden".into(),
                expected_remote_tip: None,
                bundle_path: None,
                proposal_path: None,
                staged_artifact_ids: vec![],
                immutable_globs: vec![],
                task_role: None,
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            },
        },
    )
    .await
    .expect("ForbiddenPath returns structured fail-closed outcome");

    assert!(!out.published_pr);
    assert_eq!(out.fault_code, Some(FaultCode::ForbiddenPath));
    // Zero branches pushed & zero PRs opened!
    assert_eq!(
        run_git(&remote_bare, &["for-each-ref", "--format=%(refname)"]),
        "refs/heads/main"
    );
    {
        let st = gh_state.lock().unwrap();
        assert!(st.prs.is_empty());
        assert!(st.added_labels.contains(&"needs-human".to_string()));
        assert!(st.added_labels.contains(&"tsf:fault".to_string()));
    }
    let rec = ledger
        .lock()
        .unwrap()
        .get_run(&run_id.to_string())
        .unwrap()
        .expect("fault run recorded in ledger");
    assert_eq!(rec.run.fault_code.as_deref(), Some("ForbiddenPath"));

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orbstack_full_end_to_end_implement_to_verified_commit_silent_draft_pr_and_auto_check() {
    if !docker_available() {
        eprintln!("skipping OrbStack full E2E Implement->Check test: docker unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remotes");
    let remote_bare = remote_root.join("mikeacjones").join("e2e-demo.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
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
name = "verify-feature"
tier = "hermetic"
cmd = "grep -q 'WIDGET_OK' feature.txt"
"#,
    )
    .unwrap();
    fs::write(seed.join("README.md"), "# E2E Demo\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "initial commit"]);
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
        state_dir.join("auth").join("agy-runner").join("antigravity-oauth-token"),
        "dummy-oauth",
    )
    .unwrap();
    fs::write(
        state_dir.join("auth").join("agy-runner").join("credential-user-scope"),
        "dummy-scope",
    )
    .unwrap();

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "e2e-demo".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    {
        let g = ledger.lock().unwrap();
        g.upsert_discovery(&DiscoveryRow {
            discovery_id: "disc-e2e-1".into(),
            project_id: "e2e-demo".into(),
            kind: "invariant".into(),
            repo: "mikeacjones/e2e-demo".into(),
            paths_json: r#"["feature.txt"]"#.into(),
            symbol: None,
            anchor_hash: "aaaa".into(),
            summary: "Check step verifies WIDGET_OK exists in feature.txt".into(),
            created_at_ms: 1_765_400_000_000,
            expires_at_ms: 1_999_999_999_999,
            status: "active".into(),
            source_run_ulid: "seed-run".into(),
        })
        .unwrap();
    }

    let gh_state = Arc::new(Mutex::new(MockGitHubServerState {
        base_sha: base_sha.clone(),
        issue_title: "Add widget feature file".into(),
        issue_body: "Create feature.txt containing WIDGET_OK.".into(),
        open_blockers: vec![],
        comments: vec![
            json!({
                "id": 50,
                "body": "<!-- tsf-status-comment: workitem=workitem/mikeacjones/e2e-demo/issue/42 -->\n\nInitial status",
                "user": {"login": "tsf-factory[bot]", "type": "Bot"}
            }),
            json!({
                "id": 51,
                "body": "Human clarification: also attach a screenshot artifact.",
                "user": {"login": "mikeacjones", "type": "User"}
            }),
        ],
        // Inject 1 transient 503 on POST /pulls so PublishImplementEffects retries WITHOUT re-running ExecuteAgentRun!
        fail_next_pr_create_503: 1,
        ..Default::default()
    }));
    let (api_url, srv) = start_mock_github(gh_state.clone()).await;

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
    let ssh_key = generate_ed25519_signing_key("tsf-e2e-signing").unwrap();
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

    // Deterministic in-container script exercising real /run/context/workitem.md, real
    // tsf-mcp-relay + 5-tool HostMcpBroker (stage_artifact + submit_proposal(CodeChange)),
    // real git commit inside OrbStack, and atomic bundle extraction!
    let guest_script = r#"
set -e
if grep -q "Automated review Brake" /run/system.md; then
    # Cold AutomatedReview inside real OrbStack container:
    # 1. Verify discoveries & agent PR prose were physically excluded from /run/context/workitem.md
    if grep -q "Check step verifies WIDGET_OK" /run/context/workitem.md; then echo "DISCOVERY LEAKED TO COLD REVIEW" >&2; exit 1; fi
    if grep -q "Minimal isolated change" /run/context/workitem.md; then echo "AGENT PR PROSE LEAKED TO COLD REVIEW" >&2; exit 1; fi

    # 2. Dirty working tree deliberately to prove exit cleanup discards dirty edits & extracts zero bundle
    echo "DIRTY_SCRATCH_EDIT" >> README.md

    # 3. Verify live MCP PermissionDenied on discoveries & pr_threads, and submit diff-anchored ReviewVerdict!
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
            line = proc.stdout.readline()
            out.append(json.loads(line))
    proc.stdin.close()
    proc.wait(timeout=10)
    return out

for denied in ["discoveries", "pr_threads", "ci_health"]:
    res = mcp_exchange([
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e-rev","version":"1"}}},
        {"jsonrpc":"2.0","method":"notifications/initialized"},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_context","arguments":{"kind":denied}}}
    ])
    assert "PermissionDenied" in json.dumps(res[1]), f"expected PermissionDenied for {denied}, got {res[1]}"

verdict_res = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e-rev","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
        "kind":"review_verdict",
        "blocking":[],
        "judgement_calls":[{
            "repo":"e2e-demo",
            "path":"feature.txt",
            "start_line":1,
            "end_line":1,
            "message":"WIDGET_OK marker verified in clean-room diff."
        }]
    }}}}
])
assert not verdict_res[1].get("result", {}).get("isError", False), f"ReviewVerdict rejected: {verdict_res[1]}"
PY

    printf '{"type":"thread.started","thread_id":"s-rev"}\n'
    printf '{"type":"turn.started"}\n'
    printf '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"clean"}}\n'
    printf '{"type":"turn.completed","usage":{"input_tokens":80,"cached_input_tokens":0,"output_tokens":30}}\n'
    exit 0
fi

# Verify /run/context/workitem.md was streamed cleanly with human clarification & discovery, and bot status stripped!
grep -q "Human clarification: also attach a screenshot artifact" /run/context/workitem.md
grep -q "Check step verifies WIDGET_OK" /run/context/workitem.md
if grep -q "tsf-status-comment" /run/context/workitem.md; then echo "BOT STATUS LEAKED" >&2; exit 1; fi

# Write feature.txt and commit inside Runner
echo "WIDGET_OK" > feature.txt
git config user.name "Runner Agent"
git config user.email "runner@local"
git add feature.txt
git commit -q -m "feat: add feature.txt with WIDGET_OK" >/dev/null

# Stage a real PNG screenshot artifact via MCP stage_artifact and submit CodeChange via submit_proposal!
printf '\x89PNG\r\n\x1a\nFAKE_E2E_PNG' > /tmp/shot.png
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
            line = proc.stdout.readline()
            out.append(json.loads(line))
    proc.stdin.close()
    proc.wait(timeout=10)
    return out

res1 = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stage_artifact","arguments":{"guest_path":"/tmp/shot.png","alt":"widget preview"}}}
])
art_text = res1[1]["result"]["content"][0]["text"]
assert "tsf-artifact://" in art_text, f"expected tsf-artifact link, got {art_text}"

res2 = mcp_exchange([
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
        "kind":"code_change",
        "pr_title":"feat: add widget feature file",
        "summary_md":"Creates `feature.txt` with `WIDGET_OK`.",
        "evidence_md":"Verified locally.\n" + art_text,
        "merge_danger_md":"Minimal isolated change.",
        "change_kind":"new_feature"
    }}}}
])
assert not res2[1]["result"].get("isError", False), f"submit_proposal rejected: {res2[1]}"
PY

printf '{"event":"init","conversation_id":"conv-e2e","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
printf '{"event":"step_update","conversation_id":"conv-e2e","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
printf '{"event":"result","conversation_id":"conv-e2e","result":{"conversation_id":"conv-e2e","status":"SUCCESS","response":"done","duration_seconds":0.5,"num_turns":2,"usage":{"input_tokens":100,"output_tokens":50,"thinking_tokens":10,"cache_read_tokens":0,"total_tokens":150}}}\n'
printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> /run/hooks.ndjson
"#;

    struct HealthyAgyUsageRunner;
    impl AgyUsageRunner for HealthyAgyUsageRunner {
        fn run_usage_json<'a>(
            &'a self,
            _auth_dir: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>> {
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
                }"#.to_string())
            })
        }
    }

    let agent_exec_counter = Arc::new(AtomicUsize::new(0));
    let review_exec_counter = Arc::new(AtomicUsize::new(0));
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
    let inner_agent_exec = Arc::new(RunnerAgentRunExecutor::new(agent_cfg));

    // Counting wrapper so we assert ExecuteAgentRun(Implement) ran STRICTLY ONCE despite 503 retry,
    // and ExecuteAgentRun(AutomatedReview) ran STRICTLY ONCE!
    struct CountingAgentExec {
        inner: Arc<RunnerAgentRunExecutor>,
        implement_count: Arc<AtomicUsize>,
        review_count: Arc<AtomicUsize>,
    }
    impl tsf_activities::agent::AgentRunExecutor for CountingAgentExec {
        fn execute_agent<'a>(
            &'a self,
            ctx: temporalio_sdk::activities::ActivityContext,
            input: tsf_workflows::activities::ExecuteAgentRunInput,
            drain: Arc<std::sync::atomic::AtomicBool>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            tsf_workflows::activities::ExecuteAgentRunOutput,
                            temporalio_sdk::activities::ActivityError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            if input.role == tsf_policy::mcp::AgentTaskRole::AutomatedReview {
                self.review_count.fetch_add(1, Ordering::SeqCst);
            } else {
                self.implement_count.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.execute_agent(ctx, input, drain)
        }
    }

    let mut check_cfg = RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), docker.clone());
    check_cfg.sync_mirror_before_checkout = false;
    let check_exec = Arc::new(RunnerCheckRunExecutor::new(check_cfg));
    let reap_exec = Arc::new(RunnerReapOrphanExecutor::new(docker, cache_dir));

    let runner_impl = RunnerActivitiesImpl::default()
        .with_agent_executor(Arc::new(CountingAgentExec {
            inner: inner_agent_exec,
            implement_count: agent_exec_counter.clone(),
            review_count: review_exec_counter.clone(),
        }))
        .with_check_executor(check_exec)
        .with_reap_executor(reap_exec);

    let ctx_fetcher = Arc::new(LiveWorkItemContextFetcher::new(
        state_dir.clone(),
        ledger.clone(),
        gh_client.clone() as Arc<dyn HumanSurface>,
    ));
    let impl_pub = Arc::new(LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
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
    }));
    let review_gh: Arc<dyn HumanSurface> = gh_client.clone();
    let review_fetcher = Arc::new(
        LiveReviewContextFetcher::new(state_dir.clone(), Arc::clone(&review_gh))
            .with_git_remote_base_url(remote_root.display().to_string()),
    );
    let review_pub = Arc::new(LiveReviewEffectsPublisher::new(ReviewPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: ledger.clone(),
        github: review_gh,
        ops_sink: None,
    }));
    std::fs::write(
        state_dir.join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "e2e-demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "e2e-demo"
role = "primary"
"#,
    )
    .unwrap();
    let check_pub = Arc::new(
        LiveCheckEffectsPublisher::new(
            ledger.clone(),
            Some(gh_client as Arc<dyn CheckPublishSurface>),
            None,
        )
        .with_state_dir(state_dir.clone()),
    );

    let orch_impl = OrchestratorActivitiesImpl::default()
        .with_context_fetcher(ctx_fetcher)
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

            let wf_id = workitem_issue_workflow_id("mikeacjones", "e2e-demo", 42);
            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "e2e-demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "e2e-demo".into(),
                        kind: WorkItemKind::Delivery,
                        timing: WorkflowTimingConfig {
                            run_timeout_secs: 120,
                            heartbeat_timeout_secs: 30,
                            stall_deadline_secs: 5,
                            max_quota_pause_secs: 5,
                            drain_lease_ttl_secs: 10,
                        },
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: true,
                        enable_rework_execution: false,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::LinuxStandard,
                        max_project_workitems: 2,
                        operator_login: "mikeacjones".into(),
                        base_branch: "main".into(),
                        branch_prefix: "tsf/".into(),
                        continue_as_new_event_threshold: None,
                        carried_state: None,
                        inception: None,
                        enable_explore_execution: false,
                        explore_auto_ready: false,
                    },
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "deliv-e2e-ready".into(),
                        event_type: "issues".into(),
                        action: Some("labeled".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "issue #42 labeled tsf:ready".into(),
                        pr_number: None,
                        issue_number: Some(42),
                        head_sha: None,
                        base_sha: None,
                        head_branch: None,
                        is_draft: None,
                        check_name: None,
                        by_human: Some(true),
                        label: Some("tsf:ready".into()),
                        has_tsf_ready_label: Some(true),
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .unwrap();

            for _ in 0..240 {
                let snap: WorkItemWorkflowSnapshot = handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.completed_review_runs >= 1 || snap.halted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }

            let snap: WorkItemWorkflowSnapshot = handle
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            if snap.halted {
                let comments = gh_state.lock().unwrap().comments.clone();
                panic!(
                    "unexpected halt: {:?}; comments={comments:?}",
                    snap.last_fault_code
                );
            }
            assert_eq!(snap.completed_implement_runs, 1);
            assert_eq!(snap.completed_check_runs, 1);
            assert_eq!(snap.completed_review_runs, 1);
            assert_eq!(snap.phase_label, "awaiting_human_review");
            assert_eq!(snap.pr_number, Some(10));
            assert_eq!(
                snap.last_check_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert_eq!(
                snap.last_review_conclusion,
                Some(CheckRunConclusion::Success)
            );
            let landed_sha = snap.active_head_sha.expect("landed head_sha");

            // 1. ExecuteAgentRun(Implement) ran STRICTLY ONCE despite 503 retry, and AutomatedReview ran STRICTLY ONCE!
            assert_eq!(agent_exec_counter.load(Ordering::SeqCst), 1);
            assert_eq!(review_exec_counter.load(Ordering::SeqCst), 1);

            // 2. Verify remote git commit is SSH-signed & passes `git verify-commit` as mikeacjones!
            let branch = snap.branch_name.expect("delivery branch");
            assert_eq!(branch, "tsf/issue-42-add-widget-feature-file");
            let remote_sha = run_git(&remote_bare, &["rev-parse", &format!("refs/heads/{branch}")]);
            assert_eq!(remote_sha, landed_sha);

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
                &["config", "gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()],
            );
            let verify_out = Command::new("git")
                .arg("-C")
                .arg(&remote_bare)
                .args(["verify-commit", "--raw", &landed_sha])
                .output()
                .unwrap();
            assert!(
                verify_out.status.success(),
                "landed commit must verify with git verify-commit: {}",
                String::from_utf8_lossy(&verify_out.stderr)
            );

            // 3. Verify Draft->Ready handoff (silent Draft at creation, then GraphQL undraft STRICTLY BEFORE requested_reviewers,
            //    COMMENT review posted, and both `tsf/check` + `tsf/automated-review` Check Runs green on exact `landed_sha`!)
            {
                let st = gh_state.lock().unwrap();
                assert_eq!(st.pr_create_attempts, 2, "POST /pulls retried after 503");
                assert_eq!(st.prs.len(), 1);
                let pr = &st.prs[0];
                assert_eq!(pr["draft"], json!(false), "PR must be undrafted after all Brakes pass");
                assert_eq!(st.undrafted_calls, 1);
                assert_eq!(st.requested_reviewers_calls, 1);
                assert_eq!(
                    st.mutation_order,
                    vec!["submit_review", "graphql_undraft", "request_reviewers"],
                    "GraphQL undraft MUST precede requested_reviewers"
                );
                let body = pr["body"].as_str().unwrap();
                assert!(body.contains("<!-- tsf-workitem: issue/42 -->"));
                assert!(body.contains("Closes #42"));
                assert!(body.contains("## Summary"));
                assert!(body.contains("## Evidence"));
                assert!(body.contains("## Merge Danger"));
                assert!(body.contains("_tsf-artifacts/pr-10/"));
                assert!(!body.contains("tsf-artifact://"));

                // Pinned status comment was edited IN PLACE (no comment spam!)
                assert_eq!(st.comments.len(), 2);
                assert!(st.pinned_patch_count >= 3);

                // Both `tsf/check` AND `tsf/automated-review` Check Runs published green on exact `landed_sha`!
                assert_eq!(st.check_runs.len(), 2);
                assert_eq!(st.check_runs[0]["name"], json!("tsf/check"));
                assert_eq!(st.check_runs[0]["head_sha"], json!(landed_sha));
                assert_eq!(st.check_runs[0]["conclusion"], json!("success"));
                assert_eq!(st.check_runs[1]["name"], json!("tsf/automated-review"));
                assert_eq!(st.check_runs[1]["head_sha"], json!(landed_sha));
                assert_eq!(st.check_runs[1]["conclusion"], json!("success"));

                assert_eq!(st.reviews.len(), 1);
                assert_eq!(st.reviews[0]["event"], json!("COMMENT"));
            }

            // 4. Verify RunsLedger recorded Implement, Check, AND AutomatedReview runs!
            let all_runs = ledger
                .lock()
                .unwrap()
                .list_runs(&tsf_adapters::ledger::RunListFilter {
                    project_id: Some("e2e-demo".into()),
                    limit: Some(20),
                    ..Default::default()
                })
                .unwrap();
            assert!(all_runs.iter().any(|r| r.task == "implement" && r.fault_code.is_none() && r.head_sha.as_deref() == Some(landed_sha.as_str())));
            assert!(all_runs.iter().any(|r| r.task == "check" && r.fault_code.is_none() && r.head_sha.as_deref() == Some(landed_sha.as_str())));
            assert!(all_runs.iter().any(|r| r.task == "automated_review" && r.fault_code.is_none() && r.head_sha.as_deref() == Some(landed_sha.as_str())));

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
    srv.abort();
}
