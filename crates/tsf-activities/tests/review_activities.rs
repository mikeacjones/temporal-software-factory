use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher, ReviewContextFetcher,
    ReviewEffectsPublisher, ReviewPublisherConfig,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github::HumanSurface;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{CiHealthRow, DiscoveryRow, RunFtsEntry, RunRecord, RunsLedger};
use tsf_policy::config::{GitHubAppConfig, RunnerPool};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    JudgementCallAction, JudgementCallDisposition, ReviewFinding, ReviewVerdictProposal,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApplyJudgementCallDispositionsInput, FetchOpenReviewThreadsInput, FetchReviewContextInput,
    PublishReviewEffectsInput, ReviewEffectKind,
};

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
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[derive(Default)]
struct MockReviewOrchestratorGitHub {
    base_sha: String,
    head_sha: String,
    is_draft: bool,
    requested_reviewers: Vec<String>,
    fail_next_request_reviewers_503: bool,
    check_runs: Vec<Value>,
    reviews: Vec<Value>,
    comments: Vec<Value>,
    mutation_log: Vec<String>,
}

#[tokio::test]
async fn fetch_review_context_and_publish_review_effects_enforce_cold_barrier_ledger_events_and_undraft_order() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // 1. Create bare mirror with base_sha and head_sha modifying `.tsf.toml` and `src/widget.rs`
    let work_dir = tmp.path().join("work");
    let origin_dir = tmp.path().join("origin.git");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(work_dir.join("src")).unwrap();
    run_git(&work_dir, &["init", "--initial-branch=main"]);
    fs::write(
        work_dir.join(".tsf.toml"),
        "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 25\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n",
    )
    .unwrap();
    fs::write(work_dir.join("src/widget.rs"), "pub fn v() -> i32 {\n    1\n}\n").unwrap();
    run_git(&work_dir, &["add", "."]);
    run_git(&work_dir, &["commit", "-m", "base"]);
    let base_sha = run_git(&work_dir, &["rev-parse", "HEAD"]);

    run_git(&work_dir, &["checkout", "-b", "tsf/issue-42-widget"]);
    fs::write(
        work_dir.join(".tsf.toml"),
        "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 30\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test --all-targets\"\n",
    )
    .unwrap();
    fs::write(
        work_dir.join("src/widget.rs"),
        "pub fn v() -> i32 {\n    let answer = 42;\n    answer\n}\n",
    )
    .unwrap();
    run_git(&work_dir, &["add", "."]);
    run_git(&work_dir, &["commit", "-m", "feat: widget"]);
    let head_sha = run_git(&work_dir, &["rev-parse", "HEAD"]);

    fs::create_dir_all(&origin_dir).unwrap();
    run_git(&origin_dir, &["init", "--bare"]);
    run_git(&work_dir, &["push", origin_dir.to_str().unwrap(), "main"]);
    run_git(
        &work_dir,
        &["push", origin_dir.to_str().unwrap(), "tsf/issue-42-widget"],
    );

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: origin_dir.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .unwrap();

    // 2. Seed RunsLedger with discoveries, ci_health, and prior attempts that MUST NEVER leak into cold review!
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    {
        let g = ledger.lock().unwrap();
        g.upsert_discovery(&DiscoveryRow {
            discovery_id: "disc-1".into(),
            project_id: "demo".into(),
            repo: "mikeacjones/demo".into(),
            kind: "root_cause".into(),
            anchor_hash: "a1".into(),
            paths_json: "[\"src/widget.rs\"]".into(),
            symbol: Some("v".into()),
            summary: "SECRET_DISCOVERY_BLACKBOARD_NOTE".into(),
            status: "active".into(),
            source_run_ulid: "01JPRIOR".into(),
            created_at_ms: 1_765_000_000_000,
            expires_at_ms: 1_795_000_000_000,
        })
        .unwrap();
        g.record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "demo".into(),
            repo: "mikeacjones/demo".into(),
            step_name: "unit".into(),
            event_kind: "flake".into(),
            duration_ms: 10,
            failure_sig_hash: Some("SECRET_CI_HEALTH_SIG".into()),
            fault_code: None,
            run_ulid: "01JPRIOR".into(),
            recorded_at_ms: 1_765_000_000_000,
        })
        .unwrap();
        g.upsert_run(
            &RunRecord {
                run_ulid: RunId::from_parts(1_765_000_000_000, 1).to_string(),
                workitem_id: "workitem/mikeacjones/demo/issue/42".into(),
                project_id: "demo".into(),
                repo: "mikeacjones/demo".into(),
                task: "implement".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: Some("agy".into()),
                model: Some("gemini-4-neon-high".into()),
                effort: Some("high".into()),
                epoch_id: 1,
                base_sha: Some(base_sha.clone()),
                head_sha: Some(head_sha.clone()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(100),
                turns: Some(1),
                input_tokens: Some(10),
                output_tokens: Some(10),
                cache_read_tokens: Some(0),
                thinking_tokens: Some(0),
                landed_at_ms: Some(1_765_000_000_100),
                archive_pruned_stage: 0,
                started_at_ms: 1_765_000_000_000,
                finished_at_ms: Some(1_765_000_000_100),
            },
            Some(&RunFtsEntry {
                summary_text: "SECRET_PRIOR_ATTEMPT_RATIONALE".into(),
                ..Default::default()
            }),
        )
        .unwrap();
    }

    // 3. Spin up local axum mock GitHub REST + GraphQL server
    let gh_state = Arc::new(Mutex::new(MockReviewOrchestratorGitHub {
        base_sha: base_sha.clone(),
        head_sha: head_sha.clone(),
        is_draft: true,
        comments: vec![
            json!({
                "id": 10,
                "body": "<!-- tsf-status-comment: workitem=workitem/mikeacjones/demo/issue/42 -->\nBot status leak",
                "user": {"login": "tsf-factory[bot]", "type": "Bot"}
            }),
            json!({
                "id": 11,
                "body": "Human clarification: return 42 from v().",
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
                        "token": "ghs_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(|AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "number": num,
                        "title": "Return 42 from widget::v",
                        "body": "Specification: widget::v() must return 42.",
                        "state": "open",
                        "labels": [{"name": "tsf:ready"}]
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.comments)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let id = 100 + g.comments.len() as u64;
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
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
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
            "/repos/{owner}/{repo}/pulls/{num}",
            get(
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    let revs: Vec<Value> = g
                        .requested_reviewers
                        .iter()
                        .map(|r| json!({"login": r}))
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "node_id": "PR_kwDODemoNode17",
                            "title": "feat: widget v()",
                            "body": "<!-- tsf-workitem: issue/42 -->\nSECRET_AGENT_PR_PROSE_MUST_NOT_LEAK",
                            "state": "open",
                            "draft": g.is_draft,
                            "user": {"login": "tsf-factory[bot]", "type": "Bot"},
                            "labels": [],
                            "requested_reviewers": revs,
                            "head": {"ref": "tsf/issue-42-widget", "sha": g.head_sha},
                            "base": {"ref": "main", "sha": g.base_sha}
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.mutation_log.push(format!(
                        "check_run:{}:{}",
                        body["name"].as_str().unwrap_or(""),
                        body["conclusion"].as_str().unwrap_or("")
                    ));
                    let id = 500 + g.check_runs.len() as u64;
                    g.check_runs.push(body);
                    (
                        StatusCode::CREATED,
                        Json(json!({"id": id, "html_url": "https://github.com/check/500"})),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/reviews",
            get(|State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.reviews)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.mutation_log
                        .push(format!("review:{}", body["event"].as_str().unwrap_or("")));
                    let id = 800 + g.reviews.len() as u64;
                    let mut item = body.clone();
                    item["id"] = json!(id);
                    item["state"] = json!("COMMENTED");
                    g.reviews.push(item);
                    (StatusCode::OK, Json(json!({"id": id})))
                },
            ),
        )
        .route(
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    assert!(
                        body["query"]
                            .as_str()
                            .unwrap_or("")
                            .contains("markPullRequestReadyForReview")
                    );
                    g.is_draft = false;
                    g.mutation_log.push("graphql_undraft".into());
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
            "/repos/{owner}/{repo}/pulls/{num}/requested_reviewers",
            post(
                |State(st): State<Arc<Mutex<MockReviewOrchestratorGitHub>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if g.fail_next_request_reviewers_503 {
                        g.fail_next_request_reviewers_503 = false;
                        g.mutation_log.push("request_reviewers_503".into());
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"message": "transient 503"})),
                        );
                    }
                    assert!(
                        !g.is_draft,
                        "PR must be undrafted BEFORE POST requested_reviewers"
                    );
                    let list: Vec<String> = body["reviewers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect();
                    g.mutation_log
                        .push(format!("request_reviewers:{}", list.join(",")));
                    g.requested_reviewers = list;
                    (StatusCode::CREATED, Json(json!({})))
                },
            ),
        )
        .with_state(gh_state.clone());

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
            app_id: 1,
            installation_id: 2,
            private_key_keychain_account: "gh-pem".into(),
            webhook_secret_keychain_account: "gh-hook".into(),
        },
    );
    let gh_client: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    // 4. Test `FetchReviewContext` cold barrier + `.tsf.toml` diff highlight
    let fetcher = LiveReviewContextFetcher::new(state_dir.clone(), Arc::clone(&gh_client));
    let ctx_out = fetcher
        .fetch_review_context(FetchReviewContextInput {
            workitem_id: "workitem/mikeacjones/demo/issue/42".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            kind: WorkItemKind::Delivery,
            pr_number: 17,
            issue_number: Some(42),
            head_sha_hint: None,
            base_sha_hint: None,
        })
        .await
        .expect("fetch_review_context");

    assert!(ctx_out.has_tsf_toml_diff);
    assert!(ctx_out.pr_is_draft);
    assert!(ctx_out.changed_paths.contains(&".tsf.toml".to_string()));
    assert!(ctx_out.changed_paths.contains(&"src/widget.rs".to_string()));
    assert!(ctx_out.prompt_packet_md.contains("timeout_minutes = 30"));
    assert!(
        ctx_out
            .prompt_packet_md
            .contains("Human clarification: return 42 from v().")
    );
    for forbidden in [
        "SECRET_AGENT_PR_PROSE_MUST_NOT_LEAK",
        "SECRET_DISCOVERY_BLACKBOARD_NOTE",
        "SECRET_CI_HEALTH_SIG",
        "SECRET_PRIOR_ATTEMPT_RATIONALE",
        "Bot status leak",
    ] {
        assert!(
            !ctx_out.prompt_packet_md.contains(forbidden),
            "cold review prompt packet leaked forbidden token '{forbidden}'"
        );
    }
    assert!(ctx_out.broker_context.pr_prose.is_empty());
    assert!(ctx_out.broker_context.pr_threads.is_empty());
    assert!(ctx_out.broker_context.check_logs.is_empty());

    // 5. Test `PublishReviewEffects` with 1 blocking + 1 judgement_call -> failure check run, COMMENT review, 2 review-finding@1 events, NO undraft!
    let publisher = LiveReviewEffectsPublisher::new(ReviewPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&gh_client),
        ops_sink: None,
    });

    let blocking_run_id = RunId::from_parts(1_765_500_000_000, 10);
    let fail_pub = publisher
        .publish_review_effects(PublishReviewEffectsInput {
            run_id: blocking_run_id,
            workitem_id: "workitem/mikeacjones/demo/issue/42".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            kind: WorkItemKind::Delivery,
            pr_number: 17,
            issue_number: Some(42),
            head_sha: head_sha.clone(),
            base_sha: base_sha.clone(),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: Some(HarnessKind::Claude),
            model: Some("opus".into()),
            duration_ms: 400,
            started_at_ms: 1_765_500_000_000,
            finished_at_ms: 1_765_500_000_400,
            usage: UsageStats::default(),
            effect: ReviewEffectKind::Verdict {
                verdict: ReviewVerdictProposal {
                    blocking: vec![ReviewFinding {
                        repo: "demo".into(),
                        path: "src/widget.rs".into(),
                        start_line: 2,
                        end_line: 3,
                        message: "Missing overflow check.".into(),
                        suggestion: None,
                    }],
                    judgement_calls: vec![ReviewFinding {
                        repo: "demo".into(),
                        path: "src/widget.rs".into(),
                        start_line: 2,
                        end_line: 2,
                        message: "Could inline constant.".into(),
                        suggestion: Some("    42".into()),
                    }],
                },
                handoff_to_human_review: false,
                operator_login: "mikeacjones".into(),
            },
        })
        .await
        .expect("publish blocking review");

    assert_eq!(fail_pub.conclusion, Some(CheckRunConclusion::Failure));
    assert!(!fail_pub.undrafted);
    assert!(!fail_pub.review_requested);
    assert!(gh_state.lock().unwrap().is_draft);

    {
        let g = ledger.lock().unwrap();
        let detail = g
            .get_run(&blocking_run_id.to_string())
            .unwrap()
            .expect("blocking review run in ledger");
        assert_eq!(detail.run.task, "automated_review");
        let finding_events: Vec<_> = detail
            .events
            .iter()
            .filter(|e| e.block_schema == "review-finding@1")
            .collect();
        assert_eq!(finding_events.len(), 2);
        assert!(finding_events[0].actionable);
        assert!(!finding_events[1].actionable);
    }

    // 6. Test passing cold review (0 blocking, 1 judgement_call) + transient 503 on requested_reviewers retry:
    //    MUST publish `tsf/automated-review` `success`, deduplicate COMMENT review & ledger events across retry,
    //    and execute GraphQL `markPullRequestReadyForReview` STRICTLY BEFORE REST `POST .../requested_reviewers`!
    {
        let mut g = gh_state.lock().unwrap();
        g.mutation_log.clear();
        g.fail_next_request_reviewers_503 = true;
    }

    let pass_run_id = RunId::from_parts(1_765_500_010_000, 11);
    let pass_input = PublishReviewEffectsInput {
        run_id: pass_run_id,
        workitem_id: "workitem/mikeacjones/demo/issue/42".into(),
        project_id: "demo".into(),
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        git_host: None,
        kind: WorkItemKind::Delivery,
        pr_number: 17,
        issue_number: Some(42),
        head_sha: head_sha.clone(),
        base_sha: base_sha.clone(),
        epoch_id: 1,
        pool: RunnerPool::LinuxStandard,
        harness: Some(HarnessKind::Claude),
        model: Some("opus".into()),
        duration_ms: 350,
        started_at_ms: 1_765_500_010_000,
        finished_at_ms: 1_765_500_010_350,
        usage: UsageStats::default(),
        effect: ReviewEffectKind::Verdict {
            verdict: ReviewVerdictProposal {
                blocking: vec![],
                judgement_calls: vec![ReviewFinding {
                    repo: "demo".into(),
                    path: "src/widget.rs".into(),
                    start_line: 2,
                    end_line: 2,
                    message: "Non-blocking style note.".into(),
                    suggestion: None,
                }],
            },
            handoff_to_human_review: true,
            operator_login: "mikeacjones".into(),
        },
    };

    // Attempt 1 hits simulated 503 on requested_reviewers AFTER GraphQL undraft
    let err = publisher
        .publish_review_effects(pass_input.clone())
        .await
        .expect_err("attempt 1 should fail on transient 503");
    assert!(format!("{err:?}").contains("503"));

    // Attempt 2 (Temporal activity retry) finishes cleanly without duplicating COMMENT review or review-finding@1 events!
    let pass_pub = publisher
        .publish_review_effects(pass_input)
        .await
        .expect("attempt 2 should succeed");
    assert_eq!(pass_pub.conclusion, Some(CheckRunConclusion::Success));
    assert!(pass_pub.review_requested);

    {
        let g = gh_state.lock().unwrap();
        assert!(!g.is_draft);
        assert_eq!(g.requested_reviewers, vec!["mikeacjones".to_string()]);
        // Total COMMENT reviews across both blocking run + retried pass run == 2 (not 3!)
        assert_eq!(g.reviews.len(), 2);
        for rev in &g.reviews {
            assert_eq!(rev["event"], json!("COMMENT"));
        }
        // Verify strict ordering: graphql_undraft strictly preceded request_reviewers!
        let undraft_idx = g
            .mutation_log
            .iter()
            .position(|m| m == "graphql_undraft")
            .expect("graphql_undraft logged");
        let req_rev_idx = g
            .mutation_log
            .iter()
            .position(|m| m == "request_reviewers:mikeacjones")
            .expect("request_reviewers:mikeacjones logged");
        assert!(
            undraft_idx < req_rev_idx,
            "GraphQL undraft MUST precede requested_reviewers: {:?}",
            g.mutation_log
        );
    }

    {
        let g = ledger.lock().unwrap();
        let detail = g
            .get_run(&pass_run_id.to_string())
            .unwrap()
            .expect("pass review run in ledger");
        let finding_events: Vec<_> = detail
            .events
            .iter()
            .filter(|e| e.block_schema == "review-finding@1")
            .collect();
        assert_eq!(
            finding_events.len(),
            1,
            "retried PublishReviewEffects MUST NOT duplicate review-finding@1 events"
        );
    }
}

#[derive(Default)]
struct MockArbiterThreadsGitHub {
    replies: Vec<(String, String)>,
    resolved: Vec<String>,
}

#[tokio::test]
async fn fetch_open_review_threads_and_apply_judgement_call_dispositions_exact_replies_and_resolutions()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    let gh_state = Arc::new(Mutex::new(MockArbiterThreadsGitHub::default()));
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_arbiter_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<MockArbiterThreadsGitHub>>>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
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
                                                        "id": "PRRT_accept",
                                                        "isResolved": false,
                                                        "path": "src/lib.rs",
                                                        "line": 10,
                                                        "comments": { "nodes": [{ "author": { "login": "tsf-factory" }, "body": "**[Judgement call]** Helper extraction?" }] }
                                                    },
                                                    {
                                                        "id": "PRRT_rework",
                                                        "isResolved": false,
                                                        "path": "src/parser.rs",
                                                        "line": 25,
                                                        "comments": { "nodes": [{ "author": { "login": "tsf-factory[bot]" }, "body": "**[Judgement call]** Empty input edge case." }] }
                                                    },
                                                    {
                                                        "id": "PRRT_escalate",
                                                        "isResolved": false,
                                                        "path": "src/api.rs",
                                                        "line": 40,
                                                        "comments": { "nodes": [{ "author": { "login": "tsf-factory" }, "body": "**[Judgement call]** Public enum naming?" }] }
                                                    },
                                                    {
                                                        "id": "PRRT_old_blocking",
                                                        "isResolved": false,
                                                        "path": "src/auth.rs",
                                                        "line": 5,
                                                        "comments": { "nodes": [{ "author": { "login": "tsf-factory[bot]" }, "body": "**[Blocking]** Earlier commit defect." }] }
                                                    },
                                                    {
                                                        "id": "PRRT_already_resolved",
                                                        "isResolved": true,
                                                        "path": "src/old.rs",
                                                        "line": 3,
                                                        "comments": { "nodes": [
                                                            { "author": { "login": "tsf-factory" }, "body": "**[Judgement call]** Already resolved." },
                                                            { "author": { "login": "tsf-factory[bot]" }, "body": "**[Cross-model arbiter — accepted]** Trade-off accepted in pass 1." }
                                                        ] }
                                                    },
                                                    {
                                                        "id": "PRRT_human",
                                                        "isResolved": false,
                                                        "path": "src/lib.rs",
                                                        "line": 99,
                                                        "comments": { "nodes": [{ "author": { "login": "mikeacjones" }, "body": "**[Judgement call]** Human comment." }] }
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
                        let tid = body["variables"]["threadId"].as_str().unwrap().to_string();
                        let reply = body["variables"]["body"].as_str().unwrap().to_string();
                        g.replies.push((tid, reply));
                        return (
                            StatusCode::OK,
                            Json(json!({ "data": { "addPullRequestReviewThreadReply": { "comment": { "id": "C1" } } } })),
                        );
                    }
                    if query.contains("resolveReviewThread") {
                        let tid = body["variables"]["threadId"].as_str().unwrap().to_string();
                        g.resolved.push(tid);
                        return (
                            StatusCode::OK,
                            Json(json!({ "data": { "resolveReviewThread": { "thread": { "id": "T1", "isResolved": true } } } })),
                        );
                    }
                    panic!("unexpected GraphQL query: {query}");
                },
            ),
        )
        .with_state(gh_state.clone());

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
    let github: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let fetcher = LiveReviewContextFetcher::new(state_dir.clone(), Arc::clone(&github));
    let fetched = fetcher
        .fetch_open_review_threads(FetchOpenReviewThreadsInput {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 17,
        })
        .await
        .expect("fetch_open_review_threads");

    let jc_ids: Vec<&str> = fetched
        .judgement_call_threads
        .iter()
        .map(|t| t.thread_id.as_str())
        .collect();
    assert_eq!(jc_ids, vec!["PRRT_accept", "PRRT_rework", "PRRT_escalate"]);

    let blk_ids: Vec<&str> = fetched
        .superseded_blocking_threads
        .iter()
        .map(|t| t.thread_id.as_str())
        .collect();
    assert_eq!(blk_ids, vec!["PRRT_old_blocking"]);

    assert_eq!(
        fetched.prior_accepted_arbiter_decisions.len(),
        1,
        "resolved bot judgement-call thread with arbiter-accepted reply must be surfaced"
    );
    assert_eq!(fetched.prior_accepted_arbiter_decisions[0].path, "src/old.rs");
    assert!(
        fetched.prior_accepted_arbiter_decisions[0]
            .arbiter_reply
            .contains("Trade-off accepted in pass 1.")
    );

    let publisher = LiveReviewEffectsPublisher::new(ReviewPublisherConfig {
        state_dir,
        ledger,
        github,
        ops_sink: None,
    });
    let applied = publisher
        .apply_judgement_call_dispositions(ApplyJudgementCallDispositionsInput {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 17,
            head_sha: "abcdef1234567890fedcba".into(),
            operator_login: "mikeacjones".into(),
            dispositions: vec![
                JudgementCallDisposition {
                    thread_id: "PRRT_accept".into(),
                    action: JudgementCallAction::Accept,
                    reply: "Inline logic is clearer here.".into(),
                    rework_instruction: None,
                },
                JudgementCallDisposition {
                    thread_id: "PRRT_rework".into(),
                    action: JudgementCallAction::Rework,
                    reply: "Missing empty-input error violates AC2.".into(),
                    rework_instruction: Some("Return Err(Empty) on empty input.".into()),
                },
                JudgementCallDisposition {
                    thread_id: "PRRT_escalate".into(),
                    action: JudgementCallAction::EscalateHuman,
                    reply: "Should the public enum use Foo or Bar?".into(),
                    rework_instruction: None,
                },
            ],
            superseded_blocking_thread_ids: vec!["PRRT_old_blocking".into()],
        })
        .await
        .expect("apply_judgement_call_dispositions");

    assert_eq!(applied.accepted_resolved, 1);
    assert_eq!(applied.rework_replied, 1);
    assert_eq!(applied.escalated_replied, 1);
    assert_eq!(applied.superseded_blocking_resolved, 1);

    let g = gh_state.lock().unwrap();
    assert_eq!(g.replies.len(), 4);
    assert_eq!(g.replies[0].0, "PRRT_accept");
    assert!(g.replies[0].1.starts_with("**[Cross-model arbiter — accepted]**"));
    assert_eq!(g.replies[1].0, "PRRT_rework");
    assert!(
        g.replies[1]
            .1
            .starts_with("**[Cross-model arbiter — triggering rework]**")
    );
    assert_eq!(g.replies[2].0, "PRRT_escalate");
    assert!(
        g.replies[2]
            .1
            .starts_with("@mikeacjones **[Cross-model arbiter — needs human decision]**")
    );
    assert_eq!(g.replies[3].0, "PRRT_old_blocking");
    assert!(g.replies[3].1.contains("abcdef123456"));

    // Strictly `Accept` + superseded blocking threads are resolved; `Rework` and `EscalateHuman` stay open!
    assert_eq!(
        g.resolved,
        vec!["PRRT_accept".to_string(), "PRRT_old_blocking".to_string()]
    );
}

#[tokio::test]
async fn handoff_to_human_review_holds_draft_and_signals_merge_conflict_when_pr_not_mergeable() {
    #[derive(Default)]
    struct MockConflictGitHub {
        undraft_calls: usize,
        reviewer_calls: usize,
        comments: Vec<Value>,
    }

    let gh_state = Arc::new(Mutex::new(MockConflictGitHub::default()));
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}",
            get(|AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "number": num,
                        "node_id": "PR_node_conflict",
                        "title": "feat: conflicting PR",
                        "body": "Refs #815",
                        "state": "open",
                        "draft": true,
                        "mergeable": false,
                        "head": { "ref": "feature-conflict", "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                        "base": { "ref": "main", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                        "requested_reviewers": []
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(|| async { (StatusCode::CREATED, Json(json!({ "id": 5001 }))) }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(|State(st): State<Arc<Mutex<MockConflictGitHub>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.comments)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockConflictGitHub>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let id = 200 + g.comments.len() as u64;
                    g.comments.push(json!({
                        "id": id,
                        "body": body["body"],
                        "user": { "login": "tsf-factory[bot]", "type": "Bot" }
                    }));
                    (StatusCode::CREATED, Json(json!({ "id": id })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{id}",
            axum::routing::patch(
                |State(st): State<Arc<Mutex<MockConflictGitHub>>>,
                 AxumPath((_o, _r, id)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if let Some(c) = g.comments.iter_mut().find(|c| c["id"] == id) {
                        c["body"] = body["body"].clone();
                    }
                    (StatusCode::OK, Json(json!({ "id": id })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/requested_reviewers",
            post(|State(st): State<Arc<Mutex<MockConflictGitHub>>>| async move {
                st.lock().unwrap().reviewer_calls += 1;
                (StatusCode::CREATED, Json(json!({})))
            }),
        )
        .route(
            "/graphql",
            post(|State(st): State<Arc<Mutex<MockConflictGitHub>>>, Json(body): Json<Value>| async move {
                let query = body["query"].as_str().unwrap_or("");
                if query.contains("markPullRequestReadyForReview") {
                    st.lock().unwrap().undraft_calls += 1;
                }
                (StatusCode::OK, Json(json!({ "data": {} })))
            }),
        )
        .with_state(gh_state.clone());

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
    let github: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let publisher = LiveReviewEffectsPublisher::new(ReviewPublisherConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger,
        github,
        ops_sink: None,
    });

    // 1. Verdict with handoff_to_human_review=true on conflicting PR must hold Draft!
    let verdict_out = publisher
        .publish_review_effects(PublishReviewEffectsInput {
            run_id: RunId::from_parts(1_700_000_000_000, 101),
            workitem_id: "workitem/mikeacjones/demo/issue/815".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            kind: WorkItemKind::Delivery,
            pr_number: 820,
            issue_number: Some(815),
            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: Some(HarnessKind::Codex),
            model: Some("gpt-5.4".into()),
            duration_ms: 1000,
            started_at_ms: 1000,
            finished_at_ms: 2000,
            usage: UsageStats::default(),
            effect: ReviewEffectKind::Verdict {
                verdict: ReviewVerdictProposal {
                    blocking: vec![],
                    judgement_calls: vec![],
                },
                handoff_to_human_review: true,
                operator_login: "mikeacjones".into(),
            },
        })
        .await
        .expect("publish_review_effects(Verdict)");
    assert!(!verdict_out.undrafted);
    assert!(!verdict_out.review_requested);
    assert!(verdict_out.merge_conflict);

    // 2. Explicit HandoffToHumanReview on conflicting PR must also hold Draft!
    let handoff_out = publisher
        .publish_review_effects(PublishReviewEffectsInput {
            run_id: RunId::from_parts(1_700_000_000_000, 102),
            workitem_id: "workitem/mikeacjones/demo/issue/815".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            kind: WorkItemKind::Delivery,
            pr_number: 820,
            issue_number: Some(815),
            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: None,
            model: None,
            duration_ms: 0,
            started_at_ms: 0,
            finished_at_ms: 0,
            usage: UsageStats::default(),
            effect: ReviewEffectKind::HandoffToHumanReview {
                operator_login: "mikeacjones".into(),
                summary_note: Some("arbiter accepted".into()),
            },
        })
        .await
        .expect("publish_review_effects(HandoffToHumanReview)");
    assert!(!handoff_out.undrafted);
    assert!(!handoff_out.review_requested);
    assert!(handoff_out.merge_conflict);

    let g = gh_state.lock().unwrap();
    assert_eq!(g.undraft_calls, 0, "must NEVER undraft a conflicting PR");
    assert_eq!(g.reviewer_calls, 0, "must NEVER request human reviewers on a conflicting PR");
    let body = g.comments.last().unwrap()["body"].as_str().unwrap();
    assert!(
        body.contains("Merge conflict detected against base branch"),
        "pinned status comment must report merge conflict hold: {body}"
    );
}
