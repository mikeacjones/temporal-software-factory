//! Red -> Green regression tests at `tsf-activities` public seams for two-axis
//! Standards & Spec code review findings (S2c, S3, S4, P1, P3, P5, P6, P7b, P8, P9).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_activities::OpsAlertSink;
use tsf_activities::agent::{DeadlineYieldOutcome, RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::implement::{
    ImplementEffectsPublisher, ImplementPublisherConfig, LiveImplementEffectsPublisher,
};
use tsf_activities::inception::{
    LiveProvisionRepositoryConfig, LiveProvisionRepositoryExecutor, ProvisionRepositoryExecutor,
};
use tsf_activities::prune::{CacheArchivePruneExecutor, LiveCacheArchivePruneExecutor};
use tsf_activities::review::{
    LiveReviewEffectsPublisher, ReviewEffectsPublisher, ReviewPublisherConfig,
};
use tsf_activities::runner_common::{
    PersistedCompanionBundleMeta, write_companion_bundles_atomic,
};
use tsf_activities::webhook::{
    IncomingWebhookDelivery, StaticProjectsProvider, WebhookProcessOutcome, WebhookProcessor,
    WebhookTriggerClient,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::ls_remote_branch_sha;
use tsf_adapters::github::{GitHubAppClient, HumanSurface, OpsFaultReport};
use tsf_adapters::github_inception::list_inception_reservations_in_state_dir;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{RunListFilter, RunsLedger};
use tsf_adapters::mcp_broker::{
    HostMcpBroker, McpRelaySession, RelayError, locate_or_build_native_relay_binary,
};
use tsf_adapters::process::OnSpawnCallback;
use tsf_adapters::prune::FilesystemRunnerCacheBackend;
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
    RunnerContainerSpec, RunnerError,
};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_adapters::stage_home::{
    AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT,
};
use tsf_policy::config::{GitHubAppConfig, ProjectsConfig, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessKind, ModelFamily, RoutingTier, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::inception::{InceptionOwner, InceptionVisibility};
use tsf_policy::mcp::{AgentTaskRole, ChangeKind, CodeChangeProposal};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAgentRunInput, ImplementEffectKind, ProvisionRepositoryInput,
    PruneCachesAndArchivesInput, PublishImplementEffectsInput, PublishReviewEffectsInput,
    ReviewEffectKind,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Runner")
        .env("GIT_AUTHOR_EMAIL", "runner@example.com")
        .env("GIT_COMMITTER_NAME", "Runner")
        .env("GIT_COMMITTER_EMAIL", "runner@example.com")
        .env("GIT_TERMINAL_PROMPT", "0")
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

#[derive(Default)]
struct MockGhState {
    added_labels: Vec<(String, u64, Vec<String>)>,
    removed_labels: Vec<(String, u64, String)>,
    comments: Vec<(String, u64, String)>,
    pr_bodies: BTreeMap<(String, u64), String>,
    check_runs: Vec<(String, String, Option<String>)>,
    repo_exists_flag: bool,
}

async fn start_mock_github(state: Arc<Mutex<MockGhState>>) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/app/installations/{inst}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_test_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(|State(st): State<Arc<Mutex<MockGhState>>>| async move {
                if st.lock().unwrap().repo_exists_flag {
                    (StatusCode::OK, Json(json!({"id": 1})))
                } else {
                    (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((_o, repo, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let labels: Vec<String> = body["labels"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    st.lock().unwrap().added_labels.push((repo, num, labels));
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels/{label}",
            delete(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((_o, repo, num, label)): AxumPath<(String, String, u64, String)>| async move {
                    st.lock().unwrap().removed_labels.push((repo, num, label));
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((_o, repo, num)): AxumPath<(String, String, u64)>| async move {
                    let comments: Vec<Value> = st
                        .lock()
                        .unwrap()
                        .comments
                        .iter()
                        .enumerate()
                        .filter(|(_, (r, n, _))| r == &repo && *n == num)
                        .map(|(idx, (_, _, body))| {
                            json!({
                                "id": (idx + 1) as u64,
                                "body": body,
                                "user": {"login": "tsf-factory[bot]", "type": "Bot"}
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(comments)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((_o, repo, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let text = body["body"].as_str().unwrap_or_default().to_string();
                    let mut g = st.lock().unwrap();
                    g.comments.push((repo, num, text.clone()));
                    let id = g.comments.len() as u64;
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "body": text,
                            "user": {"login": "tsf-factory[bot]", "type": "Bot"}
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{cid}",
            patch(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((_o, _repo, cid)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let text = body["body"].as_str().unwrap_or_default().to_string();
                    let mut g = st.lock().unwrap();
                    if let Some(entry) = g.comments.get_mut((cid as usize).saturating_sub(1)) {
                        entry.2 = text.clone();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": cid,
                            "body": text,
                            "user": {"login": "tsf-factory[bot]", "type": "Bot"}
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let g = st.lock().unwrap();
                    let found = g
                        .pr_bodies
                        .iter()
                        .find(|((r, _), _)| r == &repo)
                        .map(|((_, pr_num), body)| {
                            json!([{
                                "number": pr_num,
                                "node_id": format!("PR_{pr_num}"),
                                "title": "Human PR title",
                                "body": body,
                                "state": "open",
                                "draft": false,
                                "html_url": format!("https://github.com/{owner}/{repo}/pull/{pr_num}"),
                                "user": {"login": "contributor", "type": "User"},
                                "labels": [{"name": "tsf:review"}],
                                "requested_reviewers": [],
                                "head": {"ref": "feat/human-pr", "sha": "head123"},
                                "base": {"ref": "main", "sha": "base123"}
                            }])
                        })
                        .unwrap_or_else(|| json!([]));
                    (StatusCode::OK, Json(found))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let pr_num = 200 + (g.pr_bodies.len() as u64) + 1;
                    let pr_body = body["body"].as_str().unwrap_or_default().to_string();
                    let head_ref = body["head"].as_str().unwrap_or("tsf/branch").to_string();
                    let base_ref = body["base"].as_str().unwrap_or("main").to_string();
                    g.pr_bodies.insert((repo.clone(), pr_num), pr_body.clone());
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "number": pr_num,
                            "node_id": format!("PR_{pr_num}"),
                            "title": body["title"].as_str().unwrap_or("PR"),
                            "body": pr_body,
                            "state": "open",
                            "draft": true,
                            "html_url": format!("https://github.com/{owner}/{repo}/pull/{pr_num}"),
                            "user": {"login": "tsf-factory[bot]", "type": "Bot"},
                            "labels": [],
                            "requested_reviewers": [],
                            "head": {"ref": head_ref, "sha": ""},
                            "base": {"ref": base_ref, "sha": ""}
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}",
            patch(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((owner, repo, pr)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let new_body = body["body"].as_str().unwrap_or_default().to_string();
                    st.lock()
                        .unwrap()
                        .pr_bodies
                        .insert((repo.clone(), pr), new_body.clone());
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": pr,
                            "node_id": format!("PR_{pr}"),
                            "title": "Human PR title",
                            "body": new_body,
                            "state": "open",
                            "draft": false,
                            "html_url": format!("https://github.com/{owner}/{repo}/pull/{pr}"),
                            "user": {"login": "contributor", "type": "User"},
                            "labels": [{"name": "tsf:review"}],
                            "requested_reviewers": [],
                            "head": {"ref": "feat/human-pr", "sha": "head123"},
                            "base": {"ref": "main", "sha": "base123"}
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(
                |State(st): State<Arc<Mutex<MockGhState>>>,
                 AxumPath((_o, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let name = body["name"].as_str().unwrap_or_default().to_string();
                    let conclusion = body["conclusion"].as_str().map(str::to_string);
                    let mut g = st.lock().unwrap();
                    g.check_runs.push((repo, name, conclusion));
                    let id = 900 + (g.check_runs.len() as u64);
                    (StatusCode::CREATED, Json(json!({"id": id})))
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

fn make_github_client(api_base_url: &str) -> Arc<dyn HumanSurface> {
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
    Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(api_base_url.to_string()),
    )
}

fn setup_bare_remote_and_mirror(
    remotes_root: &Path,
    state_dir: &Path,
    owner: &str,
    repo: &str,
    tsf_toml: &str,
) -> (PathBuf, PathBuf, String) {
    let remote_bare = remotes_root.join(owner).join(format!("{repo}.git"));
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = remotes_root.join(format!("seed-{repo}"));
    fs::create_dir_all(&seed).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    fs::write(seed.join(".tsf.toml"), tsf_toml).unwrap();
    fs::write(seed.join("README.md"), format!("# {repo}\n")).unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "seed main"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: owner.into(),
            repo: repo.into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(base_sha.clone()),
        })
        .unwrap();
    (remote_bare, seed, base_sha)
}

#[derive(Default)]
struct RecordingOpsSink {
    reports: Mutex<Vec<OpsFaultReport>>,
}

impl OpsAlertSink for RecordingOpsSink {
    fn report_ops_fault<'a>(
        &'a self,
        report: OpsFaultReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.reports.lock().unwrap().push(report);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn publish_implement_effects_validates_screenshots_before_remote_push_and_records_ledger_and_pinned_comment()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_root = tmp.path().join("remotes");
    fs::create_dir_all(&state_dir).unwrap();

    let tsf_toml = concat!(
        "version = 1\n",
        "[runner]\npool = \"macos-xcode\"\ntimeout_minutes = 20\ncaches = [\"swiftpm\"]\n",
        "[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n",
        "[evidence]\nrequire_pr_screenshots_on_globs = [\"src/ui/**\"]\n",
        "[[checks]]\nname = \"build\"\ntier = \"hermetic\"\ncmd = \"true\"\n",
    );
    let (remote_bare, seed, base_sha) =
        setup_bare_remote_and_mirror(&remotes_root, &state_dir, "mikeacjones", "ui-app", tsf_toml);

    // Create a bundle modifying `src/ui/Screen.swift` WITHOUT staging/linking any screenshot.
    fs::create_dir_all(seed.join("src/ui")).unwrap();
    fs::write(seed.join("src/ui/Screen.swift"), "struct Screen {}\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "feat: add UI screen"]);

    let run_id = RunId::from_parts(1_765_600_000_000, 1);
    let run_dir = state_dir.join("runs").join(run_id.to_string());
    fs::create_dir_all(&run_dir).unwrap();
    let bundle_path = run_dir.join("workspace-ui-app.bundle");
    run_git(
        &seed,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let gh_state = Arc::new(Mutex::new(MockGhState::default()));
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let keypair = generate_ed25519_signing_key("tsf-test").unwrap();
    secrets
        .set_secret("signing-key", keypair.private_key_openssh_pem.as_bytes())
        .unwrap();

    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh,
        secret_store: secrets,
        signing_key_account: "signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: Some(remotes_root.display().to_string()),
        raw_artifact_url_base: None,
        ops_sink: None,
    });

    let proposal = CodeChangeProposal {
        pr_title: "feat: UI screen without screenshot".into(),
        summary_md: "Added Screen.swift".into(),
        evidence_md: "Unit tests green (forgot screenshot!).".into(),
        merge_danger_md: "Low".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: Vec::new(),
    };
    let out = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id,
            workitem_id: "workitem/mikeacjones/ui-app/issue/9".into(),
            project_id: "ui-app".into(),
            owner: "mikeacjones".into(),
            repo: "ui-app".into(),
            issue_number: 9,
            epoch_id: 1,
            pool: RunnerPool::MacosXcode,
            task_role: Some(AgentTaskRole::Implement),
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            duration_ms: 1200,
            started_at_ms: 1_765_600_000_000,
            finished_at_ms: 1_765_600_001_200,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(proposal),
                base_branch: "main".into(),
                base_sha: base_sha.clone(),
                branch_name: "tsf/issue-9-ui-screen".into(),
                expected_remote_tip: None,
                bundle_path: None,
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Implement),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            },
        })
        .await
        .expect("screenshot refusal returns structured fault");

    assert!(!out.published_pr);
    assert_eq!(out.fault_code, Some(FaultCode::SchemaProposalInvalid));
    assert!(
        out.pinned_comment_id.is_some(),
        "S3: screenshot refusal MUST update the pinned status comment in GitHub"
    );

    // S3 CRITICAL: remote repository MUST have ZERO pushed commits on `tsf/issue-9-ui-screen`!
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    let mirror_path = mirrors.repo_mirror_path("mikeacjones", "ui-app").unwrap();
    let pushed_tip = ls_remote_branch_sha(
        &mirror_path,
        remote_bare.to_str().unwrap(),
        "tsf/issue-9-ui-screen",
        &GitAuth::None,
    )
    .unwrap();
    assert_eq!(
        pushed_tip, None,
        "S3: validate_required_screenshots MUST fail BEFORE pushing any commit to remote!"
    );

    // S3 + S2c: `runs-ledger.db` MUST record the failed Run with `runner_pool = "macos-xcode"`.
    let detail = ledger
        .lock()
        .unwrap()
        .get_run(&run_id.to_string())
        .unwrap()
        .expect("S3: failed screenshot validation must be recorded in runs-ledger.db");
    assert_eq!(
        detail.run.fault_code.as_deref(),
        Some("SchemaProposalInvalid")
    );
    assert_eq!(detail.run.failure_bucket.as_deref(), Some("TaskFailure"));
    assert_eq!(detail.run.runner_pool, "macos-xcode");
    assert!(
        detail.events.is_empty(),
        "P5: non-spec events must not be emitted on <project>/issues, got: {:?}",
        detail.events
    );

    srv.abort();
}

#[tokio::test]
async fn publish_implement_effects_records_pool_and_rework_task_avoids_nonspec_events_and_omits_tsf_fault_on_rework_cap()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let gh_state = Arc::new(Mutex::new(MockGhState::default()));
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let ops_sink = Arc::new(RecordingOpsSink::default());

    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh,
        secret_store: secrets,
        signing_key_account: "signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
        raw_artifact_url_base: None,
        ops_sink: Some(ops_sink.clone()),
    });

    // 1. Rework NeedsClarification on macos-xcode -> task="rework", runner_pool="macos-xcode", zero non-spec events.
    let r_clarify = RunId::from_parts(1_765_600_010_000, 2);
    publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: r_clarify,
            workitem_id: "workitem/mikeacjones/app/issue/12".into(),
            project_id: "app".into(),
            owner: "mikeacjones".into(),
            repo: "app".into(),
            issue_number: 12,
            epoch_id: 2,
            pool: RunnerPool::MacosXcode,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            duration_ms: 500,
            started_at_ms: 1_765_600_010_000,
            finished_at_ms: 1_765_600_010_500,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::NeedsClarification {
                prompt_rev: 1,
                issue_body_sha256: "sha256-1".into(),
                question_md: "Should we drop iOS 17?".into(),
                options: vec!["Yes".into(), "No".into()],
                operator_login: "mikeacjones".into(),
                pr_number: None,
            },
        })
        .await
        .unwrap();

    // 2. Rework QuotaPaused on macos-xcode -> task="rework", runner_pool="macos-xcode".
    let r_quota = RunId::from_parts(1_765_600_020_000, 3);
    publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: r_quota,
            workitem_id: "workitem/mikeacjones/app/issue/12".into(),
            project_id: "app".into(),
            owner: "mikeacjones".into(),
            repo: "app".into(),
            issue_number: 12,
            epoch_id: 2,
            pool: RunnerPool::MacosXcode,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            duration_ms: 100,
            started_at_ms: 1_765_600_020_000,
            finished_at_ms: 1_765_600_020_100,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::QuotaPaused {
                resets_at_ms: Some(1_765_603_600_000),
                escalate_needs_human: false,
                operator_login: "mikeacjones".into(),
                reason: "5h pool exhausted".into(),
            },
        })
        .await
        .unwrap();

    // 3. Rework Fault (global ops = true) -> task="rework", runner_pool="macos-xcode", ONLY `ops-fault@1` on `ops/`!
    let r_fault = RunId::from_parts(1_765_600_030_000, 4);
    publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: r_fault,
            workitem_id: "workitem/mikeacjones/app/issue/12".into(),
            project_id: "app".into(),
            owner: "mikeacjones".into(),
            repo: "app".into(),
            issue_number: 12,
            epoch_id: 2,
            pool: RunnerPool::MacosXcode,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Claude),
            model: Some("opus".into()),
            duration_ms: 200,
            started_at_ms: 1_765_600_030_000,
            finished_at_ms: 1_765_600_030_200,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::Fault {
                fault_code: FaultCode::AuthFailed,
                message: "OAuth token expired".into(),
                loud_escalation: true,
                operator_login: "mikeacjones".into(),
                add_labels: vec!["needs-human".into(), "tsf:paused-ops".into()],
                trigger_global_ops: true,
            },
        })
        .await
        .unwrap();

    // 4. ReworkCapReached -> MUST apply ONLY `needs-human` (NEVER `tsf:fault`, Spec P9)!
    let r_cap = RunId::from_parts(1_765_600_040_000, 5);
    publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: r_cap,
            workitem_id: "workitem/mikeacjones/app/issue/12".into(),
            project_id: "app".into(),
            owner: "mikeacjones".into(),
            repo: "app".into(),
            issue_number: 12,
            epoch_id: 2,
            pool: RunnerPool::MacosXcode,
            task_role: Some(AgentTaskRole::Rework),
            harness: None,
            model: None,
            duration_ms: 0,
            started_at_ms: 1_765_600_040_000,
            finished_at_ms: 1_765_600_040_000,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::ReworkCapReached {
                pr_number: Some(55),
                triggering_fault: FaultCode::CheckFailed,
                attempts: 3,
                max_attempts: 3,
                operator_login: "mikeacjones".into(),
            },
        })
        .await
        .unwrap();

    // 5. Loud Implement Fault with trigger_global_ops=false MUST still emit an actionable
    //    `ops-fault@1` event on `ops/` so it surfaces in the Operator console Attention Inbox (#61)!
    let r_loud_local_fault = RunId::from_parts(1_765_600_050_000, 6);
    publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: r_loud_local_fault,
            workitem_id: "workitem/mikeacjones/app/issue/13".into(),
            project_id: "app".into(),
            owner: "mikeacjones".into(),
            repo: "app".into(),
            issue_number: 13,
            epoch_id: 1,
            pool: RunnerPool::MacosXcode,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Claude),
            model: Some("opus".into()),
            duration_ms: 150,
            started_at_ms: 1_765_600_050_000,
            finished_at_ms: 1_765_600_050_150,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::Fault {
                fault_code: FaultCode::ReworkCapReached,
                message: "Implement exhausted 3/3 in-epoch retries".into(),
                loud_escalation: true,
                operator_login: "mikeacjones".into(),
                add_labels: vec!["needs-human".into()],
                trigger_global_ops: false,
            },
        })
        .await
        .unwrap();

    {
        let guard = ledger.lock().unwrap();
        for rid in [r_clarify, r_quota, r_fault, r_cap, r_loud_local_fault] {
            let det = guard.get_run(&rid.to_string()).unwrap().unwrap();
            assert_eq!(det.run.task, "rework", "expected task='rework' for {rid}");
            assert_eq!(
                det.run.runner_pool, "macos-xcode",
                "expected runner_pool='macos-xcode' for {rid}"
            );
            for ev in &det.events {
                assert_ne!(
                    ev.channel_path, "app/issues",
                    "P5: must never emit non-spec <project>/issues events: {ev:?}"
                );
                assert_eq!(ev.block_schema, "ops-fault@1");
                assert_eq!(ev.channel_path, "ops/");
            }
        }
        let fault_det = guard.get_run(&r_fault.to_string()).unwrap().unwrap();
        assert_eq!(fault_det.events.len(), 1);
        assert_eq!(fault_det.events[0].block_schema, "ops-fault@1");

        let loud_local_det = guard
            .get_run(&r_loud_local_fault.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(loud_local_det.events.len(), 1);
        assert_eq!(loud_local_det.events[0].block_schema, "ops-fault@1");
        assert!(loud_local_det.events[0].actionable);
        let inbox = guard
            .list_attention_inbox_items(1_765_600_060_000, 20)
            .unwrap();
        assert!(
            inbox
                .iter()
                .any(|item| item.thread_id == "workitem/mikeacjones/app/issue/13"),
            "loud ImplementEffectKind::Fault must appear in Attention Inbox: {inbox:?}"
        );
    }

    {
        let g = gh_state.lock().unwrap();
        let cap_labels = &g.added_labels[g.added_labels.len() - 2].2;
        assert_eq!(
            cap_labels,
            &vec!["needs-human".to_string()],
            "P9: ReworkCapReached MUST add ONLY 'needs-human' and NEVER 'tsf:fault'"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn publish_implement_effects_preserves_standalone_pr_body_on_screenshot_rework_and_isolates_companion_only_publish()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_root = tmp.path().join("remotes");
    fs::create_dir_all(&state_dir).unwrap();

    let tsf_toml = concat!(
        "version = 1\n",
        "[runner]\npool = \"linux-standard\"\ntimeout_minutes = 10\ncaches = []\n",
        "[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n",
        "[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"true\"\n",
    );
    let (_primary_remote, primary_seed, primary_base_sha) = setup_bare_remote_and_mirror(
        &remotes_root,
        &state_dir,
        "mikeacjones",
        "primary-app",
        tsf_toml,
    );
    let (_comp_remote, comp_seed, comp_base_sha) = setup_bare_remote_and_mirror(
        &remotes_root,
        &state_dir,
        "mikeacjones",
        "companion-kit",
        tsf_toml,
    );

    // Enroll multi-repo project (`primary-app` + `companion-kit`).
    let projects = ProjectsConfig::from_toml_str(concat!(
        "version = 1\n",
        "[[projects]]\n",
        "project_id = \"primary-app\"\n",
        "enabled = true\n",
        "autonomy_mode = \"human_merge\"\n",
        "max_timeout_minutes = 30\n",
        "max_concurrent_workitems = 2\n",
        "explore_auto_ready = false\n",
        "schedules_enabled = false\n",
        "max_scheduled_runs_per_day = 4\n",
        "scheduled_ticket_policy = \"intake\"\n",
        "[[projects.repos]]\n",
        "owner = \"mikeacjones\"\nname = \"primary-app\"\nrole = \"primary\"\n",
        "[[projects.repos]]\n",
        "owner = \"mikeacjones\"\nname = \"companion-kit\"\nrole = \"companion_working\"\n",
    ))
    .unwrap();
    fs::write(
        state_dir.join("projects.toml"),
        projects.to_toml_string().unwrap(),
    )
    .unwrap();

    let gh_state = Arc::new(Mutex::new(MockGhState::default()));
    // Seed an existing human PR #77 on `primary-app` with human-authored description.
    gh_state.lock().unwrap().pr_bodies.insert(
        ("primary-app".into(), 77),
        "## Human Motivation\n\nPreserve this human PR prose!".into(),
    );
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let keypair = generate_ed25519_signing_key("tsf-test").unwrap();
    secrets
        .set_secret("signing-key", keypair.private_key_openssh_pem.as_bytes())
        .unwrap();

    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh,
        secret_store: secrets,
        signing_key_account: "signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: Some(remotes_root.display().to_string()),
        raw_artifact_url_base: Some("https://raw.example.test".into()),
        ops_sink: None,
    });

    // Part A (P3): Standalone `PrReview` `/tsf rework` (`workitem/.../pr/77`) with staged screenshot
    // MUST preserve human PR prose and NEVER inject `Closes #77`!
    fs::write(primary_seed.join("fix.txt"), "reworked\n").unwrap();
    run_git(&primary_seed, &["add", "."]);
    run_git(&primary_seed, &["commit", "-m", "fix: address review"]);
    let pr_rework_run = RunId::from_parts(1_765_600_100_000, 10);
    let pr_run_dir = state_dir.join("runs").join(pr_rework_run.to_string());
    fs::create_dir_all(pr_run_dir.join("artifacts")).unwrap();
    // Valid PNG magic header for staged artifact `shot1`.
    fs::write(
        pr_run_dir.join("artifacts").join("shot1.png"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )
    .unwrap();
    run_git(
        &primary_seed,
        &[
            "bundle",
            "create",
            pr_run_dir
                .join("workspace-primary-app.bundle")
                .to_str()
                .unwrap(),
            &format!("{primary_base_sha}..HEAD"),
        ],
    );

    let pr_rework_out = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: pr_rework_run,
            workitem_id: "workitem/mikeacjones/primary-app/pr/77".into(),
            project_id: "primary-app".into(),
            owner: "mikeacjones".into(),
            repo: "primary-app".into(),
            issue_number: 77,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            duration_ms: 400,
            started_at_ms: 1_765_600_100_000,
            finished_at_ms: 1_765_600_100_400,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(CodeChangeProposal {
                    pr_title: "Agent title should not clobber human PR body".into(),
                    summary_md: "Updated UI spacing.".into(),
                    evidence_md: "Screenshot: ![after](tsf-artifact://shot1.png)".into(),
                    merge_danger_md: "Low".into(),
                    change_kind: ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                }),
                base_branch: "main".into(),
                base_sha: primary_base_sha.clone(),
                branch_name: "feat/human-pr".into(),
                expected_remote_tip: None,
                bundle_path: None,
                proposal_path: None,
                staged_artifact_ids: vec!["shot1.png".into()],
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Rework),
                pr_number_hint: Some(77),
                allow_force_with_lease_rebase: false,
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            },
        })
        .await
        .unwrap();
    assert!(pr_rework_out.published_pr);
    {
        let updated_body = gh_state
            .lock()
            .unwrap()
            .pr_bodies
            .get(&("primary-app".into(), 77))
            .cloned()
            .unwrap();
        assert!(
            updated_body.contains("Preserve this human PR prose!"),
            "P3: standalone PR rework must preserve human PR prose, got:\n{updated_body}"
        );
        assert!(
            !updated_body.contains("Closes #77"),
            "P3: standalone PR rework must NEVER inject `Closes #77`, got:\n{updated_body}"
        );
        assert!(
            updated_body.contains("https://raw.example.test/"),
            "P3: standalone PR rework must still rewrite tsf-artifact:// URLs, got:\n{updated_body}"
        );
    }

    // Part B (P6a): Companion-only edit (`workspace-companion-kit.bundle` exists, primary untouched)
    // MUST succeed without primary bundle AND MUST NOT clobber top-level primary `pr_number` / `head_sha`!
    fs::write(comp_seed.join("helper.rs"), "pub fn help() {}\n").unwrap();
    run_git(&comp_seed, &["add", "."]);
    run_git(&comp_seed, &["commit", "-m", "feat: companion-only change"]);
    let comp_only_run = RunId::from_parts(1_765_600_200_000, 11);
    let comp_bundle_bytes = {
        let tmp_b = tmp.path().join("comp-only.bundle");
        run_git(
            &comp_seed,
            &[
                "bundle",
                "create",
                tmp_b.to_str().unwrap(),
                &format!("{comp_base_sha}..HEAD"),
            ],
        );
        fs::read(tmp_b).unwrap()
    };
    write_companion_bundles_atomic(
        &state_dir,
        comp_only_run,
        &[(
            PersistedCompanionBundleMeta {
                owner: "mikeacjones".into(),
                repo: "companion-kit".into(),
                git_host: None,
                base_branch: "main".into(),
                base_sha: comp_base_sha.clone(),
                expected_remote_tip: None,
                bundle_filename: "workspace-companion-kit.bundle".into(),
                immutable_globs: Vec::new(),
                require_pr_screenshots_on_globs: Vec::new(),
            },
            comp_bundle_bytes,
        )],
    )
    .unwrap();

    let comp_out = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: comp_only_run,
            workitem_id: "workitem/mikeacjones/primary-app/issue/34".into(),
            project_id: "primary-app".into(),
            owner: "mikeacjones".into(),
            repo: "primary-app".into(),
            issue_number: 34,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            duration_ms: 350,
            started_at_ms: 1_765_600_200_000,
            finished_at_ms: 1_765_600_200_350,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(CodeChangeProposal {
                    pr_title: "feat: companion-only rework".into(),
                    summary_md: "Updated companion-kit only.".into(),
                    evidence_md: "cargo test green".into(),
                    merge_danger_md: "Low".into(),
                    change_kind: ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                }),
                base_branch: "main".into(),
                base_sha: primary_base_sha,
                branch_name: "tsf/issue-34-companion-only".into(),
                expected_remote_tip: None,
                bundle_path: None,
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Rework),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            },
        })
        .await
        .unwrap();

    assert!(comp_out.published_pr);
    assert_eq!(
        comp_out.pr_number, None,
        "P6a: companion-only publish MUST NOT clobber primary pr_number with companion PR"
    );
    assert_eq!(
        comp_out.head_sha, None,
        "P6a: companion-only publish MUST NOT clobber primary head_sha with companion SHA"
    );
    assert_eq!(comp_out.published_repos.len(), 1);
    assert!(!comp_out.published_repos[0].is_primary);
    assert_eq!(comp_out.published_repos[0].repo, "companion-kit");
    assert!(!comp_out.published_repos[0].head_sha.is_empty());

    srv.abort();
}

struct HealthyAgyUsage;

impl AgyUsageRunner for HealthyAgyUsage {
    fn run_usage_json<'a>(
        &'a self,
        _home_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(r#"{"pools":[
                {"pool":"agy:gemini-5h","remaining_fraction":0.90,"resets_at_ms":1999999999000},
                {"pool":"agy:gemini-weekly","remaining_fraction":0.85,"resets_at_ms":1999999999000},
                {"pool":"agy:3p-5h","remaining_fraction":0.80,"resets_at_ms":1999999999000},
                {"pool":"agy:3p-weekly","remaining_fraction":0.75,"resets_at_ms":1999999999000}
            ]}"#
            .into())
        })
    }
}

enum GuestAction {
    CompanionOnlyCommit,
    FallbackInvalidReviewAnchor,
}

struct HermeticGuestRunner {
    guest_root: PathBuf,
    cache_dir: PathBuf,
    action: GuestAction,
}

impl Runner for HermeticGuestRunner {
    fn image(&self) -> &str {
        "hermetic-guest"
    }
    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(EgressGuardStatus::Verified) })
    }
    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
        let name = spec.run_id.runner_name();
        Box::pin(async move { Ok(name) })
    }
    fn stream_tar_to_workspace<'a>(
        &'a self,
        _container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let ws = self.guest_root.join("workspace");
        let data = tar_bytes.to_vec();
        Box::pin(async move {
            fs::create_dir_all(&ws).map_err(RunnerError::Io)?;
            let mut child = Command::new("tar")
                .args(["-xf", "-", "-C", ws.to_str().unwrap()])
                .stdin(Stdio::piped())
                .spawn()
                .map_err(RunnerError::Io)?;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&data)
                .map_err(RunnerError::Io)?;
            assert!(child.wait().map_err(RunnerError::Io)?.success());
            Ok(())
        })
    }
    fn stream_file_to_guest<'a>(
        &'a self,
        _container_name: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let mapped = self.guest_root.join(guest_path.trim_start_matches('/'));
        let content = bytes.to_vec();
        Box::pin(async move {
            if let Some(parent) = mapped.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::write(&mapped, &content).map_err(RunnerError::Io)?;
            Ok(())
        })
    }
    fn stream_tar_to_path<'a>(
        &'a self,
        _container_name: &'a str,
        _target_dir: &'a str,
        _tar_bytes: &'a [u8],
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
    fn read_file_from_guest<'a>(
        &'a self,
        _container_name: &'a str,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
        let mapped = self.guest_root.join(guest_path.trim_start_matches('/'));
        Box::pin(async move { fs::read(&mapped).map_err(RunnerError::Io) })
    }
    fn exec_shell<'a>(
        &'a self,
        _container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        let mapped_script = script.replace(
            "/tmp/",
            &format!("{}/tmp/", self.guest_root.display()),
        );
        let cwd = workdir
            .map(|w| self.guest_root.join(w.trim_start_matches('/')))
            .unwrap_or_else(|| self.guest_root.clone());
        let tmp_dir = self.guest_root.join("tmp");
        Box::pin(async move {
            let _ = fs::create_dir_all(&tmp_dir);
            let out = Command::new("/bin/sh")
                .arg("-c")
                .arg(&mapped_script)
                .current_dir(&cwd)
                .output()
                .map_err(RunnerError::Io)?;
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
            Ok(ContainerExecOutput {
                exit_code: out.status.code(),
                combined_output: combined,
            })
        })
    }
    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        self.exec_shell(container_name, workdir, script)
    }
    fn exec_cli_with_deadline<'a>(
        &'a self,
        _req: RunnerCliExecRequest<'a>,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        let ws = self.guest_root.join("workspace");
        let is_comp = matches!(self.action, GuestAction::CompanionOnlyCommit);
        Box::pin(async move {
            let stdout = if is_comp {
                // Modify ONLY `companion-kit`, leaving `primary-app` untouched at its existing Rework head SHA!
                let comp_dir = ws.join("companion-kit");
                fs::write(comp_dir.join("comp_fix.txt"), "fixed in companion\n").unwrap();
                run_git(&comp_dir, &["add", "comp_fix.txt"]);
                run_git(&comp_dir, &["commit", "-m", "fix: companion rework commit"]);
                concat!(
                    r#"{"event":"init","init":{"model":"gemini-4-neon-high"}}"#,
                    "\n",
                    r#"{"event":"result","result":{"status":"SUCCESS","num_turns":1,"structured_output":{"proposal":{"kind":"code_change","pr_title":"fix: companion only","summary_md":"fixed companion","evidence_md":"tested","merge_danger_md":"low","change_kind":"bugfix","review_replies":[]}},"usage":{"input_tokens":50,"output_tokens":20}}}"#,
                    "\n"
                )
                .to_string()
            } else {
                // Emit `--json-schema` post-exit fallback `ReviewVerdict` with an out-of-hunk anchor (line 999)!
                concat!(
                    r#"{"type":"system","subtype":"init","session_id":"s1","model":"claude-opus-4-6","tools":[]}"#,
                    "\n",
                    r#"{"type":"result","subtype":"success","is_error":false,"duration_ms":20,"num_turns":1,"result":"ok","session_id":"s1","structured_output":{"proposal":{"kind":"review_verdict","blocking":[{"repo":"primary-app","path":"lib.rs","start_line":999,"end_line":999,"message":"Invalid anchor outside diff hunk"}],"judgement_calls":[]}},"usage":{"input_tokens":100,"output_tokens":30}}"#,
                    "\n"
                )
                .to_string()
            };
            Ok(DeadlineYieldOutcome {
                exit_code: Some(0),
                stdout,
                stderr: String::new(),
                deadline_exceeded: false,
                sent_sigint: false,
                sent_sigterm: false,
                spawned_pgid: None,
            })
        })
    }
    fn spawn_mcp_relay<'a>(
        &'a self,
        _container_name: &'a str,
        _user: Option<&'a str>,
        _relay_guest_path: &'a str,
        _sock_path: &'a str,
        broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        let sock = self.cache_dir.join(format!(
            "relay-{}.sock",
            tsf_adapters::time::current_unix_ms()
        ));
        Box::pin(async move {
            let relay_bin = locate_or_build_native_relay_binary()?;
            let mut cmd = tokio::process::Command::new(relay_bin);
            cmd.arg("serve").arg(&sock);
            McpRelaySession::spawn_command(cmd, broker).await
        })
    }
    fn inspect_oom<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
        Box::pin(async {
            Ok(DockerOomInspect {
                oom_killed: false,
                exit_code: Some(0),
            })
        })
    }
    fn remove_container<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn execute_agent_run_skips_stale_untouched_repo_bundle_on_rework_and_validates_fallback_review_anchors()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("home");
    let remotes_root = tmp.path().join("remotes");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(state_dir.join("auth").join("agy-runner")).unwrap();
    fs::write(
        state_dir
            .join("auth")
            .join("agy-runner")
            .join("antigravity-oauth-token"),
        "dummy-token",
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
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&host_home).unwrap();

    let tsf_toml = concat!(
        "version = 1\n",
        "[runner]\npool = \"linux-standard\"\ntimeout_minutes = 10\ncaches = []\n",
        "[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n",
        "[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"true\"\n",
    );
    let (primary_remote, primary_seed, primary_base_sha) = setup_bare_remote_and_mirror(
        &remotes_root,
        &state_dir,
        "mikeacjones",
        "primary-app",
        tsf_toml,
    );
    let (comp_remote, comp_seed, comp_base_sha) = setup_bare_remote_and_mirror(
        &remotes_root,
        &state_dir,
        "mikeacjones",
        "companion-kit",
        tsf_toml,
    );

    // Push an initial delivery commit on `tsf/issue-34-multi` to BOTH repos (simulating Implement epoch 1)
    // so both repos have `head_sha != base_sha` entering Rework!
    run_git(&primary_seed, &["checkout", "-b", "tsf/issue-34-multi"]);
    fs::write(
        primary_seed.join("lib.rs"),
        "pub fn one() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    run_git(&primary_seed, &["add", "lib.rs"]);
    run_git(&primary_seed, &["commit", "-m", "feat: initial primary"]);
    let primary_head_sha = run_git(&primary_seed, &["rev-parse", "HEAD"]);
    run_git(&primary_seed, &["push", "origin", "tsf/issue-34-multi"]);

    run_git(&comp_seed, &["checkout", "-b", "tsf/issue-34-multi"]);
    fs::write(comp_seed.join("comp.rs"), "pub fn comp() {}\n").unwrap();
    run_git(&comp_seed, &["add", "comp.rs"]);
    run_git(&comp_seed, &["commit", "-m", "feat: initial companion"]);
    run_git(&comp_seed, &["push", "origin", "tsf/issue-34-multi"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "primary-app".into(),
            remote_url: primary_remote.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(primary_head_sha.clone()),
        })
        .unwrap();
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "companion-kit".into(),
            remote_url: comp_remote.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let projects = ProjectsConfig::from_toml_str(concat!(
        "version = 1\n",
        "[[projects]]\n",
        "project_id = \"primary-app\"\n",
        "enabled = true\n",
        "autonomy_mode = \"human_merge\"\n",
        "max_timeout_minutes = 30\n",
        "max_concurrent_workitems = 2\n",
        "explore_auto_ready = false\n",
        "schedules_enabled = false\n",
        "max_scheduled_runs_per_day = 4\n",
        "scheduled_ticket_policy = \"intake\"\n",
        "[[projects.repos]]\n",
        "owner = \"mikeacjones\"\nname = \"primary-app\"\nrole = \"primary\"\n",
        "[[projects.repos]]\n",
        "owner = \"mikeacjones\"\nname = \"companion-kit\"\nrole = \"companion_working\"\n",
    ))
    .unwrap();
    fs::write(
        state_dir.join("projects.toml"),
        projects.to_toml_string().unwrap(),
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secrets: Arc<dyn SecretStore> = Arc::new({
        let s = InMemorySecretStore::new();
        s.set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"sk-ant-oat01-test")
            .unwrap();
        s
    });

    // Part A (P6b): Rework modifies ONLY `companion-kit` while `primary-app` stays at `primary_head_sha`.
    // `primary-app` MUST NOT produce a stale `workspace-primary-app.bundle`!
    let guest_rework = tmp.path().join("guest-rework");
    fs::create_dir_all(&guest_rework).unwrap();
    let rework_runner: Arc<dyn Runner> = Arc::new(HermeticGuestRunner {
        guest_root: guest_rework,
        cache_dir: cache_dir.clone(),
        action: GuestAction::CompanionOnlyCommit,
    });
    let mut cfg_rework = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        host_home.clone(),
        rework_runner,
        Arc::clone(&ledger),
    );
    cfg_rework.free_ssd_floor_gib = 0;
    cfg_rework.verify_egress_guard = false;
    cfg_rework.sync_mirror_before_checkout = false;
    cfg_rework.embedded_linux_musl_relay = Some(Arc::from(&b"\x7fELFmock"[..]));
    cfg_rework.secret_store = Some(Arc::clone(&secrets));
    cfg_rework.agy_usage_runner = Arc::new(HealthyAgyUsage);

    let rework_run_id = RunId::from_parts(1_765_600_300_000, 20);
    let exec_rework = RunnerAgentRunExecutor::new(cfg_rework);
    let rework_out = exec_rework
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id: rework_run_id,
                workitem_id: Some("workitem/mikeacjones/primary-app/issue/34".into()),
                project_id: "primary-app".into(),
                owner: "mikeacjones".into(),
                repo: "primary-app".into(),
                git_host: None,
                role: AgentTaskRole::Rework,
                tier: RoutingTier::Standard,
                base_sha: primary_base_sha.clone(),
                head_sha: Some(primary_head_sha.clone()),
                system_prompt: "rework".into(),
                prompt: "fix companion".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                immutable_globs: Vec::new(),
                max_screenshots: None,
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                codex_in_flight: 0,
                routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::LegacyDualCli,
                broker_context: BrokerContextSnapshot::default(),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();

    assert!(rework_out.succeeded, "rework failed: {rework_out:?}");
    assert_eq!(
        rework_out.bundle_path, None,
        "P6b: untouched primary repo on Rework MUST NOT create a stale bundle that fails EmptyDiff!"
    );
    let rework_archive = state_dir.join("runs").join(rework_run_id.to_string());
    assert!(
        !rework_archive.join("workspace-primary-app.bundle").exists(),
        "P6b: workspace-primary-app.bundle must not exist when primary HEAD == checkout_sha"
    );
    assert!(
        rework_archive
            .join("workspace-companion-kit.bundle")
            .exists(),
        "P6b: modified companion-kit bundle must still be extracted! (base={comp_base_sha})"
    );

    // Part B (P7b): `--json-schema` post-exit fallback `ReviewVerdict` with invalid diff anchor
    // MUST run `validate_review_anchor` and fail closed with `SchemaProposalInvalid`!
    let guest_review = tmp.path().join("guest-review");
    fs::create_dir_all(&guest_review).unwrap();
    let review_runner: Arc<dyn Runner> = Arc::new(HermeticGuestRunner {
        guest_root: guest_review,
        cache_dir,
        action: GuestAction::FallbackInvalidReviewAnchor,
    });
    let mut cfg_review = RunnerAgentRunConfig::new(
        state_dir.clone(),
        tmp.path().join("cache"),
        host_home,
        review_runner,
        Arc::clone(&ledger),
    );
    cfg_review.free_ssd_floor_gib = 0;
    cfg_review.verify_egress_guard = false;
    cfg_review.sync_mirror_before_checkout = false;
    cfg_review.embedded_linux_musl_relay = Some(Arc::from(&b"\x7fELFmock"[..]));
    cfg_review.secret_store = Some(secrets);
    cfg_review.agy_usage_runner = Arc::new(HealthyAgyUsage);

    let review_run_id = RunId::from_parts(1_765_600_400_000, 21);
    let exec_review = RunnerAgentRunExecutor::new(cfg_review);
    let review_out = exec_review
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id: review_run_id,
                workitem_id: Some("workitem/mikeacjones/primary-app/issue/34".into()),
                project_id: "primary-app".into(),
                owner: "mikeacjones".into(),
                repo: "primary-app".into(),
                git_host: None,
                role: AgentTaskRole::AutomatedReview,
                tier: RoutingTier::CrossFamilyBrake {
                    coded_by: ModelFamily::Gemini,
                    heavy_origin: false,
                },
                base_sha: primary_base_sha,
                head_sha: Some(primary_head_sha),
                system_prompt: "cold review".into(),
                prompt: "review".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                immutable_globs: Vec::new(),
                max_screenshots: None,
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                codex_in_flight: 0,
                routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::LegacyDualCli,
                broker_context: BrokerContextSnapshot::default(),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();

    assert!(
        !review_out.succeeded,
        "P7b: fallback ReviewVerdict with out-of-hunk anchor MUST be rejected!"
    );
    assert_eq!(
        review_out.fault_code,
        Some(FaultCode::SchemaProposalInvalid)
    );
    assert_eq!(review_out.failure_bucket, Some(FailureBucket::TaskFailure));
}

#[tokio::test]
async fn publish_review_effects_maps_wake_rework_faults_to_failure_conclusion_and_prune_reads_host_toml_ceilings()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(state_dir.join("auth").join("agy-runner")).unwrap();
    fs::write(
        state_dir
            .join("auth")
            .join("agy-runner")
            .join("antigravity-oauth-token"),
        "dummy-token",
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
    fs::create_dir_all(&cache_dir).unwrap();

    let gh_state = Arc::new(Mutex::new(MockGhState::default()));
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    // Part A (P8): `TimeoutExceeded` & `SchemaProposalInvalid` on `ReviewEffectKind::Fault`
    // MUST post `CheckRunConclusion::Failure` (not hardcoded `ActionRequired`)!
    let rev_pub = LiveReviewEffectsPublisher::new(ReviewPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&gh),
        ops_sink: None,
    });

    for (idx, (fault, expected_conc)) in [
        (FaultCode::TimeoutExceeded, CheckRunConclusion::Failure),
        (
            FaultCode::SchemaProposalInvalid,
            CheckRunConclusion::Failure,
        ),
        (FaultCode::AuthFailed, CheckRunConclusion::ActionRequired),
    ]
    .into_iter()
    .enumerate()
    {
        let out = rev_pub
            .publish_review_effects(PublishReviewEffectsInput {
                run_id: RunId::from_parts(1_765_600_500_000 + (idx as u64) * 100, 30 + idx as u128),
                workitem_id: "workitem/mikeacjones/demo/issue/44".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                kind: WorkItemKind::Delivery,
                pr_number: 44,
                issue_number: Some(44),
                head_sha: "abcdef1234567890".into(),
                base_sha: "0000001234567890".into(),
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
                duration_ms: 100,
                started_at_ms: 1_765_600_500_000,
                finished_at_ms: 1_765_600_500_100,
                usage: UsageStats::default(),
                effect: ReviewEffectKind::Fault {
                    fault_code: fault,
                    message: format!("fault {}", fault.as_str()),
                    loud_escalation: false,
                    operator_login: "mikeacjones".into(),
                    add_labels: Vec::new(),
                    trigger_global_ops: false,
                },
            })
            .await
            .unwrap();
        assert_eq!(
            out.conclusion,
            Some(expected_conc),
            "P8: ReviewEffectKind::Fault({fault:?}) expected {expected_conc:?}, got {:?}",
            out.conclusion
        );
    }

    // Part B (P1): Write `host.toml` with `runner_cache_ceiling_gib = 1` (`1 GiB`) while populating
    // `1.5 GiB` (simulated via sparse/1.1 GiB or 1 GiB ceiling? Let's use `runner_cache_ceiling_gib = 0` or check `HostConfig` min!).
    // Wait: `HostConfig::validate()` requires `runner_cache_ceiling_gib >= 1`. Let's write a 2 MiB file and test `LiveCacheArchivePruneExecutor::with_default_ceilings` AND `host.toml` `runner_cache_ceiling_gib = 1`!
    // Creating a 1.05 GiB sparse/allocated file on APFS or testing via `FakeCacheBackend` reporting 2 GiB!
    struct TwoGibCacheBackend {
        evicted: Mutex<Vec<String>>,
    }
    impl tsf_adapters::prune::RunnerCacheBackend for TwoGibCacheBackend {
        fn list_caches(
            &self,
        ) -> Result<Vec<tsf_adapters::prune::RunnerCacheEntry>, tsf_adapters::prune::PruneError>
        {
            let evicted = self.evicted.lock().unwrap();
            let mut entries = vec![
                tsf_adapters::prune::RunnerCacheEntry {
                    name: "cargo-old".into(),
                    size_bytes: 900 * 1024 * 1024,
                    last_modified_ms: 1_000,
                },
                tsf_adapters::prune::RunnerCacheEntry {
                    name: "swiftpm-new".into(),
                    size_bytes: 800 * 1024 * 1024,
                    last_modified_ms: 2_000,
                },
            ];
            entries.retain(|e| !evicted.contains(&e.name));
            Ok(entries)
        }
        fn evict_cache(&self, id: &str) -> Result<(), tsf_adapters::prune::PruneError> {
            self.evicted.lock().unwrap().push(id.to_string());
            Ok(())
        }
    }

    // Write `<state_dir>/host.toml` setting `runner_cache_ceiling_gib = 1` (`1 GiB` < `1.7 GiB` total, whereas hardcoded 40 GiB would evict nothing!).
    let host_toml = concat!(
        "version = 1\n",
        "[temporal]\nprofile = \"factory\"\n",
        "[ingress]\nwebhook_bind = \"0.0.0.0:7335\"\nui_bind = \"0.0.0.0:7334\"\n",
        "trusted_webhook_proxies = [\"127.0.0.1\"]\nui_allowed_cidrs = [\"127.0.0.0/8\"]\n",
        "[capacity]\n",
        "total_ram_gib = 128\nhost_reserve_gib = 32\nlinux_pool_gib = 48\nmacos_slot_gib = 24\nmacos_slots = 1\n",
        "tart_base_image = \"tsf-macos-xcode-27.2\"\n",
        "runner_cache_ceiling_gib = 1\n",
        "run_archive_ceiling_gib = 1\n",
        "free_ssd_floor_gib = 80\n",
        "max_concurrent_agy = 2\nmax_concurrent_claude = 2\n",
        "reserve_pct_agy_gemini = 15\nreserve_pct_claude_max = 0\nreserve_pct_agy_3p = 0\n",
        "[signing]\ncommitter_name = \"TSF\"\ncommitter_email = \"tsf@example.com\"\n",
        "ssh_signing_keychain_account = \"github-ssh-signing-ed25519\"\n",
        "codesign_cert_sha1 = \"a0842f8d64a90604d6eb5ecf412c265bffca4d79\"\n",
        "[github.apps.mikeacjones]\napp_slug = \"tsf-factory\"\napp_id = 1\ninstallation_id = 2\n",
        "private_key_keychain_account = \"gh-pem\"\nwebhook_secret_keychain_account = \"gh-hook\"\n",
        "[observability]\nops_repo = \"mikeacjones/temporal-software-factory\"\ndesktop_notifications = false\n",
    );
    tsf_policy::config::HostConfig::from_toml_str(host_toml).expect("valid host.toml fixture");
    fs::write(state_dir.join("host.toml"), host_toml).unwrap();

    let _ = FilesystemRunnerCacheBackend::new(cache_dir);
    let pruner = LiveCacheArchivePruneExecutor::new(
        state_dir.clone(),
        Arc::clone(&ledger),
        Arc::new(TwoGibCacheBackend {
            evicted: Mutex::new(Vec::new()),
        }),
        None,
    );
    let prune_out = pruner
        .prune(PruneCachesAndArchivesInput {
            state_dir: None,
            now_ms: Some(1_765_600_600_000),
            runner_cache_ceiling_bytes: None,
            run_archive_ceiling_bytes: None,
        })
        .await
        .unwrap();
    assert_eq!(
        prune_out.evicted_runner_caches,
        vec!["cargo-old".to_string()],
        "P1: LiveCacheArchivePruneExecutor MUST read runner_cache_ceiling_gib from host.toml when input ceiling is None!"
    );

    srv.abort();
}

struct RecordingTriggerClient {
    dispatched: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.dispatched.lock().unwrap().push((input, signal));
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn webhook_processor_tags_companion_source_repo_and_provision_repository_releases_reservation_on_pre_create_fault()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Part A (P6a): Companion `pull_request` webhook MUST carry `source_owner` + `source_repo` on `WorkItemSignal`!
    let projects = ProjectsConfig::from_toml_str(concat!(
        "version = 1\n",
        "[[projects]]\n",
        "project_id = \"primary-app\"\n",
        "enabled = true\n",
        "autonomy_mode = \"human_merge\"\n",
        "max_timeout_minutes = 30\n",
        "max_concurrent_workitems = 2\n",
        "explore_auto_ready = false\n",
        "schedules_enabled = false\n",
        "max_scheduled_runs_per_day = 4\n",
        "scheduled_ticket_policy = \"intake\"\n",
        "[[projects.repos]]\n",
        "owner = \"mikeacjones\"\nname = \"primary-app\"\nrole = \"primary\"\n",
        "[[projects.repos]]\n",
        "owner = \"mikeacjones\"\nname = \"companion-kit\"\nrole = \"companion_working\"\n",
    ))
    .unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let trigger_client = Arc::new(RecordingTriggerClient {
        dispatched: Mutex::new(Vec::new()),
    });
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects)),
        trigger_client.clone(),
    );

    let outcome = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-comp-pr-1".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "synchronize",
                "sender": {"login": "mikeacjones", "type": "User"},
                "repository": {
                    "name": "companion-kit",
                    "full_name": "mikeacjones/companion-kit",
                    "owner": {"login": "mikeacjones"}
                },
                "pull_request": {
                    "number": 88,
                    "title": "feat: companion PR",
                    "body": "Part of #34",
                    "state": "open",
                    "draft": true,
                    "head": {"ref": "tsf/issue-34-multi", "sha": "comp_sha_999"},
                    "base": {"ref": "main", "sha": "comp_base_000"}
                }
            }),
            received_at_ms: 1_765_600_700_000,
        })
        .await
        .unwrap();
    assert_eq!(
        outcome,
        WebhookProcessOutcome::Dispatched {
            workflow_id: "workitem/mikeacjones/primary-app/issue/34".into(),
            workitem_kind: WorkItemKind::Delivery,
        }
    );
    {
        let dispatched = trigger_client.dispatched.lock().unwrap();
        assert_eq!(dispatched.len(), 1);
        assert_eq!(dispatched[0].0.repo, "primary-app");
        assert_eq!(
            dispatched[0].1.source_owner.as_deref(),
            Some("mikeacjones"),
            "P6a: WorkItemSignal.source_owner must record companion repo owner"
        );
        assert_eq!(
            dispatched[0].1.source_repo.as_deref(),
            Some("companion-kit"),
            "P6a: WorkItemSignal.source_repo must record companion repo name"
        );
    }

    // Part B (S4): `ProvisionRepository` failing with a non-retryable fault (or missing `gh` binary / non-retryable pre-create error)
    // when the GitHub repository was NOT created MUST release its transient reservation lock so the slug isn't wedged!
    let gh_state = Arc::new(Mutex::new(MockGhState {
        repo_exists_flag: false,
        ..Default::default()
    }));
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let empty_secrets = Arc::new(InMemorySecretStore::new()); // no SSH signing key!

    // Fake `gh` script that exits non-zero on `gh repo create` (e.g., auth missing) without creating repo.
    let fake_gh = tmp.path().join("fake-gh.sh");
    fs::write(&fake_gh, "#!/bin/sh\necho 'HTTP 401 Bad credentials' >&2\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let provisioner = LiveProvisionRepositoryExecutor::new(LiveProvisionRepositoryConfig {
        state_dir: state_dir.clone(),
        github: gh,
        secret_store: empty_secrets,
        signing_key_account: "missing-signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        gh_bin: Some(fake_gh),
        git_remote_base_url: None,
        app_integration_id: None,
    });

    let err = provisioner
        .provision_repository(ProvisionRepositoryInput {
            inception_id: "01JFA000000000000000000099".into(),
            workitem_id: "workitem/inception/01JFA000000000000000000099".into(),
            owner: InceptionOwner::Mikeacjones,
            slug: "fresh-greenfield-slug".into(),
            rationale: "Clean test slug".into(),
            visibility: InceptionVisibility::Private,
            idea: "Test idea".into(),
            pool: RunnerPool::LinuxStandard,
        })
        .await
        .expect_err("provision_repository must fail when gh repo create fails");
    let _ = (err, RunListFilter::default());

    let leftover = list_inception_reservations_in_state_dir(&state_dir).unwrap();
    assert!(
        leftover.is_empty(),
        "S4: failed pre-creation ProvisionRepository MUST release its reservation lock, leftover: {leftover:?}"
    );

    srv.abort();
}

#[tokio::test]
async fn publish_implement_effects_refuses_empty_and_corrupt_bundles_deterministically_without_network_blip_retry()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_root = tmp.path().join("remotes");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&remotes_root).unwrap();

    let (_remote_bare, seed, base_sha) = setup_bare_remote_and_mirror(
        &remotes_root,
        &state_dir,
        "mikeacjones",
        "bundle-test",
        r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 25
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#,
    );

    // Commit an initial PR commit (`pr_tip`), push to remote + mirror, then add an empty commit on top
    // so `git bundle create ... base_sha..HEAD` succeeds, while `inspect_bundle_changed_paths` against
    // `expected_remote_tip = Some(pr_tip)` hits `GitPublishError::EmptyDiff`!
    fs::write(seed.join("README.md"), "# updated\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "feat: initial PR commit"]);
    let pr_tip = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/issue-320-rework"]);
    let mirror = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "bundle-test")
        .unwrap();
    run_git(
        &mirror,
        &[
            "fetch",
            remotes_root
                .join("mikeacjones/bundle-test.git")
                .to_str()
                .unwrap(),
            "refs/heads/tsf/issue-320-rework:refs/heads/tsf/issue-320-rework",
        ],
    );
    run_git(&seed, &["commit", "--allow-empty", "-m", "noop rework"]);

    let run_id_empty = RunId::from_parts(1_765_700_000_000, 1);
    let run_dir_empty = state_dir.join("runs").join(run_id_empty.to_string());
    fs::create_dir_all(&run_dir_empty).unwrap();
    let empty_bundle = run_dir_empty.join("workspace-bundle-test.bundle");
    run_git(
        &seed,
        &[
            "bundle",
            "create",
            empty_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let gh_state = Arc::new(Mutex::new(MockGhState::default()));
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let keypair = generate_ed25519_signing_key("tsf-test").unwrap();
    secrets
        .set_secret("signing-key", keypair.private_key_openssh_pem.as_bytes())
        .unwrap();

    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh,
        secret_store: secrets,
        signing_key_account: "signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: Some(remotes_root.display().to_string()),
        raw_artifact_url_base: None,
        ops_sink: None,
    });

    let proposal = CodeChangeProposal {
        pr_title: "fix: rework with empty diff".into(),
        summary_md: "Noop rework".into(),
        evidence_md: "Checked".into(),
        merge_danger_md: "None".into(),
        change_kind: ChangeKind::Bugfix,
        review_replies: Vec::new(),
    };

    // 1. Empty diff ahead of existing PR tip -> structured SchemaProposalInvalid refusal (NEVER retryable NetworkBlip!).
    let out_empty = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: run_id_empty,
            workitem_id: "workitem/mikeacjones/bundle-test/issue/320".into(),
            project_id: "bundle-test".into(),
            owner: "mikeacjones".into(),
            repo: "bundle-test".into(),
            issue_number: 320,
            epoch_id: 2,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Rework),
            harness: Some(HarnessKind::Claude),
            model: Some("claude-opus-4-6".into()),
            duration_ms: 500,
            started_at_ms: 1_765_700_000_000,
            finished_at_ms: 1_765_700_000_500,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(proposal.clone()),
                base_branch: "main".into(),
                base_sha: base_sha.clone(),
                branch_name: "tsf/issue-320-rework".into(),
                expected_remote_tip: Some(pr_tip.clone()),
                bundle_path: Some(empty_bundle.display().to_string()),
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Rework),
                pr_number_hint: Some(741),
                allow_force_with_lease_rebase: false,
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            },
        })
        .await
        .expect("empty bundle must return structured refusal, NOT retryable NetworkBlip Err");
    assert!(!out_empty.published_pr);
    assert_eq!(out_empty.fault_code, Some(FaultCode::SchemaProposalInvalid));
    assert!(
        out_empty
            .fault_detail
            .as_deref()
            .unwrap_or("")
            .contains("zero commits ahead"),
        "expected empty-diff detail, got: {:?}",
        out_empty.fault_detail
    );

    // 2. Corrupt bundle file -> structured SchemaProposalInvalid refusal (NEVER retryable NetworkBlip!).
    let run_id_corrupt = RunId::from_parts(1_765_700_001_000, 2);
    let run_dir_corrupt = state_dir.join("runs").join(run_id_corrupt.to_string());
    fs::create_dir_all(&run_dir_corrupt).unwrap();
    let corrupt_bundle = run_dir_corrupt.join("workspace-bundle-test.bundle");
    fs::write(&corrupt_bundle, b"definitely-not-a-valid-git-bundle").unwrap();

    let out_corrupt = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: run_id_corrupt,
            workitem_id: "workitem/mikeacjones/bundle-test/issue/320".into(),
            project_id: "bundle-test".into(),
            owner: "mikeacjones".into(),
            repo: "bundle-test".into(),
            issue_number: 320,
            epoch_id: 2,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Implement),
            harness: Some(HarnessKind::Claude),
            model: Some("claude-opus-4-6".into()),
            duration_ms: 500,
            started_at_ms: 1_765_700_001_000,
            finished_at_ms: 1_765_700_001_500,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(proposal),
                base_branch: "main".into(),
                base_sha,
                branch_name: "tsf/issue-320-rework".into(),
                expected_remote_tip: None,
                bundle_path: Some(corrupt_bundle.display().to_string()),
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Implement),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            },
        })
        .await
        .expect("corrupt bundle must return structured refusal, NOT retryable NetworkBlip Err");
    assert!(!out_corrupt.published_pr);
    assert_eq!(out_corrupt.fault_code, Some(FaultCode::SchemaProposalInvalid));

    srv.abort();
}

#[tokio::test]
async fn publish_implement_effects_clear_labels_removes_stale_fault_labels_from_both_issue_and_linked_pr()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let gh_state = Arc::new(Mutex::new(MockGhState::default()));
    let (api_url, srv) = start_mock_github(Arc::clone(&gh_state)).await;
    let gh = make_github_client(&api_url);
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());

    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh,
        secret_store: secrets,
        signing_key_account: "signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
        raw_artifact_url_base: None,
        ops_sink: None,
    });

    // Ticket #802 with linked PR #846: ClearLabels MUST remove stale fault/pause labels from BOTH.
    let out = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: RunId::from_parts(1_765_700_002_000, 1),
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/802".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            issue_number: 802,
            epoch_id: 2,
            pool: RunnerPool::LinuxStandard,
            task_role: None,
            harness: None,
            model: None,
            duration_ms: 0,
            started_at_ms: 0,
            finished_at_ms: 0,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::ClearLabels {
                pr_number: Some(846),
                labels: vec![
                    "needs-human".into(),
                    "tsf:fault".into(),
                    "tsf:paused".into(),
                ],
                status_message: None,
            },
        })
        .await
        .expect("ClearLabels must succeed");
    assert_eq!(out.pr_number, Some(846));

    let removed = gh_state.lock().unwrap().removed_labels.clone();
    for target in [802_u64, 846_u64] {
        for label in ["needs-human", "tsf:fault", "tsf:paused"] {
            assert!(
                removed
                    .iter()
                    .any(|(r, n, l)| r == "temporal-sdk-zig" && *n == target && l == label),
                "expected label '{label}' removed from #{target}, got {removed:?}"
            );
        }
    }

    // Standalone PR (#900 == issue_number): must remove once, not twice.
    gh_state.lock().unwrap().removed_labels.clear();
    publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: RunId::from_parts(1_765_700_002_100, 2),
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/pr/900".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            issue_number: 900,
            epoch_id: 2,
            pool: RunnerPool::LinuxStandard,
            task_role: None,
            harness: None,
            model: None,
            duration_ms: 0,
            started_at_ms: 0,
            finished_at_ms: 0,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::ClearLabels {
                pr_number: Some(900),
                labels: vec!["needs-human".into(), "tsf:fault".into()],
                status_message: None,
            },
        })
        .await
        .expect("standalone PR ClearLabels must succeed");
    let standalone_removed = gh_state.lock().unwrap().removed_labels.clone();
    assert_eq!(
        standalone_removed.len(),
        2,
        "standalone PR ClearLabels must not double-delete labels: {standalone_removed:?}"
    );

    // Replay compatibility: legacy serialized ClearLabels without `pr_number` must deserialize cleanly.
    let legacy_kind: ImplementEffectKind =
        serde_json::from_str(r#"{"kind":"clear_labels","labels":["needs-human","tsf:fault"]}"#)
            .expect("legacy ClearLabels JSON must deserialize with pr_number: None");
    assert!(matches!(
        legacy_kind,
        ImplementEffectKind::ClearLabels {
            pr_number: None,
            ..
        }
    ));

    srv.abort();
}
