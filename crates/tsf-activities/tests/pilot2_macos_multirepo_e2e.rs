//! Pilot 2 end-to-end verification (`#34` AC 1, AC 2, AC 3, Spec §3.3 M6 & §3.4 Pilot 2):
//! 1. Single-repo `mikeacjones/IronPath` (`macos-xcode` on `"runner-macos"`, zero tasks on `"runner-linux"`):
//!    webhook `.tsf.toml` pool auto-detection -> `TartRunner` lifecycle -> Gate-0 zero-Apple-cert +
//!    `iPhone 18 Pro` Simulator boot + ad-hoc signing env + Sentry-disabled `MobileBuildMCP` ->
//!    live in-turn `require_pr_screenshots_on_globs` rejection & self-correction via `stage_artifact` ->
//!    signed Draft PR + `_tsf-artifacts/pr-<m>` inline screenshot rewrite -> `tsf/check` ->
//!    cold cross-family `tsf/automated-review` -> GraphQL `markPullRequestReadyForReview` strictly
//!    BEFORE `requested_reviewers` (`["mikeacjones"]`).
//! 2. Multi-repo `mikeacjones/audiobookshelf-ios` (`primary`) + `mikeacjones/abs-companion-kit`
//!    (`companion_working`) + `mikeacjones/SpokenShelf` (`public_release` at zero bot activity):
//!    unpaired `watchOS 27.2` + `iOS 27.2` Simulator provisioning + `xcodegen` preflight ->
//!    sibling `/Users/admin/workspace/{audiobookshelf-ios,abs-companion-kit}` checkouts with
//!    `SpokenShelf` physically excluded -> coordinated signed branches & cross-linked Draft PRs
//!    with inline screenshots -> `tsf/check` & `tsf/automated-review` + undraft-before-reviewers
//!    on both modified working PRs -> `SpokenShelf` has zero git refs/commits/PRs/checks/reviews
//!    and its webhooks drop passively with `WebhookDropReason::PassivePublicReleaseRepo`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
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
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher, ReviewPublisherConfig,
};
use tsf_activities::webhook::{
    FileProjectsProvider, IncomingWebhookDelivery, TemporalTriggerClient, WebhookProcessOutcome,
    WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{CheckPublishSurface, GitHubAppClient, HumanSurface};
use tsf_adapters::host_checks::DEFAULT_SOFTNET_PATH;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::locate_or_build_native_relay_binary;
use tsf_adapters::runner::{
    ContainerExecOutput, RunnerContainerSpec, DockerOomInspect, EgressGuardStatus, Runner,
    RunnerCliExecRequest, RunnerError,
};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_adapters::tart_runner::{DEFAULT_TART_BASE_IMAGE, TartRunner, TartRunnerConfig};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::webhook::{WebhookDropReason, workitem_issue_workflow_id};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{WorkItemWorkflow, WorkItemWorkflowSnapshot};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    RUNNER_MACOS_TASK_QUEUE, WorkflowTimingConfig,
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

fn write_executable(path: &Path, script: &str) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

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
                                    {"id": "gemini-5h", "name": "5h", "window": "5h", "remaining_fraction": 0.92, "reset_time": "2099-01-01T00:00:00Z"}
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

/// Sentinel Linux Runner asserting that zero `macos-xcode` tasks ever execute on `"runner-linux"`.
struct ForbiddenLinuxRunner {
    calls: Arc<AtomicUsize>,
}

impl Runner for ForbiddenLinuxRunner {
    fn image(&self) -> &str {
        "forbidden-linux"
    }
    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }
    fn verify_egress_guard<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>,
    > {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(EgressGuardStatus::Verified) })
    }
    fn start_container<'a>(
        &'a self,
        _spec: &'a RunnerContainerSpec,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, RunnerError>> + Send + 'a>,
    > {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(RunnerError::DockerCommandFailed {
                args: "unexpected linux start_container".into(),
                stderr: "macos-xcode task routed to runner-linux!".into(),
            })
        })
    }
    fn stream_tar_to_workspace<'a>(
        &'a self,
        _: &'a str,
        _: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        unreachable!()
    }
    fn stream_file_to_guest<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a [u8],
        _: &'a str,
        _: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        unreachable!()
    }
    fn stream_tar_to_path<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a [u8],
        _: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        unreachable!()
    }
    fn read_file_from_guest<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>,
    > {
        unreachable!()
    }
    fn exec_shell<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>,
    > {
        unreachable!()
    }
    fn exec_shell_isolated<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: &'a str,
        _: Option<tsf_adapters::process::OnSpawnCallback>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>,
    > {
        unreachable!()
    }
    fn exec_cli_with_deadline<'a>(
        &'a self,
        _: RunnerCliExecRequest<'a>,
        _: Option<tsf_adapters::process::OnSpawnCallback>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<tsf_adapters::process::DeadlineYieldOutcome, RunnerError>,
                > + Send
                + 'a,
        >,
    > {
        unreachable!()
    }
    fn spawn_mcp_relay<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: &'a str,
        _: &'a str,
        _: tsf_adapters::mcp_broker::HostMcpBroker,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        tsf_adapters::mcp_broker::McpRelaySession,
                        tsf_adapters::mcp_broker::RelayError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        unreachable!()
    }
    fn inspect_oom<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>,
    > {
        Box::pin(async {
            Ok(DockerOomInspect {
                oom_killed: false,
                exit_code: None,
            })
        })
    }
    fn remove_container<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default, Clone)]
struct MockRepoState {
    base_sha: String,
    issues: BTreeMap<u64, (String, String)>,
    comments: Vec<Value>,
    prs: Vec<Value>,
    reviews: Vec<Value>,
    check_runs: Vec<Value>,
    added_labels: Vec<String>,
    mutation_order: Vec<String>,
}

struct MultiRepoGitHubState {
    remotes_dir: PathBuf,
    repos: BTreeMap<String, MockRepoState>,
    api_calls_by_repo: BTreeMap<String, usize>,
}

impl MultiRepoGitHubState {
    fn note_call(&mut self, owner: &str, repo: &str) {
        let slug = format!("{owner}/{repo}");
        *self.api_calls_by_repo.entry(slug).or_insert(0) += 1;
    }

    fn remote_branch_sha(&self, owner: &str, repo: &str, branch: &str) -> Option<String> {
        let bare = self.remotes_dir.join(owner).join(format!("{repo}.git"));
        if !bare.exists() {
            return None;
        }
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["rev-parse", "--verify", &format!("refs/heads/{branch}")])
            .output()
            .ok()?;
        if out.status.success() {
            Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            None
        }
    }

    fn update_pull_ref(&self, owner: &str, repo: &str, pr_num: u64, head_sha: &str) {
        if head_sha.is_empty() {
            return;
        }
        let bare = self.remotes_dir.join(owner).join(format!("{repo}.git"));
        if bare.exists() {
            let _ = Command::new("git")
                .arg("--git-dir")
                .arg(&bare)
                .args([
                    "update-ref",
                    &format!("refs/pull/{pr_num}/head"),
                    head_sha,
                ])
                .output();
        }
    }
}

async fn start_multirepo_mock_github(
    state: Arc<Mutex<MultiRepoGitHubState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_pilot2_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, num)): AxumPath<(String, String, u64)>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let slug = format!("{o}/{r}");
                    let Some(repo_st) = g.repos.get(&slug) else {
                        return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})));
                    };
                    let (title, body) = repo_st
                        .issues
                        .get(&num)
                        .cloned()
                        .unwrap_or_else(|| (format!("Issue #{num}"), String::new()));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "title": title,
                            "body": body,
                            "state": "open",
                            "labels": [{"name": "tsf:ready"}],
                            "issue_dependencies_summary": { "blocked_by": 0, "blocking": 0 }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, _num)): AxumPath<(String, String, u64)>| async move {
                    st.lock().unwrap().note_call(&o, &r);
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, _num)): AxumPath<(String, String, u64)>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let comments = g
                        .repos
                        .get(&format!("{o}/{r}"))
                        .map(|s| s.comments.clone())
                        .unwrap_or_default();
                    (StatusCode::OK, Json(json!(comments)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, _num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let repo_st = g.repos.entry(format!("{o}/{r}")).or_default();
                    let id = 1000 + repo_st.comments.len() as u64 + 1;
                    repo_st.comments.push(json!({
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
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, cid)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    if let Some(repo_st) = g.repos.get_mut(&format!("{o}/{r}")) {
                        for c in &mut repo_st.comments {
                            if c["id"].as_u64() == Some(cid) {
                                c["body"] = body["body"].clone();
                            }
                        }
                    }
                    (StatusCode::OK, Json(json!({"id": cid})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{*branch}",
            get(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, branch)): AxumPath<(String, String, String)>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    if let Some(sha) = g.remote_branch_sha(&o, &r, &branch) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ref": format!("refs/heads/{branch}"),
                                "object": {"sha": sha}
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
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r)): AxumPath<(String, String)>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let head_filter = q.get("head").cloned().unwrap_or_default();
                    let prs = g
                        .repos
                        .get(&format!("{o}/{r}"))
                        .map(|s| s.prs.clone())
                        .unwrap_or_default();
                    let matching: Vec<Value> = prs
                        .into_iter()
                        .filter(|pr| {
                            if head_filter.is_empty() {
                                return true;
                            }
                            let br = pr["head"]["ref"].as_str().unwrap_or("");
                            head_filter.ends_with(&format!(":{br}")) || head_filter == br
                        })
                        .map(|mut pr| {
                            let br = pr["head"]["ref"].as_str().unwrap_or("").to_string();
                            if let Some(sha) = g.remote_branch_sha(&o, &r, &br) {
                                pr["head"]["sha"] = json!(sha);
                            }
                            pr
                        })
                        .collect();
                    (StatusCode::OK, Json(json!(matching)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let head_branch = body["head"].as_str().unwrap_or("").to_string();
                    let head_sha = g.remote_branch_sha(&o, &r, &head_branch).unwrap_or_default();
                    let slug = format!("{o}/{r}");
                    let next_num = g.repos.get(&slug).map_or(1, |s| s.prs.len() as u64 + 1);
                    g.update_pull_ref(&o, &r, next_num, &head_sha);
                    let repo_st = g.repos.entry(slug.clone()).or_default();
                    let num = next_num;
                    let node_id = format!("PR_kwDO{}_{}", r.replace('-', "_"), num);
                    let pr = json!({
                        "number": num,
                        "node_id": node_id,
                        "title": body["title"],
                        "body": body["body"],
                        "state": "open",
                        "draft": body["draft"].as_bool().unwrap_or(false),
                        "html_url": format!("https://github.com/{slug}/pull/{num}"),
                        "user": {"login": "tsf-factory[bot]", "type": "Bot"},
                        "labels": [],
                        "head": {
                            "ref": head_branch,
                            "sha": head_sha
                        },
                        "base": {
                            "ref": body["base"],
                            "sha": repo_st.base_sha
                        },
                        "requested_reviewers": []
                    });
                    repo_st.prs.push(pr.clone());
                    (StatusCode::CREATED, Json(pr))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}",
            get(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, pr_num)): AxumPath<(String, String, u64)>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let pr_opt = g
                        .repos
                        .get(&format!("{o}/{r}"))
                        .and_then(|s| s.prs.iter().find(|p| p["number"].as_u64() == Some(pr_num)))
                        .cloned();
                    if let Some(mut pr) = pr_opt {
                        let br = pr["head"]["ref"].as_str().unwrap_or("").to_string();
                        if let Some(sha) = g.remote_branch_sha(&o, &r, &br) {
                            pr["head"]["sha"] = json!(sha);
                        }
                        (StatusCode::OK, Json(pr))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            )
            .patch(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, pr_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    if let Some(repo_st) = g.repos.get_mut(&format!("{o}/{r}")) {
                        for pr in &mut repo_st.prs {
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
                    }
                    (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr_num}/reviews",
            get(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, _pr_num)): AxumPath<(String, String, u64)>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let revs = g
                        .repos
                        .get(&format!("{o}/{r}"))
                        .map(|s| s.reviews.clone())
                        .unwrap_or_default();
                    (StatusCode::OK, Json(json!(revs)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, _pr_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let repo_st = g.repos.entry(format!("{o}/{r}")).or_default();
                    repo_st.mutation_order.push("submit_review".into());
                    let id = 800 + repo_st.reviews.len() as u64 + 1;
                    let mut rev = body;
                    rev["id"] = json!(id);
                    rev["state"] = json!("COMMENTED");
                    repo_st.reviews.push(rev);
                    (StatusCode::OK, Json(json!({"id": id})))
                },
            ),
        )
        .route(
            "/graphql",
            post(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if body["query"]
                        .as_str()
                        .unwrap_or("")
                        .contains("markPullRequestReadyForReview")
                    {
                        let target_node = body["variables"]["pullRequestId"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        for (slug, repo_st) in &mut g.repos {
                            for pr in &mut repo_st.prs {
                                if pr["node_id"].as_str() == Some(target_node.as_str()) {
                                    pr["draft"] = json!(false);
                                    repo_st.mutation_order.push("graphql_undraft".into());
                                    let _ = slug;
                                }
                            }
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
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, pr_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    if let Some(repo_st) = g.repos.get_mut(&format!("{o}/{r}")) {
                        repo_st.mutation_order.push("request_reviewers".into());
                        if let Some(arr) = body["reviewers"].as_array() {
                            let revs: Vec<Value> = arr
                                .iter()
                                .filter_map(|v| v.as_str())
                                .map(|s| json!({"login": s}))
                                .collect();
                            for pr in &mut repo_st.prs {
                                if pr["number"].as_u64() == Some(pr_num) {
                                    pr["requested_reviewers"] = json!(revs);
                                }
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
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    let slug = format!("{o}/{r}");
                    let repo_st = g.repos.entry(slug.clone()).or_default();
                    let id = 9000 + repo_st.check_runs.len() as u64 + 1;
                    repo_st.check_runs.push(body);
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "html_url": format!("https://github.com/{slug}/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(
                |State(st): State<Arc<Mutex<MultiRepoGitHubState>>>,
                 AxumPath((o, r, _num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.note_call(&o, &r);
                    if let Some(repo_st) = g.repos.get_mut(&format!("{o}/{r}"))
                        && let Some(arr) = body["labels"].as_array()
                    {
                        for l in arr {
                            if let Some(s) = l.as_str() {
                                repo_st.added_labels.push(s.to_string());
                            }
                        }
                    }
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

fn seed_bare_remote(
    remotes_dir: &Path,
    state_dir: &Path,
    owner: &str,
    repo: &str,
    files: &[(&str, &str)],
) -> String {
    let bare = remotes_dir.join(owner).join(format!("{repo}.git"));
    fs::create_dir_all(&bare).unwrap();
    run_git(&bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = TempDir::new().unwrap();
    run_git(seed.path(), &["init", "--initial-branch=main"]);
    for (rel, content) in files {
        let full = seed.path().join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&full, content).unwrap();
    }
    run_git(seed.path(), &["add", "."]);
    run_git(seed.path(), &["commit", "-m", "chore: initial seed"]);
    let base_sha = run_git(seed.path(), &["rev-parse", "HEAD"]);
    run_git(
        seed.path(),
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    run_git(seed.path(), &["push", "origin", "main"]);

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: owner.into(),
            repo: repo.into(),
            remote_url: bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .expect("initial mirror sync");

    base_sha
}

/// Build a hermetic fake `tart` CLI + guest Xcode/Simulator shims rooting each cloned
/// `tsf-run-<ulid>` VM inside a short `/tmp` directory (staying well under macOS 104-byte `SUN_LEN`).
fn create_fake_tart_environment(short_tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let vms_dir = short_tmp.join("vms");
    let shims_dir = short_tmp.join("shims");
    let tart_log = short_tmp.join("tart.log");
    let sim_log = short_tmp.join("sim.log");
    fs::create_dir_all(&vms_dir).unwrap();
    fs::create_dir_all(&shims_dir).unwrap();

    write_executable(
        &shims_dir.join("security"),
        "#!/bin/bash\necho '     0 valid identities found'\n",
    );
    write_executable(
        &shims_dir.join("xcodegen"),
        "#!/bin/bash\necho 'Generated Xcode project'\n",
    );
    write_executable(
        &shims_dir.join("xcodebuild"),
        r#"#!/bin/bash
set -euo pipefail
# Verify default Simulator ad-hoc signing env prevents -34018 Keychain failures
if [ "${CODE_SIGNING_ALLOWED:-}" != "YES" ] || [ "${CODE_SIGN_IDENTITY:-}" != "-" ] || [ "${AD_HOC_CODE_SIGNING_ALLOWED:-}" != "YES" ]; then
  echo "error: missing Simulator ad-hoc code signing environment (-34018 guard)" >&2
  exit 65
fi
echo "Test Suite 'All tests' passed."
"#,
    );
    write_executable(
        &shims_dir.join("xcrun"),
        &format!(
            r#"#!/bin/bash
set -euo pipefail
echo "$*" >> "{sim_log}"
shift # simctl
op="$1"
shift
case "$op" in
  list)
    cat <<'JSON'
{{
  "devices": {{
    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
      {{
        "udid": "7D804C64-F218-4B6F-B3D1-5DFEC4ED968A",
        "name": "iPhone 18 Pro",
        "state": "Shutdown",
        "isAvailable": true
      }}
    ],
    "com.apple.CoreSimulator.SimRuntime.watchOS-27-2": []
  }}
}}
JSON
    ;;
  create)
    echo "WATCH-27-2-UDID-9999"
    ;;
  boot|bootstatus)
    exit 0
    ;;
  io)
    # simctl io <udid> screenshot --type=png <out_path>
    out_path="${{@: -1}}"
    mkdir -p "$(dirname "$out_path")"
    printf '\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-pilot2-sim-png' > "$out_path"
    ;;
  *)
    exit 0
    ;;
esac
"#,
            sim_log = sim_log.display()
        ),
    );

    let fake_tart = short_tmp.join("tart");
    write_executable(
        &fake_tart,
        &format!(
            r#"#!/bin/bash
set -euo pipefail
echo "$*" >> "{tart_log}"
VMS="{vms}"
SHIMS="{shims}"

sub="${{1:-}}"
shift || true
case "$sub" in
  clone)
    vm="$2"
    mkdir -p "$VMS/$vm/Users/admin/.local/bin" "$VMS/$vm/tmp" "$VMS/$vm/usr/local/bin"
    cp "$SHIMS"/* "$VMS/$vm/Users/admin/.local/bin/"
    ;;
  set|stop)
    exit 0
    ;;
  delete)
    vm="$1"
    rm -rf "$VMS/$vm"
    ;;
  list)
    ls -1 "$VMS" 2>/dev/null || true
    ;;
  run)
    sleep 60
    ;;
  exec)
    if [ "${{1:-}}" = "-i" ]; then shift; fi
    vm="$1"
    shift
    ROOT="$VMS/$vm"
    mkdir -p "$ROOT/Users/admin/.local/bin" "$ROOT/tmp" "$ROOT/usr/local/bin"
    cp "$SHIMS"/* "$ROOT/Users/admin/.local/bin/" 2>/dev/null || true
    if [ "${{1:-}}" = "true" ]; then
      exit 0
    fi
    if [ "${{1:-}}" = "sudo" ]; then
      shift
    fi
    # Rewrite guest paths in arguments onto per-VM isolated $ROOT (idempotently)
    rewritten=()
    for arg in "$@"; do
      if [[ "$arg" == *"$ROOT"* ]]; then
        r="$arg"
      else
        r="${{arg//\/Users\/admin/$ROOT/Users/admin}}"
        r="${{r//\/usr\/local\/bin\/tsf-mcp-relay/$ROOT/usr/local/bin/tsf-mcp-relay}}"
        r="${{r//\/tmp\/tsf-mcp.sock/$ROOT/tmp/tsf-mcp.sock}}"
        r="${{r//\/tmp\/workspace-/$ROOT/tmp/workspace-}}"
        r="${{r//\/tmp\/tsf-cli.pid/$ROOT/tmp/tsf-cli.pid}}"
      fi
      rewritten+=("$r")
    done
    export TSF_VM_ROOT="$ROOT"
    export PATH="$SHIMS:$PATH"
    exec "${{rewritten[@]}}"
    ;;
  *)
    echo "unknown fake tart subcommand: $sub" >&2
    exit 2
    ;;
esac
"#,
            tart_log = tart_log.display(),
            vms = vms_dir.display(),
            shims = shims_dir.display(),
        ),
    );

    (fake_tart, tart_log, sim_log)
}

#[tokio::test]
async fn pilot2_ironpath_and_audiobookshelf_multirepo_end_to_end_on_runner_macos() {
    let relay_bin = locate_or_build_native_relay_binary().expect("native darwin tsf-mcp-relay");
    let embedded_macos_relay: Arc<[u8]> = Arc::from(fs::read(&relay_bin).unwrap());

    let tmp = TempDir::new().unwrap();
    let short_tmp = TempDir::new_in("/tmp").unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("host-home");
    let remotes_dir = tmp.path().join("remotes");
    fs::create_dir_all(state_dir.join("auth/agy-runner")).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&host_home).unwrap();
    fs::create_dir_all(&remotes_dir).unwrap();

    fs::write(
        state_dir.join("auth/agy-runner/antigravity-oauth-token"),
        b"agy-token",
    )
    .unwrap();
    fs::write(
        state_dir.join("auth/agy-runner/credential-user-scope"),
        b"agy-scope",
    )
    .unwrap();

    // Write `projects.toml` enrolling:
    // 1. Single-repo `ironpath` (`mikeacjones/IronPath` primary)
    // 2. Multi-repo `audiobookshelf-ios` (`audiobookshelf-ios` primary + `abs-companion-kit` companion_working + passive `SpokenShelf` public_release)
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "ironpath"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "IronPath"
role = "primary"

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "abs-companion-kit"
role = "companion_working"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["App/**", "README.md"]
public_owned_paths = ["LICENSE"]
forbidden_patterns = ["INTERNAL_ONLY"]
ingest_public_issues = false
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    // Seed all 4 local bare remotes + host bare mirrors.
    let ironpath_tsf_toml = r#"
version = 1

[runner]
pool = "macos-xcode"
timeout_minutes = 35
caches = ["swiftpm"]

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[simulator.devices]]
name = "iPhone 18 Pro"
device_type = "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"
runtime = "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
paired = false
boot = true

[[checks]]
name = "ios-unit-and-ui"
tier = "simulator"
cmd = "xcodebuild test -scheme IronPath && grep -q 'WorkoutChartView' IronPath/Views/WorkoutChartView.swift"

[evidence]
require_pr_screenshots_on_globs = ["**/*View.swift"]
max_screenshots = 4
"#;
    let ironpath_base = seed_bare_remote(
        &remotes_dir,
        &state_dir,
        "mikeacjones",
        "IronPath",
        &[
            (".tsf.toml", ironpath_tsf_toml),
            (
                "IronPath/Views/WorkoutChartView.swift",
                "struct WorkoutChartView { let bars = 0 }\n",
            ),
        ],
    );

    let abs_ios_tsf_toml = r#"
version = 1

[runner]
pool = "macos-xcode"
timeout_minutes = 35
caches = ["swiftpm"]

[git]
base_branch = "main"
branch_prefix = "tsf/"

[preflight]
require_bins = ["xcodegen"]
commands = ["xcodegen"]

[[simulator.devices]]
name = "iPhone 18 Pro"
device_type = "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"
runtime = "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
paired = false
boot = true

[[simulator.devices]]
name = "Apple Watch Series 12 (46mm)"
device_type = "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm"
runtime = "com.apple.CoreSimulator.SimRuntime.watchOS-27-2"
paired = false
boot = true

[[checks]]
name = "ios-watchos-tests"
tier = "simulator"
cmd = "xcodebuild test -scheme Audiobookshelf && grep -q 'sleepTimerMinutes' App/Views/NowPlayingView.swift"

[evidence]
require_pr_screenshots_on_globs = ["**/*View.swift"]
max_screenshots = 5
"#;
    let abs_ios_base = seed_bare_remote(
        &remotes_dir,
        &state_dir,
        "mikeacjones",
        "audiobookshelf-ios",
        &[
            (".tsf.toml", abs_ios_tsf_toml),
            (
                "App/Views/NowPlayingView.swift",
                "struct NowPlayingView {}\n",
            ),
        ],
    );

    let companion_tsf_toml = r#"
version = 1

[runner]
pool = "macos-xcode"
timeout_minutes = 30

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "companion-kit-tests"
tier = "hermetic"
cmd = "xcodebuild test -scheme CompanionKit && grep -q 'syncSleepTimer' Sources/CompanionKit/SyncClient.swift"
"#;
    let companion_base = seed_bare_remote(
        &remotes_dir,
        &state_dir,
        "mikeacjones",
        "abs-companion-kit",
        &[
            (".tsf.toml", companion_tsf_toml),
            (
                "Sources/CompanionKit/SyncClient.swift",
                "public struct SyncClient {}\n",
            ),
        ],
    );

    let spokenshelf_base = seed_bare_remote(
        &remotes_dir,
        &state_dir,
        "mikeacjones",
        "SpokenShelf",
        &[("README.md", "# SpokenShelf Public Release Mirror\n")],
    );

    // Start multi-repo mock GitHub REST + GraphQL server.
    let gh_state = Arc::new(Mutex::new(MultiRepoGitHubState {
        remotes_dir: remotes_dir.clone(),
        repos: BTreeMap::from([
            (
                "mikeacjones/IronPath".into(),
                MockRepoState {
                    base_sha: ironpath_base.clone(),
                    issues: BTreeMap::from([(
                        1,
                        (
                            "Add workout volume chart view".into(),
                            "Render weekly workout volume bars in `WorkoutChartView.swift`.".into(),
                        ),
                    )]),
                    ..Default::default()
                },
            ),
            (
                "mikeacjones/audiobookshelf-ios".into(),
                MockRepoState {
                    base_sha: abs_ios_base.clone(),
                    issues: BTreeMap::from([(
                        7,
                        (
                            "Sync sleep timer across iOS and watchOS companion".into(),
                            "Add `sleepTimerMinutes` to `NowPlayingView.swift` and `syncSleepTimer` to `abs-companion-kit`.".into(),
                        ),
                    )]),
                    ..Default::default()
                },
            ),
            (
                "mikeacjones/abs-companion-kit".into(),
                MockRepoState {
                    base_sha: companion_base.clone(),
                    ..Default::default()
                },
            ),
            (
                "mikeacjones/SpokenShelf".into(),
                MockRepoState {
                    base_sha: spokenshelf_base.clone(),
                    ..Default::default()
                },
            ),
        ]),
        api_calls_by_repo: BTreeMap::new(),
    }));
    let (gh_base_url, gh_srv_handle) = start_multirepo_mock_github(Arc::clone(&gh_state)).await;

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-app-pem", &generate_test_rsa_pem())
        .unwrap();
    secrets
        .set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"sk-ant-oat01-pilot2")
        .unwrap();
    {
        let codex_auth_path = tsf_adapters::codex_auth::codex_runner_auth_path(&state_dir);
        fs::create_dir_all(codex_auth_path.parent().unwrap()).unwrap();
        fs::write(
            &codex_auth_path,
            r#"{"auth_mode":"chatgpt","tokens":{"access_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InRlc3QifQ.sig","refresh_token":"rt-test","id_token":"id-test","account_id":"acct-test"}}"#,
        )
        .unwrap();
    }
    let ssh_key = generate_ed25519_signing_key("tsf-pilot2").unwrap();
    secrets
        .set_secret(
            "ssh-sign-ed25519",
            ssh_key.private_key_openssh_pem.as_bytes(),
        )
        .unwrap();

    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 4242,
            app_slug: "tsf-factory".into(),
            installation_id: 9999,
            private_key_keychain_account: "gh-app-pem".into(),
            webhook_secret_keychain_account: "wh-sec".into(),
        },
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(apps, Arc::clone(&secrets) as Arc<dyn SecretStore>)
            .unwrap()
            .with_api_base_url(&gh_base_url),
    );
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    // Build real `TartRunner` backed by our per-VM fake `tart` CLI + Simulator shims.
    let (fake_tart_bin, tart_log_path, sim_log_path) =
        create_fake_tart_environment(short_tmp.path());
    let host_softnet = PathBuf::from(DEFAULT_SOFTNET_PATH);
    let verify_softnet = host_softnet.exists();
    let tart_runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart_bin,
        base_image: DEFAULT_TART_BASE_IMAGE.into(),
        softnet_bin: host_softnet,
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(20),
        simctl_boot_timeout: Duration::from_secs(5),
        ..TartRunnerConfig::default()
    });

    // Deterministic guest agent script speaking real MCP JSON-RPC over `tsf-mcp-relay connect`:
    // - On `Implement` (agy):
    //   * Verifies ad-hoc signing env & Sentry-disabled MobileBuildMCP config exist inside guest!
    //   * On `audiobookshelf-ios`, verifies `/Users/admin/workspace/abs-companion-kit` IS staged as a sibling
    //     while `/Users/admin/workspace/SpokenShelf` is PHYSICALLY ABSENT!
    //   * Commits `*View.swift` change (+ companion change on `abs-companion-kit`).
    //   * Calls `submit_proposal(CodeChange)` WITHOUT screenshot -> asserts `isError == true` (`require_pr_screenshots_on_globs`)!
    //   * Runs `xcrun simctl io ... screenshot --type=png`, calls `stage_artifact`, embeds returned `tsf-artifact://`
    //     Markdown in `evidence_md`, and calls `submit_proposal(CodeChange)` again -> accepted!
    // - On `AutomatedReview` (cross-family claude):
    //   * Submits clean `ReviewVerdict` (`blocking: []`) over MCP and emits Claude `stream-json` envelope.
    let guest_cli_script = r#"
set -euo pipefail
RELAY="/usr/local/bin/tsf-mcp-relay"
SOCK="/tmp/tsf-mcp.sock"

# Assert Simulator ad-hoc signing env + MobileBuildMCP Sentry-disabled config
test "$CODE_SIGNING_ALLOWED" = "YES"
test "$CODE_SIGN_IDENTITY" = "-"
test "$AD_HOC_CODE_SIGNING_ALLOWED" = "YES"
grep -q '"mobilebuildmcp"' "/Users/admin/.tsf-run/mcp.json"
grep -q '"SENTRY_DISABLED": "true"' "/Users/admin/.tsf-run/mcp.json"

if grep -qi "post-review simplify pass" "/Users/admin/.tsf-run/system.md" 2>/dev/null; then
  ROLE="simplify"
elif [ -f ".agents/hooks.json" ] && grep -q "AutomatedReview" "/Users/admin/.tsf-run/system.md" 2>/dev/null; then
  ROLE="review"
elif grep -qi "cold automated review" "/Users/admin/.tsf-run/system.md" 2>/dev/null; then
  ROLE="review"
else
  ROLE="implement"
fi

if [ "$ROLE" = "implement" ]; then
  REPO_NAME="$(basename "$PWD")"
  if [ "$REPO_NAME" = "IronPath" ]; then
    cat > IronPath/Views/WorkoutChartView.swift <<'SWIFT'
struct WorkoutChartView {
    let bars = 7
}
SWIFT
    git config user.name "Agent"
    git config user.email "agent@tsf.local"
    git commit -am "feat: add weekly workout volume chart" >/dev/null
  else
    # Multi-repo audiobookshelf-ios: verify companion_working exists & SpokenShelf is physically absent!
    test -d "../abs-companion-kit/.git"
    if [ -e "../SpokenShelf" ]; then
      echo "FATAL: passive public_release SpokenShelf must NEVER be staged in /workspace!" >&2
      exit 99
    fi
    cat > App/Views/NowPlayingView.swift <<'SWIFT'
struct NowPlayingView {
    let sleepTimerMinutes = 30
}
SWIFT
    git config user.name "Agent"
    git config user.email "agent@tsf.local"
    git commit -am "feat(ios): add sleep timer controls" >/dev/null

    (
      cd ../abs-companion-kit
      cat > Sources/CompanionKit/SyncClient.swift <<'SWIFT'
public struct SyncClient {
    public func syncSleepTimer(minutes: Int) {}
}
SWIFT
      git config user.name "Agent"
      git config user.email "agent@tsf.local"
      git commit -am "feat(companion): sync sleep timer state" >/dev/null
    )
  fi

  # 1) First attempt WITHOUT screenshot MUST fail live in-turn due to require_pr_screenshots_on_globs!
  FIRST_OUT=$(python3 - "$RELAY" "$SOCK" <<'PY'
import json, subprocess, sys
relay, sock = sys.argv[1], sys.argv[2]
p = subprocess.Popen([relay, "connect", sock], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())
rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"guest","version":"1.0"}}})
p.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"}) + "\n")
p.stdin.flush()
res = rpc({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
    "kind":"code_change",
    "pr_title":"feat: UI update",
    "summary_md":"Implements requested SwiftUI view.",
    "evidence_md":"Tests pass without screenshot.",
    "merge_danger_md":"Low risk.",
    "change_kind":"new_feature"
}}}})
p.stdin.close()
p.wait()
assert res["result"].get("isError") is True, f"expected screenshot glob rejection, got {res}"
assert "require_pr_screenshots_on_globs" in res["result"]["content"][0]["text"], res
print("REJECTED_AS_EXPECTED")
PY
)
  test "$FIRST_OUT" = "REJECTED_AS_EXPECTED"

  # 2) Capture Simulator PNG screenshot via xcrun simctl io and stage via stage_artifact, then resubmit!
  xcrun simctl io 7D804C64-F218-4B6F-B3D1-5DFEC4ED968A screenshot --type=png /Users/admin/.tsf-run/sim-shot.png
  python3 - "$RELAY" "$SOCK" <<'PY' >/dev/null
import json, subprocess, sys
relay, sock = sys.argv[1], sys.argv[2]
p = subprocess.Popen([relay, "connect", sock], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())
rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"guest","version":"1.0"}}})
p.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"}) + "\n")
p.stdin.flush()
art = rpc({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stage_artifact","arguments":{
    "guest_path":"/Users/" + "admin/.tsf-run/sim-shot.png",
    "alt":"iPhone 18 Pro Simulator Screenshot"
}}})
assert not art["result"].get("isError"), f"stage_artifact failed: {art}"
art_md = art["result"]["content"][0]["text"]
sub = rpc({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
    "kind":"code_change",
    "pr_title":"feat: SwiftUI update with Simulator evidence",
    "summary_md":"Implements SwiftUI view and companion sync.",
    "evidence_md":f"Verified on iOS 27.2 Simulator:\n\n{art_md}",
    "merge_danger_md":"Low risk.",
    "change_kind":"new_feature"
}}}})
assert not sub["result"].get("isError"), f"submit_proposal after stage_artifact failed: {sub}"
p.stdin.close()
p.wait()
PY

  # Emit valid agy stream-json completion envelope + hooks.ndjson
  printf '{"event":"init","conversation_id":"conv-p2","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
  printf '{"event":"step_update","conversation_id":"conv-p2","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
  printf '{"event":"result","conversation_id":"conv-p2","result":{"conversation_id":"conv-p2","status":"SUCCESS","response":"done","duration_seconds":0.5,"num_turns":2,"usage":{"input_tokens":120,"output_tokens":60,"thinking_tokens":15,"cache_read_tokens":10,"total_tokens":180}}}\n'
  printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> "/Users/admin/.tsf-run/hooks.ndjson"
elif [ "$ROLE" = "simplify" ]; then
  python3 - "$RELAY" "$SOCK" <<'PY' >/dev/null
import json, subprocess, sys
relay, sock = sys.argv[1], sys.argv[2]
p = subprocess.Popen([relay, "connect", sock], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())
rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"guest-simplify","version":"1.0"}}})
p.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"}) + "\n")
p.stdin.flush()
sub = rpc({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
    "kind":"simplify_outcome",
    "changed":False,
    "summary":"No net-less-code simplifications needed.",
    "changes_made":[]
}}}})
assert not sub["result"].get("isError"), f"simplify submit_proposal failed: {sub}"
p.stdin.close()
p.wait()
PY
  printf '{"event":"init","conversation_id":"conv-simp","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
  printf '{"event":"step_update","conversation_id":"conv-simp","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
  printf '{"event":"result","conversation_id":"conv-simp","result":{"conversation_id":"conv-simp","status":"SUCCESS","response":"done","duration_seconds":0.2,"num_turns":1,"usage":{"input_tokens":50,"output_tokens":20,"thinking_tokens":5,"cache_read_tokens":0,"total_tokens":75}}}\n'
  printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> "/Users/admin/.tsf-run/hooks.ndjson"
else
  # Cross-family AutomatedReview (ClaudeHarness)
  python3 - "$RELAY" "$SOCK" <<'PY' >/dev/null
import json, subprocess, sys
relay, sock = sys.argv[1], sys.argv[2]
p = subprocess.Popen([relay, "connect", sock], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())
rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"guest-review","version":"1.0"}}})
p.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"}) + "\n")
p.stdin.flush()
sub = rpc({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
    "kind":"review_verdict",
    "blocking":[],
    "judgement_calls":[]
}}}})
assert not sub["result"].get("isError"), f"review submit_proposal failed: {sub}"
p.stdin.close()
p.wait()
PY
  printf '{"type":"thread.started","thread_id":"r1"}\n'
  printf '{"type":"turn.started"}\n'
  printf '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"LGTM"}}\n'
  printf '{"type":"turn.completed","usage":{"input_tokens":90,"cached_input_tokens":0,"output_tokens":30}}\n'
fi
"#;

    // Spin up local Temporal test server with 3 separate Task Queues:
    // - `orchestrator`
    // - `runner-linux` (sentinel `ForbiddenLinuxRunner` asserting 0 invocations!)
    // - `runner-macos` (`TartRunner` + `EMBEDDED_MACOS_DARWIN_RELAY`)
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start Temporal local test server");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let linux_calls = Arc::new(AtomicUsize::new(0));
    let forbidden_linux = Arc::new(ForbiddenLinuxRunner {
        calls: Arc::clone(&linux_calls),
    });
    let mut linux_check_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&forbidden_linux) as Arc<dyn Runner>,
    );
    linux_check_cfg.free_ssd_floor_gib = 1;
    let linux_runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(linux_check_cfg)))
        .with_reap_executor(Arc::new(RunnerReapOrphanExecutor::new(
            Arc::clone(&forbidden_linux) as Arc<dyn Runner>,
            cache_dir.clone(),
        )));

    let mut macos_check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), tart_runner.clone());
    macos_check_cfg.free_ssd_floor_gib = 1;
    macos_check_cfg.verify_egress_guard = verify_softnet;
    macos_check_cfg.git_remote_base_url = Some(remotes_dir.display().to_string());
    macos_check_cfg.simctl_boot_timeout = Duration::from_secs(5);

    let mut macos_agent_cfg = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        host_home.clone(),
        tart_runner.clone(),
        Arc::clone(&ledger),
    );
    macos_agent_cfg.free_ssd_floor_gib = 1;
    macos_agent_cfg.verify_egress_guard = verify_softnet;
    macos_agent_cfg.git_remote_base_url = Some(remotes_dir.display().to_string());
    macos_agent_cfg.secret_store = Some(Arc::clone(&secrets) as Arc<dyn SecretStore>);
    macos_agent_cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);
    macos_agent_cfg.embedded_macos_darwin_relay = Some(embedded_macos_relay);
    macos_agent_cfg.override_guest_cli_script = Some(guest_cli_script.to_string());
    macos_agent_cfg.heartbeat_interval = Duration::from_millis(500);
    macos_agent_cfg.simctl_boot_timeout = Duration::from_secs(5);

    let macos_runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(macos_check_cfg)))
        .with_agent_executor(Arc::new(RunnerAgentRunExecutor::new(macos_agent_cfg)))
        .with_reap_executor(Arc::new(RunnerReapOrphanExecutor::new(
            tart_runner,
            cache_dir.clone(),
        )));

    let impl_gh: Arc<dyn HumanSurface> = Arc::clone(&gh_client) as _;
    let check_gh: Arc<dyn CheckPublishSurface> = Arc::clone(&gh_client) as _;
    let review_gh: Arc<dyn HumanSurface> = Arc::clone(&gh_client) as _;

    let orch_impl = OrchestratorActivitiesImpl::default()
        .with_context_fetcher(Arc::new(LiveWorkItemContextFetcher::new(
            state_dir.clone(),
            Arc::clone(&ledger),
            Arc::clone(&impl_gh),
        )))
        .with_implement_publisher(Arc::new(LiveImplementEffectsPublisher::new(
            ImplementPublisherConfig {
                state_dir: state_dir.clone(),
                ledger: Arc::clone(&ledger),
                github: impl_gh,
                secret_store: Arc::clone(&secrets) as Arc<dyn SecretStore>,
                signing_key_account: "ssh-sign-ed25519".into(),
                committer_name: "TSF Factory".into(),
                committer_email: "tsf-bot@example.com".into(),
                git_remote_base_url: Some(remotes_dir.display().to_string()),
                raw_artifact_url_base: None,
                ops_sink: None,
            },
        )))
        .with_check_publisher(Arc::new(
            LiveCheckEffectsPublisher::new(Arc::clone(&ledger), Some(check_gh), None)
                .with_state_dir(state_dir.clone()),
        ))
        .with_review_context_fetcher(Arc::new(
            LiveReviewContextFetcher::new(state_dir.clone(), Arc::clone(&review_gh))
                .with_git_remote_base_url(remotes_dir.display().to_string()),
        ))
        .with_review_publisher(Arc::new(LiveReviewEffectsPublisher::new(
            ReviewPublisherConfig {
                state_dir: state_dir.clone(),
                ledger: Arc::clone(&ledger),
                github: review_gh,
                ops_sink: None,
            },
        )));

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(orch_impl)
        .build();
    let linux_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(linux_runner_impl)
        .build();
    let macos_opts = WorkerOptions::new(RUNNER_MACOS_TASK_QUEUE)
        .register_activities(macos_runner_impl)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut linux_worker = Worker::new(&runtime, client.clone(), linux_opts).unwrap();
    let mut macos_worker = Worker::new(&runtime, client.clone(), macos_opts).unwrap();
    let orch_sh = orch_worker.shutdown_handle();
    let linux_sh = linux_worker.shutdown_handle();
    let macos_sh = macos_worker.shutdown_handle();

    let fast_timing = WorkflowTimingConfig {
        run_timeout_secs: 120,
        heartbeat_timeout_secs: 30,
        stall_deadline_secs: 30,
        max_quota_pause_secs: 5,
        drain_lease_ttl_secs: 30,
    };
    let local = LocalSet::new();
    local
        .run_until(async {
            let t_orch = tokio::task::spawn_local(async move { orch_worker.run().await });
            let t_linux = tokio::task::spawn_local(async move { linux_worker.run().await });
            let t_macos = tokio::task::spawn_local(async move { macos_worker.run().await });

            // Start singleton CapacityCoordinatorWorkflow with 1 macOS slot (`24 GiB`).
            let _coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        budget: CapacityBudget::default(),
                        timing: fast_timing,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start coordinator");

            let processor = WebhookProcessor::new(
                Arc::clone(&ledger),
                Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml"))),
                Arc::new(
                    TemporalTriggerClient::new(client.clone())
                        .with_timing(fast_timing)
                        .with_coordinator(COORDINATOR_WORKFLOW_ID)
                        .with_explore_execution(false),
                ),
            )
            .with_state_dir(state_dir.clone());

            // --- PART 0: Verify passive zero-bot `public_release` (`SpokenShelf`) webhook drop ---
            let spoken_outcome = processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "deliv-spokenshelf-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    payload: json!({
                        "action": "labeled",
                        "label": { "name": "tsf:ready" },
                        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                        "issue": { "number": 1, "title": "Public issue", "body": "Body", "state": "open", "labels": [{"name": "tsf:ready"}] },
                        "sender": { "login": "user1", "type": "User" }
                    }),
                    received_at_ms: 1_765_400_000_000,
                })
                .await
                .expect("process SpokenShelf webhook");
            assert_eq!(
                spoken_outcome,
                WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::PassivePublicReleaseRepo
                }
            );

            // --- PART 1: Pilot 2A — Single-repo `mikeacjones/IronPath` (`macos-xcode`) ---
            let iron_outcome = processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "deliv-ironpath-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    payload: json!({
                        "action": "labeled",
                        "label": { "name": "tsf:ready" },
                        "repository": { "name": "IronPath", "owner": { "login": "mikeacjones" } },
                        "issue": {
                            "number": 1,
                            "title": "Add workout volume chart view",
                            "body": "Render weekly workout volume bars in `WorkoutChartView.swift`.",
                            "state": "open",
                            "labels": [{"name": "tsf:ready"}]
                        },
                        "sender": { "login": "mikeacjones", "type": "User" }
                    }),
                    received_at_ms: 1_765_400_001_000,
                })
                .await
                .expect("dispatch IronPath#1");
            let iron_wf_id = workitem_issue_workflow_id("mikeacjones", "IronPath", 1);
            assert!(matches!(
                iron_outcome,
                WebhookProcessOutcome::Dispatched { ref workflow_id, .. } if workflow_id == &iron_wf_id
            ));

            let handle_iron = client.get_workflow_handle::<WorkItemWorkflow>(&iron_wf_id);
            let mut iron_snap: Option<WorkItemWorkflowSnapshot> = None;
            let mut last_iron_snap: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..400 {
                if let Ok(s) = handle_iron
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                {
                    if s.halted {
                        let comments = gh_state.lock().unwrap().repos["mikeacjones/IronPath"]
                            .comments
                            .clone();
                        panic!("IronPath#1 halted unexpectedly: {s:?}\ncomments={comments:?}");
                    }
                    if s.last_review_conclusion == Some(CheckRunConclusion::Success) {
                        iron_snap = Some(s);
                        break;
                    }
                    last_iron_snap = Some(s);
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
            let iron_snap = iron_snap.unwrap_or_else(|| {
                panic!(
                    "IronPath WorkItemWorkflow must reach green AutomatedReview on runner-macos; last_snap={last_iron_snap:?}"
                )
            });
            assert_eq!(iron_snap.phase_label, "awaiting_human_review");

            // --- PART 2: Pilot 2B — Multi-repo `audiobookshelf-ios` + `abs-companion-kit` + passive `SpokenShelf` ---
            let abs_outcome = processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "deliv-abs-ios-7".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    payload: json!({
                        "action": "labeled",
                        "label": { "name": "tsf:ready" },
                        "repository": { "name": "audiobookshelf-ios", "owner": { "login": "mikeacjones" } },
                        "issue": {
                            "number": 7,
                            "title": "Sync sleep timer across iOS and watchOS companion",
                            "body": "Add `sleepTimerMinutes` to `NowPlayingView.swift` and `syncSleepTimer` to `abs-companion-kit`.",
                            "state": "open",
                            "labels": [{"name": "tsf:ready"}]
                        },
                        "sender": { "login": "mikeacjones", "type": "User" }
                    }),
                    received_at_ms: 1_765_400_002_000,
                })
                .await
                .expect("dispatch audiobookshelf-ios#7");
            let abs_wf_id = workitem_issue_workflow_id("mikeacjones", "audiobookshelf-ios", 7);
            assert!(matches!(
                abs_outcome,
                WebhookProcessOutcome::Dispatched { ref workflow_id, .. } if workflow_id == &abs_wf_id
            ));

            let handle_abs = client.get_workflow_handle::<WorkItemWorkflow>(&abs_wf_id);
            let mut abs_snap: Option<WorkItemWorkflowSnapshot> = None;
            for _ in 0..480 {
                if let Ok(s) = handle_abs
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                {
                    if s.halted {
                        let comments = gh_state.lock().unwrap().repos["mikeacjones/audiobookshelf-ios"]
                            .comments
                            .clone();
                        panic!(
                            "audiobookshelf-ios#7 halted unexpectedly: {s:?}\ncomments={comments:?}"
                        );
                    }
                    if s.last_review_conclusion == Some(CheckRunConclusion::Success) {
                        abs_snap = Some(s);
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
            assert!(
                abs_snap.is_some(),
                "audiobookshelf-ios#7 must reach green AutomatedReview"
            );

            orch_sh();
            linux_sh();
            macos_sh();
            let _ = tokio::join!(t_orch, t_linux, t_macos);
        })
        .await;

    gh_srv_handle.abort();
    let _ = env.shutdown().await;

    // 1. Assert ZERO tasks ran on `"runner-linux"`!
    assert_eq!(
        linux_calls.load(Ordering::SeqCst),
        0,
        "macos-xcode Runs must execute strictly on runner-macos, never runner-linux"
    );

    // 2. Assert TartRunner clone/set/run/stop/delete + zero leftover VMs + unpaired Simulator provisioning!
    let tart_log = fs::read_to_string(&tart_log_path).unwrap();
    assert!(tart_log.contains("clone tsf-macos-xcode-27.2 tsf-run-"));
    assert!(tart_log.contains("--cpu 6 --memory 24576"));
    assert!(tart_log.contains("run --no-graphics --net-softnet"));
    assert!(tart_log.contains("stop --timeout 1 tsf-run-"));
    assert!(tart_log.contains("delete tsf-run-"));
    assert_eq!(
        fs::read_dir(short_tmp.path().join("vms"))
            .unwrap()
            .count(),
        0,
        "zero leftover Tart VM directories may remain after Runs finish"
    );

    let sim_log = fs::read_to_string(&sim_log_path).unwrap();
    assert!(sim_log.contains("simctl boot 7D804C64-F218-4B6F-B3D1-5DFEC4ED968A"));
    assert!(sim_log.contains("simctl bootstatus 7D804C64-F218-4B6F-B3D1-5DFEC4ED968A -b"));
    assert!(sim_log.contains("simctl create Apple Watch Series 12 (46mm)"));
    assert!(sim_log.contains("simctl boot WATCH-27-2-UDID-9999"));
    assert!(!sim_log.contains("simctl pair"));

    // 3. Assert GitHub PRs, inline `_tsf-artifacts/pr-<m>` screenshot rewrites, Check Runs,
    //    undraft-before-request-review ordering, and ZERO SpokenShelf activity!
    let g = gh_state.lock().unwrap();
    assert_eq!(
        g.api_calls_by_repo.get("mikeacjones/SpokenShelf").copied().unwrap_or(0),
        0,
        "passive public_release SpokenShelf must receive ZERO GitHub API calls"
    );

    for slug in [
        "mikeacjones/IronPath",
        "mikeacjones/audiobookshelf-ios",
        "mikeacjones/abs-companion-kit",
    ] {
        let repo_st = g.repos.get(slug).unwrap_or_else(|| panic!("missing {slug}"));
        assert_eq!(repo_st.prs.len(), 1, "expected 1 PR on {slug}");
        let pr = &repo_st.prs[0];
        assert_eq!(pr["draft"], json!(false), "{slug} PR should be undrafted after green Brakes");
        assert_eq!(
            pr["requested_reviewers"],
            json!([{"login": "mikeacjones"}]),
            "{slug} PR should request review from mikeacjones"
        );
        let body = pr["body"].as_str().unwrap();
        assert!(
            !body.contains("tsf-artifact://"),
            "{slug} PR body must rewrite all tsf-artifact:// links:\n{body}"
        );
        assert!(
            body.contains(&format!(
                "https://raw.githubusercontent.com/{slug}/_tsf-artifacts/pr-1/"
            )),
            "{slug} PR body must contain inline _tsf-artifacts/pr-1 URL:\n{body}"
        );

        let check_names: Vec<&str> = repo_st
            .check_runs
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        assert!(
            check_names.contains(&"tsf/check"),
            "{slug} missing tsf/check: {check_names:?}"
        );
        assert!(
            check_names.contains(&"tsf/automated-review"),
            "{slug} missing tsf/automated-review: {check_names:?}"
        );

        let undraft_pos = repo_st
            .mutation_order
            .iter()
            .position(|m| m == "graphql_undraft")
            .unwrap_or_else(|| panic!("{slug} missing graphql_undraft"));
        let req_rev_pos = repo_st
            .mutation_order
            .iter()
            .position(|m| m == "request_reviewers")
            .unwrap_or_else(|| panic!("{slug} missing request_reviewers"));
        assert!(
            undraft_pos < req_rev_pos,
            "{slug}: GraphQL markPullRequestReadyForReview MUST happen strictly before requested_reviewers"
        );
    }

    // Verify coordinated multi-repo cross-links between audiobookshelf-ios and abs-companion-kit PRs.
    let abs_pr_body = g.repos["mikeacjones/audiobookshelf-ios"].prs[0]["body"]
        .as_str()
        .unwrap();
    let comp_pr_body = g.repos["mikeacjones/abs-companion-kit"].prs[0]["body"]
        .as_str()
        .unwrap();
    assert!(abs_pr_body.contains("Closes #7"), "{abs_pr_body}");
    assert!(
        abs_pr_body.contains("https://github.com/mikeacjones/abs-companion-kit/pull/1"),
        "primary PR must link companion PR:\n{abs_pr_body}"
    );
    assert!(
        comp_pr_body.contains("Part of mikeacjones/audiobookshelf-ios#7"),
        "{comp_pr_body}"
    );
    assert!(
        comp_pr_body.contains("https://github.com/mikeacjones/audiobookshelf-ios/pull/1"),
        "companion PR must link primary PR:\n{comp_pr_body}"
    );

    // Verify SpokenShelf bare git remote has ONLY `refs/heads/main` at its initial seed SHA (zero branches/artifacts pushed).
    let spoken_bare = remotes_dir.join("mikeacjones/SpokenShelf.git");
    let spoken_refs = run_git(
        &spoken_bare,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert_eq!(
        spoken_refs.trim(),
        format!("refs/heads/main {spokenshelf_base}"),
        "SpokenShelf bare remote must remain 100% untouched"
    );
}
