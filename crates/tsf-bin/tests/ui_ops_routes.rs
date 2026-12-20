use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_activities::webhook::FileProjectsProvider;
use tsf_adapters::gh_rulesets::{
    ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
    RulesetReconcileOutcome,
};
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github_inception::write_projects_toml_atomic;
use tsf_adapters::github_review::ReviewPullRequestDetail;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::{ProjectRollupRow, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::pr_inspect::{
    BoxGitHubFuture, PrCheckRunSummary, PrDiffFileEntry, PrInspectionGitHubSource,
    PrReviewCommentSummary, PrReviewSummary,
};
use tsf_adapters::runner::{RunArchiveManifest, write_agent_archive_atomic, write_check_archive_zst};
use tsf_bin::ingress::{UiListenerState, build_ui_router_with_console};
use tsf_bin::schedule::{ListedScheduleEntry, ScheduleCliError, ScheduleMutationReport};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState, UiScheduleClient};
use tsf_policy::config::{AutonomyMode, ProjectsConfig, ScheduledTicketPolicy};
use tsf_policy::console_contracts::{CallerAuthority, ConsoleDevicePlatform};
use tsf_policy::harness::QuotaReserves;
use tsf_policy::id::RunId;
use tsf_policy::webhook::CidrAllowlist;

fn default_allowlist() -> CidrAllowlist {
    CidrAllowlist::from_strings(&[
        "127.0.0.0/8".to_string(),
        "192.168.3.0/24".to_string(),
        "192.168.1.0/24".to_string(),
    ])
    .unwrap()
}

fn req_with_peer(
    method: Method,
    uri: &str,
    peer_ip: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::from(body)).unwrap();
    let ip: IpAddr = peer_ip.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 54321)));
    req
}

async fn read_body_bytes(resp: axum::response::Response) -> Vec<u8> {
    to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

async fn read_body_json(resp: axum::response::Response) -> Value {
    let bytes = read_body_bytes(resp).await;
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "failed to decode JSON response ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

fn png_bytes() -> Vec<u8> {
    let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
    b.extend_from_slice(&[0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R']);
    b
}

fn webp_bytes() -> Vec<u8> {
    let mut b = b"RIFF".to_vec();
    b.extend_from_slice(&[0x24, 0x00, 0x00, 0x00]);
    b.extend_from_slice(b"WEBP");
    b.extend_from_slice(b"VP8 ");
    b
}

fn script_svg_bytes() -> Vec<u8> {
    br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#.to_vec()
}

fn onload_svg_bytes() -> Vec<u8> {
    br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>"#
        .to_vec()
}

fn sample_projects_toml(autonomy_mode: &str, schedules_enabled: bool) -> ProjectsConfig {
    let ticket_policy = if autonomy_mode == "autonomous_squash" {
        "auto_ready"
    } else {
        "intake"
    };
    ProjectsConfig::from_toml_str(&format!(
        r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "{autonomy_mode}"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = {schedules_enabled}
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "{ticket_policy}"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#
    ))
    .unwrap()
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn setup_local_mirror_with_tsf_and_pr(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pr_number: u64,
) -> (String, String) {
    let work_tmp = TempDir::new().unwrap();
    let work = work_tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();

    run_git(&work, &["init", "-b", "main"]);
    run_git(&work, &["config", "user.name", "Test Operator"]);
    run_git(&work, &["config", "user.email", "test@example.com"]);

    fs::write(
        work.join(".tsf.toml"),
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit-tests"
cmd = "zig build test"
tier = "hermetic"

[adversarial]
enabled = true
probe = "always"
"#,
    )
    .unwrap();
    fs::write(work.join("keep.txt"), "one\ntwo\nthree\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "base"]);
    let base_sha = run_git(&work, &["rev-parse", "HEAD"]);

    run_git(&work, &["checkout", "-b", "feat/pr"]);
    fs::write(work.join("keep.txt"), "one\ntwo-updated\nthree\n").unwrap();
    fs::write(work.join("added.zig"), "pub fn ok() bool { return true; }\n").unwrap();
    run_git(&work, &["add", "-A"]);
    run_git(&work, &["commit", "-m", "head"]);
    let head_sha = run_git(&work, &["rev-parse", "HEAD"]);

    let artifact_branch = format!("_tsf-artifacts/pr-{pr_number}");
    run_git(&work, &["checkout", "--orphan", &artifact_branch]);
    run_git(&work, &["rm", "-rf", "."]);
    fs::write(work.join("pr-shot.png"), png_bytes()).unwrap();
    fs::write(work.join("xss.svg"), script_svg_bytes()).unwrap();
    run_git(&work, &["add", "pr-shot.png", "xss.svg"]);
    run_git(&work, &["commit", "-m", "upload pr artifacts"]);

    // Point HEAD back to main so bare clone's HEAD reads `.tsf.toml`.
    run_git(&work, &["checkout", "main"]);

    let store = BareMirrorStore::in_state_dir(state_dir);
    let mirror_path = store.repo_mirror_path(owner, repo).unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    let clone_out = Command::new("git")
        .args([
            "clone",
            "--bare",
            work.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "bare clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );

    (base_sha, head_sha)
}

struct MockPrSource {
    base_sha: String,
    head_sha: String,
    body: String,
    remote_blobs: BTreeMap<(String, String), Vec<u8>>,
}

impl PrInspectionGitHubSource for MockPrSource {
    fn get_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, ReviewPullRequestDetail> {
        Box::pin(async move {
            Ok(ReviewPullRequestDetail {
                number: pr_number,
                node_id: "PR_NODE_42".into(),
                title: "feat: bounded inspection".into(),
                body: self.body.clone(),
                state: "open".into(),
                draft: false,
                mergeable: Some(true),
                html_url: Some(format!("https://github.com/{owner}/{repo}/pull/{pr_number}")),
                author_login: "tsf-factory[bot]".into(),
                author_is_bot: true,
                labels: vec!["tsf:review".into()],
                requested_reviewers: vec!["mikeacjones".into()],
                head_ref: "feat/pr".into(),
                head_sha: self.head_sha.clone(),
                base_ref: "main".into(),
                base_sha: self.base_sha.clone(),
            })
        })
    }

    fn list_check_runs_for_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PrCheckRunSummary>> {
        Box::pin(async {
            Ok(vec![PrCheckRunSummary {
                id: 101,
                name: "tsf/check".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                details_url: None,
                output_title: Some("unit-tests passed".into()),
                output_summary: None,
            }])
        })
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewSummary>> {
        Box::pin(async {
            Ok(vec![PrReviewSummary {
                id: 201,
                state: "COMMENTED".into(),
                body: "Looks clean".into(),
                commit_id: Some(self.head_sha.clone()),
                author_login: "mikeacjones".into(),
                author_is_bot: false,
                submitted_at: Some("2026-12-11T10:00:00Z".into()),
            }])
        })
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewCommentSummary>> {
        Box::pin(async {
            Ok(vec![PrReviewCommentSummary {
                id: 301,
                review_id: Some(201),
                path: "added.zig".into(),
                line: Some(1),
                diff_hunk: "@@ -0,0 +1 @@".into(),
                body: "Good".into(),
                author_login: "mikeacjones".into(),
                in_reply_to_id: None,
                created_at: None,
            }])
        })
    }

    fn list_pull_request_files<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrDiffFileEntry>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn fetch_repo_file_bytes_at_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        path: &'a str,
        git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            Ok(self
                .remote_blobs
                .get(&(git_ref.to_string(), path.to_string()))
                .cloned())
        })
    }
}

#[derive(Default)]
struct RecordingRulesetReconciler {
    calls: Mutex<Vec<ReconcileRepoProtectionsRequest>>,
}

impl RulesetProtectionReconciler for RecordingRulesetReconciler {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String> {
        self.calls.lock().unwrap().push(req.clone());
        Ok(RepoProtectionReport {
            repo: format!("{}/{}", req.owner, req.repo),
            role: req.role,
            dry_run: req.dry_run,
            default_branch: RulesetReconcileOutcome {
                name: "tsf-default-branch".into(),
                ruleset_id: Some(1),
                action: "update".into(),
                applied: true,
            },
            immutable_tags: RulesetReconcileOutcome {
                name: "tsf-immutable-tags".into(),
                ruleset_id: Some(2),
                action: "unchanged".into(),
                applied: true,
            },
            immutable_releases: ImmutableReleasesOutcome {
                action: "already_enabled".into(),
                applied: true,
            },
        })
    }
}

#[derive(Default)]
struct MockUiScheduleClient {
    entries: Mutex<Vec<ListedScheduleEntry>>,
    calls: Mutex<Vec<(String, String, String)>>,
}

impl UiScheduleClient for MockUiScheduleClient {
    fn list_schedules<'a>(
        &'a self,
        project_filter: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ListedScheduleEntry>, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            let entries = self.entries.lock().unwrap().clone();
            Ok(entries
                .into_iter()
                .filter(|e| {
                    project_filter
                        .as_deref()
                        .is_none_or(|f| e.project_id.as_deref() == Some(f))
                })
                .collect())
        })
    }

    fn trigger_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(("trigger".into(), project_id.clone(), name.clone()));
            Ok(ScheduleMutationReport {
                schedule_id: format!("tsf-sched/{project_id}/temporal-sdk-zig/{name}"),
                action: "triggered".into(),
                paused: None,
            })
        })
    }

    fn pause_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(("pause".into(), project_id.clone(), name.clone()));
            Ok(ScheduleMutationReport {
                schedule_id: format!("tsf-sched/{project_id}/temporal-sdk-zig/{name}"),
                action: "paused".into(),
                paused: Some(true),
            })
        })
    }

    fn resume_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(("resume".into(), project_id.clone(), name.clone()));
            let schedule_id = if project_id == "_factory" {
                format!("sched/_factory/{name}")
            } else {
                format!("tsf-sched/{project_id}/temporal-sdk-zig/{name}")
            };
            Ok(ScheduleMutationReport {
                schedule_id,
                action: "resumed".into(),
                paused: Some(false),
            })
        })
    }

    fn reassess_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
        _target_version: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(("reassess".into(), project_id.clone(), name.clone()));
            Ok(ScheduleMutationReport {
                schedule_id: format!("tsf-sched/{project_id}/temporal-sdk-zig/{name}"),
                action: "reassess_started".into(),
                paused: None,
            })
        })
    }

    fn retry_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(("retry".into(), project_id.clone(), name.clone()));
            Ok(ScheduleMutationReport {
                schedule_id: format!("tsf-sched/{project_id}/temporal-sdk-zig/{name}"),
                action: "retry_started".into(),
                paused: None,
            })
        })
    }

    fn sync_project_schedules(
        &self,
        project_id: String,
        enabled: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), ScheduleCliError>> + Send + '_>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(("sync".into(), project_id, enabled.to_string()));
            Ok(())
        })
    }
}

fn build_test_router(console: Arc<UiConsoleState>) -> axum::Router {
    build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: default_allowlist(),
        }),
        Some(console),
    )
}

fn make_console_state(state_dir: &Path, ledger: RunsLedger) -> (UiConsoleState, String) {
    let secrets = Arc::new(InMemorySecretStore::new());
    let token = ledger
        .provision_console_device(
            "Test Ops Device",
            ConsoleDevicePlatform::MacosLan,
            CallerAuthority::RemotePairedDevice,
            None,
            1_797_695_000_000,
        )
        .unwrap()
        .raw_token
        .to_string();
    let projects = Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml")));
    let state = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::new(Mutex::new(ledger)),
        projects,
        secret_store: secrets,
        ui_allowed_cidrs: default_allowlist(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 25,
        default_long_poll_timeout_ms: 1_000,
    })
    .with_state_dir(state_dir.to_path_buf());
    (state, format!("Bearer {token}"))
}

fn sample_run_record(
    run_ulid: &str,
    project_id: &str,
    task: &str,
    started_at_ms: i64,
) -> RunRecord {
    RunRecord {
        run_ulid: run_ulid.to_string(),
        workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/12".to_string(),
        project_id: project_id.to_string(),
        repo: "mikeacjones/temporal-sdk-zig".to_string(),
        task: task.to_string(),
        tier: "standard".to_string(),
        runner_pool: "claude".to_string(),
        harness: Some("claude".to_string()),
        model: Some("sonnet".to_string()),
        effort: Some("high".to_string()),
        epoch_id: 1,
        base_sha: Some("aaaa1111".to_string()),
        head_sha: Some("bbbb2222".to_string()),
        failure_bucket: None,
        fault_code: None,
        failure_sig_hash: None,
        duration_ms: Some(1500),
        turns: Some(4),
        input_tokens: Some(1200),
        output_tokens: Some(300),
        cache_read_tokens: Some(500),
        thinking_tokens: Some(100),
        landed_at_ms: None,
        archive_pruned_stage: 0,
        started_at_ms,
        finished_at_ms: Some(started_at_ms + 1500),
    }
}

#[tokio::test]
async fn new_ops_routes_enforce_bearer_auth_and_anti_browser_403() {
    let tmp = TempDir::new().unwrap();
    write_projects_toml_atomic(tmp.path(), &sample_projects_toml("human_merge", false)).unwrap();
    let ledger = RunsLedger::open_in_memory().unwrap();
    let (state, auth) = make_console_state(tmp.path(), ledger);
    let router = build_test_router(Arc::new(state));

    for (method, path) in [
        (Method::GET, "/api/v1/runs"),
        (Method::GET, "/api/v1/projects"),
        (Method::GET, "/api/v1/schedules"),
        (Method::GET, "/api/v1/prs/mikeacjones/temporal-sdk-zig/1"),
        (Method::POST, "/api/v1/projects/temporal-sdk-zig/pause"),
    ] {
        // Missing Bearer -> 401 + WWW-Authenticate: Bearer
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                method.clone(),
                path,
                "127.0.0.1",
                &[("host", "127.0.0.1:7334")],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(
            resp.headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        // Origin header -> 403
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                method.clone(),
                path,
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth),
                    ("origin", "https://evil.example"),
                ],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {path}");

        // Sec-Fetch-Site header -> 403
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                method,
                path,
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth),
                    ("sec-fetch-site", "cross-site"),
                ],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn runs_list_fts5_search_detail_zstd_log_and_transcript_slices_work() {
    let tmp = TempDir::new().unwrap();
    write_projects_toml_atomic(tmp.path(), &sample_projects_toml("human_merge", false)).unwrap();

    let run_a = RunId::from_parts(1_797_000_001_000, 1);
    let run_b = RunId::from_parts(1_797_000_002_000, 2);
    let ulid_a = run_a.to_string();
    let ulid_b = run_b.to_string();

    let ledger = RunsLedger::open_in_memory().unwrap();
    ledger
        .upsert_run(
            &sample_run_record(&ulid_a, "temporal-sdk-zig", "implement", 1_797_000_001_000),
            Some(&RunFtsEntry {
                summary_text: "Implemented durable timer queue".into(),
                findings_text: "Resolved race condition".into(),
                check_excerpt: "zig build test ok".into(),
                tool_signatures: "Edit|Bash".into(),
            }),
        )
        .unwrap();
    ledger
        .upsert_run(
            &sample_run_record(&ulid_b, "temporal-sdk-zig", "check", 1_797_000_002_000),
            Some(&RunFtsEntry {
                summary_text: "Check failed on iphonesimulator27 boot".into(),
                findings_text: "Xcode device offline".into(),
                check_excerpt: "FAIL: simulator timeout".into(),
                tool_signatures: "Bash".into(),
            }),
        )
        .unwrap();

    // Archive for run_a (claude NDJSON + proposal.json + check.log.zst + artifact)
    let manifest_a = RunArchiveManifest {
        run_id: ulid_a.clone(),
        workitem_id: Some("workitem/12".into()),
        project_id: "temporal-sdk-zig".into(),
        task: "implement".into(),
        head_sha: Some("bbbb2222".into()),
        base_sha: Some("aaaa1111".into()),
        passed: true,
        fault_code: None,
        duration_ms: 1500,
        started_at_ms: 1_797_000_001_000,
        finished_at_ms: 1_797_000_002_500,
    };
    write_check_archive_zst(
        tmp.path(),
        run_a,
        b"line 1 info\nERROR: failed check\nline 3 ok\nerror: second failure\nline 5 end\n",
        &manifest_a,
    )
    .unwrap();
    let claude_ndjson = concat!(
        r#"{"type":"system","subtype":"init","model":"claude-sonnet-4","session_id":"s1"}"#,
        "\n",
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Working on fix"},{"type":"tool_use","id":"t1","name":"Bash","input":{"cmd":"zig build"}}]}}"#,
        "\n",
        r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"result":"Done"}"#,
        "\n",
    );
    let paths_a = write_agent_archive_atomic(
        tmp.path(),
        &tsf_adapters::runner::AgentArchiveInput {
            run_id: run_a,
            repo_name: "temporal-sdk-zig",
            transcript_ndjson: claude_ndjson.as_bytes(),
            hooks_ndjson: b"",
            proposal_json: Some(br#"{"kind":"CodeChange","summary":"timer fix"}"#),
            bundle_bytes: None,
            manifest: &manifest_a,
        },
    )
    .unwrap();
    let artifacts_dir = paths_a.run_dir.join("artifacts");
    fs::create_dir_all(&artifacts_dir).unwrap();
    fs::write(artifacts_dir.join("shot.png"), png_bytes()).unwrap();
    fs::write(artifacts_dir.join("bad.svg"), script_svg_bytes()).unwrap();
    fs::write(artifacts_dir.join("onload.svg"), onload_svg_bytes()).unwrap();

    // Archive for run_b (agy NDJSON)
    let manifest_b = RunArchiveManifest {
        run_id: ulid_b.clone(),
        workitem_id: Some("workitem/12".into()),
        project_id: "temporal-sdk-zig".into(),
        task: "check".into(),
        head_sha: Some("bbbb2222".into()),
        base_sha: Some("aaaa1111".into()),
        passed: false,
        fault_code: Some("CIRefused".into()),
        duration_ms: 800,
        started_at_ms: 1_797_000_002_000,
        finished_at_ms: 1_797_000_002_800,
    };
    let agy_ndjson = concat!(
        r#"{"event":"init","conversation_id":"c1","init":{"model":"gemini-3","permission_mode":"auto"}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_index":0,"step_type":"agent_response","state":"STREAMING","text_delta":"Checking "}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_index":0,"step_type":"agent_response","state":"DONE","text_delta":"simulator."}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_index":1,"step_type":"tool","state":"RUNNING","tool_name":"run_command","tool_info":{"parameters":{"cmd":"xcrun simctl"}}}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_index":1,"step_type":"tool","state":"DONE","tool_name":"run_command","tool_info":{"output":"boot failed"}}}"#,
        "\n",
        r#"{"event":"result","result":{"status":"ERROR","error":"timeout"}}"#,
        "\n",
    );
    write_agent_archive_atomic(
        tmp.path(),
        &tsf_adapters::runner::AgentArchiveInput {
            run_id: run_b,
            repo_name: "temporal-sdk-zig",
            transcript_ndjson: agy_ndjson.as_bytes(),
            hooks_ndjson: b"",
            proposal_json: None,
            bundle_bytes: None,
            manifest: &manifest_b,
        },
    )
    .unwrap();

    let (state, auth) = make_console_state(tmp.path(), ledger);
    let router = build_test_router(Arc::new(state));

    // 1. GET /api/v1/runs (list)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/runs?project=temporal-sdk-zig&limit=10",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert!(body["query"].is_null());
    assert_eq!(body["runs"].as_array().unwrap().len(), 2);
    assert_eq!(body["hits"].as_array().unwrap().len(), 0);
    assert_eq!(body["runs"][0]["run_ulid"], ulid_b);

    // 2. GET /api/v1/runs?q=iphonesimulator27 (FTS5)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/runs?q=iphonesimulator27&task=check",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["query"], "iphonesimulator27");
    assert_eq!(body["runs"].as_array().unwrap().len(), 1);
    assert_eq!(body["hits"].as_array().unwrap().len(), 1);
    assert_eq!(body["hits"][0]["run"]["run_ulid"], ulid_b);
    assert!(
        body["hits"][0]["snippet"]
            .as_str()
            .unwrap()
            .contains("iphonesimulator27")
    );

    // 2b. Invalid FTS5 column query (`no such column`) -> 400 Bad Request
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/runs?q=foo:bar",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. GET /api/v1/runs/{ulid}
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{ulid_a}"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let detail = read_body_json(resp).await;
    assert_eq!(detail["run"]["run"]["run_ulid"], ulid_a);
    assert_eq!(detail["archive"]["run_dir_exists"], true);
    assert_eq!(detail["archive"]["check_log"]["exists"], true);
    assert_eq!(detail["archive"]["transcript"]["exists"], true);
    assert_eq!(
        detail["archive"]["artifacts"],
        json!(["bad.svg", "onload.svg", "shot.png"])
    );

    // Invalid ULID -> 400; missing run -> 404
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/runs/..%2Fetc",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let missing_ulid = RunId::from_parts(1_797_000_099_000, 99).to_string();
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{missing_ulid}"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 4. GET /api/v1/runs/{ulid}/log (pagination + regex + 400 + 404)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{ulid_a}/log?start_line=2&max_lines=2"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let log_page = read_body_json(resp).await;
    assert_eq!(log_page["total_lines"], 5);
    assert_eq!(log_page["has_more"], true);
    assert_eq!(log_page["lines"].as_array().unwrap().len(), 2);
    assert_eq!(log_page["lines"][0]["line_number"], 2);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{ulid_a}/log?regex=error"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let filtered = read_body_json(resp).await;
    assert_eq!(filtered["matched_total"], 2);
    assert_eq!(filtered["lines"][0]["line_number"], 2);
    assert_eq!(filtered["lines"][1]["line_number"], 4);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/runs/..%2Fbad/log",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{missing_ulid}/log"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 5. GET /api/v1/runs/{ulid}/transcript (claude + agy + pagination)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{ulid_a}/transcript?offset=1&limit=2"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tx_a = read_body_json(resp).await;
    assert_eq!(tx_a["total_cards"], 6);
    assert_eq!(tx_a["has_more"], true);
    assert_eq!(tx_a["cards"].as_array().unwrap().len(), 2);
    assert_eq!(tx_a["cards"][0]["kind"], "assistant");
    assert_eq!(tx_a["cards"][1]["kind"], "tool_call");

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/runs/{ulid_b}/transcript?offset=0&limit=10"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tx_b = read_body_json(resp).await;
    assert_eq!(tx_b["has_more"], false);
    assert_eq!(tx_b["cards"][0]["kind"], "system");
    assert_eq!(tx_b["cards"][1]["kind"], "assistant");
    assert_eq!(tx_b["cards"][1]["body"], "Checking simulator.");
    assert_eq!(tx_b["cards"][2]["kind"], "tool_call");
    assert_eq!(tx_b["cards"][3]["kind"], "tool_result");
    assert_eq!(tx_b["cards"][4]["kind"], "system");

    // 6. Run artifact proxy: PNG 200 + nosniff, ../ 400, <script> SVG 415
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/artifacts/run/{ulid_a}/shot.png"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, max-age=3600")
    );
    assert_eq!(
        resp.headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; style-src 'unsafe-inline'; sandbox")
    );
    assert_eq!(read_body_bytes(resp).await, png_bytes());

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/artifacts/run/{ulid_a}/..%2Fsecret.png"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/artifacts/run/{ulid_a}/bad.svg"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let resp = router
        .oneshot(req_with_peer(
            Method::GET,
            &format!("/api/v1/artifacts/run/{ulid_a}/onload.svg"),
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn prs_detail_and_pr_artifact_proxy_enforce_enrolled_repos_and_safe_images() {
    let tmp = TempDir::new().unwrap();
    write_projects_toml_atomic(tmp.path(), &sample_projects_toml("human_merge", false)).unwrap();
    let (base_sha, head_sha) =
        setup_local_mirror_with_tsf_and_pr(tmp.path(), "mikeacjones", "temporal-sdk-zig", 42);

    let pr_mock = Arc::new(MockPrSource {
        base_sha,
        head_sha,
        body: concat!(
            "![local](tsf-artifact://pr-shot.png)\n",
            "![remote](https://raw.githubusercontent.com/mikeacjones/temporal-sdk-zig/_tsf-artifacts/pr-42/remote.webp)\n",
        )
        .to_string(),
        remote_blobs: BTreeMap::from([(
            ("_tsf-artifacts/pr-42".to_string(), "remote.webp".to_string()),
            webp_bytes(),
        )]),
    });

    // First verify PR artifact proxy works for local BareMirrorStore even when pr_github is None.
    let ledger_local = RunsLedger::open_in_memory().unwrap();
    let (state_local, auth_local) = make_console_state(tmp.path(), ledger_local);
    let router_no_gh = build_test_router(Arc::new(state_local));

    let resp = router_no_gh
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/42/pr-shot.png",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth_local)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(read_body_bytes(resp).await, png_bytes());

    // Now wire MockPrSource and test full PR inspection + artifact endpoints.
    let ledger = RunsLedger::open_in_memory().unwrap();
    let (state_gh, auth) = make_console_state(tmp.path(), ledger);
    let router = build_test_router(Arc::new(state_gh.with_pr_github(pr_mock)));

    // Enrolled repo PR detail -> 200 with local_mirror diff, check_runs, artifacts
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/prs/mikeacjones/temporal-sdk-zig/42",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let detail = read_body_json(resp).await;
    assert_eq!(detail["number"], 42);
    assert_eq!(detail["diff_source"], "local_mirror");
    assert_eq!(detail["check_runs"][0]["name"], "tsf/check");
    assert_eq!(detail["reviews"][0]["author_login"], "mikeacjones");
    assert_eq!(detail["review_comments"][0]["path"], "added.zig");
    assert_eq!(detail["artifacts"].as_array().unwrap().len(), 2);
    assert_eq!(
        detail["artifacts"][0]["api_path"],
        "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/42/pr-shot.png"
    );

    // Unenrolled repo -> 403 Forbidden (not an open GitHub proxy)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/prs/untracked-org/secret-repo/7",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/artifacts/repo/untracked-org/secret-repo/pr/42/pr-shot.png",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Path traversal filename -> 400; <script> SVG -> 415; remote WebP fallback -> 200
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/42/..%2Fleak.png",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/42/xss.svg",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/42/remote.webp",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/webp")
    );
    assert_eq!(
        resp.headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; style-src 'unsafe-inline'; sandbox")
    );
    assert_eq!(read_body_bytes(resp).await, webp_bytes());

    // Case-insensitive {OWNER}/{REPO} resolves canonical mirror casing from projects.toml.
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/prs/MIKEACJONES/TEMPORAL-SDK-ZIG/42",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ci_detail = read_body_json(resp).await;
    assert_eq!(ci_detail["diff_source"], "local_mirror");
    assert_eq!(
        ci_detail["artifacts"][0]["api_path"],
        "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/42/pr-shot.png"
    );

    let resp = router
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/artifacts/repo/MIKEACJONES/TEMPORAL-SDK-ZIG/pr/42/pr-shot.png",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_bytes(resp).await, png_bytes());
}

#[tokio::test]
async fn projects_readiness_pause_resume_and_emergency_demote_autonomy_work() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = sample_projects_toml("autonomous_squash", true);
    cfg.projects[0].explore_auto_ready = true;
    write_projects_toml_atomic(tmp.path(), &cfg).unwrap();
    setup_local_mirror_with_tsf_and_pr(tmp.path(), "mikeacjones", "temporal-sdk-zig", 42);

    let ledger = RunsLedger::open_in_memory().unwrap();
    ledger
        .upsert_project_rollup(&ProjectRollupRow {
            project_id: "temporal-sdk-zig".into(),
            merged_delivery_prs: 12,
            retro_watermark_pr_count: 10,
            last_post_merge_break_at_ms: None,
            last_human_revert_at_ms: None,
            rolling_outcomes_json: "[]".into(),
        })
        .unwrap();

    let reconciler = Arc::new(RecordingRulesetReconciler::default());
    let mock_schedules = Arc::new(MockUiScheduleClient::default());
    let app_ids = BTreeMap::from([("mikeacjones".to_string(), 987654)]);
    let (state, auth) = make_console_state(tmp.path(), ledger);
    let console = Arc::new(
        state
            .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
            .with_schedules(Arc::clone(&mock_schedules) as Arc<dyn UiScheduleClient>)
            .with_app_ids_by_owner(app_ids),
    );
    let ledger_handle = Arc::clone(&console.ledger);
    let router = build_test_router(console);

    // 1. GET /api/v1/projects
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/projects",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let projects_body = read_body_json(resp).await;
    let projects_list = projects_body["projects"].as_array().unwrap();
    assert_eq!(projects_list.len(), 1);
    assert_eq!(
        projects_list[0]["project"]["project_id"],
        "temporal-sdk-zig"
    );
    assert_eq!(
        projects_list[0]["readiness"]["project_id"],
        "temporal-sdk-zig"
    );
    assert_eq!(
        projects_list[0]["readiness"]["metrics"]["has_non_empty_checks"],
        true
    );
    assert_eq!(
        projects_list[0]["readiness"]["metrics"]["adversarial_stage1_enabled"],
        true
    );
    assert_eq!(projects_list[0]["rollup"]["merged_delivery_prs"], 12);

    // 2. POST /api/v1/projects/{id}/pause & /resume (persisted to projects.toml + syncs schedules + bumps UI gen)
    let ver_before_pause = ledger_handle.lock().unwrap().ui_ledger_version().unwrap();
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/projects/temporal-sdk-zig/pause",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let paused_body = read_body_json(resp).await;
    assert_eq!(paused_body["enabled"], false);
    let ver_after_pause = ledger_handle.lock().unwrap().ui_ledger_version().unwrap();
    assert_ne!(ver_after_pause, ver_before_pause);

    let on_disk =
        ProjectsConfig::from_toml_str(&fs::read_to_string(tmp.path().join("projects.toml")).unwrap())
            .unwrap();
    assert!(!on_disk.projects[0].enabled);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/projects/temporal-sdk-zig/resume",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resumed_body = read_body_json(resp).await;
    assert_eq!(resumed_body["enabled"], true);
    let ver_after_resume = ledger_handle.lock().unwrap().ui_ledger_version().unwrap();
    assert_ne!(ver_after_resume, ver_after_pause);

    let on_disk =
        ProjectsConfig::from_toml_str(&fs::read_to_string(tmp.path().join("projects.toml")).unwrap())
            .unwrap();
    assert!(on_disk.projects[0].enabled);

    // 3. POST /api/v1/projects/{id}/demote-autonomy with target_mode="autonomous_squash" -> 403
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/projects/temporal-sdk-zig/demote-autonomy",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            br#"{"target_mode":"autonomous_squash"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(reconciler.calls.lock().unwrap().is_empty());

    // 4. POST /api/v1/projects/{id}/demote-autonomy -> demotes autonomous_squash -> human_merge,
    //    resets explore_auto_ready = false + scheduled_ticket_policy = intake, syncs schedules, bumps UI gen.
    let resp = router
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/projects/temporal-sdk-zig/demote-autonomy",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            br#"{"reason":"operator emergency brake"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let demote_body = read_body_json(resp).await;
    assert_eq!(demote_body["project_id"], "temporal-sdk-zig");
    assert_eq!(demote_body["previous_autonomy_mode"], "autonomous_squash");
    assert_eq!(demote_body["autonomy_mode"], "human_merge");
    assert_eq!(demote_body["repos_reconciled"], 1);
    let ver_after_demote = ledger_handle.lock().unwrap().ui_ledger_version().unwrap();
    assert_ne!(ver_after_demote, ver_after_resume);

    let calls = reconciler.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].autonomy_mode, AutonomyMode::HumanMerge);
    assert_eq!(calls[0].app_integration_id, Some(987654));

    let on_disk =
        ProjectsConfig::from_toml_str(&fs::read_to_string(tmp.path().join("projects.toml")).unwrap())
            .unwrap();
    assert_eq!(on_disk.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
    assert_eq!(
        on_disk.projects[0].scheduled_ticket_policy,
        ScheduledTicketPolicy::Intake
    );
    assert!(
        !on_disk.projects[0].explore_auto_ready,
        "demote-autonomy must reset explore_auto_ready = false"
    );

    assert_eq!(
        mock_schedules.calls.lock().unwrap().as_slice(),
        &[
            ("sync".into(), "temporal-sdk-zig".into(), "false".into()),
            ("sync".into(), "temporal-sdk-zig".into(), "true".into()),
            ("sync".into(), "temporal-sdk-zig".into(), "true".into()),
        ]
    );
}

#[tokio::test]
async fn schedules_list_trigger_pause_and_resume_with_rung1_gate_work() {
    let tmp = TempDir::new().unwrap();
    // Start with schedules_enabled = false to verify 409 Conflict gate on HTTP resume.
    write_projects_toml_atomic(tmp.path(), &sample_projects_toml("human_merge", false)).unwrap();

    let mock_schedules = Arc::new(MockUiScheduleClient {
        entries: Mutex::new(vec![
            ListedScheduleEntry {
                schedule_id: "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/nightly-scout".into(),
                project_id: Some("temporal-sdk-zig".into()),
                repo_name: Some("temporal-sdk-zig".into()),
                schedule_name: Some("nightly-scout".into()),
                workflow_type: Some("ScheduledTriggerWorkflow".into()),
                paused: true,
                note: Some("Rung 1 pending".into()),
                recent_actions: 0,
            },
            ListedScheduleEntry {
                schedule_id: "sched/_factory/quota-poll".into(),
                project_id: Some("_factory".into()),
                repo_name: None,
                schedule_name: Some("quota-poll".into()),
                workflow_type: Some("QuotaPollWorkflow".into()),
                paused: false,
                note: None,
                recent_actions: 3,
            },
        ]),
        calls: Mutex::new(Vec::new()),
    });

    let ledger = RunsLedger::open_in_memory().unwrap();
    let (state, auth) = make_console_state(tmp.path(), ledger);
    let router = build_test_router(Arc::new(
        state.with_schedules(Arc::clone(&mock_schedules) as Arc<dyn UiScheduleClient>),
    ));

    // 1. GET /api/v1/schedules (all + ?project=)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/schedules",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["schedules"].as_array().unwrap().len(), 2);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/schedules?project=temporal-sdk-zig",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["schedules"].as_array().unwrap().len(), 1);

    // Filter `?project=_factory` returns `sched/_factory/*` schedules.
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/schedules?project=_factory",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["schedules"].as_array().unwrap().len(), 1);
    assert_eq!(
        body["schedules"][0]["schedule_id"],
        "sched/_factory/quota-poll"
    );

    // `_factory` schedule trigger/pause/resume succeed even when project `schedules_enabled = false`.
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/_factory/quota-poll/trigger",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let factory_trig = read_body_json(resp).await;
    assert_eq!(factory_trig["action"], "triggered");

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/_factory/quota-poll/pause",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let factory_paused = read_body_json(resp).await;
    assert_eq!(factory_paused["action"], "paused");
    assert_eq!(factory_paused["paused"], true);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/_factory/quota-poll/resume",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let factory_resumed = read_body_json(resp).await;
    assert_eq!(factory_resumed["schedule_id"], "sched/_factory/quota-poll");
    assert_eq!(factory_resumed["action"], "resumed");

    // 2. POST trigger when schedules_enabled = false -> 409 Conflict (Spec §3.4: never bypasses policy/readiness!)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/temporal-sdk-zig/nightly-scout/trigger",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/temporal-sdk-zig/nightly-scout/pause",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let paused = read_body_json(resp).await;
    assert_eq!(paused["action"], "paused");
    assert_eq!(paused["paused"], true);

    // 3. POST resume when schedules_enabled = false -> 409 Conflict (never bypassed over HTTP!)
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/temporal-sdk-zig/nightly-scout/resume",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            br#"{"force":true}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(mock_schedules.calls.lock().unwrap().len(), 4);

    // 4. Enable schedules_enabled = true -> both trigger and resume succeed (200 OK)
    write_projects_toml_atomic(tmp.path(), &sample_projects_toml("human_merge", true)).unwrap();
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/temporal-sdk-zig/nightly-scout/trigger",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let trig = read_body_json(resp).await;
    assert_eq!(trig["action"], "triggered");

    let resp = router
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/schedules/temporal-sdk-zig/nightly-scout/resume",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resumed = read_body_json(resp).await;
    assert_eq!(resumed["action"], "resumed");
    assert_eq!(resumed["paused"], false);

    let calls = mock_schedules.calls.lock().unwrap();
    assert_eq!(
        calls.as_slice(),
        &[
            ("trigger".into(), "_factory".into(), "quota-poll".into()),
            ("pause".into(), "_factory".into(), "quota-poll".into()),
            ("resume".into(), "_factory".into(), "quota-poll".into()),
            (
                "pause".into(),
                "temporal-sdk-zig".into(),
                "nightly-scout".into()
            ),
            (
                "trigger".into(),
                "temporal-sdk-zig".into(),
                "nightly-scout".into()
            ),
            (
                "resume".into(),
                "temporal-sdk-zig".into(),
                "nightly-scout".into()
            ),
        ]
    );
}

#[tokio::test]
async fn codex_r2_p1_1_console_demote_autonomy_blocks_on_registry_flock_before_github_reconciliation() {
    use std::time::Duration;
    use tsf_adapters::github_inception::RegistryFlockGuard;

    let tmp = TempDir::new().unwrap();
    let cfg = sample_projects_toml("autonomous_squash", true);
    write_projects_toml_atomic(tmp.path(), &cfg).unwrap();

    let ledger = RunsLedger::open_in_memory().unwrap();
    let reconciler = Arc::new(RecordingRulesetReconciler::default());
    let (state, auth) = make_console_state(tmp.path(), ledger);
    let console = Arc::new(
        state
            .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
            .with_app_ids_by_owner(BTreeMap::from([("mikeacjones".to_string(), 987654)])),
    );
    let router = build_test_router(console);

    // Hold `RegistryFlockGuard` BEFORE dispatching console emergency demotion.
    let held_lock = RegistryFlockGuard::acquire(tmp.path()).unwrap();
    let router_task = router.clone();
    let auth_task = auth.clone();
    let demote_task = tokio::spawn(async move {
        router_task
            .oneshot(req_with_peer(
                Method::POST,
                "/api/v1/projects/temporal-sdk-zig/demote-autonomy",
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth_task),
                    ("content-type", "application/json"),
                ],
                br#"{"reason":"p1-1-flock-order-test"}"#.to_vec(),
            ))
            .await
            .unwrap()
    });

    // While `RegistryFlockGuard` is held, console demotion MUST block BEFORE touching GitHub!
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        reconciler.calls.lock().unwrap().is_empty(),
        "P1 #1: console emergency demotion MUST acquire RegistryFlockGuard BEFORE calling GitHub rulesets reconciler!"
    );

    // Release the flock and verify demotion completes cleanly (GitHub reconciled + projects.toml updated).
    drop(held_lock);
    let resp = demote_task.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["autonomy_mode"], "human_merge");
    assert_eq!(body["repos_reconciled"], 1);
    assert_eq!(reconciler.calls.lock().unwrap().len(), 1);
    assert_eq!(
        reconciler.calls.lock().unwrap()[0].autonomy_mode,
        AutonomyMode::HumanMerge
    );
    let updated = ProjectsConfig::from_toml_str(
        &fs::read_to_string(tmp.path().join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(updated.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[tokio::test]
async fn codex_r3_p1_6_emergency_demotion_rejects_intervening_projects_toml_edit_with_409() {
    struct InterveningEditReconciler {
        state_dir: std::path::PathBuf,
    }
    impl RulesetProtectionReconciler for InterveningEditReconciler {
        fn reconcile_protections(
            &self,
            req: &ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            // Simulate an intervening edit flipping `enabled = false` while GitHub reconciliation runs.
            let mut paused_cfg = sample_projects_toml("autonomous_squash", true);
            paused_cfg.projects[0].enabled = false;
            fs::write(
                self.state_dir.join("projects.toml"),
                paused_cfg.to_toml_string().unwrap(),
            )
            .unwrap();
            Ok(RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    ruleset_id: Some(1),
                    action: "update".into(),
                    applied: true,
                },
                immutable_tags: RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    ruleset_id: Some(2),
                    action: "unchanged".into(),
                    applied: true,
                },
                immutable_releases: ImmutableReleasesOutcome {
                    action: "already_enabled".into(),
                    applied: true,
                },
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let cfg = sample_projects_toml("autonomous_squash", true);
    write_projects_toml_atomic(tmp.path(), &cfg).unwrap();

    let ledger = RunsLedger::open_in_memory().unwrap();
    let (state, auth) = make_console_state(tmp.path(), ledger);
    let console = Arc::new(state.with_ruleset_reconciler(Arc::new(InterveningEditReconciler {
        state_dir: tmp.path().to_path_buf(),
    })));
    let router = build_test_router(console);

    let resp = router
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/projects/temporal-sdk-zig/demote-autonomy",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            br#"{"reason":"p1-6-cas-test"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "P1 #6: emergency demotion MUST return HTTP 409 Conflict when projects.toml changed during GitHub reconciliation!"
    );
    let body = read_body_json(resp).await;
    assert_eq!(
        body["code"], "registry_conflict",
        "P1 #6: response body MUST carry code=\"registry_conflict\", got: {body}"
    );
    let live = ProjectsConfig::from_toml_str(
        &fs::read_to_string(tmp.path().join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert!(
        !live.projects[0].enabled,
        "P1 #6: intervening enabled=false edit MUST be preserved and NOT overwritten!"
    );
}

#[tokio::test]
async fn codex_r3_p2_10_emergency_demotion_reloads_rotated_app_ids_under_host_config_flock() {
    use std::time::Duration;
    use tsf_adapters::host_checks::HostConfigFlockGuard;

    let tmp = TempDir::new().unwrap();
    let cfg = sample_projects_toml("autonomous_squash", true);
    write_projects_toml_atomic(tmp.path(), &cfg).unwrap();

    // Write rotated App ID (`777888`) into live `host.toml` while `UiConsoleState` holds stale `111222`.
    fs::write(
        tmp.path().join("host.toml"),
        r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0

[signing]
committer_name = "Test Operator"
committer_email = "test@example.com"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = "a0842f8d64a90604d6eb5ecf412c265bffca4d79"

[github.apps.mikeacjones]
app_slug = "tsf-test-app"
app_id = 777888
installation_id = 444555
private_key_keychain_account = "github-app-pem-mikeacjones"
webhook_secret_keychain_account = "github-webhook-secret-mikeacjones"

[observability]
ops_repo = "mikeacjones/temporal-software-factory"
desktop_notifications = false
"#,
    )
    .unwrap();

    let ledger = RunsLedger::open_in_memory().unwrap();
    let reconciler = Arc::new(RecordingRulesetReconciler::default());
    let (state, auth) = make_console_state(tmp.path(), ledger);
    let console = Arc::new(
        state
            .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
            .with_app_ids_by_owner(BTreeMap::from([("mikeacjones".to_string(), 111222)])),
    );
    let router = build_test_router(console);

    // Hold `HostConfigFlockGuard` BEFORE dispatching demotion -> MUST block before GitHub reconciliation!
    let held_host_lock = HostConfigFlockGuard::acquire(tmp.path()).unwrap();
    let router_task = router.clone();
    let auth_task = auth.clone();
    let demote_task = tokio::spawn(async move {
        router_task
            .oneshot(req_with_peer(
                Method::POST,
                "/api/v1/projects/temporal-sdk-zig/demote-autonomy",
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth_task),
                    ("content-type", "application/json"),
                ],
                br#"{"reason":"p2-10-live-app-id-test"}"#.to_vec(),
            ))
            .await
            .unwrap()
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        reconciler.calls.lock().unwrap().is_empty(),
        "P2 #10: emergency demotion MUST acquire HostConfigFlockGuard BEFORE GitHub reconciliation!"
    );

    drop(held_host_lock);
    let resp = demote_task.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let calls = reconciler.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].app_integration_id,
        Some(777888),
        "P2 #10: emergency demotion MUST use live rotated App ID from host.toml (777888), NOT stale cached 111222!"
    );
}
