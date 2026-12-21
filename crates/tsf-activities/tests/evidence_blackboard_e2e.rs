use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::json;
use tempfile::TempDir;
use tsf_activities::check::{CheckEffectsPublisher, LiveCheckEffectsPublisher};
use tsf_activities::implement::{LiveWorkItemContextFetcher, WorkItemContextFetcher};
use tsf_activities::review::{LiveReviewContextFetcher, ReviewContextFetcher};
use tsf_activities::webhook::{
    IncomingWebhookDelivery, StaticProjectsProvider, WebhookProcessOutcome, WebhookProcessor,
    WebhookTriggerClient,
};
use tsf_adapters::github::{
    GitHubError, GitHubIssueComment, GitHubIssueDetail, HumanSurface, OpsIssueSummary,
};
use tsf_adapters::github_review::ReviewPullRequestDetail;
use tsf_adapters::ledger::{DiscoveryRow, RunsLedger};
use tsf_adapters::time::current_unix_ms;
use tsf_policy::config::{ProjectsConfig, RunnerPool};
use tsf_policy::evidence::DISCOVERY_TTL_MS;
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    CheckStepResult, CiHealthKind, FetchReviewContextInput, FetchWorkItemContextInput,
    PublishCheckEffectsInput,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

#[derive(Default)]
struct RecordingTriggerClient {
    dispatched: Mutex<Vec<String>>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        _signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.dispatched
            .lock()
            .unwrap()
            .push(input.workitem_id.clone());
        Box::pin(async { Ok(()) })
    }
}

struct StubGitHubSurface;

impl HumanSurface for StubGitHubSurface {
    fn list_open_ops_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn create_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _title: &'a str,
        _body: &'a str,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(1) })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn get_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(GitHubIssueDetail {
                number: issue_number,
                title: "Implement deterministic workflow timer".into(),
                body: "Add timer batching to workflow loop.".into(),
                state: "open".into(),
                labels: vec!["tsf:ready".into()],
                summary_blocked_by: Some(0),
            })
        })
    }

    fn count_open_blockers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u32, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(0) })
    }

    fn list_issue_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GitHubIssueComment>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn get_branch_sha<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(Some("base-sha-111111".into())) })
    }

    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(ReviewPullRequestDetail {
                number: pr_number,
                node_id: "PR_kwDO123".into(),
                title: "feat: workflow timer".into(),
                body: "<!-- tsf-workitem: issue/7 -->\nAgent prose that must be stripped".into(),
                state: "open".into(),
                draft: true,
                mergeable: Some(true),
                html_url: None,
                author_login: "tsf-factory[bot]".into(),
                author_is_bot: true,
                labels: vec![],
                requested_reviewers: vec![],
                head_ref: "tsf/issue-7-timer".into(),
                head_sha: "head-sha-222222".into(),
                base_ref: "main".into(),
                base_sha: "base-sha-111111".into(),
            })
        })
    }
}

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .expect("valid projects.toml")
}

#[tokio::test]
async fn base_branch_push_webhook_stales_touched_discoveries_and_preserves_cold_review_isolation() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = current_unix_ms();

    {
        let g = ledger.lock().unwrap();
        g.record_discovery_with_event(
            &DiscoveryRow {
                discovery_id: "disc-timer-stale".into(),
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                kind: "root_cause".into(),
                anchor_hash: "anch-timer".into(),
                paths_json: r#"["src/worker/timer.zig"]"#.into(),
                symbol: Some("TimerQueue".into()),
                summary: "UNIQUE_STALE_TIMER_NOTE_SHOULD_DISAPPEAR".into(),
                status: "active".into(),
                source_run_ulid: "01RUNA".into(),
                created_at_ms: now_ms - 5_000,
                expires_at_ms: now_ms + DISCOVERY_TTL_MS,
            },
            Some("workitem/mikeacjones/temporal-sdk-zig/issue/6"),
        )
        .unwrap();

        g.record_discovery_with_event(
            &DiscoveryRow {
                discovery_id: "disc-codec-active".into(),
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                kind: "invariant".into(),
                anchor_hash: "anch-codec".into(),
                paths_json: r#"["src/payload/codec.zig"]"#.into(),
                symbol: Some("PayloadCodec".into()),
                summary: "UNIQUE_ACTIVE_CODEC_INVARIANT".into(),
                status: "active".into(),
                source_run_ulid: "01RUNB".into(),
                created_at_ms: now_ms - 2_000,
                expires_at_ms: now_ms + DISCOVERY_TTL_MS,
            },
            Some("workitem/mikeacjones/temporal-sdk-zig/issue/6"),
        )
        .unwrap();
    }

    let triggers = Arc::new(RecordingTriggerClient::default());
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        triggers.clone(),
    );

    let push_payload = json!({
        "ref": "refs/heads/main",
        "before": "1111111111111111111111111111111111111111",
        "after": "2222222222222222222222222222222222222222",
        "deleted": false,
        "repository": {
            "name": "temporal-sdk-zig",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "commits": [{
            "id": "2222222222222222222222222222222222222222",
            "added": [],
            "removed": [],
            "modified": ["src/worker/timer.zig"]
        }],
        "sender": { "login": "mikeacjones" }
    });

    let outcome = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "push-guid-1".into(),
            owner_app: "mikeacjones".into(),
            event_type: "push".into(),
            payload: push_payload.clone(),
            received_at_ms: now_ms,
        })
        .await
        .expect("process base_branch push");

    assert_eq!(
        outcome,
        WebhookProcessOutcome::BaseBranchSwept {
            project_id: "temporal-sdk-zig".into(),
            repo: "mikeacjones/temporal-sdk-zig".into(),
            stale_discoveries: vec!["disc-timer-stale".into()],
        }
    );
    assert!(
        triggers.dispatched.lock().unwrap().is_empty(),
        "base_branch staleness sweep must not start a spurious WorkItemWorkflow"
    );

    // Duplicate delivery GUID is deduplicated cleanly
    let dup = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "push-guid-1".into(),
            owner_app: "mikeacjones".into(),
            event_type: "push".into(),
            payload: push_payload,
            received_at_ms: now_ms + 100,
        })
        .await
        .expect("duplicate push");
    assert_eq!(dup, WebhookProcessOutcome::Duplicate);

    // Historical audit row is retained (`status == "stale"`, never deleted).
    {
        let g = ledger.lock().unwrap();
        let audit = g.list_discoveries_for_audit("temporal-sdk-zig").unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(
            g.get_discovery("disc-timer-stale").unwrap().unwrap().status,
            "stale"
        );
    }

    // Subsequent `Implement` context fetch injects ONLY `disc-codec-active` (staled note excluded!).
    let gh = Arc::new(StubGitHubSurface);
    let impl_fetcher =
        LiveWorkItemContextFetcher::new(tmp.path().to_path_buf(), Arc::clone(&ledger), gh.clone());
    let impl_ctx = impl_fetcher
        .fetch_workitem_context(FetchWorkItemContextInput {
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/7".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            issue_number: 7,
            base_branch: "main".into(),
            branch_prefix: "tsf/".into(),
        })
        .await
        .expect("fetch implement context");

    assert_eq!(impl_ctx.included_discoveries, 1);
    assert!(
        impl_ctx
            .prompt_packet_md
            .contains("UNIQUE_ACTIVE_CODEC_INVARIANT")
    );
    assert!(
        !impl_ctx
            .prompt_packet_md
            .contains("UNIQUE_STALE_TIMER_NOTE_SHOULD_DISAPPEAR")
    );

    // Cold `AutomatedReview` context fetch NEVER includes ANY discoveries!
    let review_fetcher = LiveReviewContextFetcher::new(tmp.path().to_path_buf(), gh);
    let rev_ctx = review_fetcher
        .fetch_review_context(FetchReviewContextInput {
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/7".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            git_host: None,
            kind: WorkItemKind::Delivery,
            pr_number: 19,
            issue_number: Some(7),
            head_sha_hint: Some("head-sha-222222".into()),
            base_sha_hint: Some("base-sha-111111".into()),
        })
        .await
        .expect("fetch cold review context");

    assert!(
        !rev_ctx
            .prompt_packet_md
            .contains("UNIQUE_ACTIVE_CODEC_INVARIANT")
    );
    assert!(
        !rev_ctx
            .prompt_packet_md
            .contains("UNIQUE_STALE_TIMER_NOTE_SHOULD_DISAPPEAR")
    );
    assert!(!rev_ctx.prompt_packet_md.contains("Project Discoveries"));
}

#[tokio::test]
async fn check_effects_publisher_records_per_step_rolling_30d_ci_health_and_gate4_flake_sighting_events() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None);
    let now_ms = current_unix_ms();

    // 1. Multi-step passing Check Run (`zig-fmt` + `zig-unit`)
    publisher
        .publish_check_effects(PublishCheckEffectsInput {
            run_id: RunId::from_parts(now_ms as u64, 1),
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/7".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            git_host: None,
            pr_number: Some(19),
            issue_number: Some(7),
            head_sha: "sha-pass".into(),
            base_sha: Some("sha-base".into()),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            check_config_sha: "cfg-1".into(),
            is_base_check: false,
            publish_github_check: false,
            conclusion: CheckRunConclusion::Success,
            ci_health_kind: CiHealthKind::Pass,
            fault_code: None,
            failing_step: None,
            failure_sig_hash: None,
            title: "tsf/check passed".into(),
            summary: "All 2 steps passed".into(),
            excerpt: "ok".into(),
            duration_ms: 600,
            started_at_ms: now_ms - 600,
            finished_at_ms: now_ms,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: vec![],
            trigger_global_ops: false,
            step_results: vec![
                CheckStepResult {
                    name: "zig-fmt".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 150,
                },
                CheckStepResult {
                    name: "zig-unit".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 450,
                },
            ],
            verified_companions: Vec::new(),
        })
        .await
        .expect("publish passing check");

    // 2. Gate-4 Flaky Rerun resolved green (`zig-fmt` passed, `zig-unit` flaked -> `flake-sighting@1`)
    publisher
        .publish_check_effects(PublishCheckEffectsInput {
            run_id: RunId::from_parts((now_ms + 1_000) as u64, 2),
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/7".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            git_host: None,
            pr_number: Some(19),
            issue_number: Some(7),
            head_sha: "sha-flake".into(),
            base_sha: Some("sha-base".into()),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            check_config_sha: "cfg-1".into(),
            is_base_check: false,
            publish_github_check: false,
            conclusion: CheckRunConclusion::Success,
            ci_health_kind: CiHealthKind::Flake,
            fault_code: None,
            failing_step: Some("zig-unit".into()),
            failure_sig_hash: Some("sig-flake-77".into()),
            title: "tsf/check passed (flaky rerun green)".into(),
            summary: "Flaky rerun passed".into(),
            excerpt: "intermittent timeout".into(),
            duration_ms: 700,
            started_at_ms: now_ms + 300,
            finished_at_ms: now_ms + 1_000,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: vec![],
            trigger_global_ops: false,
            step_results: vec![
                CheckStepResult {
                    name: "zig-fmt".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 140,
                },
                CheckStepResult {
                    name: "zig-unit".into(),
                    passed: false,
                    exit_code: Some(1),
                    duration_ms: 560,
                },
            ],
            verified_companions: Vec::new(),
        })
        .await
        .expect("publish flaky check");

    // 3. Failing Check Run (`zig-fmt` passed, `zig-unit` failed) + Refused Check Run (`preflight`)
    publisher
        .publish_check_effects(PublishCheckEffectsInput {
            run_id: RunId::from_parts((now_ms + 2_000) as u64, 3),
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/7".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            git_host: None,
            pr_number: Some(19),
            issue_number: Some(7),
            head_sha: "sha-fail".into(),
            base_sha: Some("sha-base".into()),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            check_config_sha: "cfg-1".into(),
            is_base_check: false,
            publish_github_check: false,
            conclusion: CheckRunConclusion::Failure,
            ci_health_kind: CiHealthKind::Fail,
            fault_code: Some(FaultCode::CheckFailed),
            failing_step: Some("zig-unit".into()),
            failure_sig_hash: Some("sig-real-88".into()),
            title: "tsf/check failed".into(),
            summary: "Real test failure".into(),
            excerpt: "assertion failed".into(),
            duration_ms: 650,
            started_at_ms: now_ms + 1_350,
            finished_at_ms: now_ms + 2_000,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: vec![],
            trigger_global_ops: false,
            step_results: vec![
                CheckStepResult {
                    name: "zig-fmt".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 130,
                },
                CheckStepResult {
                    name: "zig-unit".into(),
                    passed: false,
                    exit_code: Some(1),
                    duration_ms: 520,
                },
            ],
            verified_companions: Vec::new(),
        })
        .await
        .expect("publish failing check");

    publisher
        .publish_check_effects(PublishCheckEffectsInput {
            run_id: RunId::from_parts((now_ms + 3_000) as u64, 4),
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/7".into(),
            project_id: "temporal-sdk-zig".into(),
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            git_host: None,
            pr_number: Some(19),
            issue_number: Some(7),
            head_sha: "sha-refused".into(),
            base_sha: Some("sha-base".into()),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            check_config_sha: "cfg-1".into(),
            is_base_check: false,
            publish_github_check: false,
            conclusion: CheckRunConclusion::ActionRequired,
            ci_health_kind: CiHealthKind::Refused,
            fault_code: Some(FaultCode::CiRefused),
            failing_step: Some("preflight".into()),
            failure_sig_hash: None,
            title: "tsf/check refused".into(),
            summary: "Missing zig binary".into(),
            excerpt: "zig not found".into(),
            duration_ms: 50,
            started_at_ms: now_ms + 2_950,
            finished_at_ms: now_ms + 3_000,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: vec![],
            trigger_global_ops: false,
            step_results: vec![],
            verified_companions: Vec::new(),
        })
        .await
        .expect("publish refused check");

    let g = ledger.lock().unwrap();
    let summaries = g
        .summarize_rolling_ci_health("temporal-sdk-zig", None, now_ms + 3_000)
        .unwrap();
    let fmt_summary = summaries
        .iter()
        .find(|s| s.step_name == "zig-fmt")
        .expect("zig-fmt step recorded");
    assert_eq!(fmt_summary.pass_count, 3);
    assert_eq!(fmt_summary.flake_count, 0);
    assert_eq!(fmt_summary.fail_count, 0);

    let unit_summary = summaries
        .iter()
        .find(|s| s.step_name == "zig-unit")
        .expect("zig-unit step recorded");
    assert_eq!(unit_summary.pass_count, 1);
    assert_eq!(unit_summary.flake_count, 1);
    assert_eq!(unit_summary.fail_count, 1);

    let preflight_summary = summaries
        .iter()
        .find(|s| s.step_name == "preflight")
        .expect("preflight refusal recorded");
    assert_eq!(preflight_summary.refused_count, 1);

    // Query `flake-sighting@1` events by Project and check step (`zig-unit`)
    let flakes = g
        .list_flake_sighting_events("temporal-sdk-zig", Some("zig-unit"), now_ms + 3_000, 10)
        .unwrap();
    assert_eq!(flakes.len(), 1);
    assert_eq!(flakes[0].block_schema, "flake-sighting@1");
    assert!(
        g.list_flake_sighting_events("temporal-sdk-zig", Some("zig-fmt"), now_ms + 3_000, 10)
            .unwrap()
            .is_empty()
    );
}
