use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tempfile::TempDir;
use tsf_activities::OpsAlertSink;
use tsf_activities::adversarial::{
    AdversarialEffectsPublisher, AdversarialPublisherConfig, AdversarialStage2ContextFetcher,
    LiveAdversarialEffectsPublisher, LiveAdversarialStage2ContextFetcher,
};
use tsf_activities::automerge::{
    AutonomousMergeExecutor, AutonomyCircuitBreakerController, LiveAutonomousMergeExecutor,
    LiveAutonomousMergeExecutorConfig, RulesetProtectionReconciler,
};
use tsf_activities::check::{CheckEffectsPublisher, LiveCheckEffectsPublisher};
use tsf_activities::implement::{
    ImplementEffectsPublisher, ImplementPublisherConfig, LiveImplementEffectsPublisher,
};
use tsf_activities::webhook::{
    FileProjectsProvider, IncomingWebhookDelivery, WebhookProcessor, WebhookTriggerClient,
};
use tsf_adapters::gh_rulesets::{
    ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
    RulesetReconcileOutcome,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    BoxGitHubFuture, CheckPublishSurface, CheckRunResponse, CreateCheckRunRequest, GitHubError,
    GitHubIssueComment, GitHubIssueDetail, HumanSurface, OpsFaultReport, OpsIssueSummary,
};
use tsf_adapters::github_automerge::{
    SquashMergePullRequestOutcome, SquashMergePullRequestRequest,
};
use tsf_adapters::github_review::ReviewPullRequestDetail;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::adversarial::{ADVERSARIAL_PROOF_BLOCK_SCHEMA, Stage2UiRuntimeToolGrant};
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RunnerPool, ScheduledTicketPolicy};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AdversarialProbeOutcome, AdversarialProbeProposal};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    AdversarialEffectKind, AutonomousMergeDisposition, CiHealthKind,
    ExecuteAdversarialStage1Output, ExecuteAutonomousMergeInput,
    FetchAdversarialStage2ContextInput, ImplementEffectKind, PublishAdversarialEffectsInput,
    PublishCheckEffectsInput, PublishImplementEffectsInput,
};
use tsf_workflows::scheduled::ScheduledTriggerInput;
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

fn seed_repo_with_pr_commit(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    tsf_toml: &str,
) -> (String, String) {
    let remote_bare = state_dir.join(format!("origin-{owner}-{repo}.git"));
    let work = state_dir.join(format!("work-{owner}-{repo}"));
    fs::create_dir_all(&work).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&remote_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "--initial-branch=main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    for (k, v) in [
        ("user.name", "Test Seeder"),
        ("user.email", "seeder@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&work)
                .status()
                .unwrap()
                .success()
        );
    }

    fs::create_dir_all(work.join("src/ui")).unwrap();
    fs::write(work.join(".tsf.toml"), tsf_toml).unwrap();
    fs::write(
        work.join("src/ui/TimerView.tsx"),
        "export const TimerView = () => <div>60</div>;\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "base commit"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    let base_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&work)
        .output()
        .unwrap();
    let base_sha = String::from_utf8_lossy(&base_out.stdout).trim().to_string();

    let remote_url = format!("file://{}", remote_bare.display());
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", &remote_url])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "-u", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new("git")
            .args(["checkout", "-b", "tsf/issue-52-timer"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        work.join("src/ui/TimerView.tsx"),
        "export const TimerView = () => <button>Pause (display-only stub)</button>;\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "feat: add pause button"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    let head_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&work)
        .output()
        .unwrap();
    let head_sha = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    assert!(
        Command::new("git")
            .args(["push", "origin", "tsf/issue-52-timer"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    BareMirrorStore::in_state_dir(state_dir)
        .sync_repo(&MirrorSyncRequest {
            owner: owner.into(),
            repo: repo.into(),
            remote_url,
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    (base_sha, head_sha)
}

#[derive(Default)]
struct MockGitHubSurface {
    pr_draft: Mutex<bool>,
    pr_mergeable: Mutex<Option<bool>>,
    pr_head_ref: Mutex<String>,
    pr_head_sha: Mutex<String>,
    pr_base_sha: Mutex<String>,
    pr_body: Mutex<String>,
    issue_body: Mutex<String>,
    issue_comments: Mutex<Vec<GitHubIssueComment>>,
    undrafted_nodes: Mutex<Vec<String>>,
    requested_reviewers_calls: Mutex<Vec<Vec<String>>>,
    squash_merges: Mutex<Vec<(u64, SquashMergePullRequestRequest)>>,
    merge_outcome_override: Mutex<Option<SquashMergePullRequestOutcome>>,
    check_runs: Mutex<Vec<CreateCheckRunRequest>>,
    pinned_comments: Mutex<Vec<String>>,
    escalation_comments: Mutex<Vec<String>>,
    added_labels: Mutex<Vec<Vec<String>>>,
}

impl HumanSurface for MockGitHubSurface {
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
        Box::pin(async { Ok(900) })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.escalation_comments
            .lock()
            .unwrap()
            .push(body.to_string());
        Box::pin(async { Ok(()) })
    }

    fn get_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        let body = self.issue_body.lock().unwrap().clone();
        Box::pin(async move {
            Ok(GitHubIssueDetail {
                number: issue_number,
                title: "Add live Pause button to TimerView".into(),
                body,
                state: "open".into(),
                labels: vec!["tsf:ready".into()],
                summary_blocked_by: Some(0),
            })
        })
    }

    fn list_issue_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GitHubIssueComment>, GitHubError>> + Send + 'a>>
    {
        let items = self.issue_comments.lock().unwrap().clone();
        Box::pin(async move { Ok(items) })
    }

    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>>
    {
        let draft = *self.pr_draft.lock().unwrap();
        let mergeable = *self.pr_mergeable.lock().unwrap();
        let head_ref = self.pr_head_ref.lock().unwrap().clone();
        let head_sha = self.pr_head_sha.lock().unwrap().clone();
        let base_sha = self.pr_base_sha.lock().unwrap().clone();
        let body = self.pr_body.lock().unwrap().clone();
        Box::pin(async move {
            Ok(ReviewPullRequestDetail {
                number: pr_number,
                node_id: format!("PR_node_{pr_number}"),
                title: "feat: add pause button".into(),
                body,
                state: "open".into(),
                draft,
                mergeable,
                html_url: Some(format!(
                    "https://github.com/mikeacjones/demo/pull/{pr_number}"
                )),
                author_login: "tsf-factory[bot]".into(),
                author_is_bot: true,
                labels: Vec::new(),
                requested_reviewers: Vec::new(),
                head_ref,
                head_sha,
                base_ref: "main".into(),
                base_sha,
            })
        })
    }

    fn mark_pull_request_ready_for_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pull_request_node_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        *self.pr_draft.lock().unwrap() = false;
        self.undrafted_nodes
            .lock()
            .unwrap()
            .push(pull_request_node_id.to_string());
        Box::pin(async { Ok(()) })
    }

    fn request_pull_request_reviewers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        reviewers: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.requested_reviewers_calls
            .lock()
            .unwrap()
            .push(reviewers.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn merge_pull_request_squash<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
        req: &'a SquashMergePullRequestRequest,
    ) -> BoxGitHubFuture<'a, SquashMergePullRequestOutcome> {
        let mergeable = *self.pr_mergeable.lock().unwrap();
        let current_head = self.pr_head_sha.lock().unwrap().clone();
        let override_outcome = self.merge_outcome_override.lock().unwrap().clone();
        let req_cl = req.clone();
        self.squash_merges
            .lock()
            .unwrap()
            .push((pr_number, req_cl.clone()));
        Box::pin(async move {
            if let Some(outcome) = override_outcome {
                return Ok(outcome);
            }
            if req_cl.sha != current_head {
                return Ok(SquashMergePullRequestOutcome::HeadShaMismatch {
                    status: 409,
                    message: "Head branch was modified".into(),
                });
            }
            if mergeable == Some(false) {
                return Ok(SquashMergePullRequestOutcome::NotMergeable {
                    status: 405,
                    message: "Pull Request is not mergeable".into(),
                });
            }
            Ok(SquashMergePullRequestOutcome::Merged {
                sha: "squash_merged_sha_7777".into(),
                message: "Pull Request successfully merged".into(),
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.pinned_comments.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(401) })
    }

    fn create_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.escalation_comments
            .lock()
            .unwrap()
            .push(body.to_string());
        Box::pin(async { Ok(402) })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.added_labels.lock().unwrap().push(labels.to_vec());
        Box::pin(async { Ok(()) })
    }
}

impl CheckPublishSurface for MockGitHubSurface {
    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        self.check_runs.lock().unwrap().push(req.clone());
        let id = 800 + self.check_runs.lock().unwrap().len() as u64;
        Box::pin(async move {
            Ok(CheckRunResponse {
                id,
                html_url: Some(format!("https://github.com/checks/{id}")),
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.pinned_comments.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(401) })
    }

    fn create_escalation_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.escalation_comments
            .lock()
            .unwrap()
            .push(body.to_string());
        Box::pin(async { Ok(()) })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.added_labels.lock().unwrap().push(labels.to_vec());
        Box::pin(async { Ok(()) })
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
struct RecordingOpsSink {
    faults: Mutex<Vec<OpsFaultReport>>,
}

impl OpsAlertSink for RecordingOpsSink {
    fn report_ops_fault<'a>(
        &'a self,
        report: OpsFaultReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.faults.lock().unwrap().push(report);
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingTriggerClient {
    base_checks: Mutex<Vec<(String, ScheduledTriggerInput)>>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
        _signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn start_post_merge_base_check<'a>(
        &'a self,
        workflow_id: String,
        input: ScheduledTriggerInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.base_checks.lock().unwrap().push((workflow_id, input));
        Box::pin(async { Ok(()) })
    }
}

fn write_autonomous_projects_toml(state_dir: &Path) {
    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = true
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "auto_ready"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();
}

#[tokio::test]
async fn stage2_cold_context_fetcher_and_publisher_enforce_cold_barrier_ui_probe_and_delayed_github_check()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    write_autonomous_projects_toml(&state_dir);

    let (base_sha, head_sha) = seed_repo_with_pr_commit(
        &state_dir,
        "mikeacjones",
        "demo",
        r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
[evidence]
require_pr_screenshots_on_globs = ["src/ui/**"]
[adversarial]
enabled = true
probe = "autonomous_only"
"#,
    );

    let gh = Arc::new(MockGitHubSurface {
        pr_draft: Mutex::new(true),
        pr_mergeable: Mutex::new(Some(true)),
        pr_head_ref: Mutex::new("tsf/issue-52-timer".into()),
        pr_head_sha: Mutex::new(head_sha.clone()),
        pr_base_sha: Mutex::new(base_sha.clone()),
        pr_body: Mutex::new(
            "<!-- tsf-workitem: workitem/mikeacjones/demo/issue/52 -->\nSECRET_IMPLEMENTER_PR_PROSE"
                .into(),
        ),
        issue_body: Mutex::new(
            "Add Pause button.\n\n```json\n<!-- tsf-verification-contract -->\n{\n  \"expected_change_kind\": \"new_feature\",\n  \"verifications\": [],\n  \"must_touch_globs\": [\"src/ui/**\"],\n  \"must_not_modify_globs\": [],\n  \"behavioral_criteria\": [\n    \"Clicking Pause freezes countdown immediately.\",\n    \"Clicking Pause while already paused is a no-op.\"\n  ]\n}\n```\n"
                .into(),
        ),
        issue_comments: Mutex::new(vec![
            GitHubIssueComment {
                id: 1,
                author: "tsf-factory[bot]".into(),
                is_bot: true,
                body: "<!-- tsf-status: workitem/mikeacjones/demo/issue/52 -->\nSECRET_BOT_COMMENT"
                    .into(),
            },
            GitHubIssueComment {
                id: 2,
                author: "mikeacjones".into(),
                is_bot: false,
                body: "Human note: ensure button is wired to real timer state.".into(),
            },
        ]),
        ..Default::default()
    });

    let fetcher = LiveAdversarialStage2ContextFetcher::new(
        state_dir.clone(),
        Arc::clone(&gh) as Arc<dyn HumanSurface>,
    );
    let ctx = fetcher
        .fetch_adversarial_stage2_context(FetchAdversarialStage2ContextInput {
            workitem_id: "workitem/mikeacjones/demo/issue/52".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            kind: WorkItemKind::Delivery,
            pr_number: 52,
            issue_number: Some(52),
            head_sha_hint: Some(head_sha.clone()),
            base_sha_hint: Some(base_sha.clone()),
            pool: RunnerPool::LinuxStandard,
        })
        .await
        .unwrap();

    assert_eq!(ctx.ui_grant, Stage2UiRuntimeToolGrant::PlaywrightReadOnly);
    assert!(
        ctx.matched_ui_paths
            .contains(&"src/ui/TimerView.tsx".to_string())
    );
    assert!(
        ctx.prompt_packet_md
            .contains("Clicking Pause freezes countdown immediately.")
    );
    assert!(
        ctx.prompt_packet_md
            .contains("Human note: ensure button is wired to real timer state.")
    );
    assert!(!ctx.prompt_packet_md.contains("SECRET_IMPLEMENTER_PR_PROSE"));
    assert!(!ctx.prompt_packet_md.contains("SECRET_BOT_COMMENT"));
    assert!(ctx.broker_context.pr_prose.is_empty());
    assert!(ctx.broker_context.pr_threads.is_empty());
    assert!(ctx.broker_context.check_logs.is_empty());
    assert_eq!(
        ctx.broker_context.stage2_ui_grant,
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly
    );

    // Stage-1 interim publication records Stage-1 proof WITHOUT premature GitHub Check Run;
    // Stage-2 counterexample publication posts `tsf/adversarial-verify` = `failure`!
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let publisher = LiveAdversarialEffectsPublisher::new(AdversarialPublisherConfig {
        ledger: Arc::clone(&ledger),
        github: Some(Arc::clone(&gh) as Arc<dyn CheckPublishSurface>),
        ops_sink: None,
    })
    .with_state_dir(state_dir.clone());

    let s1_run_id = RunId::from_parts(1_780_000_001_000, 1);
    let s1_out = ExecuteAdversarialStage1Output {
        run_id: s1_run_id,
        passed: true,
        evaluated_change_kind: tsf_policy::mcp::ChangeKind::NewFeature,
        untested_exempt: false,
        base_executed_tests: Some(5),
        head_executed_tests: Some(6),
        red_on_base_exit_code: Some(1),
        red_on_base_classification: None,
        deleted_assertions: Vec::new(),
        newly_added_skips: Vec::new(),
        transplanted_test_paths: vec!["tests/timer.rs".into()],
        expect_fail_on_base_results: Vec::new(),
        summary: "Stage-1 passed".into(),
        failure_reasons: Vec::new(),
        raw_excerpt: String::new(),
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        preflight_failure: None,
        runner_failure: None,
        disk_floor_refused: None,
        archive_path: None,
        duration_ms: 200,
        started_at_ms: 1_000,
        finished_at_ms: 1_200,
        stage2_required: true,
        stage2_ui_grant: Stage2UiRuntimeToolGrant::PlaywrightReadOnly,
    };
    let s1_pub = publisher
        .publish_adversarial_effects(PublishAdversarialEffectsInput {
            run_id: s1_run_id,
            workitem_id: "workitem/mikeacjones/demo/issue/52".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            pr_number: 52,
            issue_number: Some(52),
            head_sha: head_sha.clone(),
            base_sha: base_sha.clone(),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            contract_sha256: ctx.contract_sha256.clone(),
            issue_body_sha256: None,
            effect: AdversarialEffectKind::Stage1PassedPendingStage2 {
                outcome: Box::new(s1_out),
                summary: "Stage-1 passed; launching Stage-2 cold probe".into(),
            },
        })
        .await
        .unwrap();
    assert!(s1_pub.check_run_id.is_none());
    assert!(gh.check_runs.lock().unwrap().is_empty());

    let s2_run_id = RunId::from_parts(1_780_000_002_000, 2);
    let s2_pub = publisher
        .publish_adversarial_effects(PublishAdversarialEffectsInput {
            run_id: s2_run_id,
            workitem_id: "workitem/mikeacjones/demo/issue/52".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            pr_number: 52,
            issue_number: Some(52),
            head_sha: head_sha.clone(),
            base_sha: base_sha.clone(),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            contract_sha256: ctx.contract_sha256.clone(),
            issue_body_sha256: None,
            effect: AdversarialEffectKind::Stage2Outcome {
                proposal: Some(AdversarialProbeProposal {
                    outcome: AdversarialProbeOutcome::CounterexampleFound,
                    test_diff: Some("+await page.click('text=Pause');".into()),
                    failing_step: Some("playwright: click Pause".into()),
                    failure_excerpt: Some(
                        "Display-only Pause button stub did not mutate countdown state.".into(),
                    ),
                }),
                ui_grant: Stage2UiRuntimeToolGrant::PlaywrightReadOnly,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-2.5-pro".into()),
                duration_ms: 900,
                started_at_ms: 2_000,
                finished_at_ms: 2_900,
                usage: UsageStats::default(),
                conclusion: CheckRunConclusion::Failure,
                fault_code: Some(FaultCode::AdversarialFailed),
                title: "Stage-2 counterexample found".into(),
                summary: "Display-only Pause stub detected in headless Playwright".into(),
                pinned_status_message: Some("Waking Rework on Stage-2 counterexample".into()),
                loud_escalation_message: None,
                add_labels: Vec::new(),
                trigger_global_ops: false,
            },
        })
        .await
        .unwrap();
    assert!(s2_pub.check_run_id.is_some());
    assert_eq!(gh.check_runs.lock().unwrap().len(), 1);
    assert_eq!(
        gh.check_runs.lock().unwrap()[0].conclusion,
        Some(CheckRunConclusion::Failure)
    );

    let s2_detail = ledger
        .lock()
        .unwrap()
        .get_run(&s2_run_id.to_string())
        .unwrap()
        .expect("stage2 run in ledger");
    assert_eq!(s2_detail.run.task, "adversarial_verify");
    assert!(
        s2_detail
            .events
            .iter()
            .any(|e| e.block_schema == ADVERSARIAL_PROOF_BLOCK_SCHEMA
                && e.payload_json.contains("stage2_cross_family_probe"))
    );
}

#[tokio::test]
async fn autonomous_merge_executor_undrafts_with_zero_reviewer_noise_merges_squash_and_handles_conflicts()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    write_autonomous_projects_toml(&state_dir);

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let gh = Arc::new(MockGitHubSurface {
        pr_draft: Mutex::new(true),
        pr_mergeable: Mutex::new(Some(true)),
        pr_head_ref: Mutex::new("tsf/issue-52-timer".into()),
        pr_head_sha: Mutex::new("head_sha_5252".into()),
        pr_base_sha: Mutex::new("base_sha_1111".into()),
        pr_body: Mutex::new("Delivery PR".into()),
        ..Default::default()
    });

    let executor = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&gh) as Arc<dyn HumanSurface>,
        trigger_client: None,
    });

    // 1. force_human_merge = true PR is excluded from unattended squash merge!
    let forced = executor
        .execute_autonomous_merge(ExecuteAutonomousMergeInput {
            run_id: RunId::from_parts(1_780_000_010_000, 1),
            workitem_id: "workitem/mikeacjones/demo/issue/52".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 52,
            issue_number: Some(52),
            head_sha: "head_sha_5252".into(),
            base_sha: "base_sha_1111".into(),
            head_branch_hint: Some("tsf/issue-52-timer".into()),
            epoch_id: 1,
            force_human_merge: true,
            operator_login: "mikeacjones".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        forced.disposition,
        AutonomousMergeDisposition::ForceHumanMerge { .. }
    ));
    assert!(gh.squash_merges.lock().unwrap().is_empty());

    // 2. mergeable == false -> returns MergeConflict without undrafting or merging!
    *gh.pr_mergeable.lock().unwrap() = Some(false);
    let conflicted = executor
        .execute_autonomous_merge(ExecuteAutonomousMergeInput {
            run_id: RunId::from_parts(1_780_000_011_000, 2),
            workitem_id: "workitem/mikeacjones/demo/issue/52".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 52,
            issue_number: Some(52),
            head_sha: "head_sha_5252".into(),
            base_sha: "base_sha_1111".into(),
            head_branch_hint: Some("tsf/issue-52-timer".into()),
            epoch_id: 1,
            force_human_merge: false,
            operator_login: "mikeacjones".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        conflicted.disposition,
        AutonomousMergeDisposition::MergeConflict { .. }
    ));
    assert!(gh.squash_merges.lock().unwrap().is_empty());

    // 3. Clean mergeable Draft PR -> GraphQL markPullRequestReadyForReview (ZERO requested_reviewers!)
    //    followed by synchronous PUT squash merge!
    *gh.pr_mergeable.lock().unwrap() = Some(true);
    let merged = executor
        .execute_autonomous_merge(ExecuteAutonomousMergeInput {
            run_id: RunId::from_parts(1_780_000_012_000, 3),
            workitem_id: "workitem/mikeacjones/demo/issue/52".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 52,
            issue_number: Some(52),
            head_sha: "head_sha_5252".into(),
            base_sha: "base_sha_1111".into(),
            head_branch_hint: Some("tsf/issue-52-timer".into()),
            epoch_id: 1,
            force_human_merge: false,
            operator_login: "mikeacjones".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        merged.disposition,
        AutonomousMergeDisposition::Merged {
            ref merge_commit_sha,
            undrafted: true,
            ..
        } if merge_commit_sha == "squash_merged_sha_7777"
    ));
    assert_eq!(
        gh.undrafted_nodes.lock().unwrap().as_slice(),
        ["PR_node_52"]
    );
    assert!(
        gh.requested_reviewers_calls.lock().unwrap().is_empty(),
        "autonomous_squash must NEVER request human reviewers (zero notification noise)"
    );
    assert_eq!(gh.squash_merges.lock().unwrap().len(), 1);
    assert_eq!(gh.squash_merges.lock().unwrap()[0].1.sha, "head_sha_5252");
}

#[tokio::test]
async fn three_instant_circuit_breakers_demote_projects_toml_restore_human_review_pause_auto_ready_and_alert_ops()
 {
    // ── Breaker #1: Post-merge `base_branch` Check failure (`is_base_check: true`) ──
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        write_autonomous_projects_toml(&state_dir);

        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let rulesets = Arc::new(RecordingRulesetReconciler::default());
        let ops_sink = Arc::new(RecordingOpsSink::default());
        let breaker = Arc::new(AutonomyCircuitBreakerController::new(
            state_dir.clone(),
            Arc::clone(&ledger),
            Arc::clone(&rulesets) as Arc<dyn RulesetProtectionReconciler>,
            Some(Arc::clone(&ops_sink) as Arc<dyn OpsAlertSink>),
            BTreeMap::new(),
        ));

        let check_pub = LiveCheckEffectsPublisher::new(
            Arc::clone(&ledger),
            None,
            Some(Arc::clone(&ops_sink) as Arc<dyn OpsAlertSink>),
        )
        .with_state_dir(state_dir.clone())
        .with_circuit_breaker(Arc::clone(&breaker));

        check_pub
            .publish_check_effects(PublishCheckEffectsInput {
                run_id: RunId::from_parts(1_780_000_020_000, 1),
                workitem_id: "sched/demo/post-merge-base-check".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: "broken_main_sha".into(),
                base_sha: None,
                pr_number: None,
                issue_number: None,
                epoch_id: 1,
                is_base_check: true,
                publish_github_check: false,
                conclusion: CheckRunConclusion::Failure,
                title: "Post-merge base_branch Check failed".into(),
                summary: "unit step exited 1 on main".into(),
                excerpt: "test timer ... FAILED".into(),
                check_config_sha: "cfg1".into(),
                failing_step: Some("unit".into()),
                failure_sig_hash: Some("sig1".into()),
                fault_code: Some(FaultCode::BaseBranchBroken),
                ci_health_kind: CiHealthKind::Fail,
                step_results: Vec::new(),
                duration_ms: 500,
                started_at_ms: 10_000,
                finished_at_ms: 10_500,
                pool: RunnerPool::LinuxStandard,
                pinned_status_message: None,
                loud_escalation_message: None,
                add_labels: Vec::new(),
                trigger_global_ops: false,
                verified_companions: Vec::new(),
            })
            .await
            .unwrap();

        let cfg = ProjectsConfig::from_toml_str(
            &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
        assert_eq!(
            cfg.projects[0].scheduled_ticket_policy,
            ScheduledTicketPolicy::Intake
        );
        assert!(!cfg.projects[0].explore_auto_ready);
        assert_eq!(rulesets.calls.lock().unwrap().len(), 1);
        assert_eq!(
            rulesets.calls.lock().unwrap()[0].autonomy_mode,
            AutonomyMode::HumanMerge
        );
        assert!(
            ops_sink
                .faults
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.fault_code == FaultCode::AutonomyDemoted)
        );
    }

    // ── Breaker #2: Human `Revert` commit pushed to `base_branch` ──
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        write_autonomous_projects_toml(&state_dir);

        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let rulesets = Arc::new(RecordingRulesetReconciler::default());
        let ops_sink = Arc::new(RecordingOpsSink::default());
        let breaker = Arc::new(AutonomyCircuitBreakerController::new(
            state_dir.clone(),
            Arc::clone(&ledger),
            Arc::clone(&rulesets) as Arc<dyn RulesetProtectionReconciler>,
            Some(Arc::clone(&ops_sink) as Arc<dyn OpsAlertSink>),
            BTreeMap::new(),
        ));

        let trigger = Arc::new(RecordingTriggerClient::default());
        let processor = WebhookProcessor::new(
            Arc::clone(&ledger),
            Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml"))),
            Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
        )
        .with_state_dir(state_dir.clone())
        .with_circuit_breaker(Arc::clone(&breaker));

        // Non-revert push under autonomous_squash dispatches post-merge base_branch Check!
        let normal_push: Value = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "1111222233334444",
            "repository": {
                "name": "demo",
                "full_name": "mikeacjones/demo",
                "default_branch": "main",
                "owner": { "login": "mikeacjones" }
            },
            "sender": { "login": "tsf-factory[bot]" },
            "commits": [
                { "id": "1111222233334444", "message": "feat: add timer (#52)", "modified": ["src/lib.rs"] }
            ]
        });
        processor
            .process_delivery(IncomingWebhookDelivery {
                delivery_guid: "guid-push-1".into(),
                owner_app: "mikeacjones".into(),
                event_type: "push".into(),
                payload: normal_push,
                received_at_ms: 20_000,
            })
            .await
            .unwrap();
        assert_eq!(trigger.base_checks.lock().unwrap().len(), 1);
        assert!(rulesets.calls.lock().unwrap().is_empty());

        // Human Revert push on base_branch immediately trips Breaker #2!
        let revert_push: Value = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "9999888877776666",
            "repository": {
                "name": "demo",
                "full_name": "mikeacjones/demo",
                "default_branch": "main",
                "owner": { "login": "mikeacjones" }
            },
            "sender": { "login": "mikeacjones" },
            "commits": [
                {
                    "id": "9999888877776666",
                    "message": "Revert \"feat: add timer (#52)\"\n\nThis reverts commit 1111222233334444.",
                    "modified": ["src/lib.rs"]
                }
            ]
        });
        processor
            .process_delivery(IncomingWebhookDelivery {
                delivery_guid: "guid-push-revert".into(),
                owner_app: "mikeacjones".into(),
                event_type: "push".into(),
                payload: revert_push,
                received_at_ms: 25_000,
            })
            .await
            .unwrap();

        let cfg = ProjectsConfig::from_toml_str(
            &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
        assert_eq!(
            cfg.projects[0].scheduled_ticket_policy,
            ScheduledTicketPolicy::Intake
        );
        assert!(!cfg.projects[0].explore_auto_ready);
        assert_eq!(rulesets.calls.lock().unwrap().len(), 1);
        assert!(
            ops_sink
                .faults
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.fault_code == FaultCode::AutonomyDemoted)
        );
    }

    // ── Breaker #3: `>= 2` Work items in a rolling window of `5` hitting `ReworkCapReached` ──
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        write_autonomous_projects_toml(&state_dir);

        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        {
            let g = ledger.lock().unwrap();
            for pr in [1u64, 2, 3] {
                g.record_merged_delivery_pr(
                    "demo",
                    &format!("workitem/mikeacjones/demo/issue/{pr}"),
                    100 + pr,
                    true,
                    (pr as i64) * 1_000,
                )
                .unwrap();
            }
        }

        let rulesets = Arc::new(RecordingRulesetReconciler::default());
        let ops_sink = Arc::new(RecordingOpsSink::default());
        let breaker = Arc::new(AutonomyCircuitBreakerController::new(
            state_dir.clone(),
            Arc::clone(&ledger),
            Arc::clone(&rulesets) as Arc<dyn RulesetProtectionReconciler>,
            Some(Arc::clone(&ops_sink) as Arc<dyn OpsAlertSink>),
            BTreeMap::new(),
        ));
        let gh = Arc::new(MockGitHubSurface::default());
        let impl_pub = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
            state_dir: state_dir.clone(),
            ledger: Arc::clone(&ledger),
            github: Arc::clone(&gh) as Arc<dyn HumanSurface>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            signing_key_account: "unused".into(),
            committer_name: "TSF".into(),
            committer_email: "tsf@example.com".into(),
            git_remote_base_url: None,
            raw_artifact_url_base: None,
            ops_sink: Some(Arc::clone(&ops_sink) as Arc<dyn OpsAlertSink>),
        })
        .with_circuit_breaker(Arc::clone(&breaker));

        // 1st failure in rolling 4 (`[true, true, true, false]`) -> stays `autonomous_squash`!
        impl_pub
            .publish_implement_effects(PublishImplementEffectsInput {
                run_id: RunId::from_parts(1_780_000_030_000, 1),
                workitem_id: "workitem/mikeacjones/demo/issue/4".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                issue_number: 4,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                task_role: None,
                harness: None,
                model: None,
                duration_ms: 0,
                started_at_ms: 4_000,
                finished_at_ms: 4_100,
                usage: UsageStats::default(),
                effect: ImplementEffectKind::ReworkCapReached {
                    pr_number: Some(104),
                    triggering_fault: FaultCode::AdversarialFailed,
                    attempts: 3,
                    max_attempts: 3,
                    operator_login: "mikeacjones".into(),
                },
            })
            .await
            .unwrap();
        let cfg_after_1 = ProjectsConfig::from_toml_str(
            &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg_after_1.projects[0].autonomy_mode,
            AutonomyMode::AutonomousSquash
        );
        assert!(rulesets.calls.lock().unwrap().is_empty());

        // 2nd failure in rolling 5 (`[true, true, true, false, false]`) -> TRIPS Breaker #3!
        impl_pub
            .publish_implement_effects(PublishImplementEffectsInput {
                run_id: RunId::from_parts(1_780_000_031_000, 2),
                workitem_id: "workitem/mikeacjones/demo/issue/5".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                issue_number: 5,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                task_role: None,
                harness: None,
                model: None,
                duration_ms: 0,
                started_at_ms: 5_000,
                finished_at_ms: 5_100,
                usage: UsageStats::default(),
                effect: ImplementEffectKind::ReworkCapReached {
                    pr_number: Some(105),
                    triggering_fault: FaultCode::CheckFailed,
                    attempts: 3,
                    max_attempts: 3,
                    operator_login: "mikeacjones".into(),
                },
            })
            .await
            .unwrap();
        let cfg_after_2 = ProjectsConfig::from_toml_str(
            &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg_after_2.projects[0].autonomy_mode,
            AutonomyMode::HumanMerge
        );
        assert_eq!(
            cfg_after_2.projects[0].scheduled_ticket_policy,
            ScheduledTicketPolicy::Intake
        );
        assert!(!cfg_after_2.projects[0].explore_auto_ready);
        assert_eq!(rulesets.calls.lock().unwrap().len(), 1);
        assert!(
            ops_sink
                .faults
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.fault_code == FaultCode::AutonomyDemoted)
        );
    }
}

type ScheduleReconcileCall = (String, String, String, Option<String>);

#[derive(Default)]
struct RecordingScheduleReconciler {
    calls: Mutex<Vec<ScheduleReconcileCall>>,
}

impl tsf_activities::webhook::ProjectScheduleReconciler for RecordingScheduleReconciler {
    fn reconcile_for_base_push<'a>(
        &'a self,
        project_id: &'a str,
        owner: &'a str,
        repo: &'a str,
        after_sha: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.calls.lock().unwrap().push((
            project_id.to_string(),
            owner.to_string(),
            repo.to_string(),
            after_sha.map(str::to_string),
        ));
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn base_branch_push_under_human_merge_runs_post_merge_check_and_reconciles_schedules_on_tsf_toml_update() {
    use serde_json::json;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let projects = Arc::new(tsf_activities::webhook::FileProjectsProvider::new(
        state_dir.join("projects.toml"),
    ));
    let trigger = Arc::new(RecordingTriggerClient::default());
    let sched_rec = Arc::new(RecordingScheduleReconciler::default());

    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        projects,
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_state_dir(state_dir)
    .with_schedule_reconciler(
        Arc::clone(&sched_rec) as Arc<dyn tsf_activities::webhook::ProjectScheduleReconciler>,
    );

    // 1. Push on `main` under `human_merge` touching `.tsf.toml` -> starts post-merge base Check AND reconciles schedules!
    let sha1 = "11223344556677889900aabbccddeeff00112233";
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-push-tsf-toml".into(),
            owner_app: "mikeacjones".into(),
            event_type: "push".into(),
            received_at_ms: 1_780_100_000_000,
            payload: json!({
                "ref": "refs/heads/main",
                "after": sha1,
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "commits": [
                    {
                        "id": sha1,
                        "message": "Update schedules in .tsf.toml",
                        "added": [],
                        "modified": [".tsf.toml"],
                        "removed": []
                    }
                ]
            }),
        })
        .await
        .unwrap();

    {
        let checks = trigger.base_checks.lock().unwrap();
        assert_eq!(
            checks.len(),
            1,
            "post-merge base_branch Check must run under human_merge too"
        );
        match &checks[0].1.task_kind {
            tsf_workflows::scheduled::ScheduledTaskKind::PostMergeBaseCheck(chk) => {
                assert_eq!(chk.base_sha, sha1);
                assert_eq!(chk.autonomy_mode, AutonomyMode::HumanMerge);
            }
            other => panic!("expected PostMergeBaseCheck, got {other:?}"),
        }
    }
    assert_eq!(
        sched_rec.calls.lock().unwrap().as_slice(),
        &[(
            "demo".to_string(),
            "mikeacjones".to_string(),
            "demo".to_string(),
            Some(sha1.to_string())
        )]
    );

    // 2. Push on `main` touching only `src/lib.rs` -> runs post-merge base Check, skips schedule reconciliation!
    let sha2 = "aabbccddeeff00112233445566778899aabbccdd";
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-push-src-only".into(),
            owner_app: "mikeacjones".into(),
            event_type: "push".into(),
            received_at_ms: 1_780_100_010_000,
            payload: json!({
                "ref": "refs/heads/main",
                "after": sha2,
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "commits": [
                    {
                        "id": sha2,
                        "message": "Refactor helper",
                        "added": [],
                        "modified": ["src/lib.rs"],
                        "removed": []
                    }
                ]
            }),
        })
        .await
        .unwrap();

    assert_eq!(trigger.base_checks.lock().unwrap().len(), 2);
    assert_eq!(
        sched_rec.calls.lock().unwrap().len(),
        1,
        "schedule reconciler must not fire when push did not touch .tsf.toml"
    );
}

#[tokio::test]
async fn merged_delivery_prs_compute_clean_human_merge_honestly_across_changes_requested_rework_and_manual_fixups()
 {
    use serde_json::json;
    use tsf_adapters::ledger::RunRecord;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    {
        let g = ledger.lock().unwrap();
        for i in 1..=4_u64 {
            g.upsert_run(
                &RunRecord {
                    run_ulid: format!("01JCLEANMERGEIMPL00000{:04}", i),
                    workitem_id: format!("workitem/mikeacjones/demo/issue/{i}"),
                    project_id: "demo".into(),
                    repo: "mikeacjones/demo".into(),
                    task: "implement".into(),
                    tier: "standard".into(),
                    runner_pool: "linux-standard".into(),
                    harness: Some("agy".into()),
                    model: Some("gemini-4-neon-high".into()),
                    effort: Some("high".into()),
                    epoch_id: 1,
                    base_sha: Some("base0000".into()),
                    head_sha: Some(format!("factory_sha_{i}")),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(1_000),
                    turns: Some(3),
                    input_tokens: Some(500),
                    output_tokens: Some(200),
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: 1_780_200_000_000 + (i as i64) * 100,
                    finished_at_ms: Some(1_780_200_001_000 + (i as i64) * 100),
                },
                None,
            )
            .unwrap();
        }
    }

    let projects = Arc::new(tsf_activities::webhook::FileProjectsProvider::new(
        state_dir.join("projects.toml"),
    ));
    let trigger = Arc::new(RecordingTriggerClient::default());
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        projects,
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_state_dir(state_dir);

    // 1. PR #1 (`issue/1`): clean human merge at exact factory `head_sha` -> `clean_human_merge = true`.
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-clean-pr-1-merged".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            received_at_ms: 1_780_200_100_000,
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "pull_request": {
                    "number": 101,
                    "merged": true,
                    "draft": false,
                    "title": "feat: issue 1",
                    "body": "Closes #1\n\n<!-- tsf-workitem: issue/1 -->",
                    "head": { "ref": "tsf/issue-1", "sha": "factory_sha_1" },
                    "base": { "ref": "main", "sha": "base0000" },
                    "labels": []
                }
            }),
        })
        .await
        .unwrap();

    // 2. PR #2 (`issue/2`): human `changes_requested` review -> factory rework -> merge -> `clean_human_merge = false`.
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-pr-2-changes-requested".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request_review".into(),
            received_at_ms: 1_780_200_110_000,
            payload: json!({
                "action": "submitted",
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "review": {
                    "id": 9001,
                    "state": "changes_requested",
                    "body": "Please fix error propagation"
                },
                "pull_request": {
                    "number": 102,
                    "draft": false,
                    "body": "Closes #2\n\n<!-- tsf-workitem: issue/2 -->",
                    "head": { "ref": "tsf/issue-2", "sha": "factory_sha_2" },
                    "base": { "ref": "main", "sha": "base0000" },
                    "labels": []
                }
            }),
        })
        .await
        .unwrap();
    {
        let g = ledger.lock().unwrap();
        let mut rework_run = g
            .get_run("01JCLEANMERGEIMPL000000002")
            .unwrap()
            .unwrap()
            .run;
        rework_run.run_ulid = "01JCLEANMERGEREWK000000002".into();
        rework_run.task = "rework".into();
        rework_run.epoch_id = 2;
        rework_run.head_sha = Some("factory_sha_2_v2".into());
        rework_run.started_at_ms = 1_780_200_115_000;
        rework_run.finished_at_ms = Some(1_780_200_116_000);
        g.upsert_run(&rework_run, None).unwrap();
    }
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-pr-2-merged".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            received_at_ms: 1_780_200_120_000,
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "pull_request": {
                    "number": 102,
                    "merged": true,
                    "draft": false,
                    "title": "feat: issue 2",
                    "body": "Closes #2\n\n<!-- tsf-workitem: issue/2 -->",
                    "head": { "ref": "tsf/issue-2", "sha": "factory_sha_2_v2" },
                    "base": { "ref": "main", "sha": "base0000" },
                    "labels": []
                }
            }),
        })
        .await
        .unwrap();

    // 3. PR #3 (`issue/3`): operator `/tsf rework` slash command -> factory rework -> merge -> `clean_human_merge = false`.
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-pr-3-slash-rework".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            received_at_ms: 1_780_200_130_000,
            payload: json!({
                "action": "created",
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "issue": {
                    "number": 3,
                    "state": "open",
                    "body": "Issue 3 body",
                    "labels": [{ "name": "tsf:ready" }]
                },
                "comment": {
                    "id": 7003,
                    "body": "/tsf rework tighten retry backoff"
                }
            }),
        })
        .await
        .unwrap();
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-pr-3-merged".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            received_at_ms: 1_780_200_140_000,
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "pull_request": {
                    "number": 103,
                    "merged": true,
                    "draft": false,
                    "title": "feat: issue 3",
                    "body": "Closes #3\n\n<!-- tsf-workitem: issue/3 -->",
                    "head": { "ref": "tsf/issue-3", "sha": "factory_sha_3" },
                    "base": { "ref": "main", "sha": "base0000" },
                    "labels": []
                }
            }),
        })
        .await
        .unwrap();

    // 4. PR #4 (`issue/4`): manual human fixup commit pushed (`head.sha` != factory `runs.head_sha`) -> `clean_human_merge = false`.
    processor
        .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
            delivery_guid: "guid-pr-4-merged-manual-fixup".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            received_at_ms: 1_780_200_150_000,
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" },
                "pull_request": {
                    "number": 104,
                    "merged": true,
                    "draft": false,
                    "title": "feat: issue 4",
                    "body": "Closes #4\n\n<!-- tsf-workitem: issue/4 -->",
                    "head": { "ref": "tsf/issue-4", "sha": "manual_human_fixup_sha_4" },
                    "base": { "ref": "main", "sha": "base0000" },
                    "labels": []
                }
            }),
        })
        .await
        .unwrap();

    let metrics = ledger
        .lock()
        .unwrap()
        .query_project_readiness_metrics("demo", true, true, true)
        .unwrap();
    assert_eq!(metrics.merged_delivery_prs, 4);
    assert_eq!(metrics.trailing_ready_for_review_prs, 4);
    assert_eq!(
        metrics.clean_human_merge_accepted_prs, 1,
        "only PR #1 merged cleanly without human changes_requested, /tsf rework, or manual fixup commits"
    );
}

#[tokio::test]
async fn autonomous_merge_executor_respects_repo_merge_method_rebase_merge_and_squash() {
    use tsf_policy::config::MergeMethod;

    for (repo_name, tsf_toml_merge_line, expected_method) in [
        ("repo-default", "", MergeMethod::Rebase),
        ("repo-rebase", r#"merge_method = "rebase""#, MergeMethod::Rebase),
        ("repo-merge", r#"merge_method = "merge""#, MergeMethod::Merge),
        ("repo-squash", r#"merge_method = "squash""#, MergeMethod::Squash),
    ] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(
            state_dir.join("projects.toml"),
            format!(
                r#"
version = 1
[[projects]]
project_id = "{repo_name}"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "{repo_name}"
role = "primary"
"#
            ),
        )
        .unwrap();

        let seed = tmp.path().join("seed");
        fs::create_dir_all(&seed).unwrap();
        let run_git = |dir: &std::path::Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@e.com")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@e.com")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(&seed, &["init", "--initial-branch=main"]);
        fs::write(
            seed.join(".tsf.toml"),
            format!(
                r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 25
[git]
base_branch = "main"
branch_prefix = "tsf/"
{tsf_toml_merge_line}
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#
            ),
        )
        .unwrap();
        run_git(&seed, &["add", "."]);
        run_git(&seed, &["commit", "-m", "init"]);
        let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);

        let mirror_path = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(&state_dir)
            .repo_mirror_path("mikeacjones", repo_name)
            .unwrap();
        fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
        run_git(
            tmp.path(),
            &[
                "clone",
                "--bare",
                seed.to_str().unwrap(),
                mirror_path.to_str().unwrap(),
            ],
        );

        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let gh = Arc::new(MockGitHubSurface {
            pr_draft: Mutex::new(false),
            pr_mergeable: Mutex::new(Some(true)),
            pr_head_ref: Mutex::new("tsf/issue-76-merge".into()),
            pr_head_sha: Mutex::new("head_sha_7676".into()),
            pr_base_sha: Mutex::new(base_sha.clone()),
            pr_body: Mutex::new("Delivery PR".into()),
            ..Default::default()
        });
        let executor = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
            state_dir: state_dir.clone(),
            ledger,
            github: Arc::clone(&gh) as Arc<dyn HumanSurface>,
            trigger_client: None,
        });

        let out = executor
            .execute_autonomous_merge(ExecuteAutonomousMergeInput {
                run_id: RunId::from_parts(1_780_300_000_000, 1),
                workitem_id: format!("workitem/mikeacjones/{repo_name}/issue/76"),
                project_id: repo_name.into(),
                owner: "mikeacjones".into(),
                repo: repo_name.into(),
                pr_number: 76,
                issue_number: Some(76),
                head_sha: "head_sha_7676".into(),
                base_sha,
                head_branch_hint: Some("tsf/issue-76-merge".into()),
                epoch_id: 1,
                force_human_merge: false,
                operator_login: "mikeacjones".into(),
            })
            .await
            .unwrap();
        assert!(matches!(
            out.disposition,
            AutonomousMergeDisposition::Merged { .. }
        ));
        let merges = gh.squash_merges.lock().unwrap();
        assert_eq!(merges.len(), 1);
        assert_eq!(
            merges[0].1.merge_method,
            Some(expected_method),
            "repo {repo_name} expected merge_method {expected_method:?}"
        );
    }
}

#[tokio::test]
async fn autonomous_merge_http_405_repo_merge_policy_returns_config_error_not_merge_conflict() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    write_autonomous_projects_toml(&state_dir);

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let gh = Arc::new(MockGitHubSurface {
        pr_draft: Mutex::new(false),
        pr_mergeable: Mutex::new(Some(true)),
        pr_head_ref: Mutex::new("tsf/issue-20-blood".into()),
        pr_head_sha: Mutex::new("head_sha_2020".into()),
        pr_base_sha: Mutex::new("base_sha_1010".into()),
        pr_body: Mutex::new("Delivery PR".into()),
        ..Default::default()
    });

    let executor = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: state_dir.clone(),
        ledger,
        github: Arc::clone(&gh) as Arc<dyn HumanSurface>,
        trigger_client: None,
    });

    let make_input = |seq: u128| ExecuteAutonomousMergeInput {
        run_id: RunId::from_parts(1_780_400_000_000, seq),
        workitem_id: "workitem/mikeacjones/demo/issue/20".into(),
        project_id: "demo".into(),
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        pr_number: 30,
        issue_number: Some(20),
        head_sha: "head_sha_2020".into(),
        base_sha: "base_sha_1010".into(),
        head_branch_hint: Some("tsf/issue-20-blood".into()),
        epoch_id: 1,
        force_human_merge: false,
        operator_login: "mikeacjones".into(),
    };

    // 1. HTTP 405 "Rebase merges are not allowed on this repository." -> non-retryable repo-config
    //    error naming `allow_rebase_merge`, NEVER `AutonomousMergeDisposition::MergeConflict`!
    *gh.merge_outcome_override.lock().unwrap() = Some(SquashMergePullRequestOutcome::NotMergeable {
        status: 405,
        message: "Rebase merges are not allowed on this repository.".into(),
    });
    let err = executor
        .execute_autonomous_merge(make_input(1))
        .await
        .expect_err("HTTP 405 repo merge-method refusal must NOT return Ok(MergeConflict)");
    let err_msg = match err {
        temporalio_sdk::activities::ActivityError::Application(app) => {
            assert!(
                app.is_non_retryable(),
                "repo merge-method policy refusal must be non-retryable"
            );
            app.to_string()
        }
        other => panic!("expected ActivityError::Application, got: {other:?}"),
    };
    assert!(
        err_msg.contains("allow_rebase_merge"),
        "expected error to name `allow_rebase_merge`, got: {err_msg}"
    );
    assert!(
        err_msg.contains("not a merge conflict"),
        "expected error to explain this is a repo configuration error, got: {err_msg}"
    );

    // 2. Squash & merge-commit policy refusals also return clear repo-config errors.
    for (seq, msg, expected_setting) in [
        (
            2,
            "Squash merges are not allowed on this repository.",
            "allow_squash_merge",
        ),
        (
            3,
            "Merge commits are not allowed on this repository.",
            "allow_merge_commit",
        ),
    ] {
        *gh.merge_outcome_override.lock().unwrap() =
            Some(SquashMergePullRequestOutcome::NotMergeable {
                status: 405,
                message: msg.into(),
            });
        let err = executor
            .execute_autonomous_merge(make_input(seq))
            .await
            .expect_err("HTTP 405 policy refusal must return Err");
        let err_msg = match err {
            temporalio_sdk::activities::ActivityError::Application(app) => {
                assert!(
                    app.is_non_retryable(),
                    "repo merge-method policy refusal must be non-retryable"
                );
                app.to_string()
            }
            other => panic!("expected ActivityError::Application, got: {other:?}"),
        };
        assert!(
            err_msg.contains(expected_setting),
            "expected `{expected_setting}` in error for `{msg}`, got: {err_msg}"
        );
    }

    // 3. Real HTTP 405 "Pull Request is not mergeable" STILL maps to MergeConflict!
    *gh.merge_outcome_override.lock().unwrap() = Some(SquashMergePullRequestOutcome::NotMergeable {
        status: 405,
        message: "Pull Request is not mergeable".into(),
    });
    let conflict_405 = executor
        .execute_autonomous_merge(make_input(4))
        .await
        .expect("HTTP 405 Pull Request is not mergeable must still map to MergeConflict");
    assert!(
        matches!(
            conflict_405.disposition,
            AutonomousMergeDisposition::MergeConflict { ref detail, .. }
                if detail.contains("HTTP 405: Pull Request is not mergeable")
        ),
        "unexpected disposition for real 405 conflict: {:?}",
        conflict_405.disposition
    );

    // 4. HTTP 409 and HTTP 422 conflicts remain completely intact.
    for (seq, status, msg) in [
        (5, 409, "Merge conflict"),
        (6, 422, "Update is not a fast forward"),
    ] {
        *gh.merge_outcome_override.lock().unwrap() =
            Some(SquashMergePullRequestOutcome::NotMergeable {
                status,
                message: msg.into(),
            });
        let conflict = executor
            .execute_autonomous_merge(make_input(seq))
            .await
            .expect("HTTP 409/422 conflict must still map to MergeConflict");
        assert!(
            matches!(
                conflict.disposition,
                AutonomousMergeDisposition::MergeConflict { .. }
            ),
            "expected MergeConflict for HTTP {status} {msg}, got: {:?}",
            conflict.disposition
        );
    }
}
