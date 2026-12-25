use std::collections::VecDeque;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowStartOptions};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::adversarial::AdversarialStage1Executor;
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::check::{CheckEffectsPublisher, CheckRunExecutor};
use tsf_activities::review::{ReviewContextFetcher, ReviewEffectsPublisher};
use tsf_activities::scout_retro::{
    DisposableRunnerRetroBaseSweep, LiveScoutRetroConfig, LiveScoutRetroExecutor,
    RetroBaseSweepRequest, RetroBaseSweepRunner,
};
use tsf_activities::webhook::{
    IncomingWebhookDelivery, StaticProjectsProvider, TemporalTriggerClient, WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    CheckRunResponse, CreateCheckRunRequest, CreatePullRequestRequest, GitHubError, HumanSurface,
    OpsIssueSummary, PullRequestInfo,
};
use tsf_adapters::github_inception::InceptionIssueSummary;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{EventInsert, RunsLedger, TicketDedupeRow};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{CheckTier, ProjectsConfig, RunnerPool, ScheduledTicketPolicy};
use tsf_policy::contract::{ContractCheck, VerificationContract, parse_verification_contract};
use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, ProposedTicket, ReviewVerdictProposal,
    RunProposal, ScoutReportProposal, ScoutStatus,
};
use tsf_policy::readiness::{
    RETRO_FORCE_HUMAN_MERGE_MARKER, SCOUT_DEDUPE_SOURCE_KIND, render_retro_latent_ticket_marker,
};
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAdversarialStage1Input, ExecuteAdversarialStage1Output,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchReviewContextInput, FetchReviewContextOutput, PublishCheckEffectsInput,
    PublishCheckEffectsOutput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledRetroInput, ScheduledScoutInput, ScheduledTaskKind, ScheduledTriggerInput,
    ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::WorkItemWorkflow;
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

#[derive(Debug, Clone)]
struct RecordedIssue {
    number: u64,
    title: String,
    body: String,
    labels: Vec<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct RecordedComment {
    issue_number: u64,
    body: String,
}

#[derive(Debug, Clone)]
struct RecordedPr {
    info: PullRequestInfo,
    open: bool,
}

#[derive(Default)]
struct MockScoutRetroGitHub {
    issues: Mutex<Vec<RecordedIssue>>,
    comments: Mutex<Vec<RecordedComment>>,
    prs: Mutex<Vec<RecordedPr>>,
    undrafted: Mutex<Vec<String>>,
    review_requests: Mutex<Vec<(u64, Vec<String>)>>,
}

impl HumanSurface for MockScoutRetroGitHub {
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
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.issues.lock().unwrap();
            let num = 101 + guard.len() as u64;
            guard.push(RecordedIssue {
                number: num,
                title: title.to_string(),
                body: body.to_string(),
                labels: labels.to_vec(),
            });
            Ok(num)
        })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.comments.lock().unwrap().push(RecordedComment {
                issue_number,
                body: body.to_string(),
            });
            Ok(())
        })
    }

    fn create_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_or_pr_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.comments.lock().unwrap();
            let id = 500 + guard.len() as u64;
            guard.push(RecordedComment {
                issue_number: issue_or_pr_number,
                body: body.to_string(),
            });
            Ok(id)
        })
    }

    fn list_repo_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _per_page: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionIssueSummary>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            let guard = self.issues.lock().unwrap();
            Ok(guard
                .iter()
                .map(|i| InceptionIssueSummary {
                    number: i.number,
                    title: i.title.clone(),
                    body: i.body.clone(),
                    html_url: None,
                    labels: i.labels.clone(),
                })
                .collect())
        })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.prs.lock().unwrap();
            let number = 201 + guard.len() as u64;
            let info = PullRequestInfo {
                number,
                title: req.title.clone(),
                body: req.body.clone(),
                draft: req.draft,
                html_url: Some(format!("https://github.com/{owner}/{repo}/pull/{number}")),
                head_ref: req.head.clone(),
                head_sha: "head-sha-retro".into(),
                base_ref: req.base.clone(),
                base_sha: "base-sha-retro".into(),
            };
            guard.push(RecordedPr {
                info: info.clone(),
                open: true,
            });
            Ok(info)
        })
    }

    fn list_open_prs_matching_branch_prefix<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        branch_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PullRequestInfo>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.prs.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|p| p.open && p.info.head_ref.starts_with(branch_prefix))
                .map(|p| p.info.clone())
                .collect())
        })
    }

    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        Box::pin(async {
            Ok(CheckRunResponse {
                id: 9001,
                html_url: None,
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _workitem_id: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(9002) })
    }

    fn mark_pull_request_ready_for_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_node_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.undrafted.lock().unwrap().push(pr_node_id.to_string());
            Ok(())
        })
    }

    fn request_pull_request_reviewers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
        reviewers: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.review_requests
                .lock()
                .unwrap()
                .push((pr_number, reviewers.to_vec()));
            Ok(())
        })
    }
}

type AgentResponseFn = Box<dyn Fn(&ExecuteAgentRunInput) -> ExecuteAgentRunOutput + Send>;

struct ScriptedAgentExecutor {
    responses: Mutex<VecDeque<AgentResponseFn>>,
    observed_inputs: Mutex<Vec<ExecuteAgentRunInput>>,
}

impl ScriptedAgentExecutor {
    fn new(fns: Vec<AgentResponseFn>) -> Self {
        Self {
            responses: Mutex::new(fns.into()),
            observed_inputs: Mutex::new(Vec::new()),
        }
    }
}

impl AgentRunExecutor for ScriptedAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.observed_inputs.lock().unwrap().push(input.clone());
            let next_fn = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra ExecuteAgentRun call");
            Ok(next_fn(&input))
        })
    }
}

struct AlwaysPassCheckExecutor;
impl CheckRunExecutor for AlwaysPassCheckExecutor {
    fn execute_check<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: true,
                check_config_sha: "cfg-sha".into(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "ok".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 25,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1000,
                finished_at_ms: 1025,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: None,
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
            })
        })
    }
}

struct AlwaysPassAdversarialExecutor;
impl AdversarialStage1Executor for AlwaysPassAdversarialExecutor {
    fn execute_adversarial_stage1<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAdversarialStage1Input,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAdversarialStage1Output, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            Ok(ExecuteAdversarialStage1Output {
                run_id: input.run_id,
                passed: true,
                evaluated_change_kind: ChangeKind::Chore,
                untested_exempt: true,
                base_executed_tests: Some(4),
                head_executed_tests: Some(4),
                red_on_base_exit_code: None,
                red_on_base_classification: None,
                deleted_assertions: Vec::new(),
                newly_added_skips: Vec::new(),
                transplanted_test_paths: Vec::new(),
                expect_fail_on_base_results: Vec::new(),
                summary: "Stage-1 adversarial clean".into(),
                failure_reasons: Vec::new(),
                raw_excerpt: "ok".into(),
                force_human_merge: true,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                archive_path: None,
                duration_ms: 20,
                started_at_ms: 0,
                finished_at_ms: 0,
                stage2_required: false,
                stage2_ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
            })
        })
    }
}

struct NoopCheckPublisher;
impl CheckEffectsPublisher for NoopCheckPublisher {
    fn lookup_base_check_cache<'a>(
        &'a self,
        _input: tsf_workflows::activities::LookupBaseCheckCacheInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<tsf_policy::triage::BaseCheckResult>, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(None) })
    }

    fn publish_check_effects<'a>(
        &'a self,
        input: PublishCheckEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishCheckEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(PublishCheckEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(701),
                ledger_recorded: true,
                base_cache_written: false,
                pinned_comment_id: Some(702),
            })
        })
    }
}

struct SimpleReviewHarness {
    github: Arc<MockScoutRetroGitHub>,
}

impl ReviewContextFetcher for SimpleReviewHarness {
    fn fetch_review_context<'a>(
        &'a self,
        input: FetchReviewContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReviewContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(FetchReviewContextOutput {
                pr_number: input.pr_number,
                pr_node_id: format!("PR_node_{}", input.pr_number),
                pr_title: "Retro PR".into(),
                pr_state: "open".into(),
                pr_is_draft: true,
                has_tsf_review_label: false,
                head_branch: "tsf/retro-test".into(),
                head_sha: input.head_sha_hint.unwrap_or_else(|| "retrohead201".into()),
                base_branch: "main".into(),
                base_sha: input.base_sha_hint.unwrap_or_else(|| "base000".into()),
                changed_paths: vec![".tsf.toml".into()],
                has_tsf_toml_diff: true,
                prompt_packet_md: "# Cold Review".into(),
                broker_context: BrokerContextSnapshot::default(),
                contract_sha256: None,
                verification_contract: None,
            })
        })
    }
}

impl ReviewEffectsPublisher for SimpleReviewHarness {
    fn publish_review_effects<'a>(
        &'a self,
        input: PublishReviewEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishReviewEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut marked_ready = false;
            let mut requested = false;
            if let tsf_workflows::activities::ReviewEffectKind::Verdict {
                handoff_to_human_review,
                operator_login,
                ..
            } = &input.effect
                && *handoff_to_human_review
            {
                let _ = self
                    .github
                    .mark_pull_request_ready_for_review(
                        &input.owner,
                        &input.repo,
                        &format!("PR_node_{}", input.pr_number),
                    )
                    .await;
                let _ = self
                    .github
                    .request_pull_request_reviewers(
                        &input.owner,
                        &input.repo,
                        input.pr_number,
                        std::slice::from_ref(operator_login),
                    )
                    .await;
                marked_ready = true;
                requested = true;
            }
            Ok(PublishReviewEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(801),
                conclusion: Some(tsf_policy::fault::CheckRunConclusion::Success),
                review_id: Some(802),
                undrafted: marked_ready,
                review_requested: requested,
                merge_conflict: false,
                pinned_comment_id: Some(803),
            })
        })
    }
}

fn sample_contract() -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "drift-unit".into(),
            cmd: "true".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["Validates new upstream field".into()],
    }
}

fn init_local_git_remote_and_mirror(
    temp_dir: &Path,
    state_dir: &Path,
    owner: &str,
    repo: &str,
) -> (String, String) {
    let remote_bare = temp_dir.join("remote-origin.git");
    let work = temp_dir.join("seed-work");
    std::fs::create_dir_all(&work).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    std::fs::create_dir_all(work.join(".tsf/scouts")).unwrap();
    std::fs::create_dir_all(work.join("src")).unwrap();
    std::fs::write(
        work.join(".tsf.toml"),
        r#"version = 1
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
[[schedules]]
name = "weekly-sdk-core-drift"
cron = "0 9 * * 1"
timezone = "America/New_York"
task = "scout"
prompt_file = ".tsf/scouts/sdk-core-drift.md"
pool = "linux-standard"
"#,
    )
    .unwrap();
    std::fs::write(
        work.join(".tsf/scouts/sdk-core-drift.md"),
        "Check upstream temporalio/sdk-core releases for protocol drift.\n",
    )
    .unwrap();
    std::fs::write(work.join("src/worker.zig"), "pub fn poll() void {}\n").unwrap();

    for args in [
        &["config", "user.name", "Michael Jones"][..],
        &[
            "config",
            "user.email",
            "mikeacjones@users.noreply.github.com",
        ],
        &["add", "."],
        &["commit", "-m", "initial seed"],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&work)
                .status()
                .unwrap()
                .success()
        );
    }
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

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    let sync = mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: owner.into(),
            repo: repo.into(),
            remote_url: remote_url.clone(),
            auth: GitAuth::None,
            extra_refspecs: Vec::new(),
            target_rev: None,
        })
        .unwrap();
    (remote_url, sync.head_sha)
}

fn create_retro_bundle(
    temp_dir: &Path,
    remote_url: &str,
    check_script_body: &str,
) -> std::path::PathBuf {
    let clone_dir = temp_dir.join("retro-agent-work");
    assert!(
        Command::new("git")
            .args(["clone", remote_url])
            .arg(&clone_dir)
            .status()
            .unwrap()
            .success()
    );
    std::fs::create_dir_all(clone_dir.join("scripts")).unwrap();
    let script_path = clone_dir.join("scripts/check-errdefer.sh");
    std::fs::write(&script_path, check_script_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        clone_dir.join(".tsf.toml"),
        r#"version = 1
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
[[checks]]
name = "errdefer-lint"
tier = "hermetic"
cmd = "sh scripts/check-errdefer.sh"
"#,
    )
    .unwrap();
    std::fs::write(
        clone_dir.join("src/worker.zig"),
        "pub fn poll() void { errdefer {}; }\n",
    )
    .unwrap();
    for args in [
        &["config", "user.name", "Retro Agent"][..],
        &["config", "user.email", "agent@example.invalid"],
        &["add", "."],
        &["commit", "-m", "chore(retro): enforce errdefer lint check"],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&clone_dir)
                .status()
                .unwrap()
                .success()
        );
    }
    let bundle_path = temp_dir.join("workspace-temporal-sdk-zig.bundle");
    assert!(
        Command::new("git")
            .args(["bundle", "create"])
            .arg(&bundle_path)
            .arg("HEAD")
            .current_dir(&clone_dir)
            .status()
            .unwrap()
            .success()
    );
    bundle_path
}

#[tokio::test]
async fn scheduled_scout_end_to_end_enforces_noop_zero_noise_two_layer_dedupe_clamping_and_daily_cap()
 {
    let temp = TempDir::new().unwrap();
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let (remote_url, _base_sha) = init_local_git_remote_and_mirror(
        temp.path(),
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
    );

    // Start with `scheduled_ticket_policy = "auto_ready"` and `max_scheduled_runs_per_day = 3`.
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 3
scheduled_ticket_policy = "auto_ready"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        state_dir.join("projects.toml"),
        projects.to_toml_string().unwrap(),
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let github = Arc::new(MockScoutRetroGitHub::default());
    // Seed an existing open issue #42 on GitHub to trigger Layer-2 similarity downgrade!
    github.issues.lock().unwrap().push(RecordedIssue {
        number: 42,
        title: "Support NexusOperation cancellation token framing in Zig worker".into(),
        body: "Track `NexusOperation` cancellation framing.".into(),
        labels: vec!["tsf:ready".into()],
    });
    // Seed completed version-pinned key `sdk-core:v1.4.0` and tombstoned `sdk-core:v1.3.0`.
    {
        let guard = ledger.lock().unwrap();
        guard
            .upsert_ticket_dedupe(&TicketDedupeRow {
                project_id: "temporal-sdk-zig".into(),
                source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                dedupe_key: "sdk-core:v1.4.0".into(),
                issue_number: 30,
                issue_state: "completed".into(),
                evidence_sha256: "old-ev-14".into(),
                last_supplemented_at_ms: None,
                created_at_ms: 1_000,
            })
            .unwrap();
        guard
            .upsert_ticket_dedupe(&TicketDedupeRow {
                project_id: "temporal-sdk-zig".into(),
                source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                dedupe_key: "sdk-core:v1.3.0".into(),
                issue_number: 29,
                issue_state: "not_planned".into(),
                evidence_sha256: "old-ev-13".into(),
                last_supplemented_at_ms: None,
                created_at_ms: 900,
            })
            .unwrap();
    }

    let agent_exec = Arc::new(ScriptedAgentExecutor::new(vec![
        // Run 1: ScoutReport::Noop -> zero GitHub noise, cursor updated!
        Box::new(|inp| ExecuteAgentRunOutput {
            run_id: inp.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            observed_model_family: None,
            rebind_cli_slot: None,
            proposal: Some(RunProposal::ScoutReport(ScoutReportProposal {
                status: ScoutStatus::Noop,
                reason: Some("No upstream sdk-core tags since v1.4.0".into()),
                tickets: vec![],
                next_cursor_json: Some(r#"{"last_tag":"v1.4.0"}"#.into()),
            })),
            failure_bucket: None,
            fault_code: None,
            error_detail: None,
            quota_exhausted_reset_ms: None,
            runner_failure: None,
            disk_floor_refused: None,
            bundle_path: None,
            proposal_path: None,
            transcript_path: None,
            hooks_path: None,
            manifest_path: None,
            staged_artifact_ids: vec![],
            discoveries_recorded: 0,
            num_turns: 2,
            usage: UsageStats::default(),
            duration_ms: 500,
            started_at_ms: 0,
            finished_at_ms: 0,
        }),
        // Run 2: Proposes 2 tickets:
        // - `sdk-core:v1.5.0`: unique -> gets `tsf:ready` (AutoReady project policy, no schedule clamp)
        // - `sdk-core:v1.5.0:nexus`: collides with open issue #42 -> Layer-2 downgrades to `tsf:intake` (`possible-duplicate-of #42`)!
        Box::new(|inp| ExecuteAgentRunOutput {
            run_id: inp.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            observed_model_family: None,
            rebind_cli_slot: None,
            proposal: Some(RunProposal::ScoutReport(ScoutReportProposal {
                status: ScoutStatus::ProposeTickets,
                reason: None,
                tickets: vec![
                    ProposedTicket {
                        dedupe_key: "sdk-core:v1.5.0".into(),
                        title: "Adopt sdk-core v1.5.0 Priority fairness metadata".into(),
                        body_md: "Upstream tag v1.5.0 added task queue fairness metadata.".into(),
                        labels: vec!["upstream".into()],
                        contract: sample_contract(),
                    },
                    ProposedTicket {
                        dedupe_key: "sdk-core:v1.5.0:nexus".into(),
                        title: "Support NexusOperation cancellation token framing in worker".into(),
                        body_md: "Handle `NexusOperation` cancellation framing.".into(),
                        labels: vec![],
                        contract: sample_contract(),
                    },
                ],
                next_cursor_json: Some(r#"{"last_tag":"v1.5.0"}"#.into()),
            })),
            failure_bucket: None,
            fault_code: None,
            error_detail: None,
            quota_exhausted_reset_ms: None,
            runner_failure: None,
            disk_floor_refused: None,
            bundle_path: None,
            proposal_path: None,
            transcript_path: None,
            hooks_path: None,
            manifest_path: None,
            staged_artifact_ids: vec![],
            discoveries_recorded: 0,
            num_turns: 3,
            usage: UsageStats::default(),
            duration_ms: 800,
            started_at_ms: 0,
            finished_at_ms: 0,
        }),
        // Run 3: Re-proposes open `sdk-core:v1.5.0` (unchanged), completed version-pinned `sdk-core:v1.4.0`,
        // and tombstoned `sdk-core:v1.3.0`, PLUS 1 new ticket with schedule override `Intake` clamping AutoReady -> tsf:intake!
        Box::new(|inp| ExecuteAgentRunOutput {
            run_id: inp.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            observed_model_family: None,
            rebind_cli_slot: None,
            proposal: Some(RunProposal::ScoutReport(ScoutReportProposal {
                status: ScoutStatus::ProposeTickets,
                reason: None,
                tickets: vec![
                    ProposedTicket {
                        dedupe_key: "sdk-core:v1.4.0".into(),
                        title: "Re-propose already completed v1.4.0".into(),
                        body_md: "Brand new wording that must still skip version-pinned completed!"
                            .into(),
                        labels: vec![],
                        contract: sample_contract(),
                    },
                    ProposedTicket {
                        dedupe_key: "sdk-core:v1.3.0".into(),
                        title: "Re-propose not_planned v1.3.0".into(),
                        body_md: "Must skip tombstoned not_planned!".into(),
                        labels: vec![],
                        contract: sample_contract(),
                    },
                    ProposedTicket {
                        dedupe_key: "sdk-core:v1.5.1".into(),
                        title: "Adopt sdk-core v1.5.1 gRPC keepalive defaults".into(),
                        body_md: "Upstream v1.5.1 tuned default gRPC keepalive ping timers.".into(),
                        labels: vec!["tsf:ready".into()],
                        contract: sample_contract(),
                    },
                ],
                next_cursor_json: Some(r#"{"last_tag":"v1.5.1"}"#.into()),
            })),
            failure_bucket: None,
            fault_code: None,
            error_detail: None,
            quota_exhausted_reset_ms: None,
            runner_failure: None,
            disk_floor_refused: None,
            bundle_path: None,
            proposal_path: None,
            transcript_path: None,
            hooks_path: None,
            manifest_path: None,
            staged_artifact_ids: vec![],
            discoveries_recorded: 0,
            num_turns: 3,
            usage: UsageStats::default(),
            duration_ms: 750,
            started_at_ms: 0,
            finished_at_ms: 0,
        }),
    ]));

    let secret_store = Arc::new(InMemorySecretStore::new());
    let scout_retro_exec = Arc::new(LiveScoutRetroExecutor::new(LiveScoutRetroConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&github) as Arc<dyn HumanSurface>,
        secret_store,
        signing_key_account: "github-ssh-signing-ed25519".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "mikeacjones@users.noreply.github.com".into(),
        git_remote_base_url: Some(remote_url),
        sweep_runner: None,
    }));

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_impl = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_scout_retro_executor(scout_retro_exec);
    let runner_impl = RunnerActivitiesImpl::default()
        .with_agent_executor(Arc::clone(&agent_exec) as Arc<dyn AgentRunExecutor>);

    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<ScheduledTriggerWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_activities(orch_impl)
            .build(),
    )
    .unwrap();
    let mut linux_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(runner_impl)
            .build(),
    )
    .unwrap();
    let orch_sh = orch_worker.shutdown_handle();
    let linux_sh = linux_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let mut o_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let mut l_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            // Start CapacityCoordinatorWorkflow
            let _ = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let mk_scout_input =
                |override_policy: Option<ScheduledTicketPolicy>| ScheduledTriggerInput {
                    schedule_name: "weekly-sdk-core-drift".into(),
                    project_id: "temporal-sdk-zig".into(),
                    task_kind: ScheduledTaskKind::Scout(ScheduledScoutInput {
                        owner: "mikeacjones".into(),
                        repo: "temporal-sdk-zig".into(),
                        prompt_file: ".tsf/scouts/sdk-core-drift.md".into(),
                        pool: RunnerPool::LinuxStandard,
                        ticket_policy: override_policy,
                        manual_trigger: false,
                    }),
                    timing: WorkflowTimingConfig::fast_test(),
                };

            // 1. Run 1: NoOp -> zero GitHub issues created, scout_cursors updated!
            let h1 = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    mk_scout_input(None),
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/temporal-sdk-zig/weekly-sdk-core-drift-t1",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out1 = h1.get_result(Default::default()).await.unwrap();
            assert!(out1.succeeded);
            assert!(!out1.skipped);
            assert!(out1.child_workflow_id.starts_with("run/"));
            assert_eq!(
                github.issues.lock().unwrap().len(),
                1,
                "only pre-seeded #42 must exist on NoOp"
            );
            assert!(github.comments.lock().unwrap().is_empty());
            let cursor1 = ledger
                .lock()
                .unwrap()
                .get_scout_cursor("temporal-sdk-zig", "weekly-sdk-core-drift")
                .unwrap()
                .expect("cursor written");
            assert_eq!(cursor1.cursor_json, r#"{"last_tag":"v1.4.0"}"#);
            assert_eq!(cursor1.last_outcome, "noop");

            // 2. Run 2: Proposes 2 tickets -> 1 created as `tsf:ready`, 1 downgraded by Layer-2 to `tsf:intake` (`possible-duplicate-of #42`)!
            let h2 = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    mk_scout_input(None),
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/temporal-sdk-zig/weekly-sdk-core-drift-t2",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out2 = h2.get_result(Default::default()).await.unwrap();
            assert!(out2.succeeded);
            assert_eq!(out2.created_issue_numbers.len(), 2);
            {
                let issues = github.issues.lock().unwrap();
                assert_eq!(issues.len(), 3); // #42 + 2 newly filed
                let unique_iss = &issues[1];
                assert!(unique_iss.labels.contains(&"tsf:ready".to_string()));
                assert!(
                    parse_verification_contract(&unique_iss.body)
                        .unwrap()
                        .is_some()
                );

                let downgraded_iss = &issues[2];
                assert!(downgraded_iss.labels.contains(&"tsf:intake".to_string()));
                assert!(!downgraded_iss.labels.contains(&"tsf:ready".to_string()));
                assert!(downgraded_iss.body.contains("possible-duplicate-of #42"));
            }

            // 3. Run 3: Schedule override `Intake` clamps `v1.5.1` downward to `tsf:intake`, while
            //    completed `v1.4.0` and tombstoned `v1.3.0` are skipped by Layer-1!
            let h3 = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    mk_scout_input(Some(ScheduledTicketPolicy::Intake)),
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/temporal-sdk-zig/weekly-sdk-core-drift-t3",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out3 = h3.get_result(Default::default()).await.unwrap();
            assert!(out3.succeeded);
            assert_eq!(out3.created_issue_numbers.len(), 1);
            {
                let issues = github.issues.lock().unwrap();
                assert_eq!(issues.len(), 4);
                let clamped_iss = &issues[3];
                assert_eq!(clamped_iss.labels, vec!["tsf:intake".to_string()]);
            }

            // 4. Run 4: Exceeds `max_scheduled_runs_per_day = 3` -> skipped without calling ExecuteAgentRun!
            let h4 = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    mk_scout_input(None),
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/temporal-sdk-zig/weekly-sdk-core-drift-t4",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let out4 = h4.get_result(Default::default()).await.unwrap();
            assert!(out4.succeeded);
            assert!(out4.skipped, "4th scheduled run in 24h must skip at cap=3");
            assert_eq!(agent_exec.observed_inputs.lock().unwrap().len(), 3);

            linux_sh();
            orch_sh();
            let _ = (&mut l_task).await;
            let _ = (&mut o_task).await;
        })
        .await;
}

#[tokio::test]
async fn retro_1_in_10_watermark_base_branch_sweep_and_force_human_merge_on_autonomous_squash_project()
 {
    let temp = TempDir::new().unwrap();
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let (remote_url, _base_sha) = init_local_git_remote_and_mirror(
        temp.path(),
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
    );
    let retro_bundle = create_retro_bundle(
        temp.path(),
        &remote_url,
        "#!/bin/sh\ngrep -q 'errdefer' src/worker.zig\n",
    );

    // Configure an `autonomous_squash` Project to prove Retro PRs STILL enforce `force_human_merge = true`!
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "auto_ready"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        state_dir.join("projects.toml"),
        projects.to_toml_string().unwrap(),
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    // Seed 2 recurring `review-finding@1` events (`>= 2` occurrences) in `runs-ledger.db`.
    {
        let guard = ledger.lock().unwrap();
        for (i, path) in [(1, "src/worker.zig"), (2, "src/client.zig")] {
            guard
                .append_event(&EventInsert {
                    project_id: "temporal-sdk-zig".into(),
                    channel_path: "temporal-sdk-zig/prs".into(),
                    thread_id: format!("workitem/mikeacjones/temporal-sdk-zig/issue/{i}"),
                    workitem_id: Some(format!("workitem/mikeacjones/temporal-sdk-zig/issue/{i}")),
                    run_ulid: None,
                    block_schema: "review-finding@1".into(),
                    actionable: true,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: json!({
                        "severity": "blocking",
                        "repo": "mikeacjones/temporal-sdk-zig",
                        "path": path,
                        "message": format!("Missing `errdefer` cleanup on worker poll line {}", i * 12),
                    })
                    .to_string(),
                    created_at_ms: 1_000 + i,
                })
                .unwrap();
        }
    }

    let secret_store = Arc::new(InMemorySecretStore::new());
    let generated_key = generate_ed25519_signing_key("tsf-test-retro").unwrap();
    secret_store
        .set_secret(
            "github-ssh-signing-ed25519",
            generated_key.private_key_openssh_pem.as_bytes(),
        )
        .unwrap();

    let github = Arc::new(MockScoutRetroGitHub::default());
    let latent_ticket = ProposedTicket {
        dedupe_key: "retro:errdefer-lint:legacy-client".into(),
        title: "Remediate latent missing errdefer in legacy client transport".into(),
        body_md: "Found during Retro base_branch sweep of `scripts/check-errdefer.sh`.".into(),
        labels: vec![],
        contract: sample_contract(),
    };
    let latent_marker = render_retro_latent_ticket_marker(&latent_ticket);
    let bundle_path_str = retro_bundle.display().to_string();

    let agent_exec = Arc::new(ScriptedAgentExecutor::new(vec![
        // 1. Retro agent Run (`heavy` tier, P4 lease)
        Box::new(move |inp| {
            assert_eq!(inp.role, AgentTaskRole::Retro);
            assert_eq!(inp.tier, RoutingTier::Heavy);
            ExecuteAgentRunOutput {
                run_id: inp.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-carbon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                    pr_title: "chore(retro): retire missing errdefer defect class into check".into(),
                    summary_md: "Adds `scripts/check-errdefer.sh` to `.tsf.toml` `[[checks]]` and sweeps `base_branch`.".into(),
                    evidence_md: format!("Swept `main` cleanly.\n\n{latent_marker}"),
                    merge_danger_md: "Low; additive deterministic lint check.".into(),
                    change_kind: ChangeKind::Chore,
                    review_replies: vec![],
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some(bundle_path_str.clone()),
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 4,
                usage: UsageStats::default(),
                duration_ms: 1_500,
                started_at_ms: 1_770_000_100_000,
                finished_at_ms: 1_770_000_101_500,
            }
        }),
        // 2. Cold AutomatedReview on the opened `tsf/retro-*` PR -> clean verdict!
        Box::new(|inp| {
            assert_eq!(inp.role, AgentTaskRole::AutomatedReview);
            ExecuteAgentRunOutput {
                run_id: inp.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::ReviewVerdict(ReviewVerdictProposal {
                    blocking: vec![],
                    judgement_calls: vec![],
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 300,
                started_at_ms: 1_770_000_102_000,
                finished_at_ms: 1_770_000_102_300,
            }
        }),
    ]));

    let sweep_guest_dir = temp.path().join("retro-sweep-guest");
    let mock_sweep_runner = Arc::new(RecordingDisposableSweepRunner::new(sweep_guest_dir));
    let scout_retro_exec = Arc::new(LiveScoutRetroExecutor::new(LiveScoutRetroConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&github) as Arc<dyn HumanSurface>,
        secret_store,
        signing_key_account: "github-ssh-signing-ed25519".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "mikeacjones@users.noreply.github.com".into(),
        git_remote_base_url: Some(remote_url),
        sweep_runner: Some(Arc::new(DisposableRunnerRetroBaseSweep::new(
            Arc::clone(&mock_sweep_runner) as Arc<dyn tsf_adapters::runner::Runner>,
        ))),
    }));

    let review_harness = Arc::new(SimpleReviewHarness {
        github: Arc::clone(&github),
    });

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_impl = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_scout_retro_executor(scout_retro_exec)
        .with_check_publisher(Arc::new(NoopCheckPublisher))
        .with_review_context_fetcher(Arc::clone(&review_harness) as Arc<dyn ReviewContextFetcher>)
        .with_review_publisher(review_harness as Arc<dyn ReviewEffectsPublisher>);
    let runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(AlwaysPassCheckExecutor))
        .with_adversarial_executor(Arc::new(AlwaysPassAdversarialExecutor))
        .with_agent_executor(Arc::clone(&agent_exec) as Arc<dyn AgentRunExecutor>);

    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<ScheduledTriggerWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(orch_impl)
            .build(),
    )
    .unwrap();
    let mut linux_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(runner_impl)
            .build(),
    )
    .unwrap();
    let orch_sh = orch_worker.shutdown_handle();
    let linux_sh = linux_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let mut o_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let mut l_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            let _ = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let trigger_client = Arc::new(
                TemporalTriggerClient::new(client.clone())
                    .with_coordinator(COORDINATOR_WORKFLOW_ID)
                    .with_timing(WorkflowTimingConfig::fast_test()),
            );
            let processor = WebhookProcessor::new(
                Arc::clone(&ledger),
                Arc::new(StaticProjectsProvider::new(projects)),
                trigger_client,
            )
            .with_state_dir(state_dir.clone());

            // Simulate 10 merged Delivery PRs via WebhookProcessor -> 10th merge triggers `sched/temporal-sdk-zig/retro-watermark-10`!
            for n in 1..=10_u64 {
                processor
                    .process_delivery(IncomingWebhookDelivery {
                        delivery_guid: format!("guid-merged-pr-{n}"),
                        owner_app: "mikeacjones".into(),
                        event_type: "pull_request".into(),
                        received_at_ms: 1_770_000_050_000 + (n as i64) * 100,
                        payload: json!({
                            "action": "closed",
                            "repository": {
                                "name": "temporal-sdk-zig",
                                "owner": { "login": "mikeacjones" }
                            },
                            "sender": { "login": "mikeacjones" },
                            "pull_request": {
                                "number": n,
                                "merged": true,
                                "draft": false,
                                "body": format!("Closes #{n}\n\n<!-- tsf-workitem: issue/{n} -->"),
                                "head": {
                                    "ref": format!("tsf/issue-{n}-feat"),
                                    "sha": format!("headsha{n:04}")
                                },
                                "base": {
                                    "ref": "main",
                                    "sha": "basesha0000"
                                },
                                "labels": []
                            }
                        }),
                    })
                    .await
                    .unwrap();
            }

            // Await the auto-dispatched 1-in-10 watermark Retro workflow (`sched/temporal-sdk-zig/retro-watermark-10`)!
            let retro_handle = client.get_workflow_handle::<ScheduledTriggerWorkflow>(
                "sched/temporal-sdk-zig/retro-watermark-10",
            );
            let retro_out = retro_handle.get_result(Default::default()).await.unwrap();
            assert!(retro_out.succeeded);
            assert!(!retro_out.skipped);
            assert!(retro_out.force_human_merge);
            assert_eq!(retro_out.opened_pr_number, Some(201));

            // Watermark must be updated to 10, latent ticket #101 filed as `tsf:intake`, and Retro PR #201 opened!
            {
                let rollup = ledger
                    .lock()
                    .unwrap()
                    .get_project_rollup("temporal-sdk-zig")
                    .unwrap()
                    .unwrap();
                assert_eq!(rollup.merged_delivery_prs, 10);
                assert_eq!(rollup.retro_watermark_pr_count, 10);
            }
            {
                let issues = github.issues.lock().unwrap();
                assert_eq!(issues.len(), 1);
                assert_eq!(issues[0].labels, vec!["tsf:intake".to_string()]);
                assert!(parse_verification_contract(&issues[0].body).unwrap().is_some());
            }
            let opened_pr = {
                let prs = github.prs.lock().unwrap();
                assert_eq!(prs.len(), 1);
                assert!(prs[0].info.head_ref.starts_with("tsf/retro-"));
                assert!(prs[0].info.body.contains(RETRO_FORCE_HUMAN_MERGE_MARKER));
                prs[0].info.clone()
            };

            // Single-open-`tsf/retro-*`-PR suppression: a scheduled Retro trigger while PR #201 is open skips!
            let suppressed_handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "monthly-retro".into(),
                        project_id: "temporal-sdk-zig".into(),
                        task_kind: ScheduledTaskKind::Retro(ScheduledRetroInput {
                            owner: "mikeacjones".into(),
                            repo: "temporal-sdk-zig".into(),
                            trigger_label: "schedule:monthly-retro".into(),
                            prompt_file: None,
                            pool: Some(RunnerPool::LinuxHeavy),
                            is_scheduled_tick: true,
                            manual_trigger: false,
                        }),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/temporal-sdk-zig/monthly-retro-suppressed",
                    )
                    .build(),
                )
                .await
                .unwrap();
            let suppressed_out = suppressed_handle
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(suppressed_out.succeeded);
            assert!(
                suppressed_out.skipped,
                "open tsf/retro-* PR #201 must suppress duplicate Retro Run"
            );

            // Route PR #201 (`tsf/retro-*`) webhook into `WorkItemWorkflow` on this `autonomous_squash` Project:
            // MUST run Check -> cold Automated review -> `awaiting_human_review` (`force_human_merge = true`), NEVER autonomous merge!
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "guid-retro-pr-opened".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "pull_request".into(),
                    received_at_ms: 1_770_000_110_000,
                    payload: json!({
                        "action": "opened",
                        "repository": {
                            "name": "temporal-sdk-zig",
                            "owner": { "login": "mikeacjones" }
                        },
                        "sender": { "login": "tsf-factory[bot]" },
                        "pull_request": {
                            "number": 201,
                            "draft": true,
                            "body": opened_pr.body,
                            "head": {
                                "ref": opened_pr.head_ref,
                                "sha": "retrohead201"
                            },
                            "base": {
                                "ref": "main",
                                "sha": "basesha0000"
                            },
                            "labels": []
                        }
                    }),
                })
                .await
                .unwrap();

            let wi_handle = client.get_workflow_handle::<WorkItemWorkflow>(
                "workitem/mikeacjones/temporal-sdk-zig/pr/201",
            );
            let mut reached_human_gate = false;
            for _ in 0..80 {
                if let Ok(snap) = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    && snap.phase_label == "awaiting_human_review"
                {
                    assert!(
                        snap.force_human_merge,
                        "Retro PR must lock force_human_merge = true even on autonomous_squash Projects"
                    );
                    reached_human_gate = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                reached_human_gate,
                "Retro PR on autonomous_squash Project must park at awaiting_human_review, never ready_to_autonomous_merge"
            );
            assert_eq!(github.review_requests.lock().unwrap().len(), 1);
            assert_eq!(
                mock_sweep_runner.started_containers.lock().unwrap().len(),
                1,
                "Retro base_branch sweep must execute inside a disposable Runner container"
            );
            assert_eq!(
                mock_sweep_runner.removed_containers.lock().unwrap().as_slice(),
                mock_sweep_runner.started_containers.lock().unwrap().as_slice(),
                "Retro base_branch sweep must destroy its disposable Runner container"
            );
            assert_eq!(
                mock_sweep_runner.executed_scripts.lock().unwrap().as_slice(),
                &[(
                    "/workspace/temporal-sdk-zig".to_string(),
                    "sh scripts/check-errdefer.sh".to_string()
                )]
            );

            linux_sh();
            orch_sh();
            let _ = (&mut l_task).await;
            let _ = (&mut o_task).await;
        })
        .await;
}

struct RecordingDisposableSweepRunner {
    guest_root: std::path::PathBuf,
    egress_status: Mutex<tsf_adapters::runner::EgressGuardStatus>,
    verify_calls: Mutex<u32>,
    started_containers: Mutex<Vec<String>>,
    removed_containers: Mutex<Vec<String>>,
    executed_scripts: Mutex<Vec<(String, String)>>,
}

impl RecordingDisposableSweepRunner {
    fn new(guest_root: std::path::PathBuf) -> Self {
        Self {
            guest_root,
            egress_status: Mutex::new(tsf_adapters::runner::EgressGuardStatus::Verified),
            verify_calls: Mutex::new(0),
            started_containers: Mutex::new(Vec::new()),
            removed_containers: Mutex::new(Vec::new()),
            executed_scripts: Mutex::new(Vec::new()),
        }
    }
}

impl tsf_adapters::runner::Runner for RecordingDisposableSweepRunner {
    fn image(&self) -> &str {
        "mock-retro-sweep-runner"
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), tsf_adapters::runner::RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::runner::EgressGuardStatus,
                        tsf_adapters::runner::RunnerError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        *self.verify_calls.lock().unwrap() += 1;
        let st = self.egress_status.lock().unwrap().clone();
        Box::pin(async move { Ok(st) })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a tsf_adapters::runner::RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, tsf_adapters::runner::RunnerError>> + Send + 'a>>
    {
        let name = spec.run_id.runner_name();
        self.started_containers.lock().unwrap().push(name.clone());
        let ws = self.guest_root.join(&name).join("workspace");
        Box::pin(async move {
            if ws.exists() {
                let _ = std::fs::remove_dir_all(&ws);
            }
            std::fs::create_dir_all(&ws).map_err(tsf_adapters::runner::RunnerError::Io)?;
            Ok(name)
        })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), tsf_adapters::runner::RunnerError>> + Send + 'a>>
    {
        let ws = self.guest_root.join(container_name).join("workspace");
        let data = tar_bytes.to_vec();
        Box::pin(async move {
            std::fs::create_dir_all(&ws).map_err(tsf_adapters::runner::RunnerError::Io)?;
            let mut child = Command::new("tar")
                .args(["-xf", "-", "-C", ws.to_str().unwrap()])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .map_err(tsf_adapters::runner::RunnerError::Io)?;
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&data)
                .map_err(tsf_adapters::runner::RunnerError::Io)?;
            let st = child.wait().map_err(tsf_adapters::runner::RunnerError::Io)?;
            assert!(st.success(), "tar extract into mock guest workspace failed");
            Ok(())
        })
    }

    fn stream_file_to_guest<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_path: &'a str,
        _bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), tsf_adapters::runner::RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn stream_tar_to_path<'a>(
        &'a self,
        _container_name: &'a str,
        _target_dir: &'a str,
        _tar_bytes: &'a [u8],
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), tsf_adapters::runner::RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn read_file_from_guest<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<u8>, tsf_adapters::runner::RunnerError>> + Send + 'a>,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn exec_shell<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::runner::ContainerExecOutput,
                        tsf_adapters::runner::RunnerError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.exec_shell_isolated(container_name, workdir, script, None)
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        _on_spawn: Option<tsf_adapters::process::OnSpawnCallback>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::runner::ContainerExecOutput,
                        tsf_adapters::runner::RunnerError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        let recorded_wd = workdir.unwrap_or("").to_string();
        self.executed_scripts
            .lock()
            .unwrap()
            .push((recorded_wd.clone(), script.to_string()));
        let host_cwd = self
            .guest_root
            .join(container_name)
            .join(recorded_wd.trim_start_matches('/'));
        let cmd = script.to_string();
        Box::pin(async move {
            let out = Command::new("sh")
                .args(["-c", &cmd])
                .current_dir(&host_cwd)
                .output()
                .map_err(tsf_adapters::runner::RunnerError::Io)?;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Ok(tsf_adapters::runner::ContainerExecOutput {
                exit_code: out.status.code(),
                combined_output: combined.trim().to_string(),
            })
        })
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        _req: tsf_adapters::runner::RunnerCliExecRequest<'a>,
        _on_spawn: Option<tsf_adapters::process::OnSpawnCallback>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::process::DeadlineYieldOutcome,
                        tsf_adapters::runner::RunnerError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        unreachable!("exec_cli_with_deadline is unused in Retro base sweep")
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        _container_name: &'a str,
        _user: Option<&'a str>,
        _relay_guest_path: &'a str,
        _sock_path: &'a str,
        _broker: tsf_adapters::mcp_broker::HostMcpBroker,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::mcp_broker::McpRelaySession,
                        tsf_adapters::mcp_broker::RelayError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        unreachable!("spawn_mcp_relay is unused in Retro base sweep")
    }

    fn inspect_oom<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::runner::DockerOomInspect,
                        tsf_adapters::runner::RunnerError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async {
            Ok(tsf_adapters::runner::DockerOomInspect {
                oom_killed: false,
                exit_code: Some(0),
            })
        })
    }

    fn remove_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), tsf_adapters::runner::RunnerError>> + Send + 'a>>
    {
        let name = container_name.to_string();
        if self
            .started_containers
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == &name)
        {
            let mut removed = self.removed_containers.lock().unwrap();
            if !removed.contains(&name) {
                removed.push(name.clone());
            }
        }
        let dir = self.guest_root.join(&name);
        Box::pin(async move {
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        })
    }
}

#[tokio::test]
async fn disposable_runner_retro_base_sweep_isolates_checks_inside_runner_and_destroys_container_on_failure()
 {
    use tsf_policy::id::RunId;

    let temp = TempDir::new().unwrap();
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let (remote_url, base_sha) = init_local_git_remote_and_mirror(
        temp.path(),
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
    );
    let mirror_path = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "temporal-sdk-zig")
        .unwrap();

    let failing_bundle = create_retro_bundle(
        temp.path(),
        &remote_url,
        "#!/bin/sh\necho 'latent missing errdefer in client.zig' >&2\nexit 1\n",
    );

    let mock_runner = Arc::new(RecordingDisposableSweepRunner::new(
        temp.path().join("guest-fail"),
    ));
    let sweeper = DisposableRunnerRetroBaseSweep::new(
        Arc::clone(&mock_runner) as Arc<dyn tsf_adapters::runner::Runner>
    );

    // 1. Failing check command inside Runner returns `passed = false` AND destroys the disposable container!
    let run_id_fail = RunId::from_parts(1_780_300_000_000, 1);
    let cmds = vec!["sh scripts/check-errdefer.sh".to_string()];
    let fail_out = sweeper
        .sweep_retro_candidate(RetroBaseSweepRequest {
            state_dir: &state_dir,
            owner: "mikeacjones",
            repo: "temporal-sdk-zig",
            pool: RunnerPool::LinuxStandard,
            caches: &[],
            mirror_path: &mirror_path,
            bundle_path: &failing_bundle,
            base_sha: &base_sha,
            run_id: run_id_fail,
            workitem_id: "sched/temporal-sdk-zig/retro-1",
            newly_added_check_cmds: &cmds,
        })
        .await
        .unwrap();
    assert!(!fail_out.passed);
    assert_eq!(
        fail_out.failing_cmd.as_deref(),
        Some("sh scripts/check-errdefer.sh")
    );
    assert!(
        fail_out
            .output_excerpt
            .contains("latent missing errdefer in client.zig")
    );
    assert_eq!(
        mock_runner.started_containers.lock().unwrap().as_slice(),
        &[run_id_fail.runner_name()]
    );
    assert_eq!(
        mock_runner.removed_containers.lock().unwrap().as_slice(),
        &[run_id_fail.runner_name()],
        "disposable Runner container must be destroyed even when Retro check fails"
    );

    // 2. Unverified Gate-0 egress guard refuses to start any container!
    let bad_egress_runner = Arc::new(RecordingDisposableSweepRunner::new(
        temp.path().join("guest-bad-egress"),
    ));
    *bad_egress_runner.egress_status.lock().unwrap() =
        tsf_adapters::runner::EgressGuardStatus::Missing {
            missing_rules: vec!["ipv4 REJECT 192.168.0.0/16".into()],
        };
    let bad_sweeper = DisposableRunnerRetroBaseSweep::new(
        Arc::clone(&bad_egress_runner) as Arc<dyn tsf_adapters::runner::Runner>
    );
    let err = bad_sweeper
        .sweep_retro_candidate(RetroBaseSweepRequest {
            state_dir: &state_dir,
            owner: "mikeacjones",
            repo: "temporal-sdk-zig",
            pool: RunnerPool::LinuxStandard,
            caches: &[],
            mirror_path: &mirror_path,
            bundle_path: &failing_bundle,
            base_sha: &base_sha,
            run_id: RunId::from_parts(1_780_300_010_000, 2),
            workitem_id: "sched/temporal-sdk-zig/retro-2",
            newly_added_check_cmds: &cmds,
        })
        .await
        .expect_err("unverified egress guard must refuse Retro sweep");
    assert!(err.contains("egress"), "expected egress error, got: {err}");
    assert!(
        bad_egress_runner
            .started_containers
            .lock()
            .unwrap()
            .is_empty(),
        "must never start a disposable Runner when egress guard fails verification"
    );
}
