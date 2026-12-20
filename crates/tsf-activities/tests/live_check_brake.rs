use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::check::{
    LiveCheckEffectsPublisher, RunnerCheckRunConfig, RunnerCheckRunExecutor,
    RunnerReapOrphanExecutor,
};
use tsf_activities::reaper::TemporalWorkflowFence;
use tsf_activities::{
    MaintenanceActivitiesImpl, OpsAlertSink, OrchestratorActivitiesImpl, RunnerActivitiesImpl,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    CheckPublishSurface, CheckRunResponse, CreateCheckRunRequest, GitHubError, OpsFaultReport,
};
use tsf_adapters::ledger::{RunListFilter, RunsLedger};
use tsf_adapters::reaper::{RunWorkflowFenceStatus, WorkflowStatusFence};
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Default)]
struct RecordingGitHubSurface {
    check_runs: Mutex<Vec<CreateCheckRunRequest>>,
    pinned_comments: Mutex<Vec<(u64, String, String)>>,
    escalations: Mutex<Vec<(u64, String)>>,
    labels: Mutex<Vec<(u64, Vec<String>)>>,
}

impl CheckPublishSurface for RecordingGitHubSurface {
    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.check_runs.lock().unwrap();
            guard.push(req.clone());
            let id = 2000 + guard.len() as u64;
            Ok(CheckRunResponse {
                id,
                html_url: Some(format!("https://github.com/mikeacjones/demo/runs/{id}")),
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.pinned_comments.lock().unwrap().push((
                issue_number,
                workitem_id.to_string(),
                body.to_string(),
            ));
            Ok(501)
        })
    }

    fn create_escalation_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.escalations
                .lock()
                .unwrap()
                .push((issue_number, body.to_string()));
            Ok(())
        })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.labels
                .lock()
                .unwrap()
                .push((issue_number, labels.to_vec()));
            Ok(())
        })
    }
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
        Box::pin(async move {
            self.reports.lock().unwrap().push(report);
            Ok(())
        })
    }
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn pr_sig(delivery: &str, action: &str, head_sha: &str, base_sha: &str) -> WorkItemSignal {
    WorkItemSignal {
        delivery_id: delivery.into(),
        event_type: "pull_request".into(),
        action: Some(action.into()),
        sender: Some("mikeacjones".into()),
        payload_summary: head_sha.into(),
        pr_number: Some(42),
        issue_number: None,
        head_sha: Some(head_sha.into()),
        base_sha: Some(base_sha.into()),
        head_branch: Some("feat/live-check".into()),
        is_draft: Some(false),
        check_name: None,
        by_human: Some(true),
        label: None,
        has_tsf_ready_label: None,
        issue_body_sha256: None,
        comment_body: None,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_orbstack_check_brake_publishes_check_runs_ledger_zst_and_enforces_gate0_and_gate5() {
    if !docker_available() {
        eprintln!("skipping live OrbStack check brake test: docker not available");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let origin_dir = tmp.path().join("origin");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&origin_dir).unwrap();

    // Build an isolated git repo with 4 commits:
    //   1. `green_base_sha`: passing .tsf.toml
    //   2. `gate0_sha`: missing preflight binary -> Gate-0 CIRefused (action_required)
    //   3. `broken_base_sha`: failing check step (`unit-check`)
    //   4. `broken_head_sha`: same failing check step on top of `broken_base_sha` -> Gate-5 BaseBranchBroken (action_required)
    run_git(&origin_dir, &["init", "--initial-branch=main"]);
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[preflight]
require_bins = ["sh", "git"]
commands = ["git --version"]
[[checks]]
name = "unit-check"
tier = "hermetic"
cmd = "test -f ok.txt && echo 'test suite::ok ... ok'"
[triage]
flaky_reruns = 0
"#,
    )
    .unwrap();
    std::fs::write(origin_dir.join("ok.txt"), "green\n").unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "green base"]);
    let green_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Commit 2: Gate-0 missing preflight binary
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[preflight]
require_bins = ["definitely_missing_tsf_binary_xyz"]
commands = []
[[checks]]
name = "unit-check"
tier = "hermetic"
cmd = "true"
[triage]
flaky_reruns = 0
"#,
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "gate 0 missing bin"]);
    let gate0_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Commit 3: Broken base commit (ok.txt removed so unit-check fails deterministically)
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[preflight]
require_bins = ["sh"]
commands = []
[[checks]]
name = "unit-check"
tier = "hermetic"
cmd = "echo 'test core::broken_base ... FAILED' && exit 1"
[triage]
flaky_reruns = 0
"#,
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "broken base"]);
    let broken_base_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Commit 4: PR head on top of broken base
    std::fs::write(origin_dir.join("feature.txt"), "new work\n").unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "pr on broken base"]);
    let broken_head_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Pre-sync local bare mirror in isolated state_dir
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "check-demo".into(),
            remote_url: origin_dir.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(broken_head_sha.clone()),
        })
        .expect("sync local bare mirror");

    // Reconcile DOCKER-USER tsf-egress-guard inside OrbStack
    let docker = DockerRunner::new(DockerRunnerConfig::default());
    docker
        .reconcile_egress_guard()
        .await
        .expect("reconcile DOCKER-USER");

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let gh_surface = Arc::new(RecordingGitHubSurface::default());
    let ops_sink = Arc::new(RecordingOpsSink::default());

    let mut check_cfg = RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), docker.clone());
    check_cfg.sync_mirror_before_checkout = false; // mirror already synced from isolated temp origin
    check_cfg.heartbeat_interval = Duration::from_secs(1);

    let runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(check_cfg)))
        .with_reap_executor(Arc::new(RunnerReapOrphanExecutor::new(
            docker.clone(),
            cache_dir.clone(),
        )));

    std::fs::write(
        state_dir.join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "check-demo"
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
name = "check-demo"
role = "primary"
"#,
    )
    .unwrap();
    let orch_impl = OrchestratorActivitiesImpl::default().with_check_publisher(Arc::new(
        LiveCheckEffectsPublisher::new(
            ledger.clone(),
            Some(gh_surface.clone()),
            Some(ops_sink.clone()),
        )
        .with_state_dir(state_dir.clone()),
    ));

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
        .register_activities(MaintenanceActivitiesImpl::default())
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
            let t_orch = tokio::task::spawn_local(async move {
                orch_worker.run().await.unwrap();
            });
            let t_run = tokio::task::spawn_local(async move {
                runner_worker.run().await.unwrap();
            });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        ..CoordinatorInput::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // Verify TemporalWorkflowFence against real ephemeral Temporal
            let fence = TemporalWorkflowFence::new(client.clone(), "factory");
            let missing_run = RunId::from_parts(1_765_000_000_000, 999);
            assert_eq!(
                fence
                    .describe_run_workflow(&missing_run.workflow_id())
                    .await
                    .unwrap(),
                RunWorkflowFenceStatus::NotFound
            );
            assert_eq!(
                fence
                    .describe_run_workflow(COORDINATOR_WORKFLOW_ID)
                    .await
                    .unwrap(),
                RunWorkflowFenceStatus::Running
            );

            // 1. PR opened with green commit -> real OrbStack container runs Check -> Success
            let wi_id = workitem_pr_workflow_id("mikeacjones", "check-demo", 42);
            let wi_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "check-demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "check-demo".into(),
                        kind: WorkItemKind::PrReview,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: false,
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
                    pr_sig("deliv-green", "opened", &green_sha, &green_sha),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id.clone()).build(),
                )
                .await
                .unwrap();

            let mut snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));

            // 2. GitHub check_run.rerequested -> creates a SECOND fresh Check Run!
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    WorkItemSignal {
                        delivery_id: "deliv-rerequest".into(),
                        event_type: "check_run".into(),
                        action: Some("rerequested".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "rerequest".into(),
                        pr_number: Some(42),
                        issue_number: None,
                        head_sha: Some(green_sha.clone()),
                        base_sha: Some(green_sha.clone()),
                        head_branch: Some("feat/live-check".into()),
                        is_draft: None,
                        check_name: Some("tsf/check".into()),
                        by_human: Some(true),
                        label: None,
                        has_tsf_ready_label: None,
                        issue_body_sha256: None,
                        comment_body: None,
                        ..Default::default()
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 2 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));

            // 3. Gate-0 CIRefused (missing preflight binary) -> action_required (0 strikes) + needs-human + tsf:fault
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pr_sig("deliv-gate0", "synchronize", &gate0_sha, &green_sha),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 3 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert!(snap.halted);
            assert_eq!(
                snap.last_check_conclusion,
                Some(CheckRunConclusion::ActionRequired)
            );
            assert_eq!(snap.last_fault_code, Some(FaultCode::CiRefused));

            // 4. Gate-5 BaseBranchBroken -> checks base_sha, caches it, halts with action_required (0 strikes)
            wi_handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    pr_sig("deliv-gate5", "synchronize", &broken_head_sha, &broken_base_sha),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 4 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert!(snap.halted);
            assert_eq!(
                snap.last_check_conclusion,
                Some(CheckRunConclusion::ActionRequired)
            );
            assert_eq!(snap.last_fault_code, Some(FaultCode::BaseBranchBroken));

            // Verify recorded GitHub Check Runs, ledger rows, base_check_cache, and zstd check logs!
            let posted = gh_surface.check_runs.lock().unwrap().clone();
            assert_eq!(posted.len(), 4);
            assert_eq!(posted[0].conclusion, Some(CheckRunConclusion::Success));
            assert_eq!(posted[1].conclusion, Some(CheckRunConclusion::Success));
            assert_eq!(posted[2].conclusion, Some(CheckRunConclusion::ActionRequired));
            assert_eq!(posted[3].conclusion, Some(CheckRunConclusion::ActionRequired));

            let runs_dir = state_dir.join("runs");
            let zst_count = std::fs::read_dir(&runs_dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.path().join("check.log.zst").exists())
                .count();
            assert!(
                zst_count >= 4,
                "expected >= 4 compressed check.log.zst archives, found {zst_count}"
            );

            // Verify runs-ledger.db has `runs`, `ci_health`, and `base_check_cache` rows!
            {
                let g = ledger.lock().unwrap();
                let runs = g.list_runs(&RunListFilter::default()).unwrap();
                assert!(runs.len() >= 5, "expected >= 5 run rows (incl. base check), got {}", runs.len());
                let health = g.list_ci_health("check-demo", "mikeacjones/check-demo", 50).unwrap();
                assert!(health.iter().any(|h| h.event_kind == "pass"));
                assert!(health.iter().any(|h| h.event_kind == "refused"));
                let cached = g
                    .get_base_check_cache(
                        "mikeacjones/check-demo",
                        &broken_base_sha,
                        &tsf_adapters::crypto::sha256_hex(
                            mirrors
                                .read_blob("mikeacjones", "check-demo", &broken_base_sha, ".tsf.toml")
                                .unwrap()
                                .unwrap()
                                .as_slice(),
                        ),
                    )
                    .unwrap()
                    .expect("Gate 5 must cache base_sha failure in base_check_cache");
                assert!(!cached.passed);
                assert_eq!(cached.failing_step.as_deref(), Some("unit-check"));
            }

            // Ephemeral active-runs/<ulid>/ scratch must be completely empty after runs finish!
            let active_runs_dir = cache_dir.join("active-runs");
            if active_runs_dir.exists() {
                let remaining = std::fs::read_dir(&active_runs_dir).unwrap().count();
                assert_eq!(remaining, 0, "active-runs/ must be wiped on exit");
            }

            wi_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            wi_handle.get_result(Default::default()).await.unwrap();

            coord
                .signal(CapacityCoordinatorWorkflow::shutdown, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            coord.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            t_run.await.unwrap();
            t_orch.await.unwrap();
        })
        .await;

    env.shutdown().await.expect("shutdown ephemeral Temporal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_brake_refuses_runs_with_disk_floor_refused_and_alerts_ops_below_ssd_floor() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let gh_surface = Arc::new(RecordingGitHubSurface::default());
    let ops_sink = Arc::new(RecordingOpsSink::default());

    let docker = DockerRunner::new(DockerRunnerConfig::default());
    let mut check_cfg = RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), docker);
    // Set an impossibly high SSD floor so statvfs deterministically triggers DiskFloorRefused without touching Docker!
    check_cfg.free_ssd_floor_gib = 1_000_000;
    check_cfg.verify_egress_guard = false;
    check_cfg.sync_mirror_before_checkout = false;

    let runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(check_cfg)));
    std::fs::write(
        state_dir.join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "disk-demo"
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
name = "disk-demo"
role = "primary"
"#,
    )
    .unwrap();
    let orch_impl = OrchestratorActivitiesImpl::default().with_check_publisher(Arc::new(
        LiveCheckEffectsPublisher::new(
            ledger.clone(),
            Some(gh_surface.clone()),
            Some(ops_sink.clone()),
        )
        .with_state_dir(state_dir.clone()),
    ));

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
            let t_orch = tokio::task::spawn_local(async move { orch_worker.run().await.unwrap() });
            let t_run = tokio::task::spawn_local(async move { runner_worker.run().await.unwrap() });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        ..CoordinatorInput::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wi_id = workitem_pr_workflow_id("mikeacjones", "disk-demo", 9);
            let wi_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "disk-demo".into(),
                        owner: "mikeacjones".into(),
                        repo: "disk-demo".into(),
                        kind: WorkItemKind::PrReview,
                        timing: WorkflowTimingConfig::fast_test(),
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: false,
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
                    pr_sig("deliv-disk", "opened", "abc1234", "def5678"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id).build(),
                )
                .await
                .unwrap();

            let snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            assert!(snap.halted);
            assert_eq!(snap.last_fault_code, Some(FaultCode::DiskFloorRefused));
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::ActionRequired));

            let ops_reports = ops_sink.reports.lock().unwrap().clone();
            assert_eq!(ops_reports.len(), 1);
            assert_eq!(ops_reports[0].fault_code, FaultCode::DiskFloorRefused);

            let labels = gh_surface.labels.lock().unwrap().clone();
            assert_eq!(labels, vec![(42, vec!["tsf:paused-ops".to_string()])]);

            wi_handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            wi_handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(CapacityCoordinatorWorkflow::shutdown, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            coord.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            t_run.await.unwrap();
            t_orch.await.unwrap();
        })
        .await;

    env.shutdown().await.unwrap();
}
