use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    CheckPublishSurface, CheckRunResponse, CreateCheckRunRequest, GitHubError,
};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
    RunnerContainerSpec, RunnerError,
};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_MACOS_TASK_QUEUE,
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
            let id = 9000 + guard.len() as u64;
            Ok(CheckRunResponse {
                id,
                html_url: Some(format!(
                    "https://github.com/mikeacjones/audiobookshelf-ios/runs/{id}"
                )),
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
            Ok(701)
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

/// Fake `TartRunner` whose pre-check boot (`start_container`) takes longer than `heartbeat_timeout`
/// (reproducing a >60s pre-check phase during mirror sync or cold APFS Tart macOS VM boot).
struct SlowBootTartRunner {
    boot_delay: Duration,
    starts: AtomicUsize,
}

impl Runner for SlowBootTartRunner {
    fn image(&self) -> &str {
        "tsf-macos-xcode-27.2"
    }

    fn runner_kind(&self) -> &'static str {
        "tart"
    }

    fn guest_home(&self) -> &str {
        "/Users/admin"
    }

    fn guest_workspace_root(&self) -> &str {
        "/Users/admin/workspace"
    }

    fn guest_run_dir(&self) -> &str {
        "/Users/admin/.tsf-run"
    }

    fn guest_user(&self) -> Option<&str> {
        None
    }

    fn guest_chown(&self) -> Option<&str> {
        None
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
        let delay = self.boot_delay;
        let name = spec.run_id.runner_name();
        self.starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(name)
        })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        _container_name: &'a str,
        _tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn stream_file_to_guest<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_path: &'a str,
        _bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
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
        _guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn exec_shell<'a>(
        &'a self,
        _container_name: &'a str,
        _workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        let out = if script.contains("security find-identity") {
            "     0 valid identities found\n".to_string()
        } else {
            "ok\n".to_string()
        };
        Box::pin(async move {
            Ok(ContainerExecOutput {
                exit_code: Some(0),
                combined_output: out,
            })
        })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        _container_name: &'a str,
        _workdir: Option<&'a str>,
        _script: &'a str,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async {
            Ok(ContainerExecOutput {
                exit_code: Some(0),
                combined_output: "Test Suite 'All tests' passed.\n".into(),
            })
        })
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        _req: RunnerCliExecRequest<'a>,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        Box::pin(async {
            Err(RunnerError::TartCommandFailed {
                args: "unused".into(),
                stderr: "unused".into(),
            })
        })
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        _container_name: &'a str,
        _user: Option<&'a str>,
        _relay_guest_path: &'a str,
        _sock_path: &'a str,
        _broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        Box::pin(async { Err(RelayError::Io(std::io::Error::other("unused"))) })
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

fn seed_local_git_repo(dir: &Path) -> (String, String) {
    std::fs::create_dir_all(dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["config", "user.email", "test@example.com"]);
    std::fs::write(
        dir.join(".tsf.toml"),
        r#"
version = 1

[runner]
pool = "macos-xcode"
timeout_minutes = 35

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "swift test"
"#,
    )
    .unwrap();
    run_git(&["add", ".tsf.toml"]);
    run_git(&["commit", "-m", "base"]);
    let base_sha = run_git(&["rev-parse", "HEAD"]);

    run_git(&["checkout", "-b", "ss-7v3"]);
    std::fs::write(dir.join("README.md"), "# SpokenShelf iPadOS\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "head"]);
    let head_sha = run_git(&["rev-parse", "HEAD"]);
    (base_sha, head_sha)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_boot_setup_longer_than_heartbeat_timeout_does_not_halt_at_gate1_runner_reaped() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let origin_dir = tmp.path().join("origin-repo");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let (base_sha, head_sha) = seed_local_git_repo(&origin_dir);
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "audiobookshelf-ios".into(),
            remote_url: origin_dir.to_string_lossy().into_owned(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(head_sha.clone()),
        })
        .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let gh_surface = Arc::new(RecordingGitHubSurface::default());

    // Pre-container setup/boot takes 1.35s while Temporal's heartbeat_timeout is 1s!
    let slow_tart = Arc::new(SlowBootTartRunner {
        boot_delay: Duration::from_millis(1350),
        starts: AtomicUsize::new(0),
    });
    let runner_arc: Arc<dyn Runner> = slow_tart.clone();
    let mut check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), runner_arc.clone());
    check_cfg.free_ssd_floor_gib = 1;
    check_cfg.verify_egress_guard = false;
    check_cfg.sync_mirror_before_checkout = false;
    check_cfg.heartbeat_interval = Duration::from_millis(100);

    let runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(check_cfg)))
        .with_reap_executor(Arc::new(RunnerReapOrphanExecutor::new(
            runner_arc,
            cache_dir.clone(),
        )));
    std::fs::write(
        state_dir.join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "audiobookshelf-ios"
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
name = "audiobookshelf-ios"
role = "primary"
"#,
    )
    .unwrap();
    let orch_impl = OrchestratorActivitiesImpl::default().with_check_publisher(Arc::new(
        LiveCheckEffectsPublisher::new(ledger.clone(), Some(gh_surface.clone()), None)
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

    let mut timing = WorkflowTimingConfig::fast_test();
    timing.heartbeat_timeout_secs = 1;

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
    let runner_opts = WorkerOptions::new(RUNNER_MACOS_TASK_QUEUE)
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
                        timing,
                        ..CoordinatorInput::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let wi_id = workitem_pr_workflow_id("mikeacjones", "audiobookshelf-ios", 124);
            let pr_sig = WorkItemSignal {
                delivery_id: "deliv-abs-124".into(),
                event_type: "pull_request".into(),
                action: Some("synchronize".into()),
                sender: Some("mikeacjones".into()),
                payload_summary: head_sha.clone(),
                pr_number: Some(124),
                issue_number: None,
                head_sha: Some(head_sha.clone()),
                base_sha: Some(base_sha.clone()),
                head_branch: Some("ss-7v3".into()),
                is_draft: Some(true),
                by_human: Some(true),
                ..Default::default()
            };

            let wi_handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wi_id.clone(),
                        project_id: "audiobookshelf-ios".into(),
                        owner: "mikeacjones".into(),
                        repo: "audiobookshelf-ios".into(),
                        kind: WorkItemKind::PrReview,
                        timing,
                        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                        enable_check_execution: true,
                        enable_implement_execution: false,
                        enable_rework_execution: false,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        default_pool: RunnerPool::MacosXcode,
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
                    pr_sig,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wi_id).build(),
                )
                .await
                .unwrap();

            let snap = loop {
                let s = wi_handle
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 || s.halted {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };

            let escalations = gh_surface.escalations.lock().unwrap().clone();
            assert!(
                !snap.halted,
                "expected check to pass without heartbeat timeout, but halted with fault={:?}, escalations={:?}",
                snap.last_fault_code, escalations
            );
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));
            assert_eq!(slow_tart.starts.load(Ordering::SeqCst), 1);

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

#[tokio::test]
async fn sync_bare_mirror_for_run_falls_back_to_cached_immutable_sha_during_network_outage() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let origin_dir = tmp.path().join("origin-repo");
    std::fs::create_dir_all(&state_dir).unwrap();

    let (_base_sha, head_sha) = seed_local_git_repo(&origin_dir);
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "audiobookshelf-ios".into(),
            remote_url: origin_dir.to_string_lossy().into_owned(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(head_sha.clone()),
        })
        .unwrap();

    // Simulate remote outage by removing the remote repo entirely while `head_sha` is already cached.
    std::fs::remove_dir_all(&origin_dir).unwrap();

    let res = tsf_activities::runner_common::sync_bare_mirror_for_run(
        tsf_activities::runner_common::MirrorRunSyncParams {
            state_dir: &state_dir,
            github_client: None,
            git_remote_base_url: Some(&tmp.path().join("unreachable").to_string_lossy()),
            owner: "mikeacjones",
            repo: "audiobookshelf-ios",
            target_sha: &head_sha,
            extra_refspecs: &[],
        },
    )
    .await
    .unwrap();
    assert!(
        res.is_ok(),
        "expected cached immutable commit SHA to survive transient remote outage, got {res:?}"
    );
}
