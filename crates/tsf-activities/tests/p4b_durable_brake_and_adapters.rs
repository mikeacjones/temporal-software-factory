#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::check::{CheckEffectsPublisher, CheckRunExecutor, LiveCheckEffectsPublisher};
use tsf_activities::{OpsAlertSink, OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_host::{
    BoxGitHostFuture, BrakePublicationRequest, CheckoutSource, ConditionalMergeRequest, GitHost,
    GitHostError, MergeReceipt, PullRequestMutation, PullRequestSnapshot, RepositorySnapshot,
    ResolvedVerificationRevision,
};
use tsf_adapters::github::OpsFaultReport;
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::id::RunId;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, VerificationTarget};
use tsf_policy::protection::{ProtectionIntent, ProtectionReport};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationPolicy, BrakePublicationStatus, CheckoutTarget,
    PublicationReceipt,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    CiHealthKind, ExecuteCheckRunInput, ExecuteCheckRunOutput, PersistBrakeOutcomeInput,
    PublishBrakeInput, PublishCheckEffectsInput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, workitem_pr_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

struct ScriptedGitHost {
    host_id: GitHostId,
    fail_first_n: usize,
    requests: Arc<Mutex<Vec<BrakePublicationRequest>>>,
}

impl ScriptedGitHost {
    fn new(fail_first_n: usize) -> Self {
        Self {
            host_id: GitHostId::github(),
            fail_first_n,
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl GitHost for ScriptedGitHost {
    fn host_id(&self) -> &GitHostId {
        &self.host_id
    }

    fn repository_web_url(&self, repository: &str) -> String {
        format!("https://github.com/{repository}")
    }

    fn pull_request_web_url(&self, repository: &str, pull_request_id: &str) -> String {
        format!("https://github.com/{repository}/pull/{pull_request_id}")
    }

    fn commit_web_url(&self, repository: &str, sha: &str) -> String {
        format!("https://github.com/{repository}/commit/{sha}")
    }

    fn inspect<'a>(
        &'a self,
        _target: &'a RepositoryRef,
    ) -> BoxGitHostFuture<'a, RepositorySnapshot> {
        Box::pin(async { Err(GitHostError::UnsupportedCapability("inspect".into())) })
    }

    fn prepare_checkout<'a>(
        &'a self,
        _target: &'a CheckoutTarget,
    ) -> BoxGitHostFuture<'a, CheckoutSource> {
        Box::pin(async { Err(GitHostError::UnsupportedCapability("prepare_checkout".into())) })
    }

    fn resolve_verification_target<'a>(
        &'a self,
        _target: &'a PullRequestRef,
        _mode: VerificationTarget,
    ) -> BoxGitHostFuture<'a, ResolvedVerificationRevision> {
        Box::pin(async {
            Err(GitHostError::UnsupportedCapability(
                "resolve_verification_target".into(),
            ))
        })
    }

    fn publish_brake<'a>(
        &'a self,
        req: &'a BrakePublicationRequest,
    ) -> BoxGitHostFuture<'a, PublicationReceipt> {
        let attempt = {
            let mut list = self.requests.lock().unwrap();
            list.push(req.clone());
            list.len()
        };
        let fail_first_n = self.fail_first_n;
        let req_cl = req.clone();
        Box::pin(async move {
            if attempt <= fail_first_n {
                return Err(GitHostError::Provider(format!(
                    "503 Service Unavailable on attempt {attempt}"
                )));
            }
            Ok(PublicationReceipt {
                external_id: req_cl.external_id,
                external_check_id: Some(format!("{}", 9000 + attempt)),
                published_sha: req_cl.head_sha,
                context_name: req_cl.context_name,
                published_at_ms: 1_766_300_123_000,
            })
        })
    }

    fn reconcile_protections<'a>(
        &'a self,
        _target: &'a RepositoryRef,
        _intent: &'a ProtectionIntent,
        _authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, ProtectionReport> {
        Box::pin(async {
            Err(GitHostError::UnsupportedCapability(
                "reconcile_protections".into(),
            ))
        })
    }

    fn open_or_update_pr<'a>(
        &'a self,
        _req: &'a PullRequestMutation,
        _authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PullRequestSnapshot> {
        Box::pin(async {
            Err(GitHostError::UnsupportedCapability(
                "open_or_update_pr".into(),
            ))
        })
    }

    fn merge_pr<'a>(
        &'a self,
        _req: &'a ConditionalMergeRequest,
    ) -> BoxGitHostFuture<'a, MergeReceipt> {
        Box::pin(async { Err(GitHostError::UnsupportedCapability("merge_pr".into())) })
    }
}

struct CountingCheckExecutor {
    runs: Arc<AtomicUsize>,
    observed_targets: Arc<Mutex<Vec<Option<CheckoutTarget>>>>,
}

impl CheckRunExecutor for CountingCheckExecutor {
    fn execute_check<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>>
    {
        self.runs.fetch_add(1, Ordering::SeqCst);
        self.observed_targets
            .lock()
            .unwrap()
            .push(input.checkout_target.clone());
        Box::pin(async move {
            Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: true,
                check_config_sha: "cfg-live-p4b".into(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "all tests passed".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 35,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1_766_300_000_000,
                finished_at_ms: 1_766_300_000_035,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: Some(8),
                perf_guard_results: Vec::new(),
                perf_evidence: None,
            })
        })
    }
}

struct RecordingOpsSink {
    reports: Arc<Mutex<Vec<OpsFaultReport>>>,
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
async fn live_durable_brake_publication_retries_transient_outage_without_rerunning_runner() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(1)); // fail attempt 1, succeed attempt 2
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink: Arc<dyn OpsAlertSink> = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });

    let publisher = Arc::new(
        LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
            .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>),
    );
    let runner_runs = Arc::new(AtomicUsize::new(0));
    let observed_targets = Arc::new(Mutex::new(Vec::new()));
    let check_exec = Arc::new(CountingCheckExecutor {
        runs: Arc::clone(&runner_runs),
        observed_targets: Arc::clone(&observed_targets),
    });

    let orch_acts = OrchestratorActivitiesImpl::default().with_check_publisher(publisher);
    let runner_acts = RunnerActivitiesImpl::default().with_check_executor(check_exec);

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
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(orch_acts)
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(runner_acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 77);
    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-live-p4b-1".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-live-retry".into(),
                        pr_number: Some(77),
                        head_sha: Some("sha-live-retry".into()),
                        base_sha: Some("sha-live-base".into()),
                        head_branch: Some("feat/p4b-live".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 && s.phase_label == "idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    // Runner executed ONCE; GitHost::publish_brake executed TWICE with identical external_id.
    assert_eq!(runner_runs.load(Ordering::SeqCst), 1);
    let host_reqs = git_host.requests.lock().unwrap();
    assert_eq!(host_reqs.len(), 2);
    assert_eq!(host_reqs[0].external_id, host_reqs[1].external_id);
    let external_id = host_reqs[0].external_id.clone();

    // Durable RunsLedger row transitioned cleanly to Published with attempt_count == 2 and receipt!
    let guard = ledger.lock().unwrap();
    let rec = guard
        .get_brake_publication(&external_id)
        .unwrap()
        .expect("brake_publications intent row must exist");
    assert_eq!(rec.status, BrakePublicationStatus::Published);
    assert_eq!(rec.attempt_count, 2);
    assert!(rec.last_error.is_none());
    let receipt = rec.receipt.expect("publication receipt must be persisted");
    assert_eq!(receipt.external_check_id.as_deref(), Some("9002"));
    assert_eq!(receipt.published_sha, "sha-live-retry");
    assert!(ops_reports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn live_exhausted_publish_brake_marks_ledger_exhausted_and_surfaces_attention_inbox() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(99)); // fail every attempt
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink: Arc<dyn OpsAlertSink> = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });

    let publisher = Arc::new(
        LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
            .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>),
    );
    let runner_runs = Arc::new(AtomicUsize::new(0));
    let observed_targets = Arc::new(Mutex::new(Vec::new()));
    let check_exec = Arc::new(CountingCheckExecutor {
        runs: Arc::clone(&runner_runs),
        observed_targets: Arc::clone(&observed_targets),
    });

    let orch_acts = OrchestratorActivitiesImpl::default().with_check_publisher(publisher);
    let runner_acts = RunnerActivitiesImpl::default().with_check_executor(check_exec);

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
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_activities(orch_acts)
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(runner_acts)
        .build();

    let mut orch_w = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_w = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_sd = orch_w.shutdown_handle();
    let runner_sd = runner_w.shutdown_handle();

    let wf_id = workitem_pr_workflow_id("mikeacjones", "shelfarr", 78);
    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_w.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_w.run().await });

            let coord = client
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

            let handle = client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    WorkItemWorkflowInput {
                        workitem_id: wf_id.clone(),
                        project_id: "shelfarr".into(),
                        owner: "mikeacjones".into(),
                        repo: "shelfarr".into(),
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
                    WorkItemSignal {
                        delivery_id: "d-live-p4b-exhaust".into(),
                        event_type: "pull_request".into(),
                        action: Some("opened".into()),
                        sender: Some("mikeacjones".into()),
                        payload_summary: "sha-live-exhaust".into(),
                        pr_number: Some(78),
                        head_sha: Some("sha-live-exhaust".into()),
                        base_sha: Some("sha-live-base".into()),
                        head_branch: Some("feat/p4b-exhaust".into()),
                        is_draft: Some(false),
                        by_human: Some(true),
                        ..Default::default()
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .unwrap();

            loop {
                let s = handle
                    .query(
                        WorkItemWorkflow::snapshot,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if s.completed_check_runs >= 1 && s.phase_label == "idle" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            handle
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            let _ = handle.get_result(Default::default()).await.unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();

    // Runner executed ONCE; publish_brake exhausted its 4 attempts.
    assert_eq!(runner_runs.load(Ordering::SeqCst), 1);
    let host_reqs = git_host.requests.lock().unwrap();
    assert_eq!(host_reqs.len(), 4);
    let external_id = host_reqs[0].external_id.clone();

    let guard = ledger.lock().unwrap();
    // 1. Local Brake Run result is preserved in `runs`.
    let runs = guard.list_runs(&Default::default()).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].head_sha.as_deref(), Some("sha-live-exhaust"));

    // 2. Durable brake_publications row is marked Exhausted with error detail.
    let rec = guard
        .get_brake_publication(&external_id)
        .unwrap()
        .expect("brake_publications row must exist");
    assert_eq!(rec.status, BrakePublicationStatus::Exhausted);
    assert_eq!(rec.conclusion, CheckRunConclusion::Success);
    assert!(rec.receipt.is_none());
    assert!(rec.last_error.is_some());

    // 3. Actionable Attention Inbox entry (`ops-fault@1` on `ops/`) was recorded in `events`.
    let inbox_events = guard.list_events_after(0, 100).unwrap();
    assert!(
        inbox_events.iter().any(|ev| {
            ev.block_schema == "ops-fault@1"
                && ev.channel_path == "ops/"
                && ev.actionable
                && ev.payload_json.contains("brake_publication_exhausted")
                && ev.payload_json.contains(&external_id)
        }),
        "expected actionable ops-fault@1 Attention Inbox event, got: {inbox_events:?}"
    );

    // 4. Operator alert sink was notified.
    assert_eq!(ops_reports.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn live_publish_base_checks_policy_matrix_honors_projects_toml_and_repo_roles() {
    let tmp = TempDir::new().unwrap();
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[projects.ci]
publish_base_checks = true

[projects.public_sanitization]
ingest_public_issues = false
include_paths = ["README.md"]
public_owned_paths = ["docs/**"]
forbidden_patterns = ["SECRET_TOKEN"]

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-public"
role = "public_release"

[[projects]]
project_id = "legacy-app"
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
name = "legacy-app"
role = "primary"
"#;
    tsf_policy::config::ProjectsConfig::from_toml_str(projects_toml)
        .expect("test projects.toml must be valid");
    std::fs::write(tmp.path().join("projects.toml"), projects_toml).unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0));
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    let make_effects = |run_seq: u128, project: &str, repo: &str, is_base_check: bool| {
        PublishCheckEffectsInput {
            run_id: RunId::from_parts(1_766_300_100_000, run_seq),
            workitem_id: format!("sched/{project}/post-merge-base-check/{run_seq}"),
            project_id: project.into(),
            owner: "mikeacjones".into(),
            repo: repo.into(),
            pr_number: None,
            issue_number: None,
            head_sha: format!("sha-matrix-{run_seq}"),
            base_sha: None,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            check_config_sha: "cfg-v1".into(),
            is_base_check,
            publish_github_check: !is_base_check,
            conclusion: CheckRunConclusion::Success,
            ci_health_kind: CiHealthKind::Pass,
            fault_code: None,
            failing_step: None,
            failure_sig_hash: None,
            title: "tsf/check passed".into(),
            summary: "all checks green".into(),
            excerpt: String::new(),
            duration_ms: 20,
            started_at_ms: 1_766_300_100_000,
            finished_at_ms: 1_766_300_100_020,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            trigger_global_ops: false,
            step_results: Vec::new(),
        }
    };

    // Case 1: PostMergeBaseCheck on working repo with publish_base_checks = true -> BaseBranch!
    let p1 = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_effects(1, "shelfarr", "shelfarr", true),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .unwrap();
    assert_eq!(p1.policy, BrakePublicationPolicy::BaseBranch);
    let pub1 = publisher
        .publish_brake(PublishBrakeInput {
            run_id: p1.run_id,
            workitem_id: "sched/shelfarr/post-merge-base-check/1".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            git_host: None,
            head_sha: "sha-matrix-1".into(),
            external_id: p1.external_id.clone(),
            policy: p1.policy,
            conclusion: CheckRunConclusion::Success,
            title: "tsf/check passed".into(),
            summary: "all checks green".into(),
            excerpt: String::new(),
            is_base_check: true,
            pr_number: None,
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(pub1.status, BrakePublicationStatus::Published);
    assert_eq!(git_host.requests.lock().unwrap().len(), 1);
    assert_eq!(
        git_host.requests.lock().unwrap()[0].policy,
        BrakePublicationPolicy::BaseBranch
    );

    // Case 2: PostMergeBaseCheck on enrolled repo with publish_base_checks = false (default) -> LedgerOnly!
    let p2 = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_effects(2, "legacy-app", "legacy-app", true),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .unwrap();
    assert_eq!(p2.policy, BrakePublicationPolicy::LedgerOnly);

    // Case 3: PostMergeBaseCheck AND PR check on `public_release` repo -> ALWAYS LedgerOnly (zero bot footprint)!
    let p3_base = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_effects(3, "shelfarr", "shelfarr-public", true),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .unwrap();
    assert_eq!(p3_base.policy, BrakePublicationPolicy::LedgerOnly);

    let p3_pr = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_effects(4, "shelfarr", "shelfarr-public", false),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .unwrap();
    assert_eq!(p3_pr.policy, BrakePublicationPolicy::LedgerOnly);

    // Case 4: Internal base-comparison check (`is_base_comparison = true`) even with publish_base_checks = true -> LedgerOnly!
    let p4_cmp = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_effects(5, "shelfarr", "shelfarr", true),
            is_base_comparison: true,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .unwrap();
    assert_eq!(p4_cmp.policy, BrakePublicationPolicy::LedgerOnly);

    // Confirm LedgerOnly never calls external GitHost::publish_brake even if invoked directly.
    let _ = publisher
        .publish_brake(PublishBrakeInput {
            run_id: p4_cmp.run_id,
            workitem_id: "sched/shelfarr/post-merge-base-check/5".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            git_host: None,
            head_sha: "sha-matrix-5".into(),
            external_id: p4_cmp.external_id.clone(),
            policy: p4_cmp.policy,
            conclusion: CheckRunConclusion::Success,
            title: "tsf/check passed".into(),
            summary: "all checks green".into(),
            excerpt: String::new(),
            is_base_check: true,
            pr_number: None,
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(
        git_host.requests.lock().unwrap().len(),
        1,
        "LedgerOnly policies must never hit the external GitHost API"
    );
}
