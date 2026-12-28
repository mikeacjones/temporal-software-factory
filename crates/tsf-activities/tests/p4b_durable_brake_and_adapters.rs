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
use tsf_activities::automerge::{
    AutonomousMergeExecutor, LiveAutonomousMergeExecutor, LiveAutonomousMergeExecutorConfig,
};
use tsf_activities::check::{
    CheckEffectsPublisher, CheckRunExecutor, LiveCheckEffectsPublisher, companion_brake_external_id,
};
use tsf_activities::climb::{ClimbExecutor, LiveClimbConfig, LiveClimbExecutor};
use tsf_activities::decompose::{
    DecomposeExecutor, LiveDecomposeConfig, LiveDecomposeExecutor, PullRequestMergeProbe,
    PullRequestMergeStatus,
};
use tsf_activities::{OpsAlertSink, OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_host::{
    BoxGitHostFuture, BrakePublicationRequest, CheckoutSource, ConditionalMergeRequest, GitHost,
    GitHostError, MergeReceipt, PullRequestMutation, PullRequestSnapshot, RepositorySnapshot,
    ResolvedVerificationRevision,
};
use tsf_adapters::github::{
    CheckPublishSurface, CheckRunResponse, CreateCheckRunRequest, GitHubError, HumanSurface,
    OpsFaultReport, OpsIssueSummary, PullRequestInfo,
};
use tsf_adapters::github_review::ReviewPullRequestDetail;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::{EventInsert, RunsLedger};
use tsf_adapters::ticket_tracker::{
    AuthorizedTicketPlan, BoxTicketTrackerFuture, DependencySnapshot, PlanReceipt, TicketSnapshot,
    TicketTracker, TicketTrackerError, TicketUpdate,
};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{
    AutonomyMode, CheckTier, MergeMethod, RunnerPool, TicketTrackerAdapterKind,
};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::feature::PlanAuthorization;
use tsf_policy::id::RunId;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
};
use tsf_policy::mcp::{ChangeKind, ChildSpec, DecomposePlanProposal};
use tsf_policy::protection::{ProtectionIntent, ProtectionReport};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationIntent, BrakePublicationPolicy, BrakePublicationStatus,
    CheckoutTarget, PublicationReceipt, deterministic_brake_external_id,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, AutonomousMergeDisposition, CiHealthKind, ClimbCheckMeasurement,
    DecomposeEffectKind, EnsureFeatureParentIssueInput, ExecuteAutonomousMergeInput,
    ExecuteCheckRunInput, ExecuteCheckRunOutput, FinalizeClimbCheckOutcomeInput,
    PersistBrakeOutcomeInput, PublishBrakeInput, PublishCheckEffectsInput,
    PublishDecomposeEffectsInput, ReconcileFeatureFrontierInput,
    RecordBrakePublicationExhaustedInput, VerifiedCompanionRepo,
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
    merge_requests: Arc<Mutex<Vec<ConditionalMergeRequest>>>,
}

impl ScriptedGitHost {
    fn new(fail_first_n: usize) -> Self {
        Self::with_host_id(GitHostId::github(), fail_first_n)
    }

    fn with_host_id(host_id: GitHostId, fail_first_n: usize) -> Self {
        Self {
            host_id,
            fail_first_n,
            requests: Arc::new(Mutex::new(Vec::new())),
            merge_requests: Arc::new(Mutex::new(Vec::new())),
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
        req: &'a ConditionalMergeRequest,
    ) -> BoxGitHostFuture<'a, MergeReceipt> {
        self.merge_requests.lock().unwrap().push(req.clone());
        let pr = req.pull_request.clone();
        Box::pin(async move {
            Ok(MergeReceipt {
                pull_request: pr,
                merged: true,
                merge_commit_sha: Some("merged_sha_via_githost_0123456789abcdef".into()),
                message: "merged via GitHost".into(),
                head_sha_mismatch: false,
                not_mergeable: false,
            })
        })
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
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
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

fn write_test_projects_toml(
    state_dir: &std::path::Path,
    project_id: &str,
    owner: &str,
    repo: &str,
    git_host: Option<&str>,
) {
    let host_line = git_host
        .map(|h| format!("git_host = \"{h}\"\n"))
        .unwrap_or_default();
    let raw = format!(
        r#"version = 1

[[projects]]
project_id = "{project_id}"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "{owner}"
name = "{repo}"
role = "primary"
{host_line}"#
    );
    tsf_policy::config::ProjectsConfig::from_toml_str(&raw)
        .expect("helper projects.toml must be valid");
    std::fs::write(state_dir.join("projects.toml"), raw).unwrap();
}

#[tokio::test]
async fn live_durable_brake_publication_retries_transient_outage_without_rerunning_runner() {
    let tmp = TempDir::new().unwrap();
    write_test_projects_toml(tmp.path(), "shelfarr", "mikeacjones", "shelfarr", None);
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(1)); // fail attempt 1, succeed attempt 2
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink: Arc<dyn OpsAlertSink> = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });

    let publisher = Arc::new(
        LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
            .with_state_dir(tmp.path().to_path_buf())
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
    let tmp = TempDir::new().unwrap();
    write_test_projects_toml(tmp.path(), "shelfarr", "mikeacjones", "shelfarr", None);
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(99)); // fail every attempt
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink: Arc<dyn OpsAlertSink> = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });

    let publisher = Arc::new(
        LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
            .with_state_dir(tmp.path().to_path_buf())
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
            git_host: None,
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
            verified_companions: Vec::new(),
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
            verified_companions: Vec::new(),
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
            verified_companions: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(
        git_host.requests.lock().unwrap().len(),
        1,
        "LedgerOnly policies must never hit the external GitHost API"
    );
}

// =========================================================================
// Pass 2 Regression Tests (`#129` P1 #5, #6, #7, #8, #9 and P2 #3)
// =========================================================================

fn make_sample_effects(
    run_seq: u128,
    project_id: &str,
    owner: &str,
    repo: &str,
    head_sha: &str,
    verified_companions: Vec<VerifiedCompanionRepo>,
) -> PublishCheckEffectsInput {
    PublishCheckEffectsInput {
        run_id: RunId::from_parts(1_766_400_000_000, run_seq),
        workitem_id: format!("workitem/{owner}/{repo}/pr/{run_seq}"),
        project_id: project_id.into(),
        owner: owner.into(),
        repo: repo.into(),
        git_host: None,
        pr_number: Some(run_seq as u64),
        issue_number: None,
        head_sha: head_sha.into(),
        base_sha: Some("base_sha_0001".into()),
        epoch_id: 1,
        pool: RunnerPool::LinuxStandard,
        check_config_sha: "cfg-pass2".into(),
        is_base_check: false,
        publish_github_check: true,
        conclusion: CheckRunConclusion::Success,
        ci_health_kind: CiHealthKind::Pass,
        fault_code: None,
        failing_step: None,
        failure_sig_hash: None,
        title: "tsf/check passed".into(),
        summary: "all checks green".into(),
        excerpt: String::new(),
        duration_ms: 40,
        started_at_ms: 1_766_400_000_000,
        finished_at_ms: 1_766_400_000_040,
        pinned_status_message: Some("`tsf/check` passed".into()),
        loud_escalation_message: None,
        add_labels: Vec::new(),
        trigger_global_ops: false,
        step_results: Vec::new(),
        verified_companions,
    }
}

struct FailingOnceCommentSurface {
    comment_attempts: AtomicUsize,
    find_pr_calls: AtomicUsize,
    create_check_calls: AtomicUsize,
}

impl FailingOnceCommentSurface {
    fn new() -> Self {
        Self {
            comment_attempts: AtomicUsize::new(0),
            find_pr_calls: AtomicUsize::new(0),
            create_check_calls: AtomicUsize::new(0),
        }
    }
}

impl CheckPublishSurface for FailingOnceCommentSurface {
    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        self.create_check_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(CheckRunResponse {
                id: 777,
                html_url: None,
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _workitem_id: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        let attempt = self.comment_attempts.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            if attempt == 1 {
                return Err(GitHubError::Api {
                    status: 503,
                    message: "simulated transient comment failure".into(),
                });
            }
            Ok(555)
        })
    }

    fn create_escalation_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        self.find_pr_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(Some(PullRequestInfo {
                number: 99,
                html_url: None,
                head_ref: "tsf/branch".into(),
                head_sha: "MOVED_UNVERIFIED_COMPANION_HEAD_SHA".into(),
                base_ref: "main".into(),
                base_sha: "base".into(),
                draft: false,
                title: "companion".into(),
                body: String::new(),
            }))
        })
    }
}

#[tokio::test]
async fn p1_5_and_p1_7_atomic_primary_and_pinned_companion_intents_reconcile_without_duplication() {
    let tmp = TempDir::new().unwrap();
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "multiapp"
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
name = "app-primary"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "app-companion"
role = "companion_working"
"#;
    std::fs::write(tmp.path().join("projects.toml"), projects_toml).unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0));
    let gh_surface = Arc::new(FailingOnceCommentSurface::new());
    let publisher = LiveCheckEffectsPublisher::new(
        Arc::clone(&ledger),
        Some(Arc::clone(&gh_surface) as Arc<dyn CheckPublishSurface>),
        None,
    )
    .with_state_dir(tmp.path().to_path_buf())
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    let companions = vec![VerifiedCompanionRepo {
        owner: "mikeacjones".into(),
        repo: "app-companion".into(),
        head_sha: "comp_verified_sha_pinned_1111".into(),
        git_host: None,
    }];
    let effects = make_sample_effects(
        51,
        "multiapp",
        "mikeacjones",
        "app-primary",
        "primary_verified_sha_0001",
        companions.clone(),
    );

    // 1. Atomic persistence commits Run + primary intent + companion intent together.
    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist_brake_outcome succeeds");
    assert!(persisted.ledger_recorded);
    assert!(!persisted.already_published);

    let comp_ext_id = companion_brake_external_id(
        "multiapp",
        &effects.workitem_id,
        "github",
        "mikeacjones",
        "app-companion",
        &effects.run_id.to_string(),
    );
    {
        let guard = ledger.lock().unwrap();
        assert!(guard.get_run(&effects.run_id.to_string()).unwrap().is_some());
        let prim_rec = guard
            .get_brake_publication(&persisted.external_id)
            .unwrap()
            .expect("primary intent persisted");
        assert_eq!(prim_rec.status, BrakePublicationStatus::Pending);
        assert_eq!(prim_rec.head_sha, "primary_verified_sha_0001");

        let comp_rec = guard
            .get_brake_publication(&comp_ext_id)
            .unwrap()
            .expect("companion intent persisted atomically in same transaction");
        assert_eq!(comp_rec.status, BrakePublicationStatus::Pending);
        assert_eq!(comp_rec.head_sha, "comp_verified_sha_pinned_1111");
    }

    let pub_input = PublishBrakeInput {
        run_id: effects.run_id,
        workitem_id: effects.workitem_id.clone(),
        project_id: effects.project_id.clone(),
        owner: effects.owner.clone(),
        repo: effects.repo.clone(),
        git_host: None,
        head_sha: effects.head_sha.clone(),
        external_id: persisted.external_id.clone(),
        policy: persisted.policy,
        conclusion: effects.conclusion,
        title: effects.title.clone(),
        summary: effects.summary.clone(),
        excerpt: String::new(),
        is_base_check: false,
        pr_number: effects.pr_number,
        issue_number: None,
        pinned_status_message: effects.pinned_status_message.clone(),
        loud_escalation_message: None,
        add_labels: Vec::new(),
        verified_companions: companions,
    };

    // 2. Attempt 1 publishes primary + companion checks, then fails on comment upsert.
    let err = publisher
        .publish_brake(pub_input.clone())
        .await
        .expect_err("attempt 1 must fail due to transient comment error");
    assert!(format!("{err:?}").contains("upsert_pinned_status_comment"));

    // 3. Attempt 2 retries: primary + companion are ALREADY Published in ledger -> ZERO duplicates!
    let out = publisher
        .publish_brake(pub_input)
        .await
        .expect("attempt 2 succeeds after comment recovers");
    assert_eq!(out.status, BrakePublicationStatus::Published);
    assert_eq!(out.pinned_comment_id, Some(555));

    let host_reqs = git_host.requests.lock().unwrap();
    assert_eq!(
        host_reqs.len(),
        2,
        "retry after comment failure MUST NOT duplicate primary or companion check runs"
    );
    assert_eq!(host_reqs[0].repository.repository, "mikeacjones/app-primary");
    assert_eq!(host_reqs[0].head_sha, "primary_verified_sha_0001");
    assert_eq!(host_reqs[0].external_id, persisted.external_id);

    assert_eq!(
        host_reqs[1].repository.repository,
        "mikeacjones/app-companion"
    );
    assert_eq!(
        host_reqs[1].head_sha,
        "comp_verified_sha_pinned_1111",
        "companion check MUST publish to pinned verified_head_sha, NEVER mutable PR head"
    );
    assert_eq!(host_reqs[1].external_id, comp_ext_id);

    assert_eq!(
        gh_surface.find_pr_calls.load(Ordering::SeqCst),
        0,
        "must never fetch mutable companion PR head at publication time"
    );

    let guard = ledger.lock().unwrap();
    let comp_rec = guard
        .get_brake_publication(&comp_ext_id)
        .unwrap()
        .expect("companion publication record");
    assert_eq!(comp_rec.status, BrakePublicationStatus::Published);
    assert_eq!(
        comp_rec.receipt.as_ref().map(|r| r.published_sha.as_str()),
        Some("comp_verified_sha_pinned_1111")
    );
}

#[tokio::test]
async fn p1_6_missing_git_host_and_missing_check_publisher_fail_closed_never_synthetic_success() {
    let tmp = TempDir::new().unwrap();
    write_test_projects_toml(tmp.path(), "shelfarr", "mikeacjones", "shelfarr", None);

    // 1. LiveCheckEffectsPublisher::publish_brake with neither GitHost nor CheckPublishSurface fails closed.
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp.path().to_path_buf());
    let effects = make_sample_effects(61, "shelfarr", "mikeacjones", "shelfarr", "sha-p1-6", vec![]);
    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .unwrap();
    let pub_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: effects.project_id.clone(),
            owner: effects.owner.clone(),
            repo: effects.repo.clone(),
            git_host: None,
            head_sha: effects.head_sha.clone(),
            external_id: persisted.external_id.clone(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            title: "tsf/check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(61),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: Vec::new(),
        })
        .await
        .expect_err("publish_brake without GitHost or CheckPublishSurface MUST fail closed");
    assert!(
        format!("{pub_err:?}").contains("neither GitHost nor CheckPublishSurface"),
        "unexpected error: {pub_err:?}"
    );

    // 2. OrchestratorActivitiesImpl without check_publisher fails closed on all 3 P4B Brake activities!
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

    // Unconfigured OrchestratorActivitiesImpl (check_publisher = None).
    let orch_acts = OrchestratorActivitiesImpl::default();
    let runner_acts = RunnerActivitiesImpl::default().with_check_executor(Arc::new(
        CountingCheckExecutor {
            runs: Arc::new(AtomicUsize::new(0)),
            observed_targets: Arc::new(Mutex::new(Vec::new())),
        },
    ));

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_workflow::<tsf_workflows::scheduled::ScheduledTriggerWorkflow>()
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

            let sched = client
                .start_workflow(
                    tsf_workflows::scheduled::ScheduledTriggerWorkflow::run,
                    tsf_workflows::scheduled::ScheduledTriggerInput {
                        schedule_name: "p1-6-missing-publisher".into(),
                        project_id: "shelfarr".into(),
                        task_kind: tsf_workflows::scheduled::ScheduledTaskKind::PostMergeBaseCheck(
                            tsf_workflows::scheduled::ScheduledPostMergeBaseCheckInput {
                                owner: "mikeacjones".into(),
                                repo: "shelfarr".into(),
                                git_host: None,
                                base_sha: "sha-p1-6-sched".into(),
                                pool: RunnerPool::LinuxStandard,
                                autonomy_mode: AutonomyMode::HumanMerge,
                                publish_base_checks: Some(true),
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched/p1-6-missing-pub")
                        .build(),
                )
                .await
                .unwrap();

            let res = sched.get_result(Default::default()).await;
            assert!(
                res.is_err(),
                "unconfigured check_publisher MUST fail PersistBrakeOutcome and ScheduledTriggerWorkflow, got: {res:?}"
            );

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
}

#[tokio::test]
async fn p1_9_missing_or_corrupt_projects_toml_and_mismatched_git_host_fail_closed() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0)); // host_id = "github"
    let effects = make_sample_effects(91, "shelfarr", "mikeacjones", "shelfarr", "sha-p1-9", vec![]);

    // 1. state_dir = None and repo_role = None -> FAIL CLOSED (never default to Primary!).
    let pub_no_dir = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let err = pub_no_dir
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("missing state_dir + missing repo_role MUST fail closed");
    assert!(format!("{err:?}").contains("cannot resolve repository role"));

    // 2. state_dir exists but projects.toml is missing -> FAIL CLOSED.
    let tmp_missing = TempDir::new().unwrap();
    let pub_missing = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_missing.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    assert!(
        pub_missing
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: effects.clone(),
                is_base_comparison: false,
                repo_role: None,
                publish_base_checks_override: None,
            })
            .await
            .is_err()
    );

    // 3. projects.toml is corrupt TOML -> FAIL CLOSED.
    let tmp_bad = TempDir::new().unwrap();
    std::fs::write(tmp_bad.path().join("projects.toml"), "not valid = [ toml").unwrap();
    let pub_bad = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_bad.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    assert!(
        pub_bad
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: effects.clone(),
                is_base_comparison: false,
                repo_role: None,
                publish_base_checks_override: None,
            })
            .await
            .is_err()
    );

    // 4. Repository NOT enrolled in projects.toml -> FAIL CLOSED (never defaults to Primary!).
    let tmp_unenrolled = TempDir::new().unwrap();
    write_test_projects_toml(tmp_unenrolled.path(), "other", "mikeacjones", "other-repo", None);
    let pub_unenrolled = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_unenrolled.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let unenrolled_err = pub_unenrolled
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("unenrolled repository MUST fail closed");
    assert!(format!("{unenrolled_err:?}").contains("not enrolled"));

    // 5. Repository bound to `git_host = "forgejo_local"` while worker has GitHub GitHost -> FAIL CLOSED!
    let tmp_forgejo = TempDir::new().unwrap();
    write_test_projects_toml(
        tmp_forgejo.path(),
        "shelfarr",
        "mikeacjones",
        "shelfarr",
        Some("forgejo_local"),
    );
    let pub_mismatch = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_forgejo.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let persisted = pub_mismatch
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            is_base_comparison: false,
            repo_role: None,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist records intent with forgejo_local repository ref");
    let rec = ledger
        .lock()
        .unwrap()
        .get_brake_publication(&persisted.external_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        rec.repository.git_host.as_str(),
        "forgejo_local",
        "persisted intent must preserve repository git_host without overwriting with github"
    );

    let mismatch_err = pub_mismatch
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: effects.project_id.clone(),
            owner: effects.owner.clone(),
            repo: effects.repo.clone(),
            git_host: None,
            head_sha: effects.head_sha.clone(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: effects.conclusion,
            title: effects.title.clone(),
            summary: effects.summary.clone(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: effects.pr_number,
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: Vec::new(),
        })
        .await
        .expect_err("mismatched git_host MUST fail closed");
    assert!(format!("{mismatch_err:?}").contains("does not match"));
    assert!(
        git_host.requests.lock().unwrap().is_empty(),
        "GitHub GitHost MUST NEVER be called for a forgejo_local repository"
    );
}

#[tokio::test]
async fn p2_3_exhausted_inbox_write_failure_returns_error_not_swallowed() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));

    // Inject a SQLite trigger that forces INSERT INTO events to fail deterministically.
    let status = std::process::Command::new("sqlite3")
        .arg(&db_path)
        .arg("CREATE TRIGGER fail_events_insert BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'simulated inbox disk full'); END;")
        .status()
        .expect("sqlite3 binary available on macOS");
    assert!(status.success());

    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None);
    let err = publisher
        .record_brake_publication_exhausted(RecordBrakePublicationExhaustedInput {
            run_id: RunId::from_parts(1_766_500_000_000, 1),
            workitem_id: "workitem/mikeacjones/shelfarr/pr/88".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            head_sha: "sha-p2-3".into(),
            external_id: "brake-ext-p2-3".into(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            error_message: "503 Service Unavailable".into(),
        })
        .await
        .expect_err("Attention Inbox write error MUST NOT be swallowed in record_brake_publication_exhausted");
    assert!(
        format!("{err:?}").contains("append_event(brake_publication_exhausted)"),
        "unexpected error: {err:?}"
    );
}

struct StrictAdapterOnlyHumanSurface {
    direct_check_runs: AtomicUsize,
    direct_merges: AtomicUsize,
    direct_sub_issue_creates: AtomicUsize,
    get_pr_calls: AtomicUsize,
    undraft_calls: AtomicUsize,
    close_pr_calls: AtomicUsize,
    delete_branch_calls: AtomicUsize,
    add_labels_calls: AtomicUsize,
    create_issue_comment_calls: AtomicUsize,
    upsert_pinned_comment_calls: AtomicUsize,
    create_issue_calls: AtomicUsize,
    create_draft_pr_calls: AtomicUsize,
    find_open_pr_calls: Arc<Mutex<Vec<(String, String, String)>>>,
    companion_pr_by_repo: Arc<Mutex<std::collections::BTreeMap<(String, String), PullRequestInfo>>>,
    pr_head_sha: String,
}

impl StrictAdapterOnlyHumanSurface {
    fn new(pr_head_sha: &str) -> Self {
        Self {
            direct_check_runs: AtomicUsize::new(0),
            direct_merges: AtomicUsize::new(0),
            direct_sub_issue_creates: AtomicUsize::new(0),
            get_pr_calls: AtomicUsize::new(0),
            undraft_calls: AtomicUsize::new(0),
            close_pr_calls: AtomicUsize::new(0),
            delete_branch_calls: AtomicUsize::new(0),
            add_labels_calls: AtomicUsize::new(0),
            create_issue_comment_calls: AtomicUsize::new(0),
            upsert_pinned_comment_calls: AtomicUsize::new(0),
            create_issue_calls: AtomicUsize::new(0),
            create_draft_pr_calls: AtomicUsize::new(0),
            find_open_pr_calls: Arc::new(Mutex::new(Vec::new())),
            companion_pr_by_repo: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            pr_head_sha: pr_head_sha.into(),
        }
    }
}

impl HumanSurface for StrictAdapterOnlyHumanSurface {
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
        self.create_issue_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(1) })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.create_issue_comment_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.add_labels_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _workitem_id: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.upsert_pinned_comment_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(42) })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        head_branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        self.find_open_pr_calls.lock().unwrap().push((
            owner.to_string(),
            repo.to_string(),
            head_branch.to_string(),
        ));
        let found = self
            .companion_pr_by_repo
            .lock()
            .unwrap()
            .get(&(owner.to_string(), repo.to_string()))
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _req: &'a tsf_adapters::github::CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        self.create_draft_pr_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(GitHubError::Api {
                status: 500,
                message: "unexpected create_draft_pull_request call".into(),
            })
        })
    }

    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        self.direct_check_runs.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(GitHubError::Api {
                status: 500,
                message: "direct HumanSurface::create_check_run bypassed GitHost".into(),
            })
        })
    }

    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>>
    {
        self.get_pr_calls.fetch_add(1, Ordering::SeqCst);
        let head_sha = self.pr_head_sha.clone();
        Box::pin(async move {
            Ok(ReviewPullRequestDetail {
                number: pr_number,
                node_id: format!("PR_node_{pr_number}"),
                title: "feat: automerge via GitHost".into(),
                body: String::new(),
                state: "open".into(),
                draft: false,
                mergeable: Some(true),
                html_url: Some(format!("https://github.com/mikeacjones/shelfarr/pull/{pr_number}")),
                author_login: "tsf-factory[bot]".into(),
                author_is_bot: true,
                labels: Vec::new(),
                requested_reviewers: Vec::new(),
                head_ref: "tsf/issue-80".into(),
                head_sha,
                base_ref: "main".into(),
                base_sha: "base_sha_80".into(),
            })
        })
    }

    fn mark_pull_request_ready_for_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pull_request_node_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.undraft_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn close_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _comment: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.close_pr_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn delete_branch_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        self.delete_branch_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(true) })
    }

    fn merge_pull_request_squash<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _req: &'a tsf_adapters::github_automerge::SquashMergePullRequestRequest,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_adapters::github_automerge::SquashMergePullRequestOutcome,
                        GitHubError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.direct_merges.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(GitHubError::Api {
                status: 500,
                message: "direct HumanSurface::merge_pull_request_squash bypassed GitHost".into(),
            })
        })
    }

    fn create_sub_issue_ticket<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _title: &'a str,
        _body: &'a str,
        _labels: &'a [String],
    ) -> Pin<
        Box<
            dyn Future<Output = Result<tsf_adapters::github_subissues::SubIssueSummary, GitHubError>>
                + Send
                + 'a,
        >,
    > {
        self.direct_sub_issue_creates.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(GitHubError::Api {
                status: 500,
                message: "direct HumanSurface::create_sub_issue_ticket bypassed TicketTracker"
                    .into(),
            })
        })
    }

    fn list_sub_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _parent_issue_number: u64,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<Vec<tsf_adapters::github_subissues::SubIssueSummary>, GitHubError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn list_repo_issues_detailed<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<Vec<tsf_adapters::github_subissues::SubIssueSummary>, GitHubError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }
}

struct RecordingTicketTracker {
    tracker_id: TicketTrackerId,
    adapter_kind: TicketTrackerAdapterKind,
    plans: Arc<Mutex<Vec<AuthorizedTicketPlan>>>,
    dep_reconciles: Arc<AtomicUsize>,
    tickets_by_num: Arc<Mutex<std::collections::BTreeMap<u64, TicketSnapshot>>>,
    next_num: AtomicUsize,
}

impl RecordingTicketTracker {
    fn new() -> Self {
        Self::with_tracker(TicketTrackerId::github(), TicketTrackerAdapterKind::Github)
    }

    fn with_tracker(tracker_id: TicketTrackerId, adapter_kind: TicketTrackerAdapterKind) -> Self {
        Self {
            tracker_id,
            adapter_kind,
            plans: Arc::new(Mutex::new(Vec::new())),
            dep_reconciles: Arc::new(AtomicUsize::new(0)),
            tickets_by_num: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            next_num: AtomicUsize::new(200),
        }
    }
}

impl TicketTracker for RecordingTicketTracker {
    fn tracker_id(&self) -> &TicketTrackerId {
        &self.tracker_id
    }

    fn adapter_kind(&self) -> TicketTrackerAdapterKind {
        self.adapter_kind
    }

    fn ticket_web_url(&self, repository: &str, ticket_id: &str) -> String {
        format!("https://github.com/{repository}/issues/{ticket_id}")
    }

    fn read<'a>(&'a self, ticket: &'a TicketRef) -> BoxTicketTrackerFuture<'a, TicketSnapshot> {
        let num = ticket
            .ticket_id
            .rsplit_once('#')
            .map(|(_, n)| n)
            .unwrap_or(&ticket.ticket_id)
            .parse::<u64>()
            .unwrap_or(0);
        let snap = self.tickets_by_num.lock().unwrap().get(&num).cloned();
        Box::pin(async move {
            snap.ok_or_else(|| TicketTrackerError::NotFound(format!("ticket #{num} not found")))
        })
    }

    fn reconcile_plan<'a>(
        &'a self,
        plan: &'a AuthorizedTicketPlan,
    ) -> BoxTicketTrackerFuture<'a, PlanReceipt> {
        self.plans.lock().unwrap().push(plan.clone());
        let mut created = Vec::new();
        let mut updated = Vec::new();
        let mut linked_dependencies = 0usize;
        let mut store = self.tickets_by_num.lock().unwrap();

        for item in &plan.items {
            let marker = format!("<!-- tsf-plan-item:{} -->", item.stable_key);
            let full_body = if item.body.contains(&marker) {
                item.body.clone()
            } else {
                format!("{marker}\n\n{}", item.body)
            };
            let existing_num = store
                .iter()
                .find(|(_, snap)| snap.body.contains(&marker))
                .map(|(n, _)| *n);
            let num = match existing_num {
                Some(n) => {
                    let tref = TicketRef {
                        tracker: self.tracker_id.clone(),
                        ticket_id: n.to_string(),
                        display_key: format!("#{n}"),
                        web_url: Some(self.ticket_web_url(&plan.repository.repository, &n.to_string())),
                    };
                    if let Some(s) = store.get_mut(&n) {
                        s.title = item.title.clone();
                        s.body = full_body;
                        s.labels = item.labels.clone();
                    }
                    updated.push(tref);
                    n
                }
                None => {
                    let n = self.next_num.fetch_add(1, Ordering::SeqCst) as u64;
                    let tref = TicketRef {
                        tracker: self.tracker_id.clone(),
                        ticket_id: n.to_string(),
                        display_key: format!("#{n}"),
                        web_url: Some(self.ticket_web_url(&plan.repository.repository, &n.to_string())),
                    };
                    store.insert(
                        n,
                        TicketSnapshot {
                            ticket: tref.clone(),
                            repository: Some(plan.repository.clone()),
                            title: item.title.clone(),
                            body: full_body,
                            state: "open".into(),
                            labels: item.labels.clone(),
                            comments: Vec::new(),
                            open_blocker_count: Some(item.blocked_by_keys.len() as u32),
                        },
                    );
                    created.push(tref);
                    n
                }
            };
            linked_dependencies += item.blocked_by_keys.len();
            let _ = num;
        }
        let parent = plan.parent.clone();
        Box::pin(async move {
            Ok(PlanReceipt {
                parent,
                created_tickets: created,
                updated_tickets: updated,
                linked_dependencies,
            })
        })
    }

    fn reconcile_dependencies<'a>(
        &'a self,
        parent: &'a TicketRef,
    ) -> BoxTicketTrackerFuture<'a, DependencySnapshot> {
        self.dep_reconciles.fetch_add(1, Ordering::SeqCst);
        let parent_cl = parent.clone();
        Box::pin(async move {
            Ok(DependencySnapshot {
                parent: parent_cl,
                sub_tickets: Vec::new(),
                edges: Vec::new(),
                native_dependencies_supported: true,
            })
        })
    }

    fn publish_update<'a>(
        &'a self,
        _update: &'a TicketUpdate,
    ) -> BoxTicketTrackerFuture<'a, PublicationReceipt> {
        Box::pin(async {
            Err(TicketTrackerError::Provider(
                "publish_update not expected in this test".into(),
            ))
        })
    }
}

#[tokio::test]
async fn p1_8_climb_automerge_and_decompose_route_through_extracted_adapters() {
    let tmp = TempDir::new().unwrap();
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#;
    std::fs::write(tmp.path().join("projects.toml"), projects_toml).unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("automerge_head_sha_80"));

    // --- 1. Climb: persists Run + BrakePublicationIntent BEFORE GitHost::publish_brake ---
    let climb_git_host = Arc::new(ScriptedGitHost::new(1)); // fail attempt 1, succeed attempt 2
    let climb_exec = LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        secret_store: Arc::new(InMemorySecretStore::default()),
        signing_key_account: "ssh".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
    })
    .with_git_host(Arc::clone(&climb_git_host) as Arc<dyn GitHost>);

    let climb_run_id = RunId::from_parts(1_766_600_000_000, 1);
    let climb_wi = "workitem/mikeacjones/shelfarr/pr/81".to_string();
    let climb_input = FinalizeClimbCheckOutcomeInput {
        run_id: climb_run_id,
        workitem_id: climb_wi.clone(),
        project_id: "shelfarr".into(),
        owner: "mikeacjones".into(),
        repo: "shelfarr".into(),
        pr_number: Some(81),
        issue_number: None,
        branch_name: Some("tsf/climb-perf".into()),
        head_sha: "climb_head_sha_81".into(),
        base_sha: Some("climb_base_sha_81".into()),
        epoch_id: 1,
        pool: RunnerPool::LinuxStandard,
        climb_name: "perf".into(),
        hypothesis: Some("reduce allocations".into()),
        changed_paths: vec!["src/lib.rs".into()],
        check_outcome: Box::new(ExecuteCheckRunOutput {
            run_id: climb_run_id,
            passed: true,
            check_config_sha: "cfg-climb".into(),
            flaky_reruns_allowed: 0,
            failing_step: None,
            exit_code: Some(0),
            raw_excerpt: "ok".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 50,
            step_results: Vec::new(),
            archive_path: None,
            started_at_ms: 1_766_600_000_000,
            finished_at_ms: 1_766_600_000_050,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement: Some(ClimbCheckMeasurement {
                climb_name: "perf".into(),
                direction: tsf_policy::config::ClimbDirection::Maximize,
                min_delta: 0.05,
                target_score: None,
                unit: "ops/s".into(),
                samples: vec![120.0, 121.0, 122.0],
                median_score: 121.0,
            }),
            executed_tests: Some(4),
            perf_guard_results: Vec::new(),
            perf_evidence: None,
            verified_companions: Vec::new(),
            check_group_name: None,
            failure_artifact_paths: Vec::new(),
        }),
        base_score_snapshot: None,
        now_ms: 1_766_600_000_100,
    };

    // Attempt 1 fails in GitHost::publish_brake, yet Run + Pending BrakePublicationIntent MUST
    // ALREADY be durably persisted in RunsLedger!
    assert!(
        climb_exec
            .finalize_climb_check_outcome(climb_input.clone())
            .await
            .is_err()
    );
    let climb_ext_id =
        deterministic_brake_external_id("shelfarr", &climb_wi, &climb_run_id.to_string());
    {
        let guard = ledger.lock().unwrap();
        assert!(
            guard.get_run(&climb_run_id.to_string()).unwrap().is_some(),
            "Climb Run MUST be persisted in RunsLedger BEFORE GitHost::publish_brake!"
        );
        let intent_row = guard
            .get_brake_publication(&climb_ext_id)
            .unwrap()
            .expect("Climb BrakePublicationIntent must exist before publication succeeds");
        assert_eq!(intent_row.status, BrakePublicationStatus::Pending);
        assert_eq!(intent_row.attempt_count, 1);
    }

    // Attempt 2 succeeds via GitHost::publish_brake with identical external_id and updates receipt.
    let climb_out = climb_exec
        .finalize_climb_check_outcome(climb_input)
        .await
        .expect("Climb retry succeeds");
    assert!(climb_out.accepted);
    assert_eq!(climb_out.check_run_id, Some(9002));
    assert_eq!(surface.direct_check_runs.load(Ordering::SeqCst), 0);
    {
        let reqs = climb_git_host.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].external_id, climb_ext_id);
        assert_eq!(reqs[1].external_id, climb_ext_id);
        let guard = ledger.lock().unwrap();
        let rec = guard.get_brake_publication(&climb_ext_id).unwrap().unwrap();
        assert_eq!(rec.status, BrakePublicationStatus::Published);
        assert_eq!(rec.attempt_count, 2);
    }

    // --- 2. Automerge: routes conditional expected-SHA merge through GitHost::merge_pr ---
    let merge_git_host = Arc::new(ScriptedGitHost::new(0));
    let automerge_exec = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&merge_git_host) as Arc<dyn GitHost>);

    let merge_out = automerge_exec
        .execute_autonomous_merge(ExecuteAutonomousMergeInput {
            run_id: RunId::from_parts(1_766_600_001_000, 2),
            workitem_id: "workitem/mikeacjones/shelfarr/pr/80".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            pr_number: 80,
            issue_number: None,
            head_sha: "automerge_head_sha_80".into(),
            base_sha: "base_sha_80".into(),
            head_branch_hint: Some("tsf/issue-80".into()),
            epoch_id: 1,
            force_human_merge: false,
            operator_login: "mikeacjones".into(),
        })
        .await
        .expect("Automerge succeeds via GitHost::merge_pr");
    assert!(matches!(
        merge_out.disposition,
        AutonomousMergeDisposition::Merged { .. }
    ));
    assert_eq!(surface.direct_merges.load(Ordering::SeqCst), 0);
    {
        let merges = merge_git_host.merge_requests.lock().unwrap();
        assert_eq!(merges.len(), 1);
        assert_eq!(merges[0].expected_head_sha, "automerge_head_sha_80");
        assert_eq!(merges[0].pull_request.pull_request_id, "80");
        assert_eq!(merges[0].merge_method, MergeMethod::Rebase);
        assert_eq!(merges[0].authority, AuthorityContext::Factory);
    }

    // --- 3. Decompose: routes sub-issue creation & dependency reconciliation through TicketTracker ---
    let tracker = Arc::new(RecordingTicketTracker::new());
    let decompose_exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    })
    .with_ticket_tracker(Arc::clone(&tracker) as Arc<dyn TicketTracker>);

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: "cargo test".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec![],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["No bypass".into()],
    };
    let plan = DecomposePlanProposal {
        rationale_md: Some("Two-step DAG".into()),
        children: vec![
            ChildSpec {
                id: "step-a".into(),
                title: "Step A".into(),
                body_md: "First step".into(),
                depends_on: vec![],
                external_blocked_by: Vec::new(),
                contract: Some(contract.clone()),
            },
            ChildSpec {
                id: "step-b".into(),
                title: "Step B".into(),
                body_md: "Depends on Step A".into(),
                depends_on: vec!["step-a".into()],
                external_blocked_by: Vec::new(),
                contract: Some(contract),
            },
        ],
    };

    let dec_out = decompose_exec
        .publish_decompose_effects(PublishDecomposeEffectsInput {
            run_id: RunId::from_parts(1_766_600_002_000, 3),
            workitem_id: "workitem/mikeacjones/shelfarr/issue/50".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            parent_issue_number: 50,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: None,
            model: None,
            started_at_ms: 1_766_600_002_000,
            finished_at_ms: 1_766_600_002_100,
            duration_ms: 100,
            usage: Default::default(),
            effect: DecomposeEffectKind::Plan {
                plan,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                prompt_rev: 1,
                issue_body_sha256: "body-sha-50".into(),
                plan_authorization: None,
            },
        })
        .await
        .expect("Decompose succeeds via TicketTracker");
    assert_eq!(dec_out.reconciled_nodes.len(), 2);
    assert_eq!(dec_out.reconciled_nodes[0].node_slug, "step-a");
    assert_eq!(dec_out.reconciled_nodes[1].node_slug, "step-b");
    assert_eq!(
        dec_out.reconciled_nodes[1].blocked_by_issue_numbers,
        vec![dec_out.reconciled_nodes[0].issue_number]
    );
    assert_eq!(surface.direct_sub_issue_creates.load(Ordering::SeqCst), 0);
    assert!(
        !tracker.plans.lock().unwrap().is_empty(),
        "Decompose MUST call TicketTracker::reconcile_plan"
    );
    assert_eq!(
        tracker.dep_reconciles.load(Ordering::SeqCst),
        1,
        "Decompose MUST call TicketTracker::reconcile_dependencies"
    );
}

#[tokio::test]
async fn r2_p1_3_and_p2_4_check_binding_enforces_exact_enabled_project_no_primary_fallback_and_fails_on_missing_intent() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0));

    // (a) Stale `project_id` whose repo moved to another project MUST fail closed (no cross-project fallback).
    let tmp_moved = TempDir::new().unwrap();
    std::fs::write(
        tmp_moved.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "new-owner-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#,
    )
    .unwrap();
    let pub_moved = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_moved.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let moved_err = pub_moved
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_sample_effects(
                101,
                "stale-proj-id",
                "mikeacjones",
                "shelfarr",
                "sha-moved",
                vec![],
            ),
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("stale project_id must fail closed without cross-project fallback");
    assert!(
        format!("{moved_err:?}").contains("not enrolled"),
        "unexpected error: {moved_err:?}"
    );

    // (b) Disabled project (`enabled = false`) MUST fail closed!
    let tmp_disabled = TempDir::new().unwrap();
    std::fs::write(
        tmp_disabled.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = false
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#,
    )
    .unwrap();
    let pub_disabled = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_disabled.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let dis_err = pub_disabled
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_sample_effects(
                102,
                "shelfarr",
                "mikeacjones",
                "shelfarr",
                "sha-disabled",
                vec![],
            ),
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("disabled project must fail closed");
    assert!(
        format!("{dis_err:?}").contains("disabled"),
        "unexpected error: {dis_err:?}"
    );

    // (c) Missing `state_dir` in `publish_brake` MUST fail closed (no implicit RepoRole::Primary fallback).
    let pub_no_state = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let no_state_err = pub_no_state
        .publish_brake(PublishBrakeInput {
            run_id: RunId::from_parts(1_766_950_000_000, 1),
            workitem_id: "workitem/mikeacjones/shelfarr/pr/90".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            git_host: None,
            head_sha: "sha-no-state".into(),
            external_id: "tsf/shelfarr/no-state/run".into(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            title: "tsf/check".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(90),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: Vec::new(),
        })
        .await
        .expect_err("publish_brake without state_dir must fail closed");
    assert!(
        format!("{no_state_err:?}").contains("state_dir/projects.toml is not configured"),
        "unexpected error: {no_state_err:?}"
    );
    assert!(
        git_host.requests.lock().unwrap().is_empty(),
        "GitHost must never be called when state_dir is absent"
    );

    // (d) R2 P2 #4: `publish_brake` with a missing ledger intent row (`BrakePublicationNotFound`)
    //     MUST return an error instead of silently swallowing it!
    let tmp_ok = TempDir::new().unwrap();
    std::fs::write(
        tmp_ok.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#,
    )
    .unwrap();
    let pub_ok = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp_ok.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let missing_intent_err = pub_ok
        .publish_brake(PublishBrakeInput {
            run_id: RunId::from_parts(1_766_950_001_000, 2),
            workitem_id: "workitem/mikeacjones/shelfarr/pr/91".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            git_host: None,
            head_sha: "sha-missing-intent".into(),
            external_id: "tsf/shelfarr/missing-intent-row/run".into(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            title: "tsf/check".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(91),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: Vec::new(),
        })
        .await
        .expect_err("publish_brake MUST fail closed when ledger intent row is missing");
    assert!(
        format!("{missing_intent_err:?}").contains("durable brake_publications intent row is missing"),
        "unexpected error: {missing_intent_err:?}"
    );
    assert_eq!(
        git_host.requests.lock().unwrap().len(),
        0,
        "R3 P1 #1: missing primary intent MUST make ZERO GitHost::publish_brake calls"
    );

    // (e) Missing companion durable intent row MUST ALSO fail closed with ZERO companion publish calls!
    std::fs::write(
        tmp_ok.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-companion"
role = "companion_working"
"#,
    )
    .unwrap();
    let comp_effects = make_sample_effects(
        92,
        "shelfarr",
        "mikeacjones",
        "shelfarr",
        "sha-primary-only",
        Vec::new(),
    );
    let comp_run_id = comp_effects.run_id;
    let comp_wi = comp_effects.workitem_id.clone();
    let persisted_primary_only = pub_ok
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: comp_effects,
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist primary-only intent");
    {
        let guard = ledger.lock().unwrap();
        let rcpt = PublicationReceipt {
            external_id: persisted_primary_only.external_id.clone(),
            external_check_id: Some("9191".into()),
            published_sha: "sha-primary-only".into(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_950_002_000,
        };
        guard
            .record_brake_publication_attempt_result(
                &persisted_primary_only.external_id,
                Ok(&rcpt),
                1_766_950_002_000,
                false,
            )
            .unwrap();
    }
    let missing_comp_err = pub_ok
        .publish_brake(PublishBrakeInput {
            run_id: comp_run_id,
            workitem_id: comp_wi,
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            git_host: None,
            head_sha: "sha-primary-only".into(),
            external_id: persisted_primary_only.external_id,
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            title: "tsf/check".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(92),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: vec![VerifiedCompanionRepo {
                owner: "mikeacjones".into(),
                repo: "shelfarr-companion".into(),
                head_sha: "sha-comp-missing-intent".into(),
                git_host: None,
            }],
        })
        .await
        .expect_err("publish_brake MUST fail closed when companion ledger intent row is missing");
    assert!(
        format!("{missing_comp_err:?}").contains("durable brake_publications intent row is missing"),
        "unexpected companion missing-intent error: {missing_comp_err:?}"
    );
    assert_eq!(
        git_host.requests.lock().unwrap().len(),
        0,
        "R3 P1 #1: missing companion intent MUST make ZERO GitHost::publish_brake calls"
    );
}

#[tokio::test]
async fn r2_p1_4_climb_blocks_missing_enrollment_and_public_release_across_all_external_mutations() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("climb_head_bad"));
    let git_host = Arc::new(ScriptedGitHost::new(0));

    let make_discarded_climb = |repo: &str| FinalizeClimbCheckOutcomeInput {
        run_id: RunId::from_parts(1_766_960_000_000, 1),
        workitem_id: format!("workitem/mikeacjones/{repo}/pr/92"),
        project_id: "shelfarr".into(),
        owner: "mikeacjones".into(),
        repo: repo.into(),
        pr_number: Some(92),
        issue_number: None,
        branch_name: Some("tsf/climb-perf-discard".into()),
        head_sha: "climb_head_bad".into(),
        base_sha: Some("climb_base_bad".into()),
        epoch_id: 1,
        pool: RunnerPool::LinuxStandard,
        climb_name: "perf".into(),
        hypothesis: Some("try opt".into()),
        changed_paths: vec!["src/lib.rs".into()],
        check_outcome: Box::new(ExecuteCheckRunOutput {
            run_id: RunId::from_parts(1_766_960_000_000, 1),
            passed: false,
            check_config_sha: "cfg-climb".into(),
            flaky_reruns_allowed: 0,
            failing_step: Some("unit".into()),
            exit_code: Some(1),
            raw_excerpt: "failed".into(),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            duration_ms: 50,
            step_results: Vec::new(),
            archive_path: None,
            started_at_ms: 1_766_960_000_000,
            finished_at_ms: 1_766_960_000_050,
            adversarial_enabled: false,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            climb_measurement: None,
            executed_tests: Some(1),
            perf_guard_results: Vec::new(),
            perf_evidence: None,
            verified_companions: Vec::new(),
            check_group_name: None,
            failure_artifact_paths: Vec::new(),
        }),
        base_score_snapshot: None,
        now_ms: 1_766_960_000_100,
    };

    // (a) Missing `projects.toml` MUST fail closed with ZERO check publication, PR closure, or branch deletion.
    let tmp_missing = TempDir::new().unwrap();
    let climb_missing = LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: tmp_missing.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        secret_store: Arc::new(InMemorySecretStore::default()),
        signing_key_account: "ssh".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
    })
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    assert!(
        climb_missing
            .finalize_climb_check_outcome(make_discarded_climb("shelfarr"))
            .await
            .is_err(),
        "Climb with missing projects.toml MUST fail closed"
    );

    // (b) `RepoRole::PublicRelease` MUST refuse ALL factory external mutations (check pub, PR close, branch delete)!
    let tmp_pub = TempDir::new().unwrap();
    std::fs::write(
        tmp_pub.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-public"
role = "public_release"
[projects.public_sanitization]
ingest_public_issues = false
include_paths = ["README.md"]
public_owned_paths = ["docs/**"]
forbidden_patterns = ["SECRET_TOKEN"]
"#,
    )
    .unwrap();
    let climb_pub = LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: tmp_pub.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        secret_store: Arc::new(InMemorySecretStore::default()),
        signing_key_account: "ssh".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
    })
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    let pub_err = climb_pub
        .finalize_climb_check_outcome(make_discarded_climb("shelfarr-public"))
        .await
        .expect_err("Climb on public_release repo MUST refuse all factory external mutations");
    assert!(
        format!("{pub_err:?}").contains("public_release"),
        "unexpected error: {pub_err:?}"
    );

    assert!(git_host.requests.lock().unwrap().is_empty());
    assert_eq!(surface.direct_check_runs.load(Ordering::SeqCst), 0);
    assert_eq!(surface.close_pr_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.delete_branch_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn r2_p1_5_automerge_validates_enrollment_and_git_host_before_any_pr_inspection_or_undraft() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("sha-automerge-guard"));
    let git_host = Arc::new(ScriptedGitHost::new(0));

    let make_input = |repo: &str| ExecuteAutonomousMergeInput {
        run_id: RunId::from_parts(1_766_970_000_000, 1),
        workitem_id: format!("workitem/mikeacjones/{repo}/pr/95"),
        project_id: "shelfarr".into(),
        owner: "mikeacjones".into(),
        repo: repo.into(),
        pr_number: 95,
        issue_number: None,
        head_sha: "sha-automerge-guard".into(),
        base_sha: "base-sha-95".into(),
        head_branch_hint: Some("tsf/issue-95".into()),
        epoch_id: 1,
        force_human_merge: false,
        operator_login: "mikeacjones".into(),
    };

    // (a) Missing projects.toml -> fails closed with ZERO PR inspection/undraft calls.
    let tmp_missing = TempDir::new().unwrap();
    let exec_missing = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp_missing.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    assert!(
        exec_missing
            .execute_autonomous_merge(make_input("shelfarr"))
            .await
            .is_err()
    );

    // (b) Incompatible `git_host` (`forgejo_local`) -> fails closed with ZERO PR inspection/undraft calls.
    let tmp_forgejo = TempDir::new().unwrap();
    std::fs::write(
        tmp_forgejo.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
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
name = "shelfarr"
role = "primary"
git_host = "forgejo_local"
"#,
    )
    .unwrap();
    let exec_forgejo = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp_forgejo.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let fg_err = exec_forgejo
        .execute_autonomous_merge(make_input("shelfarr"))
        .await
        .expect_err("incompatible git_host must fail closed before PR inspection");
    assert!(
        format!("{fg_err:?}").contains("forgejo_local"),
        "unexpected error: {fg_err:?}"
    );

    // (c) Disabled project (`enabled = false`) -> demotes upfront with ZERO PR inspection/undraft calls.
    let tmp_disabled = TempDir::new().unwrap();
    std::fs::write(
        tmp_disabled.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = false
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#,
    )
    .unwrap();
    let exec_disabled = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp_disabled.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let dis_out = exec_disabled
        .execute_autonomous_merge(make_input("shelfarr"))
        .await
        .expect("disabled project returns DemotedToHumanMerge without touching GitHub");
    assert!(matches!(
        dis_out.disposition,
        AutonomousMergeDisposition::DemotedToHumanMerge { .. }
    ));

    // (d) `PublicRelease` repo -> fails closed with ZERO PR inspection/undraft calls.
    let tmp_pub = TempDir::new().unwrap();
    std::fs::write(
        tmp_pub.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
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
name = "shelfarr"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-public"
role = "public_release"
[projects.public_sanitization]
ingest_public_issues = false
include_paths = ["README.md"]
public_owned_paths = ["docs/**"]
forbidden_patterns = ["SECRET_TOKEN"]
"#,
    )
    .unwrap();
    let exec_pub = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp_pub.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);
    let pub_err = exec_pub
        .execute_autonomous_merge(make_input("shelfarr-public"))
        .await
        .expect_err("Automerge on public_release repo must fail closed");
    assert!(
        format!("{pub_err:?}").contains("non-working"),
        "expected non-working repo error, got: {pub_err:?}"
    );

    assert_eq!(
        surface.get_pr_calls.load(Ordering::SeqCst),
        0,
        "Automerge MUST make ZERO get_pull_request calls when upfront validation fails"
    );
    assert_eq!(
        surface.undraft_calls.load(Ordering::SeqCst),
        0,
        "Automerge MUST make ZERO undraft calls when upfront validation fails"
    );
    assert!(git_host.merge_requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn r2_p1_6_decompose_fails_closed_on_configured_ticket_tracker_mismatch() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("host.toml"),
        r#"
version = 1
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
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "https://git.local"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("unused"));
    let tracker = Arc::new(RecordingTicketTracker::new()); // tracker_id = "github"
    let decompose_exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger,
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    })
    .with_ticket_tracker(Arc::clone(&tracker) as Arc<dyn TicketTracker>);

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: "cargo test".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec![],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["No bypass".into()],
    };
    let plan = DecomposePlanProposal {
        rationale_md: Some("Single step".into()),
        children: vec![ChildSpec {
            id: "step-a".into(),
            title: "Step A".into(),
            body_md: "Body".into(),
            depends_on: vec![],
            external_blocked_by: Vec::new(),
            contract: Some(contract),
        }],
    };

    let err = decompose_exec
        .publish_decompose_effects(PublishDecomposeEffectsInput {
            run_id: RunId::from_parts(1_766_980_000_000, 1),
            workitem_id: "workitem/mikeacjones/shelfarr/issue/50".into(),
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            parent_issue_number: 50,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: None,
            model: None,
            started_at_ms: 1_766_980_000_000,
            finished_at_ms: 1_766_980_000_100,
            duration_ms: 100,
            usage: Default::default(),
            effect: DecomposeEffectKind::Plan {
                plan,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                prompt_rev: 1,
                issue_body_sha256: "body-sha-50".into(),
                plan_authorization: None,
            },
        })
        .await
        .expect_err("Decompose MUST fail closed when configured ticket_tracker mismatches injected adapter");

    assert!(
        format!("{err:?}").contains("forgejo_local"),
        "expected tracker mismatch diagnostic, got: {err:?}"
    );
    assert!(
        tracker.plans.lock().unwrap().is_empty(),
        "reconcile_plan MUST NOT execute when tracker mismatches"
    );
}

#[tokio::test]
async fn r2_p2_1_companion_brake_exhaustion_marks_companion_rows_exhausted_and_emits_companion_inbox_details() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-companion"
role = "companion_working"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });

    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
        .with_state_dir(tmp.path().to_path_buf());

    let effects = make_sample_effects(
        103,
        "shelfarr",
        "mikeacjones",
        "shelfarr",
        "sha-live",
        vec![tsf_workflows::activities::VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "shelfarr-companion".into(),
            head_sha: "comp_sha_deadbeef_1234".into(),
            git_host: None,
        }],
    );
    let run_id = effects.run_id;
    let wi_id = effects.workitem_id.clone();

    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects,
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist primary + companion intents");

    let comp_ext_id = companion_brake_external_id(
        "shelfarr",
        &wi_id,
        "github",
        "mikeacjones",
        "shelfarr-companion",
        &run_id.to_string(),
    );

    // Simulate primary succeeding while companion remains Pending and then exhausts!
    {
        let guard = ledger.lock().unwrap();
        let primary_receipt = PublicationReceipt {
            external_id: persisted.external_id.clone(),
            external_check_id: Some("7001".into()),
            published_sha: "sha-live".into(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_990_000_000,
        };
        guard
            .record_brake_publication_attempt_result(
                &persisted.external_id,
                Ok(&primary_receipt),
                1_766_990_000_000,
                false,
            )
            .unwrap();
    }

    publisher
        .record_brake_publication_exhausted(RecordBrakePublicationExhaustedInput {
            run_id,
            workitem_id: wi_id,
            project_id: "shelfarr".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            head_sha: "sha-live".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            error_message: "companion 503 Service Unavailable".into(),
        })
        .await
        .expect("record_brake_publication_exhausted succeeds");

    let guard = ledger.lock().unwrap();
    let primary_row = guard
        .get_brake_publication(&persisted.external_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        primary_row.status,
        BrakePublicationStatus::Published,
        "already-published primary row MUST remain Published"
    );

    let comp_row = guard
        .get_brake_publication(&comp_ext_id)
        .unwrap()
        .expect("companion brake_publications row must exist");
    assert_eq!(
        comp_row.status,
        BrakePublicationStatus::Exhausted,
        "R2 P2 #1: un-published companion row MUST be marked Exhausted"
    );

    let events = guard.list_events_after(0, 50).unwrap();
    let inbox_ev = events
        .iter()
        .find(|e| e.block_schema == "ops-fault@1" && e.channel_path == "ops/")
        .expect("ops-fault@1 Attention Inbox event must be emitted");
    assert!(
        inbox_ev.payload_json.contains("mikeacjones/shelfarr-companion"),
        "Attention Inbox payload must include companion repo: {}",
        inbox_ev.payload_json
    );
    assert!(
        inbox_ev.payload_json.contains("comp_sha_deadbeef_1234"),
        "Attention Inbox payload must include companion SHA: {}",
        inbox_ev.payload_json
    );
    assert!(
        inbox_ev.payload_json.contains(&comp_ext_id),
        "Attention Inbox payload must include companion external_id: {}",
        inbox_ev.payload_json
    );
}

#[tokio::test]
async fn r3_p1_2_decompose_validates_tracker_binding_before_invalid_plan_quota_and_fault_effects() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("host.toml"),
        r#"
version = 1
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
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "https://git.local"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("unused"));
    let tracker = Arc::new(RecordingTicketTracker::new()); // tracker_id = "github"
    let decompose_exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger,
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    })
    .with_ticket_tracker(Arc::clone(&tracker) as Arc<dyn TicketTracker>);

    let base_input = |seq: u128, effect: DecomposeEffectKind| PublishDecomposeEffectsInput {
        run_id: RunId::from_parts(1_766_985_000_000, seq),
        workitem_id: "workitem/mikeacjones/shelfarr/issue/51".into(),
        project_id: "shelfarr".into(),
        owner: "mikeacjones".into(),
        repo: "shelfarr".into(),
        parent_issue_number: 51,
        epoch_id: 1,
        pool: RunnerPool::LinuxStandard,
        harness: None,
        model: None,
        started_at_ms: 1_766_985_000_000,
        finished_at_ms: 1_766_985_000_100,
        duration_ms: 100,
        usage: Default::default(),
        effect,
    };

    // 1. InvalidPlan (empty children fails topological_order_children) MUST fail closed BEFORE GitHub mutations.
    let invalid_plan = DecomposePlanProposal {
        rationale_md: Some("invalid empty plan".into()),
        children: Vec::new(),
    };
    let err_invalid = decompose_exec
        .publish_decompose_effects(base_input(
            1,
            DecomposeEffectKind::Plan {
                plan: invalid_plan,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                prompt_rev: 1,
                issue_body_sha256: "body-sha-51".into(),
                plan_authorization: None,
            },
        ))
        .await
        .expect_err("InvalidPlan with mismatched tracker MUST fail closed");
    assert!(format!("{err_invalid:?}").contains("forgejo_local"));

    // 2. QuotaPaused MUST fail closed BEFORE GitHub label/comment mutations.
    let err_quota = decompose_exec
        .publish_decompose_effects(base_input(
            2,
            DecomposeEffectKind::QuotaPaused {
                resets_at_ms: Some(1_766_990_000_000),
                escalate_needs_human: true,
                operator_login: "mikeacjones".into(),
                reason: "quota exhausted".into(),
            },
        ))
        .await
        .expect_err("QuotaPaused with mismatched tracker MUST fail closed");
    assert!(format!("{err_quota:?}").contains("forgejo_local"));

    // 3. Fault MUST fail closed BEFORE GitHub label/comment mutations.
    let err_fault = decompose_exec
        .publish_decompose_effects(base_input(
            3,
            DecomposeEffectKind::Fault {
                fault_code: tsf_policy::fault::FaultCode::NetworkBlip,
                message: "boom".into(),
                loud_escalation: true,
                operator_login: "mikeacjones".into(),
                add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                trigger_global_ops: false,
            },
        ))
        .await
        .expect_err("Fault with mismatched tracker MUST fail closed");
    assert!(format!("{err_fault:?}").contains("forgejo_local"));

    assert_eq!(surface.add_labels_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.create_issue_comment_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.upsert_pinned_comment_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.create_issue_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.direct_sub_issue_creates.load(Ordering::SeqCst), 0);
    assert!(tracker.plans.lock().unwrap().is_empty());
}

#[tokio::test]
async fn r3_p1_3_and_r3_p2_2_ambiguous_same_slug_fails_closed_and_repository_slug_companion_automerge_resolves() {
    // --- (a) Dual-host Project with github:mike/app (Primary) + forgejo_local:mike/app (CompanionWorking) ---
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "dual"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mike"
name = "app"
role = "primary"
[[projects.repos]]
git_host = "forgejo_local"
repository = "mike/app"
role = "companion_working"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("host.toml"),
        r#"
version = 1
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
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[git_hosts.github]
adapter = "github"
[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "https://git.local"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("dual_head_sha"));
    let gh_host = Arc::new(ScriptedGitHost::new(0));

    // Check: bare (mike, app) without git_host MUST fail closed as ambiguous!
    let check_pub = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp.path().to_path_buf())
        .with_git_host(Arc::clone(&gh_host) as Arc<dyn GitHost>);
    let check_ambig_err = check_pub
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: make_sample_effects(110, "dual", "mike", "app", "sha-ambig", Vec::new()),
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("Check bare (mike, app) MUST fail closed on ambiguous dual-host project");
    assert!(
        format!("{check_ambig_err:?}").contains("ambiguous"),
        "expected ambiguous error, got: {check_ambig_err:?}"
    );

    // Climb: bare (mike, app) MUST fail closed as ambiguous!
    let climb_exec = LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        secret_store: Arc::new(InMemorySecretStore::default()),
        signing_key_account: "ssh".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
    })
    .with_git_host(Arc::clone(&gh_host) as Arc<dyn GitHost>);
    let climb_ambig_err = climb_exec
        .finalize_climb_check_outcome(FinalizeClimbCheckOutcomeInput {
            run_id: RunId::from_parts(1_766_991_000_000, 1),
            workitem_id: "workitem/mike/app/pr/110".into(),
            project_id: "dual".into(),
            owner: "mike".into(),
            repo: "app".into(),
            pr_number: Some(110),
            issue_number: None,
            branch_name: Some("tsf/climb-ambig".into()),
            head_sha: "dual_head_sha".into(),
            base_sha: Some("dual_base_sha".into()),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            climb_name: "perf".into(),
            hypothesis: Some("opt".into()),
            changed_paths: vec!["src/lib.rs".into()],
            check_outcome: Box::new(ExecuteCheckRunOutput {
                run_id: RunId::from_parts(1_766_991_000_000, 1),
                passed: false,
                check_config_sha: "cfg".into(),
                flaky_reruns_allowed: 0,
                failing_step: Some("unit".into()),
                exit_code: Some(1),
                raw_excerpt: "fail".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 10,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1_766_991_000_000,
                finished_at_ms: 1_766_991_000_010,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: Some(1),
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
            }),
            base_score_snapshot: None,
            now_ms: 1_766_991_000_050,
        })
        .await
        .expect_err("Climb bare (mike, app) MUST fail closed on ambiguous dual-host project");
    assert!(
        format!("{climb_ambig_err:?}").contains("ambiguous"),
        "expected ambiguous error in Climb, got: {climb_ambig_err:?}"
    );

    // Automerge: bare (mike, app) MUST fail closed as ambiguous with ZERO GitHub calls!
    let auto_exec = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&gh_host) as Arc<dyn GitHost>);
    let auto_ambig_err = auto_exec
        .execute_autonomous_merge(ExecuteAutonomousMergeInput {
            run_id: RunId::from_parts(1_766_991_000_000, 2),
            workitem_id: "workitem/mike/app/pr/110".into(),
            project_id: "dual".into(),
            owner: "mike".into(),
            repo: "app".into(),
            pr_number: 110,
            issue_number: None,
            head_sha: "dual_head_sha".into(),
            base_sha: "dual_base_sha".into(),
            head_branch_hint: Some("tsf/issue-110".into()),
            epoch_id: 1,
            force_human_merge: false,
            operator_login: "mikeacjones".into(),
        })
        .await
        .expect_err("Automerge bare (mike, app) MUST fail closed on ambiguous dual-host project");
    assert!(
        format!("{auto_ambig_err:?}").contains("ambiguous"),
        "expected ambiguous error in Automerge, got: {auto_ambig_err:?}"
    );
    assert_eq!(surface.get_pr_calls.load(Ordering::SeqCst), 0);
    assert!(gh_host.merge_requests.lock().unwrap().is_empty());

    // --- (b) R3 P2 #2: Automerge resolves companion configured via `repository = "owner/repo"` ---
    let tmp_comp = TempDir::new().unwrap();
    std::fs::write(
        tmp_comp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "slug-comp"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
repository = "mike/primary-app"
role = "primary"
[[projects.repos]]
repository = "mike/companion-lib"
role = "companion_working"
"#,
    )
    .unwrap();

    let comp_surface = Arc::new(StrictAdapterOnlyHumanSurface::new("prim_head_sha"));
    comp_surface.companion_pr_by_repo.lock().unwrap().insert(
        ("mike".into(), "companion-lib".into()),
        PullRequestInfo {
            number: 202,
            title: "companion sync".into(),
            body: String::new(),
            draft: false,
            html_url: Some("https://github.com/mike/companion-lib/pull/202".into()),
            head_ref: "tsf/issue-80".into(),
            head_sha: "comp_head_sha_202".into(),
            base_ref: "main".into(),
            base_sha: "comp_base_sha".into(),
        },
    );
    let comp_git_host = Arc::new(ScriptedGitHost::new(0));
    let comp_auto = LiveAutonomousMergeExecutor::new(LiveAutonomousMergeExecutorConfig {
        state_dir: tmp_comp.path().to_path_buf(),
        ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
        github: Arc::clone(&comp_surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
    })
    .with_git_host(Arc::clone(&comp_git_host) as Arc<dyn GitHost>);

    let out = comp_auto
        .execute_autonomous_merge(ExecuteAutonomousMergeInput {
            run_id: RunId::from_parts(1_766_992_000_000, 1),
            workitem_id: "workitem/mike/primary-app/pr/80".into(),
            project_id: "slug-comp".into(),
            owner: "mike".into(),
            repo: "primary-app".into(),
            pr_number: 80,
            issue_number: None,
            head_sha: "prim_head_sha".into(),
            base_sha: "prim_base_sha".into(),
            head_branch_hint: Some("tsf/issue-80".into()),
            epoch_id: 1,
            force_human_merge: false,
            operator_login: "mikeacjones".into(),
        })
        .await
        .expect("Automerge with `repository = \"owner/repo\"` primary + companion must succeed");
    assert!(matches!(
        out.disposition,
        AutonomousMergeDisposition::Merged { .. }
    ));

    let find_calls = comp_surface.find_open_pr_calls.lock().unwrap();
    assert!(
        find_calls
            .iter()
            .any(|(o, r, _)| o == "mike" && r == "companion-lib"),
        "R3 P2 #2: Automerge MUST query companion using effective_owner_and_name(), got: {find_calls:?}"
    );
    let merges = comp_git_host.merge_requests.lock().unwrap();
    assert_eq!(merges.len(), 2, "expected both primary and companion merges");
    assert_eq!(merges[1].pull_request.repository.repository, "mike/companion-lib");
}

#[tokio::test]
async fn r3_p1_4_climb_rejects_non_github_provider_even_with_matching_git_host() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "fg-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
git_host = "forgejo_local"
repository = "mike/fg-app"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("host.toml"),
        r#"
version = 1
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
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "https://git.local"
"#,
    )
    .unwrap();

    // Create a minimal real bare mirror + bundle with 1 changed file so `publish_climb_effects`
    // passes bundle inspection and reaches the repository provider gate!
    let mirror_dir = tmp.path().join("mirrors").join("mike__fg-app.git");
    std::fs::create_dir_all(&mirror_dir).unwrap();
    let run_git = |cwd: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "TSF Test")
            .env("GIT_AUTHOR_EMAIL", "tsf@example.com")
            .env("GIT_COMMITTER_NAME", "TSF Test")
            .env("GIT_COMMITTER_EMAIL", "tsf@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&mirror_dir, &["init", "--bare", "-b", "main"]);
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();
    run_git(&work_dir, &["init", "-b", "main"]);
    std::fs::write(work_dir.join("lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    run_git(&work_dir, &["add", "lib.rs"]);
    run_git(&work_dir, &["commit", "-m", "init"]);
    let base_sha = run_git(&work_dir, &["rev-parse", "HEAD"]);
    run_git(
        &work_dir,
        &["remote", "add", "origin", mirror_dir.to_str().unwrap()],
    );
    run_git(&work_dir, &["push", "origin", "main"]);
    std::fs::write(work_dir.join("lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    run_git(&work_dir, &["add", "lib.rs"]);
    run_git(&work_dir, &["commit", "-m", "candidate"]);
    let bundle_path = tmp.path().join("candidate.bundle");
    run_git(
        &work_dir,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("fg_head"));
    let fg_git_host = Arc::new(ScriptedGitHost::with_host_id(
        GitHostId::new("forgejo_local").unwrap(),
        0,
    ));

    let climb_exec = LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        secret_store: Arc::new(InMemorySecretStore::default()),
        signing_key_account: "ssh".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: None,
    })
    .with_git_host(Arc::clone(&fg_git_host) as Arc<dyn GitHost>);

    // 1. `publish_climb_effects` MUST fail closed BEFORE signing, minting GitHub tokens, pushing, or draft PR!
    let pub_run_id = RunId::from_parts(1_766_993_000_000, 1);
    let pub_err = climb_exec
        .publish_climb_effects(tsf_workflows::activities::PublishClimbEffectsInput {
            run_id: pub_run_id,
            workitem_id: "workitem/mike/fg-app/climb/perf".into(),
            project_id: "fg-proj".into(),
            owner: "mike".into(),
            repo: "fg-app".into(),
            climb_name: "perf".into(),
            issue_number: None,
            base_branch: "main".into(),
            base_sha: base_sha.clone(),
            branch_prefix: "tsf/".into(),
            pool: RunnerPool::LinuxStandard,
            immutable_globs: Vec::new(),
            agent_outcome: Box::new(tsf_workflows::activities::ExecuteAgentRunOutput {
                run_id: pub_run_id,
                succeeded: true,
                harness: None,
                model: None,
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(tsf_policy::mcp::RunProposal::ClimbOutcome(
                    tsf_policy::mcp::ClimbOutcomeProposal {
                        status: tsf_policy::mcp::ClimbStatus::Candidate,
                        hypothesis: "speed up v()".into(),
                        reason: None,
                        code_change: None,
                    },
                )),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some(bundle_path.to_string_lossy().into_owned()),
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 1,
                usage: Default::default(),
                duration_ms: 50,
                started_at_ms: 1_766_993_000_000,
                finished_at_ms: 1_766_993_000_050,
            }),
            now_ms: 1_766_993_000_100,
        })
        .await
        .expect_err("Forgejo-configured Climb publish_climb_effects MUST fail closed even with matching GitHost");
    assert!(
        format!("{pub_err:?}").contains("non-GitHub"),
        "expected non-GitHub provider refusal, got: {pub_err:?}"
    );

    // 2. `finalize_climb_check_outcome` MUST also fail closed BEFORE any GitHub PR close / branch delete!
    let fin_err = climb_exec
        .finalize_climb_check_outcome(FinalizeClimbCheckOutcomeInput {
            run_id: RunId::from_parts(1_766_993_000_000, 2),
            workitem_id: "workitem/mike/fg-app/pr/95".into(),
            project_id: "fg-proj".into(),
            owner: "mike".into(),
            repo: "fg-app".into(),
            pr_number: Some(95),
            issue_number: None,
            branch_name: Some("tsf/climb-perf".into()),
            head_sha: "fg_head".into(),
            base_sha: Some(base_sha),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            climb_name: "perf".into(),
            hypothesis: Some("speed up v()".into()),
            changed_paths: vec!["lib.rs".into()],
            check_outcome: Box::new(ExecuteCheckRunOutput {
                run_id: RunId::from_parts(1_766_993_000_000, 2),
                passed: false,
                check_config_sha: "cfg".into(),
                flaky_reruns_allowed: 0,
                failing_step: Some("unit".into()),
                exit_code: Some(1),
                raw_excerpt: "failed".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 10,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 1_766_993_000_000,
                finished_at_ms: 1_766_993_000_010,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: Some(1),
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
            }),
            base_score_snapshot: None,
            now_ms: 1_766_993_000_200,
        })
        .await
        .expect_err("Forgejo-configured Climb finalize_climb_check_outcome MUST fail closed");
    assert!(
        format!("{fin_err:?}").contains("non-GitHub"),
        "expected non-GitHub provider refusal in finalize, got: {fin_err:?}"
    );

    assert_eq!(surface.create_draft_pr_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.close_pr_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.delete_branch_calls.load(Ordering::SeqCst), 0);
    assert!(surface.find_open_pr_calls.lock().unwrap().is_empty());
    assert!(fg_git_host.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn r3_p2_4_record_brake_publication_exhausted_redelivery_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-companion"
role = "companion_working"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });

    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
        .with_state_dir(tmp.path().to_path_buf());

    let effects = make_sample_effects(
        104,
        "shelfarr",
        "mikeacjones",
        "shelfarr",
        "sha-redeliver-primary",
        vec![VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "shelfarr-companion".into(),
            head_sha: "sha-redeliver-comp".into(),
            git_host: None,
        }],
    );
    let run_id = effects.run_id;
    let wi_id = effects.workitem_id.clone();

    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects,
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist intents");
    let comp_ext_id = companion_brake_external_id(
        "shelfarr",
        &wi_id,
        "github",
        "mikeacjones",
        "shelfarr-companion",
        &run_id.to_string(),
    );

    let exhaust_input = RecordBrakePublicationExhaustedInput {
        run_id,
        workitem_id: wi_id,
        project_id: "shelfarr".into(),
        owner: "mikeacjones".into(),
        repo: "shelfarr".into(),
        head_sha: "sha-redeliver-primary".into(),
        external_id: persisted.external_id.clone(),
        policy: persisted.policy,
        conclusion: CheckRunConclusion::Success,
        error_message: "503 Service Unavailable".into(),
    };

    // Call `record_brake_publication_exhausted` TWICE (simulating Temporal activity redelivery).
    publisher
        .record_brake_publication_exhausted(exhaust_input.clone())
        .await
        .expect("first exhaustion recording succeeds");
    publisher
        .record_brake_publication_exhausted(exhaust_input)
        .await
        .expect("redelivered exhaustion recording succeeds idempotently");

    let guard = ledger.lock().unwrap();
    let primary_row = guard
        .get_brake_publication(&persisted.external_id)
        .unwrap()
        .unwrap();
    assert_eq!(primary_row.status, BrakePublicationStatus::Exhausted);
    assert_eq!(
        primary_row.attempt_count, 1,
        "redelivery MUST NOT increment primary attempt_count"
    );

    let comp_row = guard.get_brake_publication(&comp_ext_id).unwrap().unwrap();
    assert_eq!(comp_row.status, BrakePublicationStatus::Exhausted);
    assert_eq!(
        comp_row.attempt_count, 1,
        "redelivery MUST NOT increment companion attempt_count"
    );

    let events = guard.list_events_after(0, 50).unwrap();
    let ops_fault_events: Vec<_> = events
        .iter()
        .filter(|e| e.block_schema == "ops-fault@1" && e.run_ulid.as_deref() == Some(&run_id.to_string()))
        .collect();
    assert_eq!(
        ops_fault_events.len(),
        1,
        "redelivery MUST NOT duplicate ops-fault@1 Attention Inbox events"
    );
    assert_eq!(
        ops_reports.lock().unwrap().len(),
        1,
        "redelivery MUST NOT duplicate OpsAlertSink reports"
    );
}

struct CountingMergeProbe {
    calls: Arc<AtomicUsize>,
}

impl PullRequestMergeProbe for CountingMergeProbe {
    fn fetch_pr_merge_status<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(PullRequestMergeStatus {
                pr_number,
                state: "closed".into(),
                merged: true,
                merged_at: Some("2026-12-20T00:00:00Z".into()),
                merge_commit_sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
                base_ref: "main".into(),
                head_ref: "tsf/issue-201".into(),
                body: "Closes #201".into(),
            })
        })
    }
}

#[tokio::test]
async fn r4_p1_1_publish_brake_preflights_all_companions_before_first_external_call() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "multi"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "multi-primary"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "multi-comp-a"
role = "companion_working"
[[projects.repos]]
owner = "mikeacjones"
name = "multi-comp-b"
role = "companion_working"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0));
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    // Persist primary + comp-a intents ONLY (comp-b intent is intentionally missing!).
    let effects = make_sample_effects(
        401,
        "multi",
        "mikeacjones",
        "multi-primary",
        "sha-primary-401",
        vec![VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "multi-comp-a".into(),
            head_sha: "sha-comp-a-401".into(),
            git_host: None,
        }],
    );
    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist primary + first companion intents");

    // Now invoke `publish_brake` with a PENDING primary, PENDING comp-a, and MISSING comp-b!
    let err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-401".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(401),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: vec![
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-a".into(),
                    head_sha: "sha-comp-a-401".into(),
                    git_host: None,
                },
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-b".into(),
                    head_sha: "sha-comp-b-401".into(),
                    git_host: None,
                },
            ],
        })
        .await
        .expect_err("missing final companion intent MUST fail closed BEFORE publishing primary");
    assert!(
        format!("{err:?}").contains("multi-comp-b"),
        "expected missing companion error for multi-comp-b, got: {err:?}"
    );
    assert_eq!(
        git_host.requests.lock().unwrap().len(),
        0,
        "R4 P1 #1: publish_calls MUST be 0 when any companion intent is missing"
    );

    // Primary intent must still be Pending (untouched).
    let guard = ledger.lock().unwrap();
    let prim_row = guard
        .get_brake_publication(&persisted.external_id)
        .unwrap()
        .unwrap();
    assert_eq!(prim_row.status, BrakePublicationStatus::Pending);
    assert_eq!(prim_row.attempt_count, 0);
}

#[tokio::test]
async fn r4_p1_2_publish_brake_validates_persisted_intent_identity_and_disambiguates_companion_hosts()
{
    // 1. Companion external IDs MUST include git_host so same-slug repos across hosts never collide.
    let gh_ext = companion_brake_external_id("proj", "wi/1", "github", "mike", "lib", "run1");
    let fg_ext =
        companion_brake_external_id("proj", "wi/1", "forgejo_local", "mike", "lib", "run1");
    assert_ne!(
        gh_ext, fg_ext,
        "same-slug companions on distinct git hosts MUST have distinct external_ids"
    );
    assert!(gh_ext.contains("/companion/github/mike/lib/"));
    assert!(fg_ext.contains("/companion/forgejo_local/mike/lib/"));

    // 2. Verify host/repo/SHA/conclusion/policy mismatches fail closed with 0 external calls
    //    even when the persisted row is ALREADY `Published`!
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "idcheck"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "idcheck-app"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "idcheck-comp"
role = "companion_working"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0));
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    let effects = make_sample_effects(
        402,
        "idcheck",
        "mikeacjones",
        "idcheck-app",
        "sha-canonical-primary",
        vec![VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "idcheck-comp".into(),
            head_sha: "sha-canonical-comp".into(),
            git_host: None,
        }],
    );
    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist canonical intents");

    // Mark the primary intent as ALREADY `Published` with a receipt to prove even receipt reuse
    // validates persisted intent identity!
    {
        let guard = ledger.lock().unwrap();
        let receipt = PublicationReceipt {
            external_id: persisted.external_id.clone(),
            external_check_id: Some("9999".into()),
            published_sha: "sha-canonical-primary".into(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_994_000_000,
        };
        guard
            .record_brake_publication_attempt_result(
                &persisted.external_id,
                Ok(&receipt),
                1_766_994_000_000,
                false,
            )
            .unwrap();
    }

    let make_pub_input = |head_sha: &str,
                          conclusion: CheckRunConclusion,
                          policy: BrakePublicationPolicy,
                          comp_sha: &str| PublishBrakeInput {
        run_id: effects.run_id,
        workitem_id: effects.workitem_id.clone(),
        project_id: "idcheck".into(),
        owner: "mikeacjones".into(),
        repo: "idcheck-app".into(),
        git_host: None,
        head_sha: head_sha.into(),
        external_id: persisted.external_id.clone(),
        policy,
        conclusion,
        title: "Check".into(),
        summary: "summary".into(),
        excerpt: String::new(),
        is_base_check: false,
        pr_number: Some(402),
        issue_number: None,
        pinned_status_message: None,
        loud_escalation_message: None,
        add_labels: Vec::new(),
        verified_companions: vec![VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "idcheck-comp".into(),
            head_sha: comp_sha.into(),
            git_host: None,
        }],
    };

    // 2a. Primary head_sha mismatch on Published row -> MUST fail closed (NOT reuse receipt)!
    let err_sha = publisher
        .publish_brake(make_pub_input(
            "sha-tampered-primary",
            CheckRunConclusion::Success,
            BrakePublicationPolicy::PullRequest,
            "sha-canonical-comp",
        ))
        .await
        .expect_err("head_sha mismatch on Published row MUST fail closed");
    assert!(format!("{err_sha:?}").contains("head_sha"));

    // 2b. Primary conclusion mismatch on Published row -> MUST fail closed!
    let err_conc = publisher
        .publish_brake(make_pub_input(
            "sha-canonical-primary",
            CheckRunConclusion::Failure,
            BrakePublicationPolicy::PullRequest,
            "sha-canonical-comp",
        ))
        .await
        .expect_err("conclusion mismatch on Published row MUST fail closed");
    assert!(format!("{err_conc:?}").contains("conclusion"));

    // 2c. Primary policy mismatch (PullRequest persisted vs BaseBranch requested) -> MUST fail closed!
    let err_pol = publisher
        .publish_brake(make_pub_input(
            "sha-canonical-primary",
            CheckRunConclusion::Success,
            BrakePublicationPolicy::BaseBranch,
            "sha-canonical-comp",
        ))
        .await
        .expect_err("policy mismatch on Published row MUST fail closed");
    assert!(format!("{err_pol:?}").contains("policy"));

    // 2d. Companion head_sha mismatch -> MUST fail closed!
    let err_comp_sha = publisher
        .publish_brake(make_pub_input(
            "sha-canonical-primary",
            CheckRunConclusion::Success,
            BrakePublicationPolicy::PullRequest,
            "sha-tampered-comp",
        ))
        .await
        .expect_err("companion head_sha mismatch MUST fail closed");
    assert!(format!("{err_comp_sha:?}").contains("head_sha"));

    // 2e. Persisted git_host / repository mismatch on a separate external_id -> MUST fail closed!
    let bogus_ext = "tsf/idcheck/workitem/mikeacjones/idcheck-app/pr/402/bogus-host-repo";
    {
        let guard = ledger.lock().unwrap();
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: bogus_ext.into(),
                project_id: "idcheck".into(),
                workitem_id: effects.workitem_id.clone(),
                run_id: effects.run_id.to_string(),
                repository: RepositoryRef {
                    git_host: GitHostId::new("forgejo_local").unwrap(),
                    repository: "mikeacjones/other-repo".into(),
                    web_url: None,
                },
                head_sha: "sha-canonical-primary".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "Check".into(),
                summary_markdown: "summary".into(),
                created_at_ms: 1_766_994_000_000,
                pr_number: None,
                verification_target: None,
                context_name: None,
            })
            .unwrap();
    }
    let mut bad_host_input = make_pub_input(
        "sha-canonical-primary",
        CheckRunConclusion::Success,
        BrakePublicationPolicy::PullRequest,
        "sha-canonical-comp",
    );
    bad_host_input.external_id = bogus_ext.into();
    let err_host_repo = publisher
        .publish_brake(bad_host_input)
        .await
        .expect_err("git_host & repository mismatch MUST fail closed");
    let err_str = format!("{err_host_repo:?}");
    assert!(err_str.contains("git_host") && err_str.contains("repository"));

    assert_eq!(
        git_host.requests.lock().unwrap().len(),
        0,
        "R4 P1 #2: all identity mismatch refusals MUST make 0 external publication calls"
    );
}

#[tokio::test]
async fn r4_p1_3_decompose_rejects_matching_non_github_tracker_across_all_four_entrypoints() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "fg-tickets"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"
[[projects.repos]]
owner = "mikeacjones"
name = "fg-tickets-app"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("host.toml"),
        r#"
version = 1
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
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "https://git.local"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("unused"));
    // Inject a MATCHING Forgejo TicketTracker (tracker_id == "forgejo_local", adapter == Forgejo).
    let tracker = Arc::new(RecordingTicketTracker::with_tracker(
        TicketTrackerId::new("forgejo_local").unwrap(),
        TicketTrackerAdapterKind::Forgejo,
    ));
    let decompose_exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger,
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    })
    .with_ticket_tracker(Arc::clone(&tracker) as Arc<dyn TicketTracker>);

    // 1. ValidPlan
    let valid_plan = DecomposePlanProposal {
        rationale_md: Some("split".into()),
        children: vec![ChildSpec {
            id: "step-1".into(),
            title: "First step".into(),
            body_md: "Do first step".into(),
            depends_on: Vec::new(),
            external_blocked_by: Vec::new(),
            contract: Some(VerificationContract {
                expected_change_kind: ChangeKind::NewFeature,
                verifications: vec![ContractCheck {
                    name: "unit".into(),
                    cmd: "cargo test".into(),
                    tier: CheckTier::Hermetic,
                    expect_fail_on_base: false,
                }],
                must_touch_globs: Vec::new(),
                must_not_modify_globs: Vec::new(),
                behavioral_criteria: vec!["No bypass".into()],
            }),
        }],
    };
    let err_plan = decompose_exec
        .publish_decompose_effects(PublishDecomposeEffectsInput {
            run_id: RunId::from_parts(1_766_995_000_000, 1),
            workitem_id: "workitem/mikeacjones/fg-tickets-app/issue/61".into(),
            project_id: "fg-tickets".into(),
            owner: "mikeacjones".into(),
            repo: "fg-tickets-app".into(),
            parent_issue_number: 61,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: None,
            model: None,
            started_at_ms: 1_766_995_000_000,
            finished_at_ms: 1_766_995_000_100,
            duration_ms: 100,
            usage: Default::default(),
            effect: DecomposeEffectKind::Plan {
                plan: valid_plan,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                prompt_rev: 1,
                issue_body_sha256: "body-61".into(),
                plan_authorization: None,
            },
        })
        .await
        .expect_err("ValidPlan with non-GitHub TicketTracker MUST fail closed");
    assert!(format!("{err_plan:?}").contains("non-GitHub"));

    // 2. approve_decompose_plan
    let err_approve = decompose_exec
        .approve_decompose_plan(ApproveDecomposePlanInput {
            run_id: RunId::from_parts(1_766_995_000_000, 2),
            workitem_id: "workitem/mikeacjones/fg-tickets-app/issue/61".into(),
            project_id: "fg-tickets".into(),
            owner: "mikeacjones".into(),
            repo: "fg-tickets-app".into(),
            parent_issue_number: 61,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_project_workitems: 2,
            default_pool: RunnerPool::LinuxStandard,
            base_branch: "main".into(),
            branch_prefix: "tsf/".into(),
            operator_login: "mikeacjones".into(),
            plan_authorization: None,
            max_parallel_tickets: None,
            already_dispatched_issue_numbers: Vec::new(),
            parked_branch_issue_numbers: Vec::new(),
            verified_merged_issue_numbers: Vec::new(),
        })
        .await
        .expect_err("approve_decompose_plan with non-GitHub TicketTracker MUST fail closed");
    assert!(format!("{err_approve:?}").contains("non-GitHub"));

    // 3. reconcile_feature_frontier
    let err_reconcile = decompose_exec
        .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
            run_id: RunId::from_parts(1_766_995_000_000, 3),
            workitem_id: "workitem/mikeacjones/fg-tickets-app/issue/61".into(),
            project_id: "fg-tickets".into(),
            owner: "mikeacjones".into(),
            repo: "fg-tickets-app".into(),
            parent_issue_number: 61,
            merged_child_issue_number: Some(201),
            merged_pr_number: Some(301),
            merged_commit_sha: None,
            plan_authorization: PlanAuthorization::AwaitingOperator,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_project_workitems: 2,
            max_parallel_tickets: None,
            default_pool: RunnerPool::LinuxStandard,
            base_branch: "main".into(),
            branch_prefix: "tsf/".into(),
            operator_login: "mikeacjones".into(),
            already_dispatched_issue_numbers: Vec::new(),
            parked_branch_issue_numbers: Vec::new(),
            verified_merged_issue_numbers: Vec::new(),
        })
        .await
        .expect_err("reconcile_feature_frontier with non-GitHub TicketTracker MUST fail closed");
    assert!(format!("{err_reconcile:?}").contains("non-GitHub"));

    // 4. ensure_feature_parent_issue
    let err_parent = decompose_exec
        .ensure_feature_parent_issue(EnsureFeatureParentIssueInput {
            feature_id: "feat-61".into(),
            workitem_id: "workitem/mikeacjones/fg-tickets-app/feature/feat-61".into(),
            project_id: "fg-tickets".into(),
            owner: "mikeacjones".into(),
            repo: "fg-tickets-app".into(),
            request_prompt: "Add feature".into(),
        })
        .await
        .expect_err("ensure_feature_parent_issue with non-GitHub TicketTracker MUST fail closed");
    assert!(format!("{err_parent:?}").contains("non-GitHub"));

    assert_eq!(surface.add_labels_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.create_issue_comment_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.upsert_pinned_comment_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.create_issue_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.direct_sub_issue_creates.load(Ordering::SeqCst), 0);
    assert_eq!(surface.get_pr_calls.load(Ordering::SeqCst), 0);
    assert!(tracker.plans.lock().unwrap().is_empty());
}

#[tokio::test]
async fn r4_p1_4_reconcile_feature_frontier_rejects_non_github_git_host_on_mixed_provider_project()
{
    let tmp = TempDir::new().unwrap();
    // Mixed provider: Forgejo for code (`git_host = "forgejo_local"`), GitHub for tickets (`ticket_tracker = "github"`).
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "mixed-prov"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
[[projects.repos]]
git_host = "forgejo_local"
repository = "mikeacjones/mixed-app"
role = "primary"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("host.toml"),
        r#"
version = 1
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
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "https://git.local"
"#,
    )
    .unwrap();

    let probe_calls = Arc::new(AtomicUsize::new(0));
    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("unused"));
    let tracker = Arc::new(RecordingTicketTracker::new()); // GitHub TicketTracker

    let exec_with_tracker = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    })
    .with_ticket_tracker(Arc::clone(&tracker) as Arc<dyn TicketTracker>)
    .with_pr_merge_probe(Arc::new(CountingMergeProbe {
        calls: Arc::clone(&probe_calls),
    }));

    let exec_legacy = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    })
    .with_pr_merge_probe(Arc::new(CountingMergeProbe {
        calls: Arc::clone(&probe_calls),
    }));

    let input = ReconcileFeatureFrontierInput {
        run_id: RunId::from_parts(1_766_996_000_000, 1),
        workitem_id: "workitem/mikeacjones/mixed-app/issue/71".into(),
        project_id: "mixed-prov".into(),
        owner: "mikeacjones".into(),
        repo: "mixed-app".into(),
        parent_issue_number: 71,
        merged_child_issue_number: Some(201),
        merged_pr_number: Some(42),
        merged_commit_sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
        plan_authorization: PlanAuthorization::AwaitingOperator,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_project_workitems: 2,
        max_parallel_tickets: None,
        default_pool: RunnerPool::LinuxStandard,
        base_branch: "main".into(),
        branch_prefix: "tsf/".into(),
        operator_login: "mikeacjones".into(),
        already_dispatched_issue_numbers: Vec::new(),
        parked_branch_issue_numbers: Vec::new(),
        verified_merged_issue_numbers: Vec::new(),
    };

    let err_with_tracker = exec_with_tracker
        .reconcile_feature_frontier(input.clone())
        .await
        .expect_err("mixed-provider reconcile_feature_frontier (injected tracker) MUST fail closed");
    assert!(format!("{err_with_tracker:?}").contains("forgejo_local"));

    let err_legacy = exec_legacy
        .reconcile_feature_frontier(input)
        .await
        .expect_err("mixed-provider reconcile_feature_frontier (legacy fallback) MUST fail closed");
    assert!(format!("{err_legacy:?}").contains("forgejo_local"));

    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        0,
        "R4 P1 #4: PR merge probe MUST NOT be called when git_host is non-GitHub"
    );
    assert_eq!(surface.get_pr_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn r4_p2_3_decompose_legacy_fallback_rejects_ambiguous_same_slug_repos() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "dual-dec"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
git_host = "github"
repository = "mike/app"
role = "primary"
[[projects.repos]]
git_host = "forgejo_local"
repository = "mike/app"
role = "companion_working"
"#,
    )
    .unwrap();

    let surface = Arc::new(StrictAdapterOnlyHumanSurface::new("unused"));
    // Intentionally NO `.with_ticket_tracker(...)` to exercise the legacy fallback path!
    let decompose_exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
        state_dir: tmp.path().to_path_buf(),
        ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
        github: Arc::clone(&surface) as Arc<dyn HumanSurface>,
        trigger_client: None,
        ops_sink: None,
    });

    let err_pub = decompose_exec
        .publish_decompose_effects(PublishDecomposeEffectsInput {
            run_id: RunId::from_parts(1_766_997_000_000, 1),
            workitem_id: "workitem/mike/app/issue/81".into(),
            project_id: "dual-dec".into(),
            owner: "mike".into(),
            repo: "app".into(),
            parent_issue_number: 81,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            harness: None,
            model: None,
            started_at_ms: 1_766_997_000_000,
            finished_at_ms: 1_766_997_000_100,
            duration_ms: 100,
            usage: Default::default(),
            effect: DecomposeEffectKind::Fault {
                fault_code: tsf_policy::fault::FaultCode::NetworkBlip,
                message: "boom".into(),
                loud_escalation: false,
                operator_login: "mike".into(),
                add_labels: Vec::new(),
                trigger_global_ops: false,
            },
        })
        .await
        .expect_err("legacy fallback MUST reject ambiguous same-slug repo in publish_decompose_effects");
    assert!(format!("{err_pub:?}").contains("ambiguous"));

    let err_parent = decompose_exec
        .ensure_feature_parent_issue(EnsureFeatureParentIssueInput {
            feature_id: "feat-81".into(),
            workitem_id: "workitem/mike/app/feature/feat-81".into(),
            project_id: "dual-dec".into(),
            owner: "mike".into(),
            repo: "app".into(),
            request_prompt: "Feature".into(),
        })
        .await
        .expect_err("legacy fallback MUST reject ambiguous same-slug repo in ensure_feature_parent_issue");
    assert!(format!("{err_parent:?}").contains("ambiguous"));

    assert_eq!(surface.add_labels_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.upsert_pinned_comment_calls.load(Ordering::SeqCst), 0);
    assert_eq!(surface.create_issue_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn r4_p2_1_and_2_exhaustion_specific_dedupe_and_redelivery_preserves_exhausted_companions() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-companion"
role = "companion_working"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ops_reports = Arc::new(Mutex::new(Vec::new()));
    let ops_sink = Arc::new(RecordingOpsSink {
        reports: Arc::clone(&ops_reports),
    });
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, Some(ops_sink))
        .with_state_dir(tmp.path().to_path_buf());

    let effects = make_sample_effects(
        405,
        "shelfarr",
        "mikeacjones",
        "shelfarr",
        "sha-p2-primary-405",
        vec![VerifiedCompanionRepo {
            owner: "mikeacjones".into(),
            repo: "shelfarr-companion".into(),
            head_sha: "sha-p2-comp-405".into(),
            git_host: None,
        }],
    );
    let run_id = effects.run_id;
    let wi_id = effects.workitem_id.clone();

    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects,
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist intents");
    let comp_ext_id = companion_brake_external_id(
        "shelfarr",
        &wi_id,
        "github",
        "mikeacjones",
        "shelfarr-companion",
        &run_id.to_string(),
    );

    {
        let guard = ledger.lock().unwrap();
        // (a) Insert an UNRELATED `ops-fault@1` event for the SAME `run_ulid`!
        guard
            .append_event(&EventInsert {
                project_id: "_ops".into(),
                channel_path: "ops/".into(),
                thread_id: wi_id.clone(),
                workitem_id: Some(wi_id.clone()),
                run_ulid: Some(run_id.to_string()),
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({
                    "fault_code": "NETWORK_BLIP",
                    "kind": "unrelated_runner_fault",
                    "summary": "Unrelated transient ops fault on this run",
                })
                .to_string(),
                created_at_ms: 1_766_998_000_000,
            })
            .unwrap();

        // (b) Simulate primary Published and companion ALREADY marked `Exhausted` (attempt_count = 1)
        //     from a prior attempt whose Inbox write failed before succeeding!
        let primary_receipt = PublicationReceipt {
            external_id: persisted.external_id.clone(),
            external_check_id: Some("8801".into()),
            published_sha: "sha-p2-primary-405".into(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_998_000_100,
        };
        guard
            .record_brake_publication_attempt_result(
                &persisted.external_id,
                Ok(&primary_receipt),
                1_766_998_000_100,
                false,
            )
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &comp_ext_id,
                Err("prior 503"),
                1_766_998_000_200,
                true,
            )
            .unwrap();
    }

    let exhaust_input = RecordBrakePublicationExhaustedInput {
        run_id,
        workitem_id: wi_id,
        project_id: "shelfarr".into(),
        owner: "mikeacjones".into(),
        repo: "shelfarr".into(),
        head_sha: "sha-p2-primary-405".into(),
        external_id: persisted.external_id.clone(),
        policy: persisted.policy,
        conclusion: CheckRunConclusion::Success,
        error_message: "503 Service Unavailable".into(),
    };

    // First redelivery after prior companion Exhausted + unrelated ops-fault@1:
    publisher
        .record_brake_publication_exhausted(exhaust_input.clone())
        .await
        .expect("exhaustion redelivery succeeds");

    // Second redelivery MUST be deduplicated cleanly:
    publisher
        .record_brake_publication_exhausted(exhaust_input)
        .await
        .expect("second exhaustion redelivery deduplicates cleanly");

    let guard = ledger.lock().unwrap();
    let comp_row = guard.get_brake_publication(&comp_ext_id).unwrap().unwrap();
    assert_eq!(comp_row.status, BrakePublicationStatus::Exhausted);
    assert_eq!(
        comp_row.attempt_count, 1,
        "R4 P2 #1: redelivery over already-Exhausted companion MUST NOT increment attempt_count"
    );

    let events = guard.list_events_after(0, 50).unwrap();
    let exhaustion_events: Vec<_> = events
        .iter()
        .filter(|e| {
            e.block_schema == "ops-fault@1"
                && e.run_ulid.as_deref() == Some(&run_id.to_string())
                && e.payload_json.contains("\"kind\":\"brake_publication_exhausted\"")
        })
        .collect();
    assert_eq!(
        exhaustion_events.len(),
        1,
        "R4 P2 #2: unrelated ops-fault@1 MUST NOT suppress brake_publication_exhausted Inbox event, and redelivery MUST deduplicate it"
    );
    let payload: serde_json::Value =
        serde_json::from_str(&exhaustion_events[0].payload_json).unwrap();
    assert_eq!(payload["primary_published"], true);
    let summary = payload["summary"].as_str().unwrap_or_default();
    assert!(
        summary.contains("mikeacjones/shelfarr-companion") && summary.contains(&comp_ext_id),
        "R4 P2 #1: Inbox summary MUST preserve already-Exhausted companion repo & external_id, got: {summary}"
    );
    let comp_arr = payload["exhausted_companions"]
        .as_array()
        .expect("exhausted_companions array");
    assert_eq!(comp_arr.len(), 1);
    assert_eq!(comp_arr[0]["external_id"], comp_ext_id);
    assert_eq!(comp_arr[0]["head_sha"], "sha-p2-comp-405");

    let reports = ops_reports.lock().unwrap();
    assert_eq!(
        reports.len(),
        1,
        "OpsAlertSink MUST receive exactly 1 exhaustion report"
    );
    assert!(
        reports[0].detail.contains(&comp_ext_id),
        "OpsAlertSink detail MUST preserve already-Exhausted companion external_id"
    );
}

#[tokio::test]
async fn r5_p1_1_p1_2_and_p2_1_companion_completeness_conflicting_persistence_and_json_dedupe() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"
version = 1
[[projects]]
project_id = "multi"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "multi-primary"
role = "primary"
[[projects.repos]]
owner = "mikeacjones"
name = "multi-comp-a"
role = "companion_working"
[[projects.repos]]
owner = "mikeacjones"
name = "multi-comp-b"
role = "companion_working"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let git_host = Arc::new(ScriptedGitHost::new(0));
    let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
        .with_state_dir(tmp.path().to_path_buf())
        .with_git_host(Arc::clone(&git_host) as Arc<dyn GitHost>);

    // Persist primary + BOTH comp-a and comp-b intents atomically.
    let effects = make_sample_effects(
        501,
        "multi",
        "mikeacjones",
        "multi-primary",
        "sha-primary-501",
        vec![
            VerifiedCompanionRepo {
                owner: "mikeacjones".into(),
                repo: "multi-comp-a".into(),
                head_sha: "sha-comp-a-501".into(),
                git_host: None,
            },
            VerifiedCompanionRepo {
                owner: "mikeacjones".into(),
                repo: "multi-comp-b".into(),
                head_sha: "sha-comp-b-501".into(),
                git_host: None,
            },
        ],
    );
    let persisted = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: effects.clone(),
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect("persist primary + comp-a + comp-b");

    // 1a. Omitting comp-b from publish_brake MUST fail closed with 0 external calls!
    let omit_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-501".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(501),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: vec![VerifiedCompanionRepo {
                owner: "mikeacjones".into(),
                repo: "multi-comp-a".into(),
                head_sha: "sha-comp-a-501".into(),
                git_host: None,
            }],
        })
        .await
        .expect_err("omitting durable companion comp-b MUST fail closed");
    assert!(format!("{omit_err:?}").contains("omitted"));
    assert_eq!(git_host.requests.lock().unwrap().len(), 0);

    // 1b. Supplying comp-b with blank SHA MUST fail closed with 0 external calls!
    let blank_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-501".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(501),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: vec![
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-a".into(),
                    head_sha: "sha-comp-a-501".into(),
                    git_host: None,
                },
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-b".into(),
                    head_sha: "   ".into(),
                    git_host: None,
                },
            ],
        })
        .await
        .expect_err("blank companion SHA MUST fail closed");
    assert!(format!("{blank_err:?}").contains("blank"));
    assert_eq!(git_host.requests.lock().unwrap().len(), 0);

    // 1c. Duplicate companion entry MUST fail closed with 0 external calls!
    let dup_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-501".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(501),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: vec![
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-a".into(),
                    head_sha: "sha-comp-a-501".into(),
                    git_host: None,
                },
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-a".into(),
                    head_sha: "sha-comp-a-501".into(),
                    git_host: None,
                },
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-b".into(),
                    head_sha: "sha-comp-b-501".into(),
                    git_host: None,
                },
            ],
        })
        .await
        .expect_err("duplicate companion entry MUST fail closed");
    assert!(format!("{dup_err:?}").contains("duplicate"));
    assert_eq!(git_host.requests.lock().unwrap().len(), 0);

    // 1d. Setting is_base_check=true on a PullRequest intent MUST fail closed with 0 external calls!
    let base_flag_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-501".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: true,
            pr_number: Some(501),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: Vec::new(),
        })
        .await
        .expect_err("R6 P1 #1: is_base_check=true on PullRequest intent MUST fail closed");
    assert!(format!("{base_flag_err:?}").contains("inconsistent with persisted policy"));
    assert_eq!(git_host.requests.lock().unwrap().len(), 0);

    // 1e. Supplying a different run_id alongside original external_id MUST fail closed with 0 calls!
    let wrong_run_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: RunId::from_parts(1_766_999_999_000, 9999),
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-501".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(501),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: Vec::new(),
        })
        .await
        .expect_err("R6 P1 #1: mismatched run_id on publish_brake MUST fail closed");
    assert!(format!("{wrong_run_err:?}").contains("run_id expected"));
    assert_eq!(git_host.requests.lock().unwrap().len(), 0);

    // 1f. Case-variant duplicate companion (`Mikeacjones/multi-comp-a` + `mikeacjones/multi-comp-a`)
    //     MUST canonicalize to the same external_id and fail closed as duplicate!
    let case_dup_err = publisher
        .publish_brake(PublishBrakeInput {
            run_id: effects.run_id,
            workitem_id: effects.workitem_id.clone(),
            project_id: "multi".into(),
            owner: "mikeacjones".into(),
            repo: "multi-primary".into(),
            git_host: None,
            head_sha: "sha-primary-501".into(),
            external_id: persisted.external_id.clone(),
            policy: persisted.policy,
            conclusion: CheckRunConclusion::Success,
            title: "Check passed".into(),
            summary: "ok".into(),
            excerpt: String::new(),
            is_base_check: false,
            pr_number: Some(501),
            issue_number: None,
            pinned_status_message: None,
            loud_escalation_message: None,
            add_labels: Vec::new(),
            verified_companions: vec![
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-a".into(),
                    head_sha: "sha-comp-a-501".into(),
                    git_host: None,
                },
                VerifiedCompanionRepo {
                    owner: "Mikeacjones".into(),
                    repo: "multi-comp-a".into(),
                    head_sha: "sha-comp-a-501".into(),
                    git_host: None,
                },
                VerifiedCompanionRepo {
                    owner: "mikeacjones".into(),
                    repo: "multi-comp-b".into(),
                    head_sha: "sha-comp-b-501".into(),
                    git_host: None,
                },
            ],
        })
        .await
        .expect_err("R6 P2: case-variant duplicate companion MUST fail closed");
    assert!(format!("{case_dup_err:?}").contains("duplicate"));
    assert_eq!(git_host.requests.lock().unwrap().len(), 0);

    // 2a. R6 P1 #2: Case-only repository re-persistence (`Mikeacjones/multi-primary`) MUST fail
    //     inside the SQLite transaction and roll back (NEVER mutating the stored Run row!).
    let mut case_variant_effects = effects.clone();
    case_variant_effects.owner = "Mikeacjones".into();
    let case_conflict_err = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: case_variant_effects,
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("R6 P1 #2: case-only repository change MUST roll back inside SQLite tx");
    assert!(
        format!("{case_conflict_err:?}").contains("conflicts with existing persisted intent"),
        "expected transactional intent conflict error, got: {case_conflict_err:?}"
    );
    {
        let guard = ledger.lock().unwrap();
        let stored_run = guard.get_run(&effects.run_id.to_string()).unwrap().unwrap();
        assert_eq!(
            stored_run.run.repo, "mikeacjones/multi-primary",
            "R6 P1 #2: transactional rollback MUST preserve original Run.repo untouched"
        );
    }

    // 2. R5 P1 #2: Mark primary Published, then attempt to re-persist conflicting SHA B + Failure
    //    under the same external_id — MUST fail closed inside SQLite tx (NEVER return already_published!).
    {
        let guard = ledger.lock().unwrap();
        let receipt = PublicationReceipt {
            external_id: persisted.external_id.clone(),
            external_check_id: Some("chk-501".into()),
            published_sha: "sha-primary-501".into(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_000_501_000,
        };
        guard
            .record_brake_publication_attempt_result(
                &persisted.external_id,
                Ok(&receipt),
                1_766_000_501_000,
                false,
            )
            .unwrap();
    }
    let mut conflicting_effects = effects.clone();
    conflicting_effects.head_sha = "sha-primary-501-MUTATED".into();
    conflicting_effects.conclusion = CheckRunConclusion::Failure;
    let conflict_err = publisher
        .persist_brake_outcome(PersistBrakeOutcomeInput {
            effects: conflicting_effects,
            repo_role: None,
            is_base_comparison: false,
            publish_base_checks_override: None,
        })
        .await
        .expect_err("R5 P1 #2: conflicting re-persistence MUST fail closed inside SQLite tx");
    assert!(
        format!("{conflict_err:?}").contains("conflicts with existing persisted intent"),
        "expected intent conflict error, got: {conflict_err:?}"
    );

    // 3. R5 P2 #1: JSON-parsed top-level field deduplication MUST NOT falsely match a nested
    //    companion external_id and MUST match equivalent whitespace-formatted JSON.
    {
        let guard = ledger.lock().unwrap();
        let run_str = effects.run_id.to_string();
        guard
            .append_event(&EventInsert {
                project_id: "_ops".into(),
                channel_path: "ops/".into(),
                thread_id: effects.workitem_id.clone(),
                workitem_id: Some(effects.workitem_id.clone()),
                run_ulid: Some(run_str.clone()),
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({
                    "kind": "brake_publication_exhausted",
                    "external_id": "EXT-A",
                    "exhausted_companions": [{ "external_id": "EXT-B" }]
                })
                .to_string(),
                created_at_ms: 1_766_000_501_100,
            })
            .unwrap();
        guard
            .append_event(&EventInsert {
                project_id: "_ops".into(),
                channel_path: "ops/".into(),
                thread_id: effects.workitem_id.clone(),
                workitem_id: Some(effects.workitem_id.clone()),
                run_ulid: Some(run_str.clone()),
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: "{ \"kind\" : \"brake_publication_exhausted\" , \"external_id\" : \"EXT-WHITESPACE\" }".into(),
                created_at_ms: 1_766_000_501_200,
            })
            .unwrap();

        assert!(
            !guard
                .has_event_for_run_schema_matching_fields(
                    &run_str,
                    "ops-fault@1",
                    &[("kind", "brake_publication_exhausted"), ("external_id", "EXT-B")],
                )
                .unwrap(),
            "nested companion external_id EXT-B MUST NOT match top-level external_id"
        );
        assert!(
            guard
                .has_event_for_run_schema_matching_fields(
                    &run_str,
                    "ops-fault@1",
                    &[
                        ("kind", "brake_publication_exhausted"),
                        ("external_id", "EXT-WHITESPACE"),
                    ],
                )
                .unwrap(),
            "whitespace-formatted top-level JSON MUST match"
        );
    }
}
