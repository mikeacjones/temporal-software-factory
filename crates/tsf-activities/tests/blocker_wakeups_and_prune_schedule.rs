use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_activities::prune::{CacheArchivePruneExecutor, LiveCacheArchivePruneExecutor};
use tsf_activities::webhook::{
    IncomingWebhookDelivery, LiveBlockerDependencyResolver, StaticProjectsProvider,
    WebhookProcessor, WebhookTriggerClient,
};
use tsf_activities::{MaintenanceActivitiesImpl, OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github::HumanSurface;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{RunRecord, RunsLedger};
use tsf_adapters::prune::{DAY_MS, FilesystemRunnerCacheBackend};
use tsf_policy::capacity::{CapacityBudget, LeasePriority};
use tsf_policy::config::{GitHubAppConfig, ProjectsConfig};
use tsf_policy::id::RunId;
use tsf_policy::workitem::BlockerCloseReason;
use tsf_workflows::activities::PruneCachesAndArchivesInput;
use tsf_workflows::coordinator::{ActiveLease, CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};
use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    std::fs::read(&priv_path).unwrap()
}

#[derive(Default)]
struct RecordedDispatches {
    calls: Vec<(WorkItemWorkflowInput, WorkItemSignal)>,
}

struct RecordingTriggerClient {
    recorded: Arc<Mutex<RecordedDispatches>>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.recorded.lock().unwrap().calls.push((input, signal));
            Ok(())
        })
    }
}

#[derive(Default)]
struct MockDepGitHubState {
    blocking_by_issue: BTreeMap<u64, Vec<Value>>,
    blocked_by_issue: BTreeMap<u64, Vec<Value>>,
    pr_states: BTreeMap<u64, String>,
    artifact_refs: Vec<String>,
    deleted_refs: Vec<String>,
}

async fn start_mock_dep_github(state: Arc<Mutex<MockDepGitHubState>>) -> String {
    let app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_dep_prune_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocking",
            get(
                |State(st): State<Arc<Mutex<MockDepGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let list = st
                        .lock()
                        .unwrap()
                        .blocking_by_issue
                        .get(&num)
                        .cloned()
                        .unwrap_or_default();
                    (StatusCode::OK, Json(Value::Array(list)))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<MockDepGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let list = st
                        .lock()
                        .unwrap()
                        .blocked_by_issue
                        .get(&num)
                        .cloned()
                        .unwrap_or_default();
                    (StatusCode::OK, Json(Value::Array(list)))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/matching-refs/heads/_tsf-artifacts/pr-",
            get(
                |State(st): State<Arc<Mutex<MockDepGitHubState>>>| async move {
                    let refs: Vec<Value> = st
                        .lock()
                        .unwrap()
                        .artifact_refs
                        .iter()
                        .map(|r| json!({ "ref": format!("refs/heads/{r}") }))
                        .collect();
                    (StatusCode::OK, Json(Value::Array(refs)))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}",
            get(
                |State(st): State<Arc<Mutex<MockDepGitHubState>>>,
                 AxumPath((_o, _r, pr)): AxumPath<(String, String, u64)>| async move {
                    let pr_state = st
                        .lock()
                        .unwrap()
                        .pr_states
                        .get(&pr)
                        .cloned()
                        .unwrap_or_else(|| "open".into());
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": pr,
                            "node_id": format!("PR_{pr}"),
                            "title": "PR",
                            "body": "",
                            "state": pr_state,
                            "draft": false,
                            "mergeable": true,
                            "user": { "login": "tsf-bot[bot]", "type": "Bot" },
                            "head": { "ref": "tsf/issue-11", "sha": "sha-11" },
                            "base": { "ref": "main", "sha": "base-0" },
                            "labels": []
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/refs/heads/{*branch}",
            delete(
                |State(st): State<Arc<Mutex<MockDepGitHubState>>>,
                 AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    st.lock().unwrap().deleted_refs.push(branch);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_concurrent_workitems = 2
max_timeout_minutes = 30
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .expect("parse sample projects.toml")
}

fn build_gh_client(base_url: &str) -> Arc<GitHubAppClient> {
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_id: 1,
            app_slug: "tsf-factory".into(),
            installation_id: 2,
            private_key_keychain_account: "gh-pem".into(),
            webhook_secret_keychain_account: "wh-sec".into(),
        },
    );
    Arc::new(
        GitHubAppClient::new(apps, secrets)
            .expect("build GitHubAppClient")
            .with_api_base_url(base_url),
    )
}

#[tokio::test]
async fn issues_closed_queries_reverse_dependencies_wakes_unblocked_ready_dependents_and_escalates_not_planned()
 {
    let gh_state = Arc::new(Mutex::new(MockDepGitHubState::default()));
    {
        let mut st = gh_state.lock().unwrap();
        // Issue #10 blocks #11 (tsf:ready, 0 remaining blockers), #12 (tsf:ready, 1 remaining blocker #13),
        // and #14 (tsf:intake, NOT tsf:ready).
        st.blocking_by_issue.insert(
            10,
            vec![
                json!({
                    "number": 11,
                    "title": "Dependent unblocked ready",
                    "body": "Spec 11",
                    "state": "open",
                    "labels": [{ "name": "tsf:ready" }]
                }),
                json!({
                    "number": 12,
                    "title": "Dependent still blocked by #13",
                    "body": "Spec 12",
                    "state": "open",
                    "labels": [{ "name": "tsf:ready" }]
                }),
                json!({
                    "number": 14,
                    "title": "Dependent without tsf:ready",
                    "body": "Spec 14",
                    "state": "open",
                    "labels": [{ "name": "tsf:intake" }]
                }),
            ],
        );
        st.blocked_by_issue.insert(11, vec![]);
        st.blocked_by_issue
            .insert(12, vec![json!({ "number": 13, "state": "open" })]);

        // Issue #20 blocks #21 (tsf:ready), and #20 closes as `not_planned`!
        st.blocking_by_issue.insert(
            20,
            vec![json!({
                "number": 21,
                "title": "Dependent whose blocker was cancelled",
                "body": "Spec 21",
                "state": "open",
                "labels": [{ "name": "tsf:ready" }]
            })],
        );
        st.blocked_by_issue.insert(21, vec![]);
    }

    let base_url = start_mock_dep_github(gh_state).await;
    let gh = build_gh_client(&base_url);
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let recorded = Arc::new(Mutex::new(RecordedDispatches::default()));
    let trigger = Arc::new(RecordingTriggerClient {
        recorded: recorded.clone(),
    });
    let resolver = Arc::new(LiveBlockerDependencyResolver::new(
        gh as Arc<dyn HumanSurface>,
    ));

    let processor = WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger,
    )
    .with_dependency_resolver(resolver);

    // 1. Blocker #10 closes as `completed`:
    processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-close-10".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
                "issue": {
                    "number": 10,
                    "title": "Blocker 10",
                    "body": "Done",
                    "state": "closed",
                    "state_reason": "completed",
                    "labels": []
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_765_000_000_000,
        })
        .await
        .expect("process issues.closed #10");

    {
        let calls = &recorded.lock().unwrap().calls;
        // Dispatched:
        // - workitem/.../issue/10 (`issues.closed`)
        // - workitem/.../issue/11 (`blocker_closed`, Completed, remaining=0)
        // - workitem/.../issue/12 (`blocker_closed`, Completed, remaining=1 -> stays parked)
        // Must NOT dispatch #14 (lacks `tsf:ready`)!
        assert!(
            calls.iter().any(|(inp, sig)| inp.workitem_id
                == "workitem/mikeacjones/temporal-sdk-zig/issue/11"
                && sig.event_type == "blocker_closed"
                && sig.close_reason == Some(BlockerCloseReason::Completed)
                && sig.blocker_issue_number == Some(10)
                && sig.remaining_open_blockers == Some(0)),
            "expected dependent #11 (tsf:ready, 0 remaining blockers) wakeup; got {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|(inp, _)| inp.workitem_id == "workitem/mikeacjones/temporal-sdk-zig/issue/14"),
            "dependent #14 without tsf:ready must NOT be woken"
        );
    }

    // 2. Blocker #20 closes as `not_planned`:
    processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-close-20".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
                "issue": {
                    "number": 20,
                    "title": "Blocker 20",
                    "body": "Dropped",
                    "state": "closed",
                    "state_reason": "not_planned",
                    "labels": []
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_765_000_010_000,
        })
        .await
        .expect("process issues.closed #20");

    {
        let calls = &recorded.lock().unwrap().calls;
        assert!(
            calls.iter().any(|(inp, sig)| inp.workitem_id
                == "workitem/mikeacjones/temporal-sdk-zig/issue/21"
                && sig.event_type == "blocker_closed"
                && sig.close_reason == Some(BlockerCloseReason::NotPlanned)
                && sig.blocker_issue_number == Some(20)),
            "expected dependent #21 escalation wakeup when blocker #20 closed as not_planned"
        );
    }
}

struct NotifyingPruneExecutor {
    inner: LiveCacheArchivePruneExecutor,
    prune_started: Arc<Notify>,
}

impl CacheArchivePruneExecutor for NotifyingPruneExecutor {
    fn prune<'a>(
        &'a self,
        input: PruneCachesAndArchivesInput,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_workflows::activities::PruneCachesAndArchivesOutput,
                        temporalio_sdk::activities::ActivityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.prune_started.notify_one();
            self.inner.prune(input).await
        })
    }
}

#[tokio::test]
async fn prune_caches_schedule_waits_for_zero_active_linux_leases_barrier_prunes_and_releases_cleanly()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_root = tmp.path().join("caches");
    std::fs::create_dir_all(state_dir.join("runs")).unwrap();
    std::fs::create_dir_all(&cache_root).unwrap();

    // Write enrolled `projects.toml` so artifact branch cleanup inspects `mikeacjones/temporal-sdk-zig`.
    let projects_toml = sample_projects().to_toml_string().unwrap();
    std::fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    // Seed two Runner caches (`cache-old` = 600B, `cache-new` = 500B) with a 700B ceiling -> evicts `cache-old`.
    std::fs::create_dir_all(cache_root.join("cache-old")).unwrap();
    std::fs::write(cache_root.join("cache-old/pkg.tar"), vec![b'a'; 600]).unwrap();
    std::thread::sleep(Duration::from_millis(15));
    std::fs::create_dir_all(cache_root.join("cache-new")).unwrap();
    std::fs::write(cache_root.join("cache-new/pkg.tar"), vec![b'b'; 500]).unwrap();

    // Seed a 10d-old landed Run archive (`workspace.bundle` + `transcript.ndjson.zst`) -> Stage 1 prunes bundle!
    let now_ms = 1_800_000_000_000i64;
    let landed_ulid = "01JPRUNESCHED0000000000001";
    let landed_dir = state_dir.join("runs").join(landed_ulid);
    std::fs::create_dir_all(&landed_dir).unwrap();
    std::fs::write(landed_dir.join("workspace.bundle"), vec![b'x'; 2048]).unwrap();
    std::fs::write(landed_dir.join("transcript.ndjson.zst"), b"kept").unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    ledger
        .lock()
        .unwrap()
        .upsert_run(
            &RunRecord {
                run_ulid: landed_ulid.into(),
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/11".into(),
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                task: "implement".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: Some("agy".into()),
                model: Some("gemini-4-neon-high".into()),
                effort: Some("high".into()),
                epoch_id: 1,
                base_sha: Some("base".into()),
                head_sha: Some("head".into()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(100),
                turns: Some(1),
                input_tokens: Some(10),
                output_tokens: Some(10),
                cache_read_tokens: Some(0),
                thinking_tokens: Some(0),
                landed_at_ms: Some(now_ms - 10 * DAY_MS),
                archive_pruned_stage: 0,
                started_at_ms: now_ms - 10 * DAY_MS - 100,
                finished_at_ms: Some(now_ms - 10 * DAY_MS),
            },
            None,
        )
        .unwrap();

    let gh_state = Arc::new(Mutex::new(MockDepGitHubState {
        pr_states: BTreeMap::from([(12, "closed".into()), (19, "open".into())]),
        artifact_refs: vec!["_tsf-artifacts/pr-12".into(), "_tsf-artifacts/pr-19".into()],
        ..Default::default()
    }));
    let base_url = start_mock_dep_github(gh_state.clone()).await;
    let gh = build_gh_client(&base_url) as Arc<dyn HumanSurface>;

    let prune_started = Arc::new(Notify::new());
    let pruner = Arc::new(NotifyingPruneExecutor {
        inner: LiveCacheArchivePruneExecutor::new(
            state_dir.clone(),
            ledger.clone(),
            Arc::new(FilesystemRunnerCacheBackend::new(&cache_root)),
            Some(gh),
        ),
        prune_started: prune_started.clone(),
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
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<ScheduledTriggerWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(OrchestratorActivitiesImpl::default())
        .register_activities(MaintenanceActivitiesImpl::default().with_cache_pruner(pruner))
        .register_activities(RunnerActivitiesImpl::default())
        .build();
    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_task = tokio::task::spawn_local(async move { orch_worker.run().await });

            let coord_handle = client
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

            // Hold an active `LinuxStandard` lease (`active_linux_leases == 1`) BEFORE starting PruneCachesAndArchives!
            let held_linux_run = RunId::from_parts(1_765_000_000_000, 42);
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::acquire_lease,
                    ActiveLease {
                        run_id: held_linux_run,
                        pool: "linux-standard".into(),
                        workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/99".into()),
                        project_id: "temporal-sdk-zig".into(),
                        ram_gib: 8,
                        cli_slot: None,
                        priority: LeasePriority::P3,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        owner_workflow_id: None,
                        capacity_group: None,
                        memory_mib: None,
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // Start ScheduledTriggerWorkflow(PruneCachesAndArchives) — MUST block waiting for active_linux_leases == 0!
            let sched_handle = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ScheduledTriggerInput {
                        schedule_name: "prune-caches".into(),
                        project_id: "_factory".into(),
                        task_kind: ScheduledTaskKind::PruneCachesAndArchives(
                            PruneCachesAndArchivesInput {
                                state_dir: Some(state_dir.display().to_string()),
                                now_ms: Some(now_ms),
                                runner_cache_ceiling_bytes: Some(700),
                                run_archive_ceiling_bytes: None,
                            },
                        ),
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        "sched/_factory/prune-caches-test",
                    )
                    .build(),
                )
                .await
                .unwrap();

            // Wait until the P4 maintenance_barrier request is queued on the coordinator.
            for _ in 0..50 {
                let status = coord_handle
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if status.queued_run_ids.len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            let mid_status = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(mid_status.active_leases.len(), 1);
            assert_eq!(
                mid_status.queued_run_ids.len(),
                1,
                "PruneCachesAndArchives MUST wait while active_linux_leases > 0"
            );
            assert!(
                cache_root.join("cache-old").exists(),
                "must NOT prune caches before active_linux_leases reaches 0"
            );

            // Release the held Linux lease -> active_linux_leases drops to 0 -> barrier admits PruneCachesAndArchives!
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    held_linux_run,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let sched_out = sched_handle.get_result(Default::default()).await.unwrap();
            assert!(
                sched_out.succeeded,
                "expected prune schedule run to succeed: {sched_out:?}"
            );

            // Barrier lease must be released cleanly after pruning!
            let final_status = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(
                final_status.active_leases.is_empty(),
                "maintenance barrier lease must be released in finally path"
            );
            assert!(final_status.queued_run_ids.is_empty());

            // Verify all 3 pruning axes took effect:
            assert!(!cache_root.join("cache-old").exists());
            assert!(cache_root.join("cache-new").exists());
            assert!(!landed_dir.join("workspace.bundle").exists());
            assert!(landed_dir.join("transcript.ndjson.zst").exists());
            assert_eq!(
                gh_state.lock().unwrap().deleted_refs,
                vec!["_tsf-artifacts/pr-12".to_string()],
                "closed PR #12 artifact branch deleted; open PR #19 preserved"
            );

            orch_shutdown();
            let _ = worker_task.await;
        })
        .await;

    env.shutdown().await.unwrap();
}
