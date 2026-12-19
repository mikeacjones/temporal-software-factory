use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tsf_activities::webhook::{StaticProjectsProvider, WebhookProcessor, WebhookTriggerClient};
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::{
    CiHealthRow, DiscoveryRow, EventInsert, QuotaSnapshotRow, RunRecord, RunsLedger,
};
use tsf_bin::ingress::{
    IngressRuntimeConfig, UiListenerState, build_ui_router_with_console,
    run_ingress_servers_with_ui,
};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::console_contracts::{CallerAuthority, ConsoleDevicePlatform};
use tsf_policy::evidence::DISCOVERY_TTL_MS;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::ui::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, CHECK_FAILURE_BLOCK_SCHEMA, CLIMB_RESULT_BLOCK_SCHEMA,
    OPS_FAULT_BLOCK_SCHEMA, REVIEW_FINDING_BLOCK_SCHEMA,
};
use tsf_policy::webhook::CidrAllowlist;
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};
use zeroize::Zeroizing;

fn test_projects() -> ProjectsConfig {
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
    .unwrap()
}

struct NoopTrigger;

impl WebhookTriggerClient for NoopTrigger {
    fn signal_with_start_workitem<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
        _signal: WorkItemSignal,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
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
        .insert(ConnectInfo(SocketAddr::new(ip, 51234)));
    req
}

#[tokio::test]
async fn headless_api_enforces_cidr_host_anti_browser_403_legacy_404_and_stateless_bearer_auth() {
    let cidrs = vec![
        "127.0.0.0/8".to_string(),
        "192.168.3.0/24".to_string(),
        "192.168.1.0/24".to_string(),
    ];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let operator_secret = ledger
        .lock()
        .unwrap()
        .provision_console_device(
            "Test Mac",
            ConsoleDevicePlatform::MacosLan,
            CallerAuthority::RemotePairedDevice,
            None,
            1_797_695_000_000,
        )
        .unwrap()
        .raw_token
        .to_string();

    let console = Arc::new(UiConsoleState::new(UiConsoleConfig {
        ledger,
        projects,
        secret_store: secrets,
        ui_allowed_cidrs: allowlist.clone(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 2_000,
    }));
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );
    let bearer_header = format!("Bearer {operator_secret}");

    // 1. Container bridges and WAN IPs are rejected with 403 Forbidden
    for denied_ip in ["192.168.138.4", "172.17.0.2", "203.0.113.10"] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/api/v1/snapshot",
                denied_ip,
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &bearer_header),
                ],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "peer {denied_ip}");
    }

    // 2. DNS-rebinding or missing Host headers on /api/v1/* return 403 Forbidden
    let rebind_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/snapshot",
            "127.0.0.1",
            &[
                ("host", "evil-rebind.example:7334"),
                ("authorization", &bearer_header),
            ],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(rebind_resp.status(), StatusCode::FORBIDDEN);

    let missing_host_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/snapshot",
            "127.0.0.1",
            &[("authorization", &bearer_header)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(missing_host_resp.status(), StatusCode::FORBIDDEN);

    // 3. Anti-browser guard: ANY request carrying Origin or Sec-Fetch-* returns 403 Forbidden
    //    even with a valid peer CIDR, valid Host, and valid Authorization: Bearer!
    for (hdr_name, hdr_val) in [
        ("origin", "http://127.0.0.1:7334"),
        ("Origin", "https://attacker.example"),
        ("ORIGIN", "null"),
        ("Sec-Fetch-Mode", "cors"),
        ("sec-fetch-site", "same-origin"),
        ("SEC-FETCH-DEST", "empty"),
        ("Sec-Fetch-User", "?1"),
    ] {
        for path in ["/ui/health", "/api/v1/snapshot", "/"] {
            let resp = router
                .clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    path,
                    "127.0.0.1",
                    &[
                        ("host", "127.0.0.1:7334"),
                        ("authorization", &bearer_header),
                        (hdr_name, hdr_val),
                    ],
                    vec![],
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "header ({hdr_name}: {hdr_val}) on {path} must be rejected with 403"
            );
        }
    }

    // 4. GET /ui/health stays unauthenticated behind CIDR + Host + anti-browser check
    let health_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/ui/health",
            "192.168.1.201",
            &[("host", "192.168.1.201:7334")],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    // 5. Eradicated browser assets, session/logout endpoints, /ui/api/*, and /webhooks/* ALL return 404
    for (method, legacy_path) in [
        (Method::GET, "/"),
        (Method::GET, "/ui/app.css"),
        (Method::GET, "/ui/app.js"),
        (Method::GET, "/ui/api/session"),
        (Method::POST, "/ui/api/session"),
        (Method::POST, "/ui/api/logout"),
        (Method::GET, "/ui/api/snapshot"),
        (Method::GET, "/ui/api/events"),
        (Method::POST, "/webhooks/github"),
    ] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                method,
                legacy_path,
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &bearer_header),
                ],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "legacy path {legacy_path} must return 404"
        );
    }

    // 6. Unauthenticated, malformed, cookie-only, or wrong-token /api/v1/* calls return 401 + WWW-Authenticate: Bearer
    for bad_headers in [
        vec![("host", "192.168.3.1:7334")],
        vec![
            ("host", "192.168.3.1:7334"),
            ("cookie", "tsf_ui_session=legacy-cookie-ignored"),
        ],
        vec![("host", "192.168.3.1:7334"), ("authorization", "Basic dXNlcjpwYXNz")],
        vec![("host", "192.168.3.1:7334"), ("authorization", "Bearer ")],
        vec![
            ("host", "192.168.3.1:7334"),
            ("authorization", "Bearer wrong-operator-secret"),
        ],
    ] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/api/v1/snapshot",
                "192.168.3.14",
                &bad_headers,
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "headers {bad_headers:?} must return 401"
        );
        assert_eq!(
            resp.headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer"),
            "401 response must include WWW-Authenticate: Bearer"
        );
    }

    // Unauthenticated POST /api/v1/inbox with empty body also returns 401 before JSON extraction
    let unauth_post = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/inbox",
            "192.168.1.201",
            &[("host", "192.168.1.201:7334")],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_post
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );

    // 7. Valid stateless Authorization: Bearer <secret> succeeds with zero cookies or CSRF headers
    let snap_resp = router
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/snapshot",
            "192.168.3.14",
            &[
                ("host", "192.168.3.1:7334"),
                ("authorization", &bearer_header),
            ],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(snap_resp.status(), StatusCode::OK);
    assert!(
        snap_resp.headers().get("set-cookie").is_none(),
        "headless API must never emit Set-Cookie"
    );
    assert!(
        snap_resp.headers().get("x-tsf-csrf").is_none(),
        "headless API must never emit x-tsf-csrf"
    );
}

#[tokio::test]
async fn live_long_polling_streams_monotonic_events_workitems_quotas_and_blackboards_without_worker()
{
    // NOTE: Zero `tsf worker` started — simulates `tsf worker` offline or undergoing a 40m drain,
    // plus a second separate SQLite WAL writer connection (as `tsf worker` uses in production)!
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("runs-ledger.db");
    let ingress_ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let external_worker_ledger = RunsLedger::open(&db_path).unwrap();

    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token_owned = ingress_ledger
        .lock()
        .unwrap()
        .provision_console_device(
            "Test LongPoll",
            ConsoleDevicePlatform::MacosLan,
            CallerAuthority::RemotePairedDevice,
            None,
            1_797_695_000_000,
        )
        .unwrap()
        .raw_token
        .to_string();
    let token = token_owned.as_str();

    let cidrs = vec!["127.0.0.0/8".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let console = Arc::new(UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ingress_ledger),
        projects: projects.clone(),
        secret_store: secrets,
        ui_allowed_cidrs: allowlist,
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 40,
        default_long_poll_timeout_ms: 3_000,
    }));

    let processor = Arc::new(WebhookProcessor::new(
        Arc::clone(&ingress_ledger),
        projects,
        Arc::new(NoopTrigger),
    ));

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = run_ingress_servers_with_ui(
        IngressRuntimeConfig {
            webhook_bind: "127.0.0.1:0".into(),
            ui_bind: "127.0.0.1:0".into(),
            trusted_webhook_proxies: vec!["127.0.0.1".into()],
            ui_allowed_cidrs: cidrs,
            webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(b"wh-sec".to_vec()))],
            processor,
            startup_replayer: None,
            startup_replay_lookback_minutes: 120,
        },
        Some(console),
        shutdown_rx,
    )
    .await
    .unwrap();

    let base_url = format!("http://{}", bound.ui_addr);
    let http = reqwest::Client::new();

    // Initial snapshot at cursor 0 returns immediately via stateless Bearer auth without waiting on tsf worker
    let snap0: Value = http
        .get(format!("{base_url}/api/v1/snapshot"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap0["cursor"].as_i64(), Some(0));

    // Spawn long-polling client waiting on /api/v1/events?after=0&timeout_ms=3000
    let poll_http = http.clone();
    let poll_url = format!("{base_url}/api/v1/events?after=0&timeout_ms=3000");
    let poll_token = token.to_string();
    let poll_handle = tokio::spawn(async move {
        let resp = poll_http
            .get(poll_url)
            .bearer_auth(poll_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        resp.json::<Value>().await.unwrap()
    });

    // Simulate separate-process `tsf worker` committing Run, Quota, Evidence blackboard, and Events over WAL
    tokio::time::sleep(Duration::from_millis(80)).await;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    external_worker_ledger
        .insert_quota_snapshot(&QuotaSnapshotRow {
            snapshot_id: "q-live".into(),
            captured_at_ms: now_ms,
            pool: "agy:gemini".into(),
            remaining_fraction: 0.72,
            resets_at_ms: Some(now_ms + 3_600_000),
            source_run_ulid: None,
        })
        .unwrap();
    external_worker_ledger
        .upsert_run(
            &RunRecord {
                run_ulid: "01JLIVE0000000000000000001".into(),
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/12".into(),
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                task: "review".into(),
                tier: "cross-family-brake".into(),
                runner_pool: "linux-standard".into(),
                harness: Some("claude".into()),
                model: Some("opus".into()),
                effort: Some("high".into()),
                epoch_id: 1,
                base_sha: Some("aaa111".into()),
                head_sha: Some("bbb222".into()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(25_000),
                turns: Some(4),
                input_tokens: Some(10_000),
                output_tokens: Some(1_200),
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: now_ms - 25_000,
                finished_at_ms: Some(now_ms),
            },
            None,
        )
        .unwrap();
    external_worker_ledger
        .record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "temporal-sdk-zig".into(),
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_name: "zig-test".into(),
            event_kind: "pass".into(),
            duration_ms: 9_000,
            failure_sig_hash: None,
            fault_code: None,
            run_ulid: "01JLIVE0000000000000000001".into(),
            recorded_at_ms: now_ms,
        })
        .unwrap();
    let c1 = external_worker_ledger
        .record_discovery_with_event(
            &DiscoveryRow {
                discovery_id: "disc-zig-1".into(),
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                kind: "invariant".into(),
                anchor_hash: "anc-zig-1".into(),
                paths_json: r#"["src/worker.zig"]"#.into(),
                symbol: Some("Worker.poll".into()),
                summary: "zig c-abi slice lifetime tied to arena".into(),
                status: "active".into(),
                source_run_ulid: "01JLIVE0000000000000000001".into(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + DISCOVERY_TTL_MS,
            },
            Some("workitem/mikeacjones/temporal-sdk-zig/issue/12"),
        )
        .unwrap();
    let c2 = external_worker_ledger
        .append_event(&EventInsert {
            project_id: "temporal-sdk-zig".into(),
            channel_path: "temporal-sdk-zig/prs".into(),
            thread_id: "workitem/mikeacjones/temporal-sdk-zig/issue/12".into(),
            workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/12".into()),
            run_ulid: Some("01JLIVE0000000000000000001".into()),
            block_schema: REVIEW_FINDING_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(1),
            issue_body_sha256: Some("sha-zig-12".into()),
            payload_json: r#"{"severity":"blocking","path":"src/worker.zig","start_line":42,"message":"arena freed early"}"#.into(),
            created_at_ms: now_ms + 10,
        })
        .unwrap();

    // Long-poll wakes promptly well before the 3000ms timeout!
    let poll_json = tokio::time::timeout(Duration::from_secs(2), poll_handle)
        .await
        .expect("long-poll woke promptly on WAL commit")
        .unwrap();

    let returned_cursor = poll_json["cursor"].as_i64().unwrap();
    assert!(returned_cursor >= c1);
    let mut all_events = poll_json["events"].as_array().unwrap().clone();

    // If WAL caught between c1 and c2, next monotonic ?after=<cursor> immediately fetches remaining events
    if returned_cursor < c2 {
        let follow: Value = http
            .get(format!(
                "{base_url}/api/v1/events?after={returned_cursor}&timeout_ms=500"
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(follow["cursor"].as_i64(), Some(c2));
        all_events.extend(follow["events"].as_array().unwrap().iter().cloned());
    }

    assert_eq!(all_events.len(), 2);
    assert_eq!(all_events[0]["cursor_id"].as_i64(), Some(c1));
    assert_eq!(all_events[0]["block_schema"].as_str(), Some("discovery@1"));
    assert_eq!(all_events[1]["cursor_id"].as_i64(), Some(c2));
    assert_eq!(
        all_events[1]["block_schema"].as_str(),
        Some(REVIEW_FINDING_BLOCK_SCHEMA)
    );

    // Verify workitems, quota gauges, and blackboard views streamed alongside events
    let final_snap: Value = http
        .get(format!("{base_url}/api/v1/events?after={c2}&timeout_ms=0"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(final_snap["cursor"].as_i64(), Some(c2));
    assert_eq!(final_snap["events"].as_array().unwrap().len(), 0);
    assert_eq!(
        final_snap["workitems"][0]["workitem_id"].as_str(),
        Some("workitem/mikeacjones/temporal-sdk-zig/issue/12")
    );
    assert_eq!(
        final_snap["quota_gauges"][0]["remaining_fraction"].as_f64(),
        Some(0.72)
    );
    assert_eq!(
        final_snap["blackboards"]["temporal-sdk-zig"]["active_discoveries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        final_snap["blackboards"]["temporal-sdk-zig"]["ci_health_rollups"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Verify GET /api/v1/channel, GET /api/v1/thread, GET /api/v1/blackboard, and GET /api/v1/inbox
    let chan_view: Value = http
        .get(format!(
            "{base_url}/api/v1/channel?path=temporal-sdk-zig/prs&limit=10"
        ))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        chan_view["channel_path"].as_str(),
        Some("temporal-sdk-zig/prs")
    );
    assert_eq!(chan_view["events"].as_array().unwrap().len(), 1);

    let thread_view: Value = http
        .get(format!(
            "{base_url}/api/v1/thread?id=workitem/mikeacjones/temporal-sdk-zig/issue/12&limit=10"
        ))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        thread_view["thread_id"].as_str(),
        Some("workitem/mikeacjones/temporal-sdk-zig/issue/12")
    );
    assert_eq!(thread_view["events"].as_array().unwrap().len(), 1);

    let bb_view: Value = http
        .get(format!(
            "{base_url}/api/v1/blackboard?project=temporal-sdk-zig"
        ))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bb_view["active_discoveries"].as_array().unwrap().len(), 1);
    assert_eq!(bb_view["ci_health_rollups"].as_array().unwrap().len(), 1);

    let inbox_view: Value = http
        .get(format!("{base_url}/api/v1/inbox?limit=10"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inbox_view["attention_inbox"].as_array().unwrap().len(), 1);

    let _ = (
        CHECK_FAILURE_BLOCK_SCHEMA,
        ADVERSARIAL_PROOF_BLOCK_SCHEMA,
        CLIMB_RESULT_BLOCK_SCHEMA,
        OPS_FAULT_BLOCK_SCHEMA,
    );

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

struct BlockingDrainActivity {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl tsf_activities::RunnerStepExecutor for BlockingDrainActivity {
    fn execute<'a>(
        &'a self,
        _ctx: temporalio_sdk::activities::ActivityContext,
        step: String,
        _drain_deadline_expired: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<String, temporalio_sdk::activities::ActivityError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.entered.notify_waiters();
            self.release.notified().await;
            Ok(format!("completed:{step}"))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ui_console_remains_subsecond_responsive_while_tsf_worker_is_mid_phased_drain() {
    use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowStartOptions};
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use tsf_activities::{
        MaintenanceActivitiesImpl, OrchestratorActivitiesImpl, RunnerActivitiesImpl,
    };
    use tsf_bin::worker::{WorkerSupervisorConfig, run_worker_supervisor};
    use tsf_policy::id::RunId;
    use tsf_workflows::coordinator::CapacityCoordinatorWorkflow;
    use tsf_workflows::run::{RunTaskKind, RunWorkflow, RunWorkflowInput};
    use tsf_workflows::{
        COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
        WorkflowTimingConfig,
    };

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");

    let client = env.client().clone();
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("runs-ledger.db");
    let shared_ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let runner_impl =
        RunnerActivitiesImpl::default().with_executor(Arc::new(BlockingDrainActivity {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }));

    let mut worker_cfg = WorkerSupervisorConfig::production(
        "0.1.0+uidraintest".into(),
        "factory".into(),
        dir.path().to_path_buf(),
    );
    worker_cfg.cache_dir = dir.path().join("cache");
    worker_cfg.contracts_dir = None;
    worker_cfg.enable_runner_macos = false;
    worker_cfg.reconcile_egress_guard_on_startup = false;
    worker_cfg.reconcile_orphans_on_startup = false;
    worker_cfg.reconcile_hot_backups_schedule = false;
    worker_cfg.reconcile_webhook_replay_schedule = false;
    worker_cfg.reconcile_orphans_schedule = false;
    worker_cfg.runner_graceful_shutdown_period = Duration::from_secs(60);
    worker_cfg.orchestrator_graceful_shutdown_period = Duration::from_secs(10);
    worker_cfg.coordinator_timing = WorkflowTimingConfig::fast_test();

    let (ready_tx, ready_rx) = oneshot::channel();
    let (worker_shutdown_tx, worker_shutdown_rx) = oneshot::channel();
    let worker_client = client.clone();

    let driver_ledger = Arc::clone(&shared_ledger);
    let driver = tokio::spawn(async move {
        ready_rx.await.unwrap();

        // Start an in-flight RunWorkflow that blocks on runner-linux
        let entered_fut = entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();

        let run_id = RunId::from_parts(1_790_000_000_000, 43);
        let wf_id = run_id.workflow_id();
        let run_handle = client
            .start_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id,
                    project_id: "temporal-sdk-zig".into(),
                    workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/43".into()),
                    task_kind: RunTaskKind::RunnerStep {
                        task_queue: RUNNER_LINUX_TASK_QUEUE.into(),
                        payload: "long-zig-build".into(),
                    },
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
            )
            .await
            .unwrap();

        entered_fut.await;

        // Trigger Stage-A 40m worker drain while the Runner activity is still executing!
        let _ = worker_shutdown_tx.send(());

        // Wait until coordinator confirms `draining == true`
        let coord = client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let st = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            if st.draining {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "coordinator never entered draining");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Start :7334 `tsf ingress` UI server while `tsf worker` is blocked mid-drain!
        let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
        let secrets = Arc::new(InMemorySecretStore::new());
        let token_owned = driver_ledger
            .lock()
            .unwrap()
            .provision_console_device(
                "Test Drain",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_695_000_000,
            )
            .unwrap()
            .raw_token
            .to_string();
        let token = token_owned.as_str();
        let cidrs = vec!["127.0.0.0/8".to_string()];
        let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
        let console = Arc::new(UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&driver_ledger),
            projects: projects.clone(),
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 30,
            default_long_poll_timeout_ms: 1_000,
        }));
        let processor = Arc::new(WebhookProcessor::new(
            Arc::clone(&driver_ledger),
            projects,
            Arc::new(NoopTrigger),
        ));
        let (ing_stop_tx, ing_stop_rx) = oneshot::channel();
        let bound = run_ingress_servers_with_ui(
            IngressRuntimeConfig {
                webhook_bind: "127.0.0.1:0".into(),
                ui_bind: "127.0.0.1:0".into(),
                trusted_webhook_proxies: vec!["127.0.0.1".into()],
                ui_allowed_cidrs: cidrs,
                webhook_secrets: vec![],
                processor,
                startup_replayer: None,
                startup_replay_lookback_minutes: 120,
            },
            Some(console),
            ing_stop_rx,
        )
        .await
        .unwrap();

        // Assert sub-second stateless Bearer auth + snapshot + monotonic long-poll while worker is mid-drain!
        let t0 = tokio::time::Instant::now();
        let base_url = format!("http://{}", bound.ui_addr);
        let http = reqwest::Client::new();

        {
            let guard = driver_ledger.lock().unwrap();
            guard
                .append_event(&EventInsert {
                    project_id: "_factory".into(),
                    channel_path: "ops/".into(),
                    thread_id: "ops/drain".into(),
                    workitem_id: None,
                    run_ulid: None,
                    block_schema: OPS_FAULT_BLOCK_SCHEMA.into(),
                    actionable: false,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: r#"{"fault_code":"WorkerDraining"}"#.into(),
                    created_at_ms: 1_796_000_000_000,
                })
                .unwrap();
        }

        let poll_resp: Value = http
            .get(format!("{base_url}/api/v1/events?after=0&timeout_ms=1000"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(poll_resp["events"].as_array().unwrap().len(), 1);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            ":7334 Operator console API must respond sub-second while tsf worker is draining (took {:?})",
            t0.elapsed()
        );

        let _ = ing_stop_tx.send(());
        let _ = bound.server_task.await;

        // Release in-flight activity so worker finishes drain cleanly
        release.notify_waiters();
        let res = run_handle.get_result(Default::default()).await.unwrap();
        assert!(res.succeeded);
    });

    let report = run_worker_supervisor(
        worker_client,
        worker_cfg,
        OrchestratorActivitiesImpl::default(),
        MaintenanceActivitiesImpl::default(),
        runner_impl,
        Some(ready_tx),
        worker_shutdown_rx,
    )
    .await
    .unwrap();
    assert!(!report.drain_stalled);
    driver.await.unwrap();
    env.shutdown().await.unwrap();
}


