use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tsf_activities::webhook::{
    GitHubWebhookReplayer, StaticProjectsProvider, TemporalTriggerClient, WebhookProcessor,
    WebhookTriggerClient,
};
use tsf_activities::{
    MaintenanceActivitiesImpl, OrchestratorActivitiesImpl, RunnerActivitiesImpl,
};
use tsf_adapters::crypto::compute_github_webhook_signature;
use tsf_adapters::github::{
    GitHubError, HookDeliveryDetail, HookDeliveryRequest, HookDeliverySummary,
    WebhookDeliverySource,
};
use tsf_adapters::host_checks::{CheckStatus, check_swag_webhook_reachability};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::time::current_utc_rfc3339;
use tsf_bin::ingress::{
    IngressRuntimeConfig, UiListenerState, WebhookListenerState, build_ui_router,
    build_webhook_router, run_ingress_servers,
};
use tsf_bin::worker::{WorkerSupervisorConfig, run_worker_supervisor};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::webhook::CidrAllowlist;
use tsf_workflows::activities::ReplayMissedWebhooksInput;
use tsf_workflows::scheduled::{
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput};
use tsf_workflows::{
    ORCHESTRATOR_TASK_QUEUE, WEBHOOK_REPLAY_SCHEDULE_ID, WorkflowTimingConfig,
};
use zeroize::Zeroizing;

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "demo"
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
name = "demo-repo"
role = "primary"

[[projects]]
project_id = "paused"
enabled = false
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "paused-repo"
role = "primary"
"#,
    )
    .unwrap()
}

#[derive(Default)]
struct MockTriggerClient {
    dispatches: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
}

impl WebhookTriggerClient for MockTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.dispatches.lock().unwrap().push((input, signal));
            Ok(())
        })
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
        .insert(ConnectInfo(SocketAddr::new(ip, 54321)));
    req
}

#[tokio::test]
async fn webhook_listener_enforces_peer_ip_raw_hmac_before_json_dedupe_and_404_isolation() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger_client = Arc::new(MockTriggerClient::default());
    let processor = Arc::new(WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client.clone(),
    ));

    let secret = b"webhook-secret-mikeacjones";
    let state = Arc::new(WebhookListenerState {
        trusted_webhook_proxies: vec!["127.0.0.1".into(), "192.168.1.240".into()],
        webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(secret.to_vec()))],
        processor,
    });
    let router = build_webhook_router(state);

    // 1. All non-POST /webhooks/github routes return 404 (including GET /webhooks/github and /ui/health)
    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/ui/health"),
        (Method::GET, "/webhooks/github"),
        (Method::POST, "/other"),
    ] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(method, path, "192.168.1.240", &[], vec![]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {path}");
    }

    // 2. Untrusted peer IP returns 403 Forbidden even with valid signature
    let valid_body = br#"{"action":"labeled","label":{"name":"tsf:ready"},"repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"issue":{"number":10,"labels":[{"name":"tsf:ready"}]}}"#;
    let valid_sig = compute_github_webhook_signature(secret, valid_body);
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/webhooks/github",
            "192.168.1.201",
            &[
                ("x-hub-signature-256", &valid_sig),
                ("x-github-event", "issues"),
                ("x-github-delivery", "guid-untrusted"),
            ],
            valid_body.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Invalid or missing signature returns 401 BEFORE JSON deserialization (malformed JSON still 401!)
    let malformed_json = b"{not-even-valid-json";
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/webhooks/github",
            "192.168.1.240",
            &[
                ("x-hub-signature-256", "sha256=0000"),
                ("x-github-event", "issues"),
                ("x-github-delivery", "guid-bad-sig"),
            ],
            malformed_json.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid signed delivery from trusted SWAG proxy dispatches once (202) and deduplicates repeat (200)
    let resp1 = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/webhooks/github",
            "192.168.1.240",
            &[
                ("x-hub-signature-256", &valid_sig),
                ("x-github-event", "issues"),
                ("x-github-delivery", "guid-ok-1"),
            ],
            valid_body.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    assert_eq!(trigger_client.dispatches.lock().unwrap().len(), 1);
    assert_eq!(
        trigger_client.dispatches.lock().unwrap()[0].0.workitem_id,
        "workitem/mikeacjones/demo-repo/issue/10"
    );

    let resp_dup = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/webhooks/github",
            "192.168.1.240",
            &[
                ("x-hub-signature-256", &valid_sig),
                ("x-github-event", "issues"),
                ("x-github-delivery", "guid-ok-1"),
            ],
            valid_body.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_dup.status(), StatusCode::OK);
    assert_eq!(trigger_client.dispatches.lock().unwrap().len(), 1);

    // 5. Paused/unenrolled repo is quietly dropped (202, zero dispatches)
    let paused_body = br#"{"action":"opened","repository":{"name":"paused-repo","owner":{"login":"mikeacjones"}},"issue":{"number":3}}"#;
    let paused_sig = compute_github_webhook_signature(secret, paused_body);
    let resp_paused = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/webhooks/github",
            "192.168.1.240",
            &[
                ("x-hub-signature-256", &paused_sig),
                ("x-github-event", "issues"),
                ("x-github-delivery", "guid-paused-1"),
            ],
            paused_body.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_paused.status(), StatusCode::ACCEPTED);
    assert_eq!(trigger_client.dispatches.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn ui_listener_enforces_subnet_allowlist_serves_health_and_returns_404_on_webhooks() {
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.1.0/24".into(),
    ])
    .unwrap();
    let router = build_ui_router(Arc::new(UiListenerState {
        ui_allowed_cidrs: allowlist,
    }));

    // Allowed subnets get 200 OK on /ui/health
    for ip in ["127.0.0.1", "192.168.3.14", "192.168.1.201"] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(Method::GET, "/ui/health", ip, &[], vec![]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "allowed peer {ip}");
    }

    // Disallowed container bridges and WAN get 403 Forbidden
    for ip in ["192.168.138.4", "192.168.139.2", "172.17.0.2", "203.0.113.10"] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(Method::GET, "/ui/health", ip, &[], vec![]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "denied peer {ip}");
    }

    // Physically isolated from /webhooks/* (404 even for allowed peers)
    for (method, path) in [
        (Method::POST, "/webhooks/github"),
        (Method::GET, "/webhooks/github"),
    ] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(method, path, "127.0.0.1", &[], vec![]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // Browser Origin and Sec-Fetch-* headers are rejected with 403 even on /ui/health
    for browser_hdr in [
        ("Origin", "http://127.0.0.1:7334"),
        ("Sec-Fetch-Mode", "cors"),
        ("sec-fetch-site", "same-origin"),
        ("Sec-Fetch-Dest", "empty"),
        ("Sec-Fetch-User", "?1"),
    ] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/ui/health",
                "127.0.0.1",
                &[("host", "127.0.0.1:7334"), browser_hdr],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "browser header {:?} must return 403",
            browser_hdr
        );
    }
}

struct StaticReplaySource {
    summaries: Vec<HookDeliverySummary>,
    details: BTreeMap<u64, HookDeliveryDetail>,
}

impl WebhookDeliverySource for StaticReplaySource {
    fn configured_owners(&self) -> Vec<String> {
        vec!["mikeacjones".into()]
    }

    fn list_hook_deliveries<'a>(
        &'a self,
        _owner: &'a str,
        _per_page: u32,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<HookDeliverySummary>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move { Ok(self.summaries.clone()) })
    }

    fn get_hook_delivery<'a>(
        &'a self,
        _owner: &'a str,
        delivery_id: u64,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<HookDeliveryDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.details
                .get(&delivery_id)
                .cloned()
                .ok_or_else(|| GitHubError::Api {
                    status: 404,
                    message: "not found".into(),
                })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_dual_listener_dispatches_signal_with_start_replays_idempotently_and_passes_swag_probe() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal dev server");

    let client = env.client().clone();
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let trigger_client = Arc::new(
        TemporalTriggerClient::new(client.clone())
            .with_timing(WorkflowTimingConfig::fast_test()),
    );
    let processor = Arc::new(WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client,
    ));

    // Build mock delivery log containing BOTH the live delivery and a missed delivery
    let now_rfc3339 = current_utc_rfc3339();
    let mut details = BTreeMap::new();
    details.insert(
        501,
        HookDeliveryDetail {
            id: 501,
            guid: "guid-live-1".into(),
            delivered_at: now_rfc3339.clone(),
            event: "issues".into(),
            action: Some("labeled".into()),
            status: "OK".into(),
            status_code: 202,
            request: HookDeliveryRequest {
                headers: BTreeMap::new(),
                payload: json!({
                    "action": "labeled",
                    "label": { "name": "tsf:ready" },
                    "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                    "issue": { "number": 27, "labels": [{ "name": "tsf:ready" }] },
                    "sender": { "login": "mikeacjones" }
                }),
            },
        },
    );
    details.insert(
        502,
        HookDeliveryDetail {
            id: 502,
            guid: "guid-missed-2".into(),
            delivered_at: now_rfc3339.clone(),
            event: "pull_request".into(),
            action: Some("synchronize".into()),
            status: "failed".into(),
            status_code: 502,
            request: HookDeliveryRequest {
                headers: BTreeMap::new(),
                payload: json!({
                    "action": "synchronize",
                    "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                    "pull_request": {
                        "number": 99,
                        "body": "<!-- tsf-workitem: issue/27 -->",
                        "head": { "ref": "tsf/issue-27-ingress", "sha": "abc1234" }
                    },
                    "sender": { "login": "tsf-factory[bot]" }
                }),
            },
        },
    );

    let replay_source = Arc::new(StaticReplaySource {
        summaries: vec![
            HookDeliverySummary {
                id: 501,
                guid: "guid-live-1".into(),
                delivered_at: now_rfc3339.clone(),
                redelivery: false,
                duration: 0.1,
                status: "OK".into(),
                status_code: 202,
                event: "issues".into(),
                action: Some("labeled".into()),
                installation_id: None,
                repository_id: None,
            },
            HookDeliverySummary {
                id: 502,
                guid: "guid-missed-2".into(),
                delivered_at: now_rfc3339,
                redelivery: false,
                duration: 0.1,
                status: "failed".into(),
                status_code: 502,
                event: "pull_request".into(),
                action: Some("synchronize".into()),
                installation_id: None,
                repository_id: None,
            },
        ],
        details,
    });
    let replayer = Arc::new(GitHubWebhookReplayer::new(replay_source, processor.clone()));

    // Start Temporal worker supervisor with MaintenanceActivitiesImpl wired to our replayer
    let (worker_ready_tx, worker_ready_rx) = oneshot::channel();
    let (worker_shutdown_tx, worker_shutdown_rx) = oneshot::channel();
    let mut worker_cfg =
        WorkerSupervisorConfig::production("0.1.0+ingresstest".into(), "factory".into(), dir.path().to_path_buf());
    worker_cfg.cache_dir = dir.path().join("cache");
    worker_cfg.contracts_dir = None;
    worker_cfg.enable_runner_macos = false;
    worker_cfg.reconcile_egress_guard_on_startup = false;
    worker_cfg.reconcile_orphans_on_startup = false;
    worker_cfg.reconcile_hot_backups_schedule = false;
    worker_cfg.reconcile_webhook_replay_schedule = true;
    worker_cfg.reconcile_orphans_schedule = false;
    worker_cfg.runner_graceful_shutdown_period = Duration::from_secs(10);
    worker_cfg.orchestrator_graceful_shutdown_period = Duration::from_secs(10);
    worker_cfg.coordinator_timing = WorkflowTimingConfig::fast_test();

    let maint_impl = MaintenanceActivitiesImpl::default().with_webhook_replayer(replayer.clone());
    let worker_client = client.clone();

    let driver = tokio::spawn(async move {
        worker_ready_rx.await.expect("worker supervisor ready");

        // Verify 3-minute sched/_factory/webhook-replay schedule exists with catchup_window = 2h (7200s)
        let sched_desc = client
            .get_schedule_handle(WEBHOOK_REPLAY_SCHEDULE_ID)
            .describe(Default::default())
            .await
            .expect("sched/_factory/webhook-replay must exist");
        let catchup_secs = sched_desc
            .raw()
            .schedule
            .as_ref()
            .and_then(|s| s.policies.as_ref())
            .and_then(|p| p.catchup_window.as_ref())
            .map(|d| d.seconds);
        assert_eq!(catchup_secs, Some(7200));

        // Start real dual-listener TCP servers on ephemeral 127.0.0.1:0 ports
        let secret = b"live-ingress-secret";
        let (ingress_shutdown_tx, ingress_shutdown_rx) = oneshot::channel();
        let bound = run_ingress_servers(
            IngressRuntimeConfig {
                webhook_bind: "127.0.0.1:0".into(),
                ui_bind: "127.0.0.1:0".into(),
                trusted_webhook_proxies: vec!["127.0.0.1".into()],
                ui_allowed_cidrs: vec!["127.0.0.0/8".into()],
                webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(secret.to_vec()))],
                processor,
                startup_replayer: None,
                startup_replay_lookback_minutes: 120,
            },
            ingress_shutdown_rx,
        )
        .await
        .expect("start dual-listener ingress");

        let webhook_url = format!("http://{}/webhooks/github", bound.webhook_addr);
        let ui_health_url = format!("http://{}/ui/health", bound.ui_addr);
        let ui_webhook_url = format!("http://{}/webhooks/github", bound.ui_addr);

        // 1. Live SWAG reachability probe passes against real :7335 listener (GET / -> 404, unsigned POST -> 401)
        let swag_probe = check_swag_webhook_reachability(&webhook_url, Duration::from_secs(5)).await;
        assert_eq!(
            swag_probe.status,
            CheckStatus::Pass,
            "probe: {}",
            swag_probe.detail
        );

        // 2. UI listener serves /ui/health (200) and returns 404 on /webhooks/github
        let http = reqwest::Client::new();
        let health_resp = http.get(&ui_health_url).send().await.unwrap();
        assert_eq!(health_resp.status(), 200);
        let health_json: Value = health_resp.json().await.unwrap();
        assert_eq!(health_json["status"], "ok");

        let ui_wh_resp = http.post(&ui_webhook_url).body("{}").send().await.unwrap();
        assert_eq!(ui_wh_resp.status(), 404);

        // 3. Deliver signed webhook to :7335 -> signal_with_start starts workitem/mikeacjones/demo-repo/issue/27
        let payload_bytes = br#"{"action":"labeled","label":{"name":"tsf:ready"},"repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"issue":{"number":27,"labels":[{"name":"tsf:ready"}]},"sender":{"login":"mikeacjones"}}"#;
        let sig = compute_github_webhook_signature(secret, payload_bytes);

        let live_resp = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig)
            .header("X-GitHub-Event", "issues")
            .header("X-GitHub-Delivery", "guid-live-1")
            .body(payload_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(live_resp.status(), 202);

        // Repeat same delivery -> 200 duplicate without double-signaling
        let dup_resp = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig)
            .header("X-GitHub-Event", "issues")
            .header("X-GitHub-Delivery", "guid-live-1")
            .body(payload_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), 200);

        let wf_handle = client
            .get_workflow_handle::<WorkItemWorkflow>("workitem/mikeacjones/demo-repo/issue/27");
        let snap1 = wf_handle
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
            .expect("query workitem workflow");
        assert_eq!(snap1.received_signals, 1);
        assert_eq!(snap1.last_delivery_id.as_deref(), Some("guid-live-1"));

        // 4. Execute ScheduledTriggerWorkflow(WebhookReplay) -> replays ONLY guid-missed-2 (no double signal!)
        let replay_wf_handle = client
            .start_workflow(
                ScheduledTriggerWorkflow::run,
                ScheduledTriggerInput {
                    schedule_name: "webhook-replay".into(),
                    project_id: "_factory".into(),
                    task_kind: ScheduledTaskKind::WebhookReplay(ReplayMissedWebhooksInput {
                        owner_filter: None,
                        lookback_minutes: 120,
                    }),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                WorkflowStartOptions::new(
                    ORCHESTRATOR_TASK_QUEUE,
                    "sched/_factory/webhook-replay-test-1",
                )
                .build(),
            )
            .await
            .expect("start scheduled webhook replay");
        let replay_out = replay_wf_handle
            .get_result(Default::default())
            .await
            .expect("scheduled replay result");
        assert!(replay_out.succeeded);

        let snap2 = wf_handle
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
            .expect("query workitem workflow after replay");
        assert_eq!(snap2.received_signals, 2);
        assert_eq!(snap2.last_delivery_id.as_deref(), Some("guid-missed-2"));

        // 5. Re-running ScheduledTriggerWorkflow(WebhookReplay) is completely idempotent
        let replay_wf_handle2 = client
            .start_workflow(
                ScheduledTriggerWorkflow::run,
                ScheduledTriggerInput {
                    schedule_name: "webhook-replay".into(),
                    project_id: "_factory".into(),
                    task_kind: ScheduledTaskKind::WebhookReplay(ReplayMissedWebhooksInput {
                        owner_filter: None,
                        lookback_minutes: 120,
                    }),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                WorkflowStartOptions::new(
                    ORCHESTRATOR_TASK_QUEUE,
                    "sched/_factory/webhook-replay-test-2",
                )
                .build(),
            )
            .await
            .expect("start second scheduled webhook replay");
        let replay_out2 = replay_wf_handle2
            .get_result(Default::default())
            .await
            .expect("second replay result");
        assert!(replay_out2.succeeded);

        let snap3 = wf_handle
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
            .expect("query workitem workflow after idempotent replay");
        assert_eq!(snap3.received_signals, 2);

        // Clean shutdown
        let _ = wf_handle
            .signal(WorkItemWorkflow::close, (), Default::default())
            .await;
        let _ = ingress_shutdown_tx.send(());
        let _ = bound.server_task.await;
        let _ = worker_shutdown_tx.send(());
    });

    let sup_report = run_worker_supervisor(
        worker_client,
        worker_cfg,
        OrchestratorActivitiesImpl::default(),
        maint_impl,
        RunnerActivitiesImpl::default(),
        Some(worker_ready_tx),
        worker_shutdown_rx,
    )
    .await
    .expect("worker supervisor clean shutdown");
    assert!(!sup_report.drain_stalled);
    driver.await.expect("driver assertions passed");
    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn startup_reconciliation_replays_missed_delivery_and_doctor_verify_live_probes_swag() {
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger_client = Arc::new(MockTriggerClient::default());
    let processor = Arc::new(WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client.clone(),
    ));

    let now_rfc3339 = current_utc_rfc3339();
    let mut details = BTreeMap::new();
    details.insert(
        701,
        HookDeliveryDetail {
            id: 701,
            guid: "guid-startup-missed".into(),
            delivered_at: now_rfc3339.clone(),
            event: "issues".into(),
            action: Some("opened".into()),
            status: "failed".into(),
            status_code: 502,
            request: HookDeliveryRequest {
                headers: BTreeMap::new(),
                payload: json!({
                    "action": "opened",
                    "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                    "issue": { "number": 88, "labels": [{ "name": "tsf:ready" }] },
                    "sender": { "login": "mikeacjones" }
                }),
            },
        },
    );
    let source = Arc::new(StaticReplaySource {
        summaries: vec![HookDeliverySummary {
            id: 701,
            guid: "guid-startup-missed".into(),
            delivered_at: now_rfc3339,
            redelivery: false,
            duration: 0.1,
            status: "failed".into(),
            status_code: 502,
            event: "issues".into(),
            action: Some("opened".into()),
            installation_id: None,
            repository_id: None,
        }],
        details,
    });
    let replayer = Arc::new(GitHubWebhookReplayer::new(source, processor.clone()));

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = run_ingress_servers(
        IngressRuntimeConfig {
            webhook_bind: "127.0.0.1:0".into(),
            ui_bind: "127.0.0.1:0".into(),
            trusted_webhook_proxies: vec!["127.0.0.1".into()],
            ui_allowed_cidrs: vec!["127.0.0.0/8".into()],
            webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(b"secret".to_vec()))],
            processor,
            startup_replayer: Some(replayer),
            startup_replay_lookback_minutes: 120,
        },
        shutdown_rx,
    )
    .await
    .unwrap();

    // Wait briefly for startup reconciliation task to replay the missed delivery
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while trigger_client.dispatches.lock().unwrap().is_empty()
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(trigger_client.dispatches.lock().unwrap().len(), 1);
    assert_eq!(
        trigger_client.dispatches.lock().unwrap()[0].0.workitem_id,
        "workitem/mikeacjones/demo-repo/issue/88"
    );

    // Run `tsf doctor --verify-live --swag-webhook-url http://<bound>/webhooks/github --json`
    // and assert `swag_webhook_reachability` is reported as `pass`!
    let webhook_url = format!("http://{}/webhooks/github", bound.webhook_addr);
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_tsf"))
        .args([
            "doctor",
            "--verify-live",
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--swag-webhook-url",
            &webhook_url,
            "--json",
        ])
        .output()
        .await
        .expect("spawn tsf doctor --verify-live");
    let checks: Vec<Value> =
        serde_json::from_slice(&out.stdout).expect("doctor --json must output JSON array");
    let swag_check = checks
        .iter()
        .find(|c| c["name"] == "swag_webhook_reachability")
        .expect("swag_webhook_reachability check must be present under --verify-live");
    assert_eq!(
        swag_check["status"].as_str(),
        Some("pass"),
        "swag_webhook_reachability failed: {swag_check}"
    );

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_temporal_closed_and_non_enrolling_webhooks_never_spawn_zombie_workitems() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal dev server");

    let client = env.client().clone();
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let trigger_client = Arc::new(
        TemporalTriggerClient::new(client.clone())
            .with_timing(WorkflowTimingConfig::fast_test()),
    );
    let processor = Arc::new(WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client,
    ));

    let (worker_ready_tx, worker_ready_rx) = oneshot::channel();
    let (worker_shutdown_tx, worker_shutdown_rx) = oneshot::channel();
    let mut worker_cfg = WorkerSupervisorConfig::production(
        "0.1.0+zombietest".into(),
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
    worker_cfg.runner_graceful_shutdown_period = Duration::from_secs(10);
    worker_cfg.orchestrator_graceful_shutdown_period = Duration::from_secs(10);
    worker_cfg.coordinator_timing = WorkflowTimingConfig::fast_test();

    let worker_client = client.clone();
    let driver = tokio::spawn(async move {
        worker_ready_rx.await.expect("worker ready");

        let secret = b"zombie-test-secret";
        let (ingress_shutdown_tx, ingress_shutdown_rx) = oneshot::channel();
        let bound = run_ingress_servers(
            IngressRuntimeConfig {
                webhook_bind: "127.0.0.1:0".into(),
                ui_bind: "127.0.0.1:0".into(),
                trusted_webhook_proxies: vec!["127.0.0.1".into()],
                ui_allowed_cidrs: vec!["127.0.0.0/8".into()],
                webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(secret.to_vec()))],
                processor,
                startup_replayer: None,
                startup_replay_lookback_minutes: 120,
            },
            ingress_shutdown_rx,
        )
        .await
        .expect("start dual-listener ingress");

        let webhook_url = format!("http://{}/webhooks/github", bound.webhook_addr);
        let http = reqwest::Client::new();

        // 1. (#73) Plain human comment on unlabeled issue #398 -> 202 ignored_no_running_workflow, ZERO workflow started.
        let comment_398 = br#"{"action":"created","repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"issue":{"number":398,"state":"open","body":"Discussion","labels":[]},"comment":{"id":991,"body":"Just chatting about this issue","user":{"login":"mikeacjones"}},"sender":{"login":"mikeacjones"}}"#;
        let sig_398 = compute_github_webhook_signature(secret, comment_398);
        let resp_398 = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig_398)
            .header("X-GitHub-Event", "issue_comment")
            .header("X-GitHub-Delivery", "guid-live-73-comment-398")
            .body(comment_398.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_398.status(), 202);
        let body_398: Value = resp_398.json().await.unwrap();
        assert_eq!(body_398["status"], "ignored_no_running_workflow");

        let wf_398 = client
            .get_workflow_handle::<WorkItemWorkflow>("workitem/mikeacjones/demo-repo/issue/398");
        assert!(
            wf_398
                .describe(Default::default())
                .await
                .is_err(),
            "plain comment on unlabeled issue #398 must NOT create a WorkItemWorkflow"
        );

        // 2. (#70) Enroll issue #655 via `tsf:ready`, close via `issues.closed` (workflow completes),
        //    then deliver `pull_request.closed` -> MUST NOT respawn a new running workflow!
        let enroll_655 = br#"{"action":"labeled","label":{"name":"tsf:ready"},"repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"issue":{"number":655,"state":"open","labels":[{"name":"tsf:ready"}]},"sender":{"login":"mikeacjones"}}"#;
        let sig_enroll = compute_github_webhook_signature(secret, enroll_655);
        let resp_enroll = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig_enroll)
            .header("X-GitHub-Event", "issues")
            .header("X-GitHub-Delivery", "guid-live-70-enroll-655")
            .body(enroll_655.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_enroll.status(), 202);

        // Plain comment on already-running #655 IS delivered via signal-only!
        let comment_655 = br#"{"action":"created","repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"issue":{"number":655,"state":"open","labels":[{"name":"tsf:ready"}]},"comment":{"id":992,"body":"Clarification answer","user":{"login":"mikeacjones"}},"sender":{"login":"mikeacjones"}}"#;
        let sig_c655 = compute_github_webhook_signature(secret, comment_655);
        let resp_c655 = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig_c655)
            .header("X-GitHub-Event", "issue_comment")
            .header("X-GitHub-Delivery", "guid-live-73-comment-655")
            .body(comment_655.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_c655.status(), 202);
        let body_c655: Value = resp_c655.json().await.unwrap();
        assert_eq!(body_c655["status"], "dispatched");

        let wf_655 = client
            .get_workflow_handle::<WorkItemWorkflow>("workitem/mikeacjones/demo-repo/issue/655");
        let snap = wf_655
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
            .expect("query #655 before close");
        assert_eq!(snap.received_signals, 2);

        // Close #655 via `issues.closed` and wait for the workflow execution to complete.
        let close_655 = br#"{"action":"closed","repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"issue":{"number":655,"state":"closed","state_reason":"completed","labels":[{"name":"tsf:ready"}]},"sender":{"login":"mikeacjones"}}"#;
        let sig_close = compute_github_webhook_signature(secret, close_655);
        let resp_close = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig_close)
            .header("X-GitHub-Event", "issues")
            .header("X-GitHub-Delivery", "guid-live-70-close-655")
            .body(close_655.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_close.status(), 202);
        wf_655
            .get_result(Default::default())
            .await
            .expect("issue #655 workflow should complete cleanly after issues.closed");

        // Now deliver `pull_request.closed` linked to #655 -> 202 ignored_no_running_workflow, ZERO running execution!
        let pr_close_655 = br#"{"action":"closed","repository":{"name":"demo-repo","owner":{"login":"mikeacjones"}},"pull_request":{"number":729,"merged":true,"body":"Closes #655\n\n<!-- tsf-workitem: issue/655 -->","head":{"ref":"tsf/issue-655-fix","sha":"abc655"},"base":{"ref":"main","sha":"base000"}},"sender":{"login":"mikeacjones"}}"#;
        let sig_pr_close = compute_github_webhook_signature(secret, pr_close_655);
        let resp_pr_close = http
            .post(&webhook_url)
            .header("X-Hub-Signature-256", &sig_pr_close)
            .header("X-GitHub-Event", "pull_request")
            .header("X-GitHub-Delivery", "guid-live-70-pr-close-729")
            .body(pr_close_655.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_pr_close.status(), 202);
        let body_pr_close: Value = resp_pr_close.json().await.unwrap();
        assert_eq!(body_pr_close["status"], "ignored_no_running_workflow");

        let desc = wf_655
            .describe(Default::default())
            .await
            .expect("describe completed #655 workflow");
        assert_eq!(
            desc.status(),
            temporalio_client::WorkflowExecutionStatus::Completed,
            "pull_request.closed after issues.closed must NOT respawn a Running zombie workflow"
        );

        let _ = ingress_shutdown_tx.send(());
        let _ = bound.server_task.await;
        let _ = worker_shutdown_tx.send(());
    });

    let sup_report = run_worker_supervisor(
        worker_client,
        worker_cfg,
        OrchestratorActivitiesImpl::default(),
        MaintenanceActivitiesImpl::default(),
        RunnerActivitiesImpl::default(),
        Some(worker_ready_tx),
        worker_shutdown_rx,
    )
    .await
    .expect("worker supervisor clean shutdown");
    assert!(!sup_report.drain_stalled);
    driver.await.expect("driver assertions passed");
    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn forgejo_webhook_endpoint_enforces_404_unconfigured_401_hmac_202_dispatch_and_200_duplicate()
{
    use tsf_activities::webhook::ForgejoWebhookEndpoint;
    use tsf_adapters::forgejo_webhook::compute_forgejo_webhook_signature;
    use tsf_policy::identity::GitHostId;

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "fj-ingress"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "forgejo_local"
owner = "operator"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    struct ForgejoChannelTrigger {
        tx: tokio::sync::mpsc::UnboundedSender<(String, WorkItemSignal)>,
    }
    impl WebhookTriggerClient for ForgejoChannelTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                let _ = self.tx.send((input.workitem_id, signal));
                Ok(())
            })
        }
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let secret = b"p4h-ingress-forgejo-secret".to_vec();
    let processor = Arc::new(
        WebhookProcessor::new(
            ledger,
            Arc::new(StaticProjectsProvider::new(projects)),
            Arc::new(ForgejoChannelTrigger { tx }),
        )
        .with_operator_login("operator")
        .with_forgejo_webhook_endpoint(ForgejoWebhookEndpoint {
            git_host: GitHostId::new("forgejo_local").unwrap(),
            web_base_url: "http://127.0.0.1:3000".to_string(),
            webhook_secret: secret.clone(),
            tracker_bindings: Vec::new(),
        }),
    );

    let router = build_webhook_router(Arc::new(WebhookListenerState {
        trusted_webhook_proxies: vec!["127.0.0.1".to_string()],
        webhook_secrets: Vec::new(),
        processor,
    }));

    let payload = br#"{"action":"label_updated","repository":{"name":"demo","full_name":"operator/demo","owner":{"username":"operator"}},"issue":{"number":11,"state":"open","body":"Fix it","labels":[{"name":"tsf:ready"}]},"sender":{"username":"operator"}}"#;
    let sig = compute_forgejo_webhook_signature(&secret, payload);

    // 1. Unconfigured provider ID returns 404 fail-closed.
    let resp_404 = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/forgejo/unknown_host")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))))
                .header("X-Forgejo-Signature", &sig)
                .header("X-Forgejo-Event", "issues")
                .header("X-Forgejo-Delivery", "fj-deliv-1")
                .body(Body::from(payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);

    // 2. Invalid HMAC returns 401 fail-closed.
    let resp_401 = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/forgejo/forgejo_local")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))))
                .header(
                    "X-Forgejo-Signature",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                )
                .header("X-Forgejo-Event", "issues")
                .header("X-Forgejo-Delivery", "fj-deliv-1")
                .body(Body::from(payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_401.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid signed Forgejo delivery returns 202 and dispatches with label="tsf:ready".
    let resp_202 = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/forgejo/forgejo_local")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))))
                .header("X-Forgejo-Signature", &sig)
                .header("X-Forgejo-Event", "issues")
                .header("X-Forgejo-Delivery", "fj-deliv-1")
                .body(Body::from(payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_202.status(), StatusCode::ACCEPTED);
    let (dispatched_wf, dispatched_sig) = rx.try_recv().expect("dispatched signal");
    assert_eq!(
        dispatched_wf,
        "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2Fdemo/11"
    );
    assert_eq!(dispatched_sig.label.as_deref(), Some("tsf:ready"));

    // 4. Replayed delivery returns 200 duplicate with ZERO duplicate dispatch.
    let resp_dup = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/forgejo/forgejo_local")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))))
                .header("X-Forgejo-Signature", &sig)
                .header("X-Forgejo-Event", "issues")
                .header("X-Forgejo-Delivery", "fj-deliv-1")
                .body(Body::from(payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_dup.status(), StatusCode::OK);
    assert!(rx.try_recv().is_err(), "duplicate must not re-dispatch");
}
