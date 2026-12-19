//! End-to-end tests for Phase 3 / P3B (#120):
//! - Clean-cutover per-device auth & legacy shared secret retirement (`401 legacy_secret_retired`),
//! - Ingress-owned 120s single-use pairing challenges & `ingress-control.sock` (`0600`, `LOCAL_PEERCRED`),
//! - Immediate SSE stream teardown on device revocation over `ingress-control.sock`,
//! - Equal remote authority (LAN Mac == iOS) & Local-UDS-only `403 local_uds_required` enforcement
//!   (including closing remote `inception/new` `auto_accept_first` & `inception/pick` bypasses),
//! - `tsf console helper` (`0600` `console-local.sock`, `flock`, `LOCAL_PEERCRED`, `X-TSF-Local-Capability`, `--stdio`),
//! - All new `:7334` v3 routes (`/meta`, `/doctor`, `/ops/status`, `/clis`, `/watches`, `/releases`,
//!   `/features`, `/skills`, `/devices`, `/sessions/*` with `/interrupt`, `/detach`, SSE, `410 Gone`),
//! - `tsf ctl schema --target console-api` & byte-for-byte golden contract fixture lockstep tests.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tsf_activities::webhook::{StaticProjectsProvider, WebhookProcessor, WebhookTriggerClient};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::CreateHumanOnlyBlockerParams;
use tsf_bin::auth::DEFAULT_UI_SECRET_ACCOUNT;
use tsf_bin::ctl_contract::{SchemaTarget, render_schema_json};
use tsf_bin::ingress::{
    IngressRuntimeConfig, UiListenerState, build_ui_router_with_console,
    run_ingress_servers_with_ui_and_control,
};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::console_routes::compute_console_schema_sha256;
use tsf_bin::ui::contract_fixtures::build_golden_console_fixtures;
use tsf_bin::ui::helper_uds::{
    HelperUdsError, run_helper_stdio_loop, send_http1_over_uds, spawn_console_helper_uds_server,
};
use tsf_bin::ui::ingress_control::{
    IngressControlRequest, IngressControlResponse, send_ingress_control_request,
};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::console_contracts::{
    ApprovalManifest, CallerAuthority, CheckpointPackageDto, CliInventoryResponse,
    ConflictErrorResponse, ConsoleContractManifest, ConsoleDevicePlatform,
    ConsoleHumanOnlyBlockerKind, ConsoleMetaResponse, DevicesListResponse, DoctorReportResponse,
    ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY, ERROR_CODE_LEGACY_SECRET_RETIRED,
    ERROR_CODE_LOCAL_UDS_REQUIRED, ERROR_CODE_RESYNC_REQUIRED, FeatureDetailResponse,
    FeaturesListResponse, ForbiddenErrorResponse, HumanOnlyBlockerDto, OnboardingValidateResponse,
    OpsStatusResponse, ReleasesResponse, ResyncRequiredResponse, SessionEventKind,
    SessionsListResponse, SkillsResponse, WatchesResponse,
};
use tsf_policy::harness::QuotaReserves;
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

async fn read_json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn clean_cutover_rejects_legacy_secret_and_enforces_equal_remote_vs_local_uds_matrix() {
    let cidrs = vec![
        "127.0.0.0/8".to_string(),
        "192.168.3.0/24".to_string(),
        "192.168.1.0/24".to_string(),
    ];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());

    // Store a legacy shared secret — Phase 3 MUST reject it with 401 `legacy_secret_retired`!
    let legacy_secret = "legacy_shared_secret_0123456789abcdef0123456789abcdef";
    secrets
        .set_secret(DEFAULT_UI_SECRET_ACCOUNT, legacy_secret.as_bytes())
        .unwrap();

    // Provision two remote devices: a LAN Mac and an iPhone (must share IDENTICAL authority!).
    let (lan_mac_token, ios_token, ios_device_id) = {
        let guard = ledger.lock().unwrap();
        let lan_mac = guard
            .provision_console_device(
                "MacBook Pro LAN",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                Some("spkipin1"),
                1_797_695_000_000,
            )
            .unwrap();
        let ios = guard
            .provision_console_device(
                "Mike's iPhone",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                Some("spkipin1"),
                1_797_695_000_000,
            )
            .unwrap();
        (
            lan_mac.raw_token.to_string(),
            ios.raw_token.to_string(),
            ios.device.device_id,
        )
    };

    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_tls_spki_pin("test-spki-pin-sha256".to_string()),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(Arc::clone(&console)),
    );

    // 1. Legacy shared secret is retired (401 legacy_secret_retired — zero fallback!).
    let legacy_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/meta",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &format!("Bearer {legacy_secret}")),
            ],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), StatusCode::UNAUTHORIZED);
    let legacy_body = read_json_body(legacy_resp).await;
    assert_eq!(legacy_body["code"], ERROR_CODE_LEGACY_SECRET_RETIRED);

    // 2. Both LAN Mac and iPhone share equal remote authority on all v3 read + feature + session routes.
    for token in [&lan_mac_token, &ios_token] {
        let auth = format!("Bearer {token}");
        let meta_resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/api/v1/meta",
                "192.168.1.42",
                &[("host", "192.168.1.201:7334"), ("authorization", &auth)],
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(meta_resp.status(), StatusCode::OK);
        let meta = read_json_body(meta_resp).await;
        assert_eq!(meta["contract_version"], 1);
        assert_eq!(meta["routing_policy_version"], "neon_astra_high_v2");
        assert_eq!(meta["caller_authority"], "remote_paired");
        assert_eq!(meta["tls_spki_pin"], "test-spki-pin-sha256");

        // Verify /doctor separates infrastructure_ready from agent_providers_ready.
        let doc_resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/api/v1/doctor",
                "192.168.1.42",
                &[("host", "192.168.1.201:7334"), ("authorization", &auth)],
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(doc_resp.status(), StatusCode::OK);
        let doc = read_json_body(doc_resp).await;
        assert!(doc["infrastructure_ready"].is_boolean());
        assert!(doc["agent_providers_ready"].is_boolean());

        // Verify /ops/status, /clis, /watches, /releases, /skills, /devices all return 200.
        for path in [
            "/api/v1/ops/status",
            "/api/v1/clis",
            "/api/v1/watches",
            "/api/v1/releases",
            "/api/v1/skills",
            "/api/v1/devices",
        ] {
            let r = router
                .clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    path,
                    "192.168.1.42",
                    &[("host", "192.168.1.201:7334"), ("authorization", &auth)],
                    Vec::new(),
                ))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "failed GET {path}");
        }

        // Verify BOTH LAN Mac and iPhone are denied (403 local_uds_required) on all Local-UDS-only ops:
        let denied_cases: &[(&str, Method, Value)] = &[
            (
                "/api/v1/sessions",
                Method::POST,
                json!({ "profile": "host_onboarding", "title": "Attempt remote bootstrap" }),
            ),
            (
                "/api/v1/sessions",
                Method::POST,
                json!({ "profile": "repo_onboarding", "title": "Attempt remote onboard" }),
            ),
            (
                &format!("/api/v1/devices/{ios_device_id}/revoke"),
                Method::POST,
                json!({ "reason": "attempt remote revoke" }),
            ),
            (
                "/api/v1/actions/inception/new",
                Method::POST,
                json!({
                    "idea": "test remote auto enroll",
                    "owner": "mikeacjones",
                    "visibility": "private",
                    "auto_accept_first": true,
                    "pool": "linux-standard"
                }),
            ),
            (
                "/api/v1/actions/inception/pick",
                Method::POST,
                json!({ "workflow_id": "workitem/inception/01", "choice": "1" }),
            ),
            (
                "/api/v1/projects/temporal-sdk-zig/publish-public",
                Method::POST,
                json!({}),
            ),
            (
                "/api/v1/projects/temporal-sdk-zig/settings",
                Method::PATCH,
                json!({ "schedules_enabled": true }),
            ),
            ("/api/v1/schedules/reconcile", Method::POST, json!({})),
        ];

        for (path, method, payload) in denied_cases {
            let resp = router
                .clone()
                .oneshot(req_with_peer(
                    method.clone(),
                    path,
                    "192.168.1.42",
                    &[
                        ("host", "192.168.1.201:7334"),
                        ("authorization", &auth),
                        ("content-type", "application/json"),
                    ],
                    serde_json::to_vec(payload).unwrap(),
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for remote {method} {path}"
            );
            let body = read_json_body(resp).await;
            assert_eq!(
                body["code"], ERROR_CODE_LOCAL_UDS_REQUIRED,
                "expected local_uds_required for remote {method} {path}, got {body}"
            );
        }
    }

    // 3. Feature Request lifecycle + host-privileged blocker Local-UDS guard.
    let ios_auth = format!("Bearer {ios_token}");
    let feat_create = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/features",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &ios_auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "temporal-sdk-zig",
                "request": "Add durable workflow update support",
                "involvement": "checkpoint"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(feat_create.status(), StatusCode::CREATED);
    let created_feat = read_json_body(feat_create).await;
    let feature_id = created_feat["feature_id"].as_str().unwrap().to_string();

    // Seed a host-privileged HumanOnlyBlocker and verify remote iOS is denied (403 local_uds_required).
    let host_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feature_id.clone(),
                workitem_id: created_feat["workitem_id"].as_str().unwrap().to_string(),
                kind: ConsoleHumanOnlyBlockerKind::PrivilegedHostOperation,
                summary: "Fix softnet SUID".into(),
                required_action: "Run sudo chmod 4755 softnet".into(),
                verification: json!({ "check": "softnet_suid" }),
                planning_revision: 1,
                now_ms: 1_797_695_001_000,
            })
            .unwrap()
    };
    let blk_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!("/api/v1/features/{feature_id}/blockers/{}/resolve", host_blk.blocker_id),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &ios_auth),
                ("content-type", "application/json"),
            ],
            b"{}".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(blk_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json_body(blk_resp).await["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);

    // Approve plan with matching revision succeeds over remote paired API.
    let approve_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!("/api/v1/features/{feature_id}/approve-plan"),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &ios_auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "expected_planning_revision": 1,
                "expected_plan_sha256": "plan_sha_abc",
                "approved_child_issue_numbers": [205, 206]
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);
    assert_eq!(
        read_json_body(approve_resp).await["plan_authorization_state"],
        "operator_approved"
    );
}

#[tokio::test]
async fn ingress_control_pairing_live_sse_immediate_revocation_and_410_resync() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let control_sock = tmp.path().join("run").join("ingress-control.sock");
    let cidrs = vec!["127.0.0.0/8".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let processor = Arc::new(WebhookProcessor::new(
        Arc::clone(&ledger),
        projects.clone(),
        Arc::new(NoopTrigger),
    ));

    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 2_000,
        })
        .with_tls_spki_pin("pin-live-test-001".to_string()),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = run_ingress_servers_with_ui_and_control(
        IngressRuntimeConfig {
            webhook_bind: "127.0.0.1:0".to_string(),
            ui_bind: "127.0.0.1:0".to_string(),
            trusted_webhook_proxies: vec!["127.0.0.1/32".to_string()],
            ui_allowed_cidrs: cidrs,
            webhook_secrets: Vec::new(),
            processor,
            startup_replayer: None,
            startup_replay_lookback_minutes: 0,
        },
        Some(Arc::clone(&console)),
        Some(control_sock.clone()),
        shutdown_rx,
    )
    .await
    .unwrap();

    // Verify 0600 permissions on ingress-control.sock!
    let sock_mode = fs::metadata(&control_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);

    // 1. Mint 120s single-use pairing challenge over ingress-control.sock.
    let challenge_resp = send_ingress_control_request(
        &control_sock,
        &IngressControlRequest::CreatePairChallenge {
            display_name: "Test iPad".to_string(),
            platform_hint: Some(ConsoleDevicePlatform::Ipados),
            lan_host: "127.0.0.1".to_string(),
            port: bound.ui_addr.port(),
        },
    )
    .await
    .unwrap();
    let challenge = match challenge_resp {
        IngressControlResponse::PairChallenge { challenge } => challenge,
        other => panic!("unexpected response: {other:?}"),
    };
    assert!(challenge.pair_uri.contains("challenge="));
    assert!(challenge.pair_uri.contains("pin=pin-live-test-001"));
    assert!(!challenge.pair_uri.contains("token="));

    // 2. Exchange challenge at POST /api/v1/devices/pair (even spoofing platform=macos_local -> server forces remote_paired!).
    let http_client = reqwest::Client::new();
    let base_url = format!("http://{}", bound.ui_addr);
    let pair_res = http_client
        .post(format!("{base_url}/api/v1/devices/pair"))
        .json(&json!({
            "challenge": challenge.challenge,
            "display_name": "Spoof Attempt",
            "platform": "macos_local"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pair_res.status(), reqwest::StatusCode::CREATED);
    let paired: Value = pair_res.json().await.unwrap();
    assert_eq!(paired["authority_tier"], "remote_paired");
    let device_id = paired["device_id"].as_str().unwrap().to_string();
    let device_token = paired["token"].as_str().unwrap().to_string();

    // Replaying the same challenge MUST fail (401)!
    let replay_res = http_client
        .post(format!("{base_url}/api/v1/devices/pair"))
        .json(&json!({
            "challenge": challenge.challenge,
            "display_name": "Replay",
            "platform": "ios"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_res.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Create a project_assist session via paired token.
    let create_sess = http_client
        .post(format!("{base_url}/api/v1/sessions"))
        .bearer_auth(&device_token)
        .header("Idempotency-Key", "idem-live-1")
        .json(&json!({
            "profile": "project_assist",
            "project_id": "temporal-sdk-zig",
            "title": "Live SSE test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_sess.status(), reqwest::StatusCode::CREATED);
    let created_sess: Value = create_sess.json().await.unwrap();
    let session_id = created_sess["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Open raw TCP SSE stream to GET /api/v1/sessions/{id}/stream, read initial event,
    //    append a new event, read wakeup-delivered SSE frame, then revoke via ingress-control.sock!
    let mut tcp = TcpStream::connect(bound.ui_addr).await.unwrap();
    let req_str = format!(
        "GET /api/v1/sessions/{session_id}/stream?after=0 HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: Bearer {device_token}\r\n\
         Accept: text/event-stream\r\n\r\n",
        bound.ui_addr
    );
    tcp.write_all(req_str.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(tcp);

    // Read status line + headers.
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("200"), "SSE status: {status_line}");
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).await.unwrap();
        if hdr == "\r\n" || hdr.is_empty() {
            break;
        }
    }

    // Read until we see `session.created` frame.
    let mut seen_created = false;
    for _ in 0..20 {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        if line.contains("session.created") {
            seen_created = true;
            break;
        }
    }
    assert!(seen_created, "expected initial session.created SSE event");

    // Append seq=2 event -> wakeup triggers immediate SQLite drain to SSE!
    {
        let guard = ledger.lock().unwrap();
        guard
            .append_session_event(
                &session_id,
                None,
                SessionEventKind::AssistantDelta,
                &json!({ "text": "hello live sse", "chunk_index": 0 }),
                1_797_695_005_000,
            )
            .unwrap();
    }
    let mut seen_delta = false;
    for _ in 0..20 {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        if line.contains("hello live sse") {
            seen_delta = true;
            break;
        }
    }
    assert!(seen_delta, "expected live wakeup-driven assistant.delta SSE frame");

    // 5. Revoke device synchronously via ingress-control.sock -> immediate SSE stream teardown!
    let revoke_resp = send_ingress_control_request(
        &control_sock,
        &IngressControlRequest::RevokeDevice {
            device_id: device_id.clone(),
            reason: Some("security audit test".to_string()),
        },
    )
    .await
    .unwrap();
    let rev = match revoke_resp {
        IngressControlResponse::Revoked { revocation } => revocation,
        other => panic!("unexpected revoke response: {other:?}"),
    };
    assert!(rev.revoked);
    assert_eq!(rev.closed_streams, 1, "active SSE stream must be torn down immediately");
    assert_eq!(rev.released_leases, 1, "writer lease held by revoked device must be released");

    // Confirm the open SSE TCP stream terminates (EOF or chunked terminator `0\r\n`) within 2s!
    let mut eof_reached = false;
    for _ in 0..20 {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await {
            Ok(Ok(0)) => {
                eof_reached = true;
                break;
            }
            Ok(Ok(_)) if line.trim() == "0" => {
                eof_reached = true;
                break;
            }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    assert!(eof_reached, "revoked SSE stream must terminate immediately");

    // Subsequent HTTP calls with revoked token return 401 device_revoked.
    let after_rev = http_client
        .get(format!("{base_url}/api/v1/meta"))
        .bearer_auth(&device_token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_rev.status(), reqwest::StatusCode::UNAUTHORIZED);
    let after_rev_body: Value = after_rev.json().await.unwrap();
    assert_eq!(after_rev_body["code"], "device_revoked");

    // 6. Test 410 Gone (resync_required) when after < earliest_retained_seq.
    let fresh_token = {
        let guard = ledger.lock().unwrap();
        let dev = guard
            .provision_console_device(
                "Fresh Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_695_010_000,
            )
            .unwrap();
        // Close session and compact its assistant.delta + manually advance earliest_retained_seq to 5.
        guard
            .append_session_event(
                &session_id,
                None,
                SessionEventKind::TurnCompleted,
                &json!({ "status": "succeeded" }),
                1_797_695_011_000,
            )
            .unwrap();
        guard
            .close_interactive_session(&session_id, &dev.device.device_id, 1, "operator_closed", 1_797_695_012_000)
            .unwrap();
        // Simulate compaction having pruned seq 1..2 by updating earliest_retained_seq directly via compact_closed_session_deltas.
        let _ = guard.compact_closed_session_deltas(1_797_695_099_000).unwrap();
        dev.raw_token.to_string()
    };

    // Advance earliest_retained_seq = 3 on SQLite (as 14-day delta compaction does) and assert
    // BOTH `/events?after=1` and `/stream?after=1` (and `Last-Event-ID: 1`) return HTTP 410 Gone!
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE interactive_sessions SET earliest_retained_seq = 3 WHERE session_id = ?1",
            rusqlite::params![session_id],
        )
        .unwrap();
    }

    let events_410 = http_client
        .get(format!("{base_url}/api/v1/sessions/{session_id}/events?after=1"))
        .bearer_auth(&fresh_token)
        .send()
        .await
        .unwrap();
    assert_eq!(events_410.status(), reqwest::StatusCode::GONE);
    let resync_evt: ResyncRequiredResponse = events_410.json().await.unwrap();
    assert_eq!(resync_evt.error, ERROR_CODE_RESYNC_REQUIRED);
    assert_eq!(resync_evt.requested_after, 1);
    assert_eq!(resync_evt.earliest_retained_seq, 3);

    let stream_410 = http_client
        .get(format!("{base_url}/api/v1/sessions/{session_id}/stream"))
        .bearer_auth(&fresh_token)
        .header("Last-Event-ID", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(stream_410.status(), reqwest::StatusCode::GONE);
    let resync_sse: ResyncRequiredResponse = stream_410.json().await.unwrap();
    assert_eq!(resync_sse.error, ERROR_CODE_RESYNC_REQUIRED);
    assert_eq!(resync_sse.earliest_retained_seq, 3);

    let events_ok = http_client
        .get(format!("{base_url}/api/v1/sessions/{session_id}/events?after=0"))
        .bearer_auth(&fresh_token)
        .send()
        .await
        .unwrap();
    assert_eq!(events_ok.status(), reqwest::StatusCode::OK);

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn console_helper_uds_enforces_0600_flock_capability_local_authority_and_stdio_mode() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("run").join("console-local.sock");
    let lock_path = tmp.path().join("run").join("console-local.lock");
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let allowlist = CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap();

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_tls_spki_pin("helper-spki-pin".to_string()),
    );

    let capability = Zeroizing::new("cap_0123456789abcdef0123456789abcdef0123456789abcdef".to_string());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock_path.clone(),
        lock_path.clone(),
        Arc::clone(&state),
        capability.clone(),
        shutdown_rx,
    )
    .unwrap();

    // 1. Verify 0700 parent dir and 0600 socket permissions.
    let dir_mode = fs::metadata(sock_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);

    // 2. Second helper instance MUST fail with LockContended on `console-local.lock`.
    let (_tx2, rx2) = oneshot::channel();
    let second = spawn_console_helper_uds_server(
        tmp.path().join("run").join("console-local-2.sock"),
        lock_path.clone(),
        Arc::clone(&state),
        capability.clone(),
        rx2,
    );
    assert!(matches!(second, Err(HelperUdsError::LockContended { .. })));

    // 3. Request WITHOUT X-TSF-Local-Capability is rejected with 401.
    let (status_no_cap, body_no_cap) =
        send_http1_over_uds(&sock_path, "GET", "/local/v1/meta", &BTreeMap::new(), None)
            .await
            .unwrap();
    assert_eq!(status_no_cap, 401);
    let json_no_cap: Value = serde_json::from_slice(&body_no_cap).unwrap();
    assert_eq!(json_no_cap["code"], "invalid_local_capability");

    // 4. Request WITH valid capability succeeds with LocalMacUds authority!
    let mut hdrs = BTreeMap::new();
    hdrs.insert(LOCAL_CAPABILITY_HEADER.to_string(), capability.to_string());
    let (status_meta, body_meta) =
        send_http1_over_uds(&sock_path, "GET", "/local/v1/meta", &hdrs, None)
            .await
            .unwrap();
    assert_eq!(status_meta, 200);
    let meta: ConsoleMetaResponse = serde_json::from_slice(&body_meta).unwrap();
    assert_eq!(meta.caller_authority, CallerAuthority::LocalMacUds);

    // 5. Local UDS can authorize inception enrollment, create host_onboarding sessions, and pair-local.
    let (st_inc, _) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v1/inception/inc_01/authorize-enroll",
        &hdrs,
        Some(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(st_inc, 200);

    let (st_sess, _) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v1/sessions",
        &hdrs,
        Some(br#"{"profile":"host_onboarding","title":"Clean Host B0-B5"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_sess, 201);

    let (st_pair_local, body_pair_local) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v1/bootstrap/pair-local",
        &hdrs,
        Some(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(st_pair_local, 201);
    let pair_local_val: Value = serde_json::from_slice(&body_pair_local).unwrap();
    assert!(pair_local_val["token"].as_str().unwrap().starts_with("tsf_dev_"));

    // 6. Even Local Mac UDS is rejected (403 autonomy_graduation_cli_only) on graduation into autonomous_squash!
    let (st_grad, body_grad) = send_http1_over_uds(
        &sock_path,
        "PATCH",
        "/local/v1/projects/temporal-sdk-zig/settings",
        &hdrs,
        Some(br#"{"autonomy_mode":"autonomous_squash"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_grad, 403);
    let grad_val: Value = serde_json::from_slice(&body_grad).unwrap();
    assert_eq!(grad_val["code"], ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY);

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;

    // 7. Verify `--stdio` deterministic test-harness mode end-to-end.
    let input = "{\"method\":\"GET\",\"path\":\"/local/v1/meta\"}\n\
                 {\"method\":\"POST\",\"path\":\"/local/v1/onboarding/validate\",\"body\":{\"repo_toml\":\"version = 1\\n[checks]\\n\"}}\n";
    let mut output_buf: Vec<u8> = Vec::new();
    run_helper_stdio_loop(
        Arc::clone(&state),
        Some(capability),
        std::io::Cursor::new(input.as_bytes()),
        &mut output_buf,
    )
    .await
    .unwrap();
    let out_str = String::from_utf8(output_buf).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["status"], 200);
    assert_eq!(first["body"]["caller_authority"], "local_uds");
    let second: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second["status"], 200);
    assert_eq!(second["body"]["valid"], false);
}

#[test]
fn golden_console_contract_fixtures_match_rust_serializers_byte_for_byte_and_roundtrip() {
    // 1. Verify both `tsf ctl schema --target repo-config` and `--target console-api`.
    let repo_schema: Value =
        serde_json::from_str(&render_schema_json(SchemaTarget::RepoConfig)).unwrap();
    assert!(repo_schema.is_object());
    let console_schema_raw = render_schema_json(SchemaTarget::ConsoleApi);
    let console_schema: Value = serde_json::from_str(&console_schema_raw).unwrap();
    assert!(console_schema.is_object());
    assert!(console_schema_raw.contains("ApprovalManifest"));
    assert!(console_schema_raw.contains("SessionEvent"));
    assert!(console_schema_raw.contains("ResyncRequiredResponse"));

    // 2. Locate committed `testdata/console-contracts/v1` directory relative to workspace root.
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("console-contracts")
        .join("v1");
    assert!(
        fixtures_dir.is_dir(),
        "expected committed fixtures at {}",
        fixtures_dir.display()
    );

    let manifest_raw = fs::read_to_string(fixtures_dir.join("manifest.json")).unwrap();
    let manifest: ConsoleContractManifest = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest.contract_version, 1);
    assert_eq!(manifest.schema_sha256, compute_console_schema_sha256());
    assert_eq!(manifest.routing_policy_version, "neon_astra_high_v2");

    let live_fixtures = build_golden_console_fixtures();
    assert_eq!(manifest.fixtures.len(), live_fixtures.len());
    assert_eq!(live_fixtures.len(), 29);

    for (name, live_value) in &live_fixtures {
        let filename = format!("{name}.json");
        let committed_raw = fs::read_to_string(fixtures_dir.join(&filename))
            .unwrap_or_else(|e| panic!("missing committed fixture '{filename}': {e}"));
        let mut expected_raw = serde_json::to_string_pretty(live_value).unwrap();
        expected_raw.push('\n');
        assert_eq!(
            committed_raw, expected_raw,
            "committed golden fixture '{filename}' drifted from live Rust serializer; re-run `tsf ctl contract export-fixtures --out testdata/console-contracts/v1`"
        );
    }

    // 3. Strictly round-trip typed Rust DTOs against the committed fixture files.
    let load = |name: &str| fs::read_to_string(fixtures_dir.join(format!("{name}.json"))).unwrap();
    let _: ConsoleMetaResponse = serde_json::from_str(&load("meta")).unwrap();
    let _: DoctorReportResponse = serde_json::from_str(&load("doctor")).unwrap();
    let _: OpsStatusResponse = serde_json::from_str(&load("ops_status")).unwrap();
    let _: CliInventoryResponse = serde_json::from_str(&load("clis")).unwrap();
    let _: WatchesResponse = serde_json::from_str(&load("watches")).unwrap();
    let _: ReleasesResponse = serde_json::from_str(&load("releases")).unwrap();
    let _: FeaturesListResponse = serde_json::from_str(&load("features")).unwrap();
    let _: FeatureDetailResponse = serde_json::from_str(&load("feature_detail")).unwrap();
    let _: CheckpointPackageDto = serde_json::from_str(&load("checkpoint_package")).unwrap();
    let _: HumanOnlyBlockerDto = serde_json::from_str(&load("human_only_blocker")).unwrap();
    let _: SkillsResponse = serde_json::from_str(&load("skills")).unwrap();
    let _: SessionsListResponse = serde_json::from_str(&load("sessions")).unwrap();
    let _: ApprovalManifest = serde_json::from_str(&load("approval_manifest")).unwrap();
    let _: OnboardingValidateResponse = serde_json::from_str(&load("onboarding_validate")).unwrap();
    let _: DevicesListResponse = serde_json::from_str(&load("devices")).unwrap();
    let _: ConflictErrorResponse = serde_json::from_str(&load("error_409_conflict")).unwrap();
    let resync: ResyncRequiredResponse = serde_json::from_str(&load("error_410_resync")).unwrap();
    assert_eq!(resync.error, ERROR_CODE_RESYNC_REQUIRED);
    let cli_only: ForbiddenErrorResponse = serde_json::from_str(&load("error_403_cli_only")).unwrap();
    assert_eq!(cli_only.code, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY);

    // Verify `session_events_stream.json` carries ALL 17 canonical SessionEventKind values.
    let stream_val: Value = serde_json::from_str(&load("session_events_stream")).unwrap();
    let events = stream_val["events"].as_array().unwrap();
    assert_eq!(events.len(), SessionEventKind::ALL.len());
    for (evt, expected_kind) in events.iter().zip(SessionEventKind::ALL.iter()) {
        assert_eq!(evt["schema_version"], 1);
        assert_eq!(evt["kind"], expected_kind.as_str());
    }
}
