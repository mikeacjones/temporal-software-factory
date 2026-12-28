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
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use tower::ServiceExt as _;
use tsf_activities::webhook::{StaticProjectsProvider, WebhookProcessor, WebhookTriggerClient};
use tsf_adapters::archive_inspect::{CheckLogSlice, TranscriptSlice};
use tsf_adapters::console_auth::{
    compute_der_cert_spki_sha256_hex, ensure_console_tls_identity,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, CreateHumanOnlyBlockerParams, CreateProposalAndApprovalParams,
};
use tsf_adapters::ledger_ui::UiConsoleSnapshot;
use tsf_adapters::pr_inspect::PrInspectionDetail;
use tsf_adapters::skills_pack::embedded_skills_pack;
use tsf_bin::auth::DEFAULT_UI_SECRET_ACCOUNT;
use tsf_bin::ctl_contract::{SchemaTarget, render_schema_json};
use tsf_bin::ingress::{
    ConsoleTlsAcceptor, IngressRuntimeConfig, RustlsConsoleTlsAcceptor, UiListenerState,
    build_ui_router_with_console, run_ingress_servers_with_tls,
    run_ingress_servers_with_ui_and_control,
};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::console_routes::{
    compute_console_schema_sha256, render_projects_toml_canonical_diff,
};
use tsf_bin::ui::contract_fixtures::build_golden_console_fixtures;
use tsf_bin::ui::helper_uds::{
    HelperUdsError, run_helper_stdio_loop, send_http1_over_uds, spawn_console_helper_uds_server,
};
use tsf_bin::ui::ingress_control::{
    IngressControlRequest, IngressControlResponse, send_ingress_control_request,
    spawn_ingress_control_server,
};
use tsf_bin::ui::ops_routes::{
    UiProjectStatusEntry, UiProjectsListResponse, UiRunDetailResponse, UiRunsListResponse,
    UiSchedulesListResponse,
};
use tsf_bin::ui::routes::UiEventsPollResponse;
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::console_contracts::{
    ApprovalManifest, AttachmentMode, CallerAuthority, CheckpointPackageDto, CliInventoryResponse,
    ConflictErrorResponse, ConsoleContractManifest, ConsoleDevicePlatform,
    ConsoleFeaturePlanningLimits, ConsoleHumanOnlyBlockerKind, ConsoleMetaResponse,
    DevicesListResponse, DoctorReportResponse, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
    ERROR_CODE_LEGACY_SECRET_RETIRED, ERROR_CODE_LOCAL_UDS_REQUIRED, ERROR_CODE_RESYNC_REQUIRED,
    FeatureDetailResponse, FeaturesListResponse, ForbiddenErrorResponse, HumanOnlyBlockerDto,
    OnboardingValidateResponse, OpsStatusResponse, ProposalKind, ProposalOrigin, ReleasesResponse,
    RequiredAuthority, ResyncRequiredResponse, SessionEventKind, SessionsListResponse,
    SkillsResponse, WatchesResponse,
};
use tsf_policy::feature::VerificationRequirement;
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

    // Approving BEFORE a server-generated checkpoint exists MUST be rejected with 409 Conflict!
    let unbacked_approve = router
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
    assert_eq!(unbacked_approve.status(), StatusCode::CONFLICT);

    // Record server-generated checkpoint and verify exact match succeeds over remote paired API.
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: "plan_sha_abc".into(),
                    spec_summary_md: "## Spec".into(),
                    accepted_decisions: Vec::new(),
                    child_issue_numbers: vec![205, 206],
                    prerequisites: Vec::new(),
                    assumptions_and_risks: Vec::new(),
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_695_002_000,
            )
            .unwrap();
    }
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

    // 6. Test 410 Gone (resync_required) driven authentically by `compact_closed_session_deltas`
    //    (ZERO manual SQLite UPDATE hacks!).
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
        // Acquire writer lease (revoked device released its lease), append completed event, close, and compact!
        let att = guard
            .attach_session(&AttachSessionParams {
                session_id: session_id.clone(),
                device_id: dev.device.device_id.clone(),
                mode: AttachmentMode::Writer,
                takeover: false,
                expected_writer_revision: Some(1),
                caller_authority: CallerAuthority::RemotePairedDevice,
                now_ms: 1_797_695_010_500,
            })
            .unwrap();
        guard
            .append_session_event(
                &session_id,
                None,
                SessionEventKind::AssistantCompleted,
                &json!({ "message_redacted": "completed response preserved" }),
                1_797_695_011_000,
            )
            .unwrap();
        guard
            .close_interactive_session(
                &session_id,
                &dev.device.device_id,
                att.writer_revision,
                "operator_closed",
                1_797_695_012_000,
            )
            .unwrap();
        // Compaction removes seq=2 (`assistant.delta`), preserves `assistant.completed`, and advances
        // `earliest_retained_seq` to 3 automatically!
        let compacted = guard.compact_closed_session_deltas(1_797_695_099_000).unwrap();
        assert_eq!(compacted, 1);
        dev.raw_token.to_string()
    };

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

    // 5. Local UDS can create host_onboarding sessions and pair-local; unwired orchestrator endpoints
    //    honestly return 503 Service Unavailable instead of fabricating 200 OK.
    let (st_inc, _) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v1/inception/inc_01/authorize-enroll",
        &hdrs,
        Some(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(st_inc, 503);

    let mut sess_hdrs = hdrs.clone();
    sess_hdrs.insert("idempotency-key".to_string(), "uds-clean-host-1".to_string());
    let (st_sess, _) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v1/sessions",
        &sess_hdrs,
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
    let snapshot: UiConsoleSnapshot = serde_json::from_str(&load("snapshot")).unwrap();
    assert_eq!(snapshot.cursor, 42);
    assert_eq!(snapshot.attention_inbox.len(), 1);
    assert_eq!(snapshot.recent_events.len(), 2);
    assert_eq!(snapshot.workitems.len(), 1);
    assert_eq!(snapshot.quota_gauges.len(), 2);
    assert_eq!(snapshot.blackboards.len(), 1);
    let events_poll: UiEventsPollResponse = serde_json::from_str(&load("events_poll")).unwrap();
    assert_eq!(events_poll.cursor, 42);
    assert_eq!(events_poll.events.len(), 1);
    assert_eq!(events_poll.attention_inbox, snapshot.attention_inbox);
    assert_eq!(events_poll.channel_tree, snapshot.channel_tree);
    assert_eq!(events_poll.workitems, snapshot.workitems);
    assert_eq!(events_poll.quota_gauges, snapshot.quota_gauges);
    assert_eq!(events_poll.blackboards, snapshot.blackboards);
    let _: DoctorReportResponse = serde_json::from_str(&load("doctor")).unwrap();
    let _: OpsStatusResponse = serde_json::from_str(&load("ops_status")).unwrap();
    let _: CliInventoryResponse = serde_json::from_str(&load("clis")).unwrap();
    let _: WatchesResponse = serde_json::from_str(&load("watches")).unwrap();
    let _: ReleasesResponse = serde_json::from_str(&load("releases")).unwrap();
    let _: FeaturesListResponse = serde_json::from_str(&load("features")).unwrap();
    let _: FeatureDetailResponse = serde_json::from_str(&load("feature_detail")).unwrap();
    let _: CheckpointPackageDto = serde_json::from_str(&load("checkpoint_package")).unwrap();
    let _: HumanOnlyBlockerDto = serde_json::from_str(&load("human_only_blocker")).unwrap();
    let projects_resp: UiProjectsListResponse = serde_json::from_str(&load("projects")).unwrap();
    assert_eq!(projects_resp.projects.len(), 1);
    assert_eq!(projects_resp.projects[0].project.project_id, "temporal-sdk-zig");
    assert_eq!(projects_resp.projects[0].readiness.max_eligible_rung, 2);
    assert!(projects_resp.projects[0].readiness.rung1.passed);
    assert!(projects_resp.projects[0].readiness.rung2.passed);
    assert!(!projects_resp.projects[0].readiness.rung3.passed);
    assert!(projects_resp.projects[0].rollup.is_some());
    let project_detail: UiProjectStatusEntry =
        serde_json::from_str(&load("project_detail")).unwrap();
    assert_eq!(project_detail, projects_resp.projects[0]);
    let runs_resp: UiRunsListResponse = serde_json::from_str(&load("runs")).unwrap();
    assert_eq!(runs_resp.query, None);
    assert_eq!(runs_resp.runs.len(), 1);
    assert!(runs_resp.hits.is_empty());
    let run_detail: UiRunDetailResponse = serde_json::from_str(&load("run_detail")).unwrap();
    assert_eq!(
        run_detail.run.as_ref().unwrap().run.run_ulid,
        runs_resp.runs[0].run_ulid
    );
    assert!(run_detail.run.as_ref().unwrap().fts.is_some());
    assert_eq!(run_detail.run.as_ref().unwrap().events.len(), 1);
    assert!(run_detail.archive.as_ref().unwrap().run_dir_exists);
    let run_log: CheckLogSlice = serde_json::from_str(&load("run_log")).unwrap();
    assert_eq!(run_log.lines.len(), 2);
    assert_eq!(run_log.matched_total, 2);
    assert!(!run_log.has_more);
    let run_transcript: TranscriptSlice = serde_json::from_str(&load("run_transcript")).unwrap();
    assert_eq!(run_transcript.cards.len(), 1);
    assert_eq!(run_transcript.total_cards, 1);
    assert!(!run_transcript.has_more);
    let pr_detail: PrInspectionDetail = serde_json::from_str(&load("pr_detail")).unwrap();
    assert_eq!(pr_detail.number, 12);
    assert_eq!(pr_detail.files.len(), 1);
    assert_eq!(pr_detail.check_runs.len(), 1);
    assert_eq!(pr_detail.reviews.len(), 1);
    assert_eq!(pr_detail.review_comments.len(), 1);
    assert_eq!(pr_detail.artifacts.len(), 1);
    let schedules_resp: UiSchedulesListResponse =
        serde_json::from_str(&load("schedules")).unwrap();
    assert_eq!(schedules_resp.schedules.len(), 1);
    assert_eq!(
        schedules_resp.schedules[0].project_id.as_deref(),
        Some("temporal-sdk-zig")
    );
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

#[derive(Debug)]
struct CapturingSelfSignedVerifier {
    captured_leaf_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturingSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.captured_leaf_der.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

#[tokio::test]
async fn tls_7334_terminates_real_tls_with_ecdsa_cert_and_matching_spki_pin() {
    let tmp = TempDir::new().unwrap();
    let tls_identity = ensure_console_tls_identity(
        &tmp.path().join("tls"),
        &["127.0.0.1".into(), "::1".into()],
        &["localhost".into()],
    )
    .unwrap();
    let expected_pin = tls_identity.spki_pin_sha256.clone();
    let tls_acceptor: Arc<dyn ConsoleTlsAcceptor> =
        Arc::new(RustlsConsoleTlsAcceptor::from_identity(tls_identity).unwrap());

    let cidrs = vec!["127.0.0.0/8".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let dev_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "TLS Pin Client",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                Some(&expected_pin),
                1_797_695_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };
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
            default_long_poll_timeout_ms: 1_000,
        })
        .with_tls_spki_pin(expected_pin.clone()),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = run_ingress_servers_with_tls(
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
        Some(console),
        None,
        tls_acceptor,
        shutdown_rx,
    )
    .await
    .unwrap();

    // 1. Plaintext HTTP against `:7334` MUST fail (server speaks real TLS only!).
    let mut plain_tcp = TcpStream::connect(bound.ui_addr).await.unwrap();
    let _ = plain_tcp
        .write_all(format!("GET /ui/health HTTP/1.1\r\nHost: {}\r\n\r\n", bound.ui_addr).as_bytes())
        .await;
    let mut plain_resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), plain_tcp.read_to_end(&mut plain_resp)).await;
    assert!(
        !String::from_utf8_lossy(&plain_resp).starts_with("HTTP/1.1 200"),
        "TLS listener on :7334 must NEVER serve plaintext HTTP responses"
    );

    // 2. Real TLS handshake using tokio-rustls verifies leaf cert SPKI pin == tls_identity.spki_pin_sha256
    //    AND serves HTTPS GET /api/v1/meta over the TLS stream!
    let captured_leaf = Arc::new(Mutex::new(None));
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(CapturingSelfSignedVerifier {
        captured_leaf_der: Arc::clone(&captured_leaf),
    }))
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(bound.ui_addr).await.unwrap();
    let server_name = ServerName::from(bound.ui_addr.ip());
    let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

    let leaf_der = captured_leaf
        .lock()
        .unwrap()
        .clone()
        .expect("server must present leaf cert during TLS handshake");
    let live_spki_pin = compute_der_cert_spki_sha256_hex(&leaf_der).unwrap();
    assert_eq!(live_spki_pin, expected_pin);

    let https_req = format!(
        "GET /api/v1/meta HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {dev_token}\r\nConnection: close\r\n\r\n",
        bound.ui_addr
    );
    tls_stream.write_all(https_req.as_bytes()).await.unwrap();
    tls_stream.flush().await.unwrap();
    let mut https_raw = Vec::new();
    tls_stream.read_to_end(&mut https_raw).await.unwrap();
    let https_text = String::from_utf8_lossy(&https_raw);
    assert!(
        https_text.starts_with("HTTP/1.1 200"),
        "expected HTTPS 200 OK over TLS, got: {https_text}"
    );
    let body_part = https_text.split("\r\n\r\n").nth(1).unwrap();
    let meta: ConsoleMetaResponse = serde_json::from_str(body_part).unwrap();
    assert_eq!(meta.tls_spki_pin.as_deref(), Some(expected_pin.as_str()));

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn p1_hardening_sessions_approvals_features_blockers_ops_skills_doctor_and_helper_ipc() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Seed real projects.toml with host-owned [projects.feature_planning] ceilings!
    let projects_toml = r#"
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

[projects.feature_planning]
default_involvement = "hands_on"
max_involvement = "checkpoint"
max_decision_rounds = 2
max_planning_turns = 15
max_delivery_tickets = 10
max_replans = 1

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();
    let initial_projects_cfg = ProjectsConfig::from_toml_str(projects_toml).unwrap();

    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Remote iPad",
                ConsoleDevicePlatform::Ipados,
                CallerAuthority::RemotePairedDevice,
                Some("pin-harden"),
                1_797_695_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };
    let remote_auth = format!("Bearer {remote_token}");

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(initial_projects_cfg)),
            secret_store: Arc::clone(&secrets) as Arc<dyn SecretStore>,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir.clone())
        .with_tls_spki_pin("pin-harden".to_string())
        .with_lan_host_override("192.168.1.201", 7334),
    );
    let remote_router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(Arc::clone(&state)),
    );

    // Spawn Local Mac UDS helper on console-local.sock pointing at an UNREACHABLE ingress-control.sock first.
    let unreachable_ctrl = tmp.path().join("run").join("missing-ingress-control.sock");
    let helper_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(tsf_activities::webhook::FileProjectsProvider::new(
                state_dir.join("projects.toml"),
            )),
            secret_store: Arc::clone(&secrets) as Arc<dyn SecretStore>,
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir.clone())
        .with_tls_spki_pin("pin-harden".to_string())
        .with_ingress_control_socket(unreachable_ctrl.clone())
        .with_lan_host_override("192.168.1.201", 7334),
    );
    let helper_sock = tmp.path().join("run").join("console-local.sock");
    let helper_lock = tmp.path().join("run").join("console-local.lock");
    let cap = Zeroizing::new("cap_harden_0123456789abcdef0123456789abcdef".to_string());
    let (helper_tx, helper_rx) = oneshot::channel();
    let helper_bound = spawn_console_helper_uds_server(
        helper_sock.clone(),
        helper_lock,
        Arc::clone(&helper_state),
        cap.clone(),
        helper_rx,
    )
    .unwrap();
    let mut local_hdrs = BTreeMap::new();
    local_hdrs.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());

    // 1. Finding 2: Remote callers CANNOT see or touch host_onboarding / repo_onboarding sessions!
    let mut host_hdrs = local_hdrs.clone();
    host_hdrs.insert("idempotency-key".to_string(), "f2-host-1".to_string());
    let (st_host, body_host) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/sessions",
        &host_hdrs,
        Some(br#"{"profile":"host_onboarding","title":"Local Host Setup"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_host, 201);
    let host_sid = serde_json::from_slice::<Value>(&body_host).unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut repo_hdrs = local_hdrs.clone();
    repo_hdrs.insert("idempotency-key".to_string(), "f2-repo-1".to_string());
    let (st_repo, body_repo) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/sessions",
        &repo_hdrs,
        Some(br#"{"profile":"repo_onboarding","title":"Local Repo Onboard"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_repo, 201);
    let repo_sid = serde_json::from_slice::<Value>(&body_repo).unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create a remote-allowed project_assist session too.
    let pa_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/sessions",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
                ("idempotency-key", "f2-pa-1"),
            ],
            br#"{"profile":"project_assist","title":"Remote Project Assist"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(pa_resp.status(), StatusCode::CREATED);

    // Remote GET /api/v1/sessions filters out local-only profiles!
    let list_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/sessions",
            "192.168.1.42",
            &[("host", "192.168.1.201:7334"), ("authorization", &remote_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let listed: SessionsListResponse = serde_json::from_value(read_json_body(list_resp).await).unwrap();
    assert_eq!(listed.sessions.len(), 1);
    assert_eq!(listed.sessions[0].title, "Remote Project Assist");

    // Every single session endpoint on host_onboarding & repo_onboarding returns 403 local_uds_required for remote!
    for sid in [&host_sid, &repo_sid] {
        let remote_session_probes: Vec<(Method, String, Value)> = vec![
            (Method::GET, format!("/api/v1/sessions/{sid}"), json!(null)),
            (Method::GET, format!("/api/v1/sessions/{sid}/events"), json!(null)),
            (Method::GET, format!("/api/v1/sessions/{sid}/stream"), json!(null)),
            (Method::POST, format!("/api/v1/sessions/{sid}/attach"), json!({"mode":"observer","takeover":false})),
            (Method::POST, format!("/api/v1/sessions/{sid}/detach"), json!({"attachment_id":"att_1"})),
            (Method::POST, format!("/api/v1/sessions/{sid}/turns"), json!({"prompt":"hi","writer_revision":1})),
            (Method::POST, format!("/api/v1/sessions/{sid}/interrupt"), json!({"writer_revision":1})),
            (Method::POST, format!("/api/v1/sessions/{sid}/approvals/apr_1"), json!({
                "decision":"approve","expected_nonce":"n","expected_diff_sha256":"d","writer_revision":1
            })),
            (Method::POST, format!("/api/v1/sessions/{sid}/close"), json!({"writer_revision":1})),
        ];
        for (method, path, payload) in remote_session_probes {
            let body = if payload.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&payload).unwrap()
            };
            let r = remote_router
                .clone()
                .oneshot(req_with_peer(
                    method.clone(),
                    &path,
                    "192.168.1.42",
                    &[
                        ("host", "192.168.1.201:7334"),
                        ("authorization", &remote_auth),
                        ("content-type", "application/json"),
                    ],
                    body,
                ))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "expected 403 for {method} {path}");
            assert_eq!(read_json_body(r).await["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);
        }
    }

    // 2. Finding 5: ApprovalOperationExecutor executes real projects.settings.patch & rejects unwired ops (501)!
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (_, unwired_manifest) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: host_sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::HostOperation,
                operation: "host.unwired_test_operation".into(),
                target: "host:test".into(),
                base_sha: None,
                diff_text: None,
                canonical_payload: r#"{"x":1}"#.into(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Unwired op".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap()
    };
    let unwired_body = serde_json::to_vec(&json!({
        "decision": "approve",
        "expected_nonce": unwired_manifest.nonce,
        "expected_diff_sha256": unwired_manifest.diff_sha256,
        "writer_revision": 1
    }))
    .unwrap();
    let mut unwired_hdrs = local_hdrs.clone();
    unwired_hdrs.insert("idempotency-key".to_string(), "f5-unwired-1".to_string());
    let (st_unwired, raw_unwired) = send_http1_over_uds(
        &helper_sock,
        "POST",
        &format!("/local/v1/sessions/{host_sid}/approvals/{}", unwired_manifest.approval_id),
        &unwired_hdrs,
        Some(&unwired_body),
    )
    .await
    .unwrap();
    assert_eq!(st_unwired, 501, "unwired approval operation must return 501 Not Implemented");
    let unwired_json: Value = serde_json::from_slice(&raw_unwired).unwrap();
    assert_eq!(unwired_json["status"], "failed");

    let before_projects_raw = fs::read_to_string(state_dir.join("projects.toml")).unwrap();
    let projects_rev = format!(
        "sha256:{}",
        tsf_adapters::crypto::sha256_hex(before_projects_raw.as_bytes())
    );
    let mut expected_after_cfg = ProjectsConfig::from_toml_str(&before_projects_raw).unwrap();
    expected_after_cfg.projects[0].max_timeout_minutes = 35;
    let expected_after_toml = expected_after_cfg.to_toml_string().unwrap();
    let canonical_settings_diff =
        render_projects_toml_canonical_diff(&before_projects_raw, &expected_after_toml);
    let (_, settings_manifest) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: host_sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "host:projects.toml:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some(canonical_settings_diff),
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 35
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(projects_rev.clone()),
                policy_revision: None,
                summary: "Raise timeout to 35m".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap()
    };
    let settings_apr_body = serde_json::to_vec(&json!({
        "decision": "approve",
        "expected_nonce": settings_manifest.nonce,
        "expected_diff_sha256": settings_manifest.diff_sha256,
        "expected_registry_revision": projects_rev,
        "writer_revision": 1
    }))
    .unwrap();
    let mut settings_apr_hdrs = local_hdrs.clone();
    settings_apr_hdrs.insert("idempotency-key".to_string(), "f5-settings-1".to_string());
    let (st_exec, raw_exec) = send_http1_over_uds(
        &helper_sock,
        "POST",
        &format!("/local/v1/sessions/{host_sid}/approvals/{}", settings_manifest.approval_id),
        &settings_apr_hdrs,
        Some(&settings_apr_body),
    )
    .await
    .unwrap();
    assert_eq!(st_exec, 200);
    assert_eq!(serde_json::from_slice::<Value>(&raw_exec).unwrap()["status"], "executed");
    let updated_toml = fs::read_to_string(state_dir.join("projects.toml")).unwrap();
    assert!(updated_toml.contains("max_timeout_minutes = 35"));

    // 3. Finding 6 & 7: Helper with unreachable ingress-control.sock returns 503 on revoke & pair-challenge!
    let (st_rev_503, _) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/devices/dev_any/revoke",
        &local_hdrs,
        Some(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(st_rev_503, 503, "revoke MUST return 503 when ingress-control.sock is unreachable");

    let (st_pair_503, _) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/devices/pair-challenge",
        &local_hdrs,
        Some(br#"{"display_name":"iPhone"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_pair_503, 503, "pair-challenge MUST return 503 when ingress-control.sock is unreachable");

    // Now start live ingress-control.sock at `unreachable_ctrl` and verify pair-challenge uses REAL LAN IP!
    let (ctrl_tx, ctrl_rx) = oneshot::channel();
    let ctrl_bound =
        spawn_ingress_control_server(unreachable_ctrl.clone(), Arc::clone(&state), ctrl_rx).unwrap();
    let (st_pair_ok, body_pair_ok) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/devices/pair-challenge",
        &local_hdrs,
        Some(br#"{"display_name":"iPhone"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_pair_ok, 201);
    let pair_json: Value = serde_json::from_slice(&body_pair_ok).unwrap();
    let pair_uri = pair_json["pair_uri"].as_str().unwrap();
    assert!(
        pair_uri.contains("lan=192.168.1.201:7334"),
        "helper pair-challenge URI must use real LAN IP, not loopback: {pair_uri}"
    );
    let _ = ctrl_tx.send(());
    let _ = ctrl_bound.task.await;

    // 4. Finding 10 & 12: Feature planning ceilings clamped + deterministic blocker verification!
    let feat_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/features",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "temporal-sdk-zig",
                "request": "Add feature with clamped involvement",
                "involvement": "autonomous"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(feat_resp.status(), StatusCode::CREATED);
    let feat_json = read_json_body(feat_resp).await;
    assert_eq!(feat_json["involvement"], "checkpoint", "involvement must clamp to max_involvement");
    assert_eq!(feat_json["plan_authorization_state"], "awaiting_operator");
    assert_eq!(feat_json["limits"]["max_decision_rounds"], 2);
    assert_eq!(feat_json["limits"]["max_planning_turns"], 15);
    let fid = feat_json["feature_id"].as_str().unwrap().to_string();
    let wid = feat_json["workitem_id"].as_str().unwrap().to_string();

    // CredentialPresent blocker fails 409 until credential is present, then succeeds 200!
    let cred_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: fid.clone(),
                workitem_id: wid.clone(),
                kind: ConsoleHumanOnlyBlockerKind::MissingCredential,
                summary: "Missing ASC key".into(),
                required_action: "Import key".into(),
                verification: serde_json::to_value(VerificationRequirement::CredentialPresent {
                    account: "tsf-asc-test-key".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_797_695_001_000,
            })
            .unwrap()
    };
    let fail_cred = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!("/api/v1/features/{fid}/blockers/{}/resolve", cred_blk.blocker_id),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            b"{}".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(fail_cred.status(), StatusCode::CONFLICT);
    secrets.set_secret("tsf-asc-test-key", b"valid-key-material").unwrap();
    let ok_cred = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!("/api/v1/features/{fid}/blockers/{}/resolve", cred_blk.blocker_id),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            b"{}".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(ok_cred.status(), StatusCode::OK);

    // OperatorConfirmation blocker fails 409 with wrong note, succeeds 200 with exact confirmation_key!
    let op_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: fid.clone(),
                workitem_id: wid,
                kind: ConsoleHumanOnlyBlockerKind::DecisionRoundCapExceeded,
                summary: "Cap exceeded".into(),
                required_action: "Confirm override".into(),
                verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                    confirmation_key: "override-cap-42".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_797_695_002_000,
            })
            .unwrap()
    };
    let fail_op = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!("/api/v1/features/{fid}/blockers/{}/resolve", op_blk.blocker_id),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            br#"{"verification_note":"wrong"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(fail_op.status(), StatusCode::CONFLICT);
    let ok_op = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!("/api/v1/features/{fid}/blockers/{}/resolve", op_blk.blocker_id),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            br#"{"verification_note":"override-cap-42"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(ok_op.status(), StatusCode::OK);

    // 5. Finding 13: Real PATCH /local/v1/projects/{id}/settings CAS write & honest 503 on unwired ops!
    let (st_patch, body_patch) = send_http1_over_uds(
        &helper_sock,
        "PATCH",
        "/local/v1/projects/temporal-sdk-zig/settings",
        &local_hdrs,
        Some(br#"{"schedules_enabled":true,"max_timeout_minutes":38}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_patch, 200);
    let patch_json: Value = serde_json::from_slice(&body_patch).unwrap();
    assert_eq!(patch_json["schedules_enabled"], true);
    assert_eq!(patch_json["max_timeout_minutes"], 38);
    let on_disk_after_patch = fs::read_to_string(state_dir.join("projects.toml")).unwrap();
    assert!(on_disk_after_patch.contains("schedules_enabled = true"));
    assert!(on_disk_after_patch.contains("max_timeout_minutes = 38"));

    // Stale registry_revision CAS fails with 409!
    let (st_cas_409, _) = send_http1_over_uds(
        &helper_sock,
        "PATCH",
        "/local/v1/projects/temporal-sdk-zig/settings",
        &local_hdrs,
        Some(br#"{"schedules_enabled":false,"expected_registry_revision":"sha256:stale"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_cas_409, 409);

    // Unwired /releases/stage, /releases/restage, /schedules/reconcile, /publish-public return 503!
    let st_stage = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/releases/temporal-sdk-zig/stage",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            br#"{"bump":"patch"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(st_stage.status(), StatusCode::SERVICE_UNAVAILABLE);

    let (st_rec, _) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/schedules/reconcile",
        &local_hdrs,
        Some(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(st_rec, 503);

    // 6. Finding 14: GET /api/v1/skills serves all 22 real embedded skills + host overrides + protected rejection,
    //    and GET /api/v1/doctor fails closed (infrastructure_ready=false) on host-check collection errors!
    let ov_dir = state_dir.join("skills").join("overrides");
    fs::create_dir_all(ov_dir.join("tdd")).unwrap();
    fs::write(
        ov_dir.join("tdd").join("SKILL.md"),
        "---\nname: tdd\ndescription: Custom host TDD override\n---\n# Custom TDD\n",
    )
    .unwrap();
    fs::create_dir_all(ov_dir.join("pr")).unwrap();
    fs::write(
        ov_dir.join("pr").join("SKILL.md"),
        "---\nname: pr\ndescription: Illegal protected override\n---\n# Hack\n",
    )
    .unwrap();

    let skills_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/skills",
            "192.168.1.42",
            &[("host", "192.168.1.201:7334"), ("authorization", &remote_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(skills_resp.status(), StatusCode::OK);
    let skills_dto: SkillsResponse =
        serde_json::from_value(read_json_body(skills_resp).await).unwrap();
    let embedded = embedded_skills_pack();
    assert_eq!(skills_dto.skills.len(), embedded.len());
    assert_eq!(skills_dto.skills.len(), 22);
    let tdd_entry = skills_dto.skills.iter().find(|s| s.id == "tdd").unwrap();
    assert_eq!(tdd_entry.source_layer, "host_override");
    assert!(!tdd_entry.allowed_in_cold_review);
    let pr_entry = skills_dto.skills.iter().find(|s| s.id == "pr").unwrap();
    assert_eq!(pr_entry.source_layer, "embedded");
    assert_eq!(pr_entry.sha256, embedded.get("pr").unwrap().entry.content_sha256);
    assert!(
        skills_dto
            .rejected_overrides
            .iter()
            .any(|r| r.contains("pr:") && r.contains("protected")),
        "protected override attempt must be surfaced in rejected_overrides: {:?}",
        skills_dto.rejected_overrides
    );

    let detail_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/skills/code-review",
            "192.168.1.42",
            &[("host", "192.168.1.201:7334"), ("authorization", &remote_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_json = read_json_body(detail_resp).await;
    assert_eq!(
        detail_json["skill"]["sha256"],
        embedded.get("code-review").unwrap().entry.content_sha256
    );
    assert!(detail_json["skill_md_preview"].as_str().unwrap().len() > 100);

    // Write malformed host.toml so collect_host_checks returns Err -> /api/v1/doctor MUST fail closed!
    fs::write(state_dir.join("host.toml"), "[[[invalid toml").unwrap();
    let doc_err_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/doctor",
            "192.168.1.42",
            &[("host", "192.168.1.201:7334"), ("authorization", &remote_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(doc_err_resp.status(), StatusCode::OK);
    let doc_err: DoctorReportResponse =
        serde_json::from_value(read_json_body(doc_err_resp).await).unwrap();
    assert!(
        !doc_err.infrastructure_ready,
        "doctor MUST fail closed (infrastructure_ready=false) when collect_host_checks errors"
    );
    assert!(
        doc_err
            .checks
            .iter()
            .any(|c| c.name == "host-checks-collection" && c.status == "fail"),
        "expected failing host-checks-collection check, got: {:?}",
        doc_err.checks
    );

    let _ = helper_tx.send(());
    let _ = helper_bound.server_task.await;
}

/// Regression tests for the final 8 surgical P1 review findings:
/// - Finding 1: Approval execution binding (`payload_sha256`, Local Mac UDS authority, `target`,
///   mandatory `manifest.registry_revision` CAS with no payload fallback, `base_sha` consistency).
/// - Finding 2: Startup crash-recovery actually reconciles `uncertain_reconciling` by `operation_id`
///   into `executed` (when durable evidence or live `projects.toml` landed) or `failed` (when
///   `projects.toml` stayed unchanged at `manifest.registry_revision`).
/// - Finding 3: Post-register revocation recheck on SSE `/stream` & long-poll `/events`, `attach`
///   rejection on revoked remote device, and fail-closed `release_device_writer_leases` propagation.
/// - Finding 4: Cross-device `idempotency_key` replay fails `409 idempotency_conflict` without
///   disclosing local-only session metadata.
/// - Finding 7: `.p12` cleanup trap distinguishes probe/sudo failure from confirmed absence.
/// - Finding 8: Live `/local/v1/inception/{id}/authorize-enroll`, `/local/v1/projects/{id}/publish-public`,
///   and `tsf console helper` `--address` / `--namespace` CLI flags.
#[tokio::test]
async fn wave1_final_p1_regressions_approvals_reconcile_revocation_idempotency_and_local_ops() {
    use clap::Parser;
    use std::future::Future;
    use std::pin::Pin;
    use tsf_adapters::console_auth::ConsoleAuthError;
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::ledger_sessions::{ClaimApprovalParams, ClaimedApproval};
    use tsf_bin::ctl_release::{
        ReleaseCliError, ReleaseDispatchReport, ReleaseRestageArgs, ReleaseStageArgs,
    };
    use tsf_bin::project::{ProjectCliError, PublishPublicReport};
    use tsf_bin::ui::auth::AuthenticatedCaller;
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor,
    };
    use tsf_bin::ui::ingress_control::revoke_device_and_teardown;
    use tsf_bin::ui::{UiOrchestratorClient, UiReleaseClient};
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalStatus,
    };

    struct MockOrchestrator {
        picked: Mutex<Vec<(String, String)>>,
    }
    impl UiOrchestratorClient for MockOrchestrator {
        fn start_inception_workflow<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            Box::pin(async move { Ok(input.workitem_id) })
        }
        fn pick_inception_slug<'a>(
            &'a self,
            workflow_id: String,
            choice: String,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.picked.lock().unwrap().push((workflow_id, choice));
            Box::pin(async { Ok(()) })
        }
    }

    struct MockReleaseClient {
        published: Mutex<Vec<(String, String)>>,
    }
    impl UiReleaseClient for MockReleaseClient {
        fn stage_release<'a>(
            &'a self,
            _args: ReleaseStageArgs,
        ) -> Pin<Box<dyn Future<Output = Result<ReleaseDispatchReport, ReleaseCliError>> + Send + 'a>>
        {
            Box::pin(async {
                Err(ReleaseCliError::InvalidArgument("unused in test".into()))
            })
        }
        fn restage_release<'a>(
            &'a self,
            _args: ReleaseRestageArgs,
        ) -> Pin<Box<dyn Future<Output = Result<ReleaseDispatchReport, ReleaseCliError>> + Send + 'a>>
        {
            Box::pin(async {
                Err(ReleaseCliError::InvalidArgument("unused in test".into()))
            })
        }
        fn publish_public<'a>(
            &'a self,
            project_id: String,
            tag: String,
        ) -> Pin<Box<dyn Future<Output = Result<PublishPublicReport, ProjectCliError>> + Send + 'a>>
        {
            self.published
                .lock()
                .unwrap()
                .push((project_id.clone(), tag.clone()));
            Box::pin(async move {
                Ok(PublishPublicReport {
                    project_id: project_id.clone(),
                    primary_repo: format!("mikeacjones/{project_id}"),
                    public_release_repo: format!("mikeacjones/{project_id}-public"),
                    tag: tag.clone(),
                    workflow_id: format!("workitem/mikeacjones/{project_id}/release/{tag}"),
                })
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let initial_projects_toml = r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#;
    ProjectsConfig::from_toml_str(initial_projects_toml).unwrap();
    fs::write(state_dir.join("projects.toml"), initial_projects_toml).unwrap();
    let rev0 = format!("sha256:{}", sha256_hex(initial_projects_toml.as_bytes()));

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let remote_dev = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "iPhone",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                Some("pin1"),
                1_797_695_000_000,
            )
            .unwrap()
    };
    let remote_auth = format!("Bearer {}", remote_dev.raw_token.as_str());

    let orch = Arc::new(MockOrchestrator {
        picked: Mutex::new(Vec::new()),
    });
    let rel = Arc::new(MockReleaseClient {
        published: Mutex::new(Vec::new()),
    });

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&[
                "127.0.0.0/8".into(),
                "192.168.1.0/24".into(),
            ])
            .unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 200,
        })
        .with_state_dir(state_dir.clone())
        .with_orchestrator(Arc::clone(&orch) as Arc<dyn UiOrchestratorClient>)
        .with_release_client(Arc::clone(&rel) as Arc<dyn UiReleaseClient>),
    );

    let remote_router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: state.ui_allowed_cidrs.clone(),
        }),
        Some(Arc::clone(&state)),
    );
    let helper_sock = state_dir.join("run").join("console-local.sock");
    let helper_lock = state_dir.join("run").join("console-local.lock");
    let cap = Zeroizing::new(
        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6".to_string(),
    );
    let (helper_tx, helper_rx) = oneshot::channel();
    let helper_bound = spawn_console_helper_uds_server(
        helper_sock.clone(),
        helper_lock,
        Arc::clone(&state),
        cap.clone(),
        helper_rx,
    )
    .unwrap();
    let mut local_hdrs = BTreeMap::new();
    local_hdrs.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
    local_hdrs.insert("content-type".to_string(), "application/json".to_string());

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    // ── Finding 4: Cross-device idempotency_key cannot disclose local-only session ──
    let mut local_hdrs_idemp = local_hdrs.clone();
    local_hdrs_idemp.insert(
        "idempotency-key".to_string(),
        "secret-host-onboard-key".to_string(),
    );
    let (st_host, body_host) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/sessions",
        &local_hdrs_idemp,
        Some(br#"{"profile":"host_onboarding","title":"Secret Host Onboarding"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_host, 201);
    let host_sid = serde_json::from_slice::<Value>(&body_host).unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let replay_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/sessions",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
                ("idempotency-key", "secret-host-onboard-key"),
            ],
            br#"{"profile":"project_assist","project_id":"temporal-sdk-zig","title":"Probe"}"#
                .to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::CONFLICT);
    let replay_json = read_json_body(replay_resp).await;
    assert_eq!(replay_json["code"], "idempotency_conflict");
    assert!(!replay_json.to_string().contains(&host_sid));
    assert!(!replay_json.to_string().contains("Secret Host Onboarding"));

    // ── Finding 1: Approval execution binding & mandatory CAS ──
    let executor = DefaultApprovalOperationExecutor;
    let local_caller = AuthenticatedCaller::local_uds();
    let remote_caller = AuthenticatedCaller {
        device_id: remote_dev.device.device_id.clone(),
        display_name: "iPhone".into(),
        platform: ConsoleDevicePlatform::Ios,
        authority: CallerAuthority::RemotePairedDevice,
    };

    // 1a. Remote caller attempting projects.settings.patch on a remote session fails 403 local_uds_required!
    let remote_sess_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/sessions",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
                ("idempotency-key", "f1-remote-sess-1"),
            ],
            br#"{"profile":"project_assist","project_id":"temporal-sdk-zig","title":"Remote"}"#
                .to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(remote_sess_resp.status(), StatusCode::CREATED);
    let remote_sid = read_json_body(remote_sess_resp).await["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, crafted_remote_manifest) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: remote_sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: None,
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 44
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev0.clone()),
                policy_revision: None,
                summary: "Attempt remote patch".into(),
                authorized_principal: remote_caller.principal(),
                required_authority: RequiredAuthority::AnyPaired,
                now_ms,
            })
            .unwrap()
    };
    let remote_apr_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            &format!(
                "/api/v1/sessions/{remote_sid}/approvals/{}",
                crafted_remote_manifest.approval_id
            ),
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "decision": "approve",
                "expected_nonce": crafted_remote_manifest.nonce,
                "expected_diff_sha256": crafted_remote_manifest.diff_sha256,
                "expected_registry_revision": rev0,
                "writer_revision": 1
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(remote_apr_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json_body(remote_apr_resp).await["code"],
        ERROR_CODE_LOCAL_UDS_REQUIRED
    );

    // 1b. Direct executor defense-in-depth checks:
    // - payload_sha256 mismatch fails closed
    let good_payload = json!({
        "project_id": "temporal-sdk-zig",
        "max_timeout_minutes": 45
    })
    .to_string();
    let mut bad_sha_manifest = crafted_remote_manifest.clone();
    bad_sha_manifest.payload_sha256 = "0000000000000000".into();
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_bad_sha",
                manifest: &bad_sha_manifest,
                canonical_payload: &good_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("payload_sha256")
    ));

    // - Remote caller directly into executor fails closed
    let mut base_manifest = crafted_remote_manifest.clone();
    base_manifest.payload_sha256 = sha256_hex(good_payload.as_bytes());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_remote_direct",
                manifest: &base_manifest,
                canonical_payload: &good_payload,
                caller: &remote_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("Local Mac UDS")
    ));

    // - Missing manifest.registry_revision fails closed (even if payload supplies expected_registry_revision!)
    let payload_with_rev = json!({
        "project_id": "temporal-sdk-zig",
        "max_timeout_minutes": 45,
        "expected_registry_revision": rev0
    })
    .to_string();
    let mut no_rev_manifest = base_manifest.clone();
    no_rev_manifest.registry_revision = None;
    no_rev_manifest.payload_sha256 = sha256_hex(payload_with_rev.as_bytes());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_no_rev",
                manifest: &no_rev_manifest,
                canonical_payload: &payload_with_rev,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("manifest.registry_revision is required")
    ));

    // - Mismatched payload expected_registry_revision vs manifest.registry_revision fails closed
    let payload_wrong_rev = json!({
        "project_id": "temporal-sdk-zig",
        "max_timeout_minutes": 45,
        "expected_registry_revision": "sha256:different"
    })
    .to_string();
    let mut wrong_rev_manifest = base_manifest.clone();
    wrong_rev_manifest.payload_sha256 = sha256_hex(payload_wrong_rev.as_bytes());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_wrong_payload_rev",
                manifest: &wrong_rev_manifest,
                canonical_payload: &payload_wrong_rev,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("expected_registry_revision")
    ));

    // - Target mismatch fails closed
    let mut wrong_target_manifest = base_manifest.clone();
    wrong_target_manifest.target = "project:other-project".into();
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_bad_target",
                manifest: &wrong_target_manifest,
                canonical_payload: &good_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("manifest target")
    ));

    // - base_sha mismatch fails closed
    let payload_with_sha = json!({
        "project_id": "temporal-sdk-zig",
        "max_timeout_minutes": 45,
        "base_sha": "deadbeef"
    })
    .to_string();
    let mut bad_base_sha_manifest = base_manifest.clone();
    bad_base_sha_manifest.base_sha = Some("cafebabe".into());
    bad_base_sha_manifest.payload_sha256 = sha256_hex(payload_with_sha.as_bytes());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_bad_base_sha",
                manifest: &bad_base_sha_manifest,
                canonical_payload: &payload_with_sha,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("base_sha")
    ));

    // ── Finding 2: Startup crash-recovery reconciles uncertain_reconciling ONLY from strict durable evidence ──
    // Case A: Claim approval -> crash without durable evidence -> startup transitions to
    // `uncertain_reconciling` and NEVER falsely declares `Failed` merely because projects.toml
    // matches `manifest.registry_revision` (an independent revert after a committed write +
    // evidence-write failure produces that exact revision!).
    let (_, apr_uncommitted) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: host_sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: None,
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 31
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev0.clone()),
                policy_revision: None,
                summary: "Crashed before write".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap()
    };
    let _claimed_uncommitted = {
        let guard = ledger.lock().unwrap();
        guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: host_sid.clone(),
                approval_id: apr_uncommitted.approval_id.clone(),
                decision_idemp_key: "crash-uncommitted".into(),
                caller_device_id: "dev_local_uds".into(),
                caller_principal: "device:dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: apr_uncommitted.nonce.clone(),
                    expected_diff_sha256: apr_uncommitted.diff_sha256.clone(),
                    expected_base_sha: None,
                    expected_validation_evidence_sha256: None,
                    expected_registry_revision: Some(rev0.clone()),
                    expected_policy_revision: None,
                    writer_revision: 1,
                },
                now_ms,
            })
            .unwrap()
    };
    let rec_report_uncommitted = state.reconcile_interrupted_approvals().await;
    assert_eq!(rec_report_uncommitted.recovered_to_uncertain, 1);
    assert_eq!(rec_report_uncommitted.reconciled_executed, 0);
    assert_eq!(rec_report_uncommitted.reconciled_failed, 0);
    assert_eq!(rec_report_uncommitted.still_uncertain, 1);
    let settled_uncertain = ledger
        .lock()
        .unwrap()
        .get_approval(&apr_uncommitted.approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        settled_uncertain.manifest.status,
        ApprovalStatus::UncertainReconciling,
        "missing durable evidence MUST stay in uncertain_reconciling (zero false failures)"
    );

    // Case B: Claim approval -> execute projects.toml write + evidence -> crash BEFORE SQLite Phase-3 finalize!
    let mut cfg_33 = ProjectsConfig::from_toml_str(initial_projects_toml).unwrap();
    cfg_33.projects[0].max_timeout_minutes = 33;
    let diff_33 = render_projects_toml_canonical_diff(
        initial_projects_toml,
        &cfg_33.to_toml_string().unwrap(),
    );
    let (_, apr_committed) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: host_sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some(diff_33),
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 33
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev0.clone()),
                policy_revision: None,
                summary: "Crashed after write".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 10,
            })
            .unwrap()
    };
    let (op_id_committed, payload_committed) = {
        let guard = ledger.lock().unwrap();
        match guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: host_sid.clone(),
                approval_id: apr_committed.approval_id.clone(),
                decision_idemp_key: "crash-committed".into(),
                caller_device_id: "dev_local_uds".into(),
                caller_principal: "device:dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: apr_committed.nonce.clone(),
                    expected_diff_sha256: apr_committed.diff_sha256.clone(),
                    expected_base_sha: None,
                    expected_validation_evidence_sha256: None,
                    expected_registry_revision: Some(rev0.clone()),
                    expected_policy_revision: None,
                    writer_revision: 1,
                },
                now_ms: now_ms + 10,
            })
            .unwrap()
        {
            ClaimedApproval::Executing {
                operation_id,
                canonical_payload,
                ..
            } => (operation_id, canonical_payload),
            other => panic!("expected executing, got {other:?}"),
        }
    };
    // Execute mutation (writes projects.toml + durable evidence file), simulating crash before Phase 3.
    let exec_res = executor
        .execute(ApprovalExecutionContext {
            operation_id: &op_id_committed,
            manifest: &apr_committed,
            canonical_payload: &payload_committed,
            caller: &local_caller,
            state: &state,
        })
        .await;
    assert!(matches!(exec_res, ApprovalExecutionOutcome::Executed { .. }));
    assert!(
        state_dir
            .join("approval-evidence")
            .join(format!("{op_id_committed}.json"))
            .exists()
    );

    // Simulating restart: constructing fresh UiConsoleState::with_state_dir reconciles to Executed!
    let _restarted = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(test_projects())),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: state.ui_allowed_cidrs.clone(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 25,
        default_long_poll_timeout_ms: 200,
    })
    .with_state_dir(state_dir.clone());
    let settled_exec = ledger
        .lock()
        .unwrap()
        .get_approval(&apr_committed.approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(settled_exec.manifest.status, ApprovalStatus::Executed);
    assert!(
        settled_exec
            .execution_result
            .as_deref()
            .unwrap_or("")
            .contains(&op_id_committed)
    );

    // ── Finding 8 & Fix 10: Local-UDS authorize-enroll resolves canonical workflow ID ──
    let (st_auth_enroll, body_auth_enroll) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/inception/01JFG8K3N4P5Q6R7S8T9V0WXYZ/authorize-enroll",
        &local_hdrs,
        Some(br#"{"choice":"cool-new-repo"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_auth_enroll, 200);
    let auth_enroll_json: Value = serde_json::from_slice(&body_auth_enroll).unwrap();
    assert_eq!(auth_enroll_json["status"], "authorized");
    assert_eq!(auth_enroll_json["inception_id"], "01JFG8K3N4P5Q6R7S8T9V0WXYZ");
    assert_eq!(
        auth_enroll_json["workflow_id"],
        "workitem/inception/01JFG8K3N4P5Q6R7S8T9V0WXYZ"
    );
    assert_eq!(auth_enroll_json["selected_slug"], "cool-new-repo");
    assert_eq!(
        orch.picked.lock().unwrap().as_slice(),
        &[(
            "workitem/inception/01JFG8K3N4P5Q6R7S8T9V0WXYZ".to_string(),
            "cool-new-repo".to_string()
        )]
    );

    // Remote caller is blocked with 403 local_uds_required on publish-public.
    let remote_pub = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v1/projects/temporal-sdk-zig/publish-public",
            "192.168.1.42",
            &[
                ("host", "192.168.1.201:7334"),
                ("authorization", &remote_auth),
                ("content-type", "application/json"),
            ],
            br#"{"tag":"v1.2.0"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(remote_pub.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json_body(remote_pub).await["code"],
        ERROR_CODE_LOCAL_UDS_REQUIRED
    );

    // Local UDS missing tag gets 400; valid tag dispatches 202 Accepted!
    let (st_pub_bad, _) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/projects/temporal-sdk-zig/publish-public",
        &local_hdrs,
        Some(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(st_pub_bad, 400);

    let (st_pub_ok, body_pub_ok) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/projects/temporal-sdk-zig/publish-public",
        &local_hdrs,
        Some(br#"{"tag":"v1.2.0"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_pub_ok, 202);
    let pub_json: Value = serde_json::from_slice(&body_pub_ok).unwrap();
    assert_eq!(pub_json["status"], "dispatched");
    assert_eq!(pub_json["tag"], "v1.2.0");
    assert_eq!(
        rel.published.lock().unwrap().as_slice(),
        &[("temporal-sdk-zig".to_string(), "v1.2.0".to_string())]
    );

    // Verify `tsf console helper` CLI accepts `--address` and `--namespace`.
    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: tsf_bin::ui::cli::ConsoleHelperArgs,
    }
    let parsed_helper =
        TestCli::parse_from(["helper", "--address", "127.0.0.1:7333", "--namespace", "factory"]);
    assert_eq!(parsed_helper.args.address.as_deref(), Some("127.0.0.1:7333"));
    assert_eq!(parsed_helper.args.namespace, "factory");

    // ── Finding 3: Post-register revocation recheck on SSE/long-poll & fail-closed lease release ──
    let revoked_res = revoke_device_and_teardown(
        &state,
        &remote_dev.device.device_id,
        Some("compromised"),
        now_ms + 100,
    )
    .await
    .unwrap();
    assert!(revoked_res.revoked);

    // Directly invoke long-poll & SSE handlers with an already-authenticated caller extension
    // simulating a revocation landing in the exact race window between auth middleware and register().
    let mut race_ev_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/sessions/{remote_sid}/events?wait_ms=1000"))
        .body(Body::empty())
        .unwrap();
    race_ev_req.extensions_mut().insert(remote_caller.clone());
    let race_ev_router = axum::Router::new()
        .route(
            "/sessions/{id}/events",
            axum::routing::get(tsf_bin::ui::console_routes::handle_get_session_events),
        )
        .route(
            "/sessions/{id}/stream",
            axum::routing::get(tsf_bin::ui::console_routes::handle_stream_session_events),
        )
        .with_state(Arc::clone(&state));
    let race_ev_resp = race_ev_router.clone().oneshot(race_ev_req).await.unwrap();
    assert_eq!(race_ev_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json_body(race_ev_resp).await["code"], "device_revoked");
    assert_eq!(
        state.stream_registry.active_stream_count(&remote_dev.device.device_id),
        0
    );

    let mut race_sse_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/sessions/{remote_sid}/stream"))
        .body(Body::empty())
        .unwrap();
    race_sse_req.extensions_mut().insert(remote_caller.clone());
    let race_sse_resp = race_ev_router.oneshot(race_sse_req).await.unwrap();
    assert_eq!(race_sse_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json_body(race_sse_resp).await["code"], "device_revoked");
    assert_eq!(
        state.stream_registry.active_stream_count(&remote_dev.device.device_id),
        0
    );

    // Verify `revoke_device_and_teardown` ALWAYS tears down active streams BEFORE propagating
    // lease-release failure (Fix 6).
    let broken_tmp = TempDir::new().unwrap();
    let broken_db = broken_tmp.path().join("broken.db");
    let broken_ledger = Arc::new(Mutex::new(RunsLedger::open(&broken_db).unwrap()));
    let broken_dev = broken_ledger
        .lock()
        .unwrap()
        .provision_console_device(
            "BrokenTest",
            ConsoleDevicePlatform::Ios,
            CallerAuthority::RemotePairedDevice,
            None,
            now_ms,
        )
        .unwrap();
    // Drop `interactive_sessions` on a raw connection so `release_device_writer_leases` fails with SQLite error.
    {
        let raw_conn = rusqlite::Connection::open(&broken_db).unwrap();
        raw_conn
            .execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE interactive_sessions;")
            .unwrap();
    }
    let broken_state = Arc::new(UiConsoleState::new(UiConsoleConfig {
        ledger: broken_ledger,
        projects: Arc::new(StaticProjectsProvider::new(test_projects())),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: state.ui_allowed_cidrs.clone(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 25,
        default_long_poll_timeout_ms: 200,
    }));
    let active_stream = broken_state
        .stream_registry
        .register(&broken_dev.device.device_id);
    let stream_task = tokio::spawn(async move {
        let mut guard = active_stream;
        let _ = (&mut guard.cancel_rx).await;
        drop(guard);
    });
    assert_eq!(
        broken_state
            .stream_registry
            .active_stream_count(&broken_dev.device.device_id),
        1
    );
    let lease_err = revoke_device_and_teardown(
        &broken_state,
        &broken_dev.device.device_id,
        Some("test"),
        now_ms + 50,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(lease_err, ConsoleAuthError::LeaseRelease(_)),
        "expected LeaseRelease error propagation, got: {lease_err:?}"
    );
    stream_task.await.unwrap();
    assert_eq!(
        broken_state
            .stream_registry
            .active_stream_count(&broken_dev.device.device_id),
        0,
        "active SSE streams MUST be torn down even when lease release fails"
    );

    // ── Finding 7 & Fix 9: Verify setup-ios-release-staging.sh cleanup_p12 probe & zero-overwrite gating ──
    let script_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("scripts")
        .join("setup-ios-release-staging.sh");
    let script_src = fs::read_to_string(&script_path).unwrap();
    assert!(
        script_src.contains("if [ -e \"$1\" ]; then exit 0; else exit 2; fi"),
        "cleanup_p12 must distinguish exit 2 (absent) from sudo/probe error"
    );
    assert!(
        script_src.contains("if [[ \"$overwrite_ok\" -eq 1 ]]; then\n          if ! sudo rm -f \"$STAGED_P12\"; then"),
        "cleanup_p12 must NEVER unlink .p12 after failed stat or dd zero-overwrite"
    );
    assert!(
        script_src.contains("if [[ \"$CLEANUP_RC\" -eq 0 ]]; then\n    trap - EXIT INT TERM"),
        "cleanup_p12 trap must only disarm when CLEANUP_RC == 0"
    );

    let _ = helper_tx.send(());
    let _ = helper_bound.server_task.await;
}

#[tokio::test]
async fn codex_p1_ten_fixes_enrollment_diff_flock_reconcile_and_post_commit_uncertain() {
    use std::future::Future;
    use std::pin::Pin;
    use tsf_activities::automerge::RulesetProtectionReconciler;
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::gh_rulesets::{
        ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
        RulesetReconcileOutcome,
    };
    use tsf_adapters::github_inception::RegistryFlockGuard;
    use tsf_adapters::ledger_sessions::{ClaimApprovalParams, ClaimedApproval};
    use tsf_bin::ui::auth::AuthenticatedCaller;
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionFlockGuard, ApprovalExecutionOutcome,
        ApprovalOperationExecutor, DefaultApprovalOperationExecutor, OnboardingDryRunCheckReceipt,
        OnboardingEnrollProposalRequest, OnboardingRepoHeadVerifier, VerifiedRepoHead,
        build_onboarding_enroll_approval_params, compute_enrollment_policy_revision,
        compute_enrollment_validation_evidence, dry_run_onboarding_registry_merge,
        preview_onboarding_rulesets, validate_onboarding_configs,
        write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, RepoRole, ScheduledTicketPolicy,
    };
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalStatus,
    };

    struct StubRepoHeadVerifier {
        response: Mutex<Result<VerifiedRepoHead, String>>,
    }
    impl OnboardingRepoHeadVerifier for StubRepoHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
            let res = self.response.lock().unwrap().clone();
            Box::pin(async move {
                tokio::task::yield_now().await;
                res
            })
        }
    }

    struct HeadAdvanceOnLive {
        verifier: Arc<StubRepoHeadVerifier>,
        new_head: String,
        raw_toml: String,
        sha: String,
    }
    #[derive(Default)]
    struct StubRulesetReconciler {
        calls: Mutex<Vec<ReconcileRepoProtectionsRequest>>,
        fail_with: Mutex<Option<String>>,
        fail_live_with: Mutex<Option<String>>,
        advance_head_on_live: Mutex<Option<HeadAdvanceOnLive>>,
    }
    impl RulesetProtectionReconciler for StubRulesetReconciler {
        fn reconcile_protections(
            &self,
            req: &ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            self.calls.lock().unwrap().push(req.clone());
            if let Some(err) = self.fail_with.lock().unwrap().clone() {
                return Err(err);
            }
            if !req.dry_run {
                if let Some(err) = self.fail_live_with.lock().unwrap().clone() {
                    return Err(err);
                }
                if let Some(hook) = self.advance_head_on_live.lock().unwrap().as_ref() {
                    *hook.verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
                        default_branch: "main".into(),
                        head_sha: hook.new_head.clone(),
                        tsf_toml_raw: hook.raw_toml.clone(),
                        tsf_toml_sha256: hook.sha.clone(),
                    });
                }
            }
            Ok(RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    ruleset_id: Some(11),
                    action: "create".into(),
                    applied: !req.dry_run,
                },
                immutable_tags: RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    ruleset_id: Some(12),
                    action: "create".into(),
                    applied: !req.dry_run,
                },
                immutable_releases: ImmutableReleasesOutcome {
                    action: "enabled".into(),
                    applied: !req.dry_run,
                },
            })
        }
    }

    const VALID_TSF_TOML: &str = "\
version = 1

[runner]
pool = \"linux-standard\"
timeout_minutes = 20

[git]
base_branch = \"main\"
branch_prefix = \"tsf/\"

[[checks]]
name = \"unit\"
tier = \"hermetic\"
cmd = \"cargo test\"
";
    const OVER_TIMEOUT_TSF_TOML: &str = "\
version = 1

[runner]
pool = \"linux-standard\"
timeout_minutes = 35

[git]
base_branch = \"main\"
branch_prefix = \"tsf/\"

[[checks]]
name = \"unit\"
tier = \"hermetic\"
cmd = \"cargo test\"
";

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let initial_toml = test_projects().to_toml_string().unwrap();
    fs::write(state_dir.join("projects.toml"), &initial_toml).unwrap();
    let rev0 = format!("sha256:{}", sha256_hex(initial_toml.as_bytes()));

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let head_sha = "1111111111111111111111111111111111111111";
    let tsf_toml_sha = sha256_hex(VALID_TSF_TOML.as_bytes());
    let stub_verifier = Arc::new(StubRepoHeadVerifier {
        response: Mutex::new(Ok(VerifiedRepoHead {
            default_branch: "main".to_string(),
            head_sha: head_sha.to_string(),
            tsf_toml_raw: VALID_TSF_TOML.to_string(),
            tsf_toml_sha256: tsf_toml_sha.clone(),
        })),
    });
    let stub_reconciler = Arc::new(StubRulesetReconciler::default());

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 200,
        })
        .with_state_dir(state_dir.clone())
        .with_repo_head_verifier(Arc::clone(&stub_verifier) as Arc<dyn OnboardingRepoHeadVerifier>)
        .with_ruleset_reconciler(
            Arc::clone(&stub_reconciler) as Arc<dyn RulesetProtectionReconciler>
        ),
    );

    let helper_sock = state_dir.join("run").join("console-local.sock");
    let helper_lock = state_dir.join("run").join("console-local.lock");
    let cap = Zeroizing::new("cap_ten_fixes_0123456789abcdef0123456789abcdef012345".to_string());
    let (helper_tx, helper_rx) = oneshot::channel();
    let helper_bound = spawn_console_helper_uds_server(
        helper_sock.clone(),
        helper_lock,
        Arc::clone(&state),
        cap.clone(),
        helper_rx,
    )
    .unwrap();
    let mut local_hdrs = BTreeMap::new();
    local_hdrs.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
    local_hdrs.insert("content-type".to_string(), "application/json".to_string());
    local_hdrs.insert("idempotency-key".to_string(), "enroll-sess-1".to_string());

    let (st_sess, body_sess) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/sessions",
        &local_hdrs,
        Some(br#"{"profile":"repo_onboarding","title":"Enroll Test"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_sess, 201);
    let sid = serde_json::from_slice::<Value>(&body_sess).unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let executor = DefaultApprovalOperationExecutor;
    let local_caller = AuthenticatedCaller::local_uds();

    // ── Fix 1 + Fix 2: Cross-config validation, GitHub rulesets, and live HEAD under flock ──
    let new_entry = ProjectEntry {
        project_id: "new-factory-app".to_string(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 30,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: "mikeacjones".to_string(),
            name: "new-factory-repo".to_string(),
            role: RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };
    let entry_toml = toml::to_string_pretty(&new_entry).unwrap();

    // 1.0a: `/local/v1/onboarding/validate` fails cross-config when timeout_minutes > max_timeout_minutes.
    let bad_validate_body = serde_json::to_vec(&json!({
        "repo_toml": OVER_TIMEOUT_TSF_TOML,
        "project_entry_toml": entry_toml,
    }))
    .unwrap();
    let (st_bad_val, raw_bad_val) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/onboarding/validate",
        &local_hdrs,
        Some(&bad_validate_body),
    )
    .await
    .unwrap();
    assert_eq!(st_bad_val, 200);
    let bad_val_json: Value = serde_json::from_slice(&raw_bad_val).unwrap();
    assert_eq!(bad_val_json["valid"], false);
    assert!(bad_val_json["validation_evidence_sha256"].is_null());
    assert!(
        bad_val_json["errors"][0]
            .as_str()
            .unwrap()
            .contains("max_timeout_minutes")
    );

    // 1.0b: `/local/v1/onboarding/validate` succeeds and returns the exact canonical validation_evidence_sha256.
    let ok_validate_body = serde_json::to_vec(&json!({
        "repo_toml": VALID_TSF_TOML,
        "project_entry_toml": entry_toml,
    }))
    .unwrap();
    let (st_ok_val, raw_ok_val) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/onboarding/validate",
        &local_hdrs,
        Some(&ok_validate_body),
    )
    .await
    .unwrap();
    assert_eq!(st_ok_val, 200);
    let ok_val_json: Value = serde_json::from_slice(&raw_ok_val).unwrap();
    assert_eq!(ok_val_json["valid"], true);
    let validation_evidence_sha = ok_val_json["validation_evidence_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let expected_preview = preview_onboarding_rulesets(
        &new_entry,
        stub_reconciler.as_ref(),
        &BTreeMap::new(),
    )
    .unwrap();
    let expected_dry_run_sha =
        dry_run_onboarding_registry_merge(&state_dir, &new_entry).unwrap();
    assert_eq!(
        validation_evidence_sha,
        validate_onboarding_configs(
            VALID_TSF_TOML,
            Some(&new_entry),
            Some(&expected_preview),
            Some(&expected_dry_run_sha),
        )
        .unwrap()
    );
    stub_reconciler.calls.lock().unwrap().clear();

    let enroll_payload = serde_json::to_string(&new_entry).unwrap();
    let mut after_enroll_cfg = ProjectsConfig::from_toml_str(&initial_toml).unwrap();
    after_enroll_cfg.projects.push(new_entry.clone());
    let enroll_diff = render_projects_toml_canonical_diff(
        &initial_toml,
        &after_enroll_cfg.to_toml_string().unwrap(),
    );

    // Before writing disposable Runner dry-run [preflight]+[[checks]] receipt, onboarding.enroll
    // MUST fail closed WITHOUT invoking live GitHub ruleset reconciliation!
    let expected_policy_rev = compute_enrollment_policy_revision(&new_entry, &BTreeMap::new());
    let missing_checks_manifest = ApprovalManifest {
        approval_id: "apr_enroll_missing_checks".into(),
        nonce: "nce_enroll_missing".into(),
        authorized_principal: local_caller.principal(),
        session_id: sid.clone(),
        proposal_id: "prp_enroll".into(),
        operation: "onboarding.enroll".into(),
        target: "new-factory-app:mikeacjones/new-factory-repo".into(),
        base_sha: Some(head_sha.into()),
        diff_sha256: sha256_hex(enroll_diff.as_bytes()),
        payload_sha256: sha256_hex(enroll_payload.as_bytes()),
        validation_evidence_sha256: Some(validation_evidence_sha.clone()),
        registry_revision: Some(rev0.clone()),
        policy_revision: Some(expected_policy_rev.clone()),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: now_ms + 60_000,
        status: ApprovalStatus::ApprovedExecuting,
    };
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_missing_dry_run_checks",
                manifest: &missing_checks_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("disposable Runner dry-run")
    ));
    assert!(
        stub_reconciler.calls.lock().unwrap().is_empty(),
        "must not invoke GitHub reconciler when disposable Runner dry-run check receipt is missing"
    );

    // Persist verified disposable Runner dry-run [preflight]+[[checks]] receipt for pinned base_sha
    // and bind it into `compute_enrollment_validation_evidence`.
    let dry_run_checks_sha = write_onboarding_dry_run_check_receipt(
        &state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/new-factory-repo".into(),
            base_sha: head_sha.into(),
            repo_toml_sha256: tsf_toml_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: now_ms,
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();
    let enrollment_evidence_sha = compute_enrollment_validation_evidence(
        VALID_TSF_TOML,
        &new_entry,
        &expected_preview,
        &expected_dry_run_sha,
        &dry_run_checks_sha,
    )
    .unwrap();

    // Verify production `/local/v1/onboarding/validate` WITH `base_sha` returns the EXACT SAME
    // receipt-bound enrollment digest, AND `build_onboarding_enroll_approval_params` builds a
    // matching Approval Card #2 manifest!
    let with_sha_validate_body = serde_json::to_vec(&json!({
        "repo_toml": VALID_TSF_TOML,
        "project_entry_toml": entry_toml,
        "base_sha": head_sha,
    }))
    .unwrap();
    let (st_sha_val, raw_sha_val) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/onboarding/validate",
        &local_hdrs,
        Some(&with_sha_validate_body),
    )
    .await
    .unwrap();
    assert_eq!(st_sha_val, 200);
    let sha_val_json: Value = serde_json::from_slice(&raw_sha_val).unwrap();
    assert_eq!(sha_val_json["valid"], true);
    assert_eq!(
        sha_val_json["validation_evidence_sha256"].as_str(),
        Some(enrollment_evidence_sha.as_str()),
        "production /local/v1/onboarding/validate with base_sha must return the exact combined enrollment digest"
    );
    let card2_params = build_onboarding_enroll_approval_params(
        &state,
        OnboardingEnrollProposalRequest {
            session_id: &sid,
            turn_id: None,
            origin: ProposalOrigin::DeterministicWizard,
            entry: &new_entry,
            expected_base_sha: head_sha,
            authorized_principal: &local_caller.principal(),
            now_ms,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        card2_params.validation_evidence_sha256.as_deref(),
        Some(enrollment_evidence_sha.as_str())
    );
    assert_eq!(card2_params.registry_revision.as_deref(), Some(rev0.as_str()));
    assert_eq!(
        card2_params.policy_revision.as_deref(),
        Some(expected_policy_rev.as_str())
    );
    assert_eq!(
        card2_params.target,
        "new-factory-app:mikeacjones/new-factory-repo"
    );
    stub_reconciler.calls.lock().unwrap().clear();

    let valid_enroll_manifest = ApprovalManifest {
        approval_id: "apr_enroll_valid".into(),
        nonce: "nce_enroll".into(),
        authorized_principal: local_caller.principal(),
        session_id: sid.clone(),
        proposal_id: "prp_enroll".into(),
        operation: "onboarding.enroll".into(),
        target: "new-factory-app:mikeacjones/new-factory-repo".into(),
        base_sha: Some(head_sha.into()),
        diff_sha256: sha256_hex(enroll_diff.as_bytes()),
        payload_sha256: sha256_hex(enroll_payload.as_bytes()),
        validation_evidence_sha256: Some(enrollment_evidence_sha),
        registry_revision: Some(rev0.clone()),
        policy_revision: Some(expected_policy_rev.clone()),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: now_ms + 60_000,
        status: ApprovalStatus::ApprovedExecuting,
    };

    // Omitted or stale policy_revision (e.g. GitHub App ID changed between proposal & execution)
    // MUST fail closed BEFORE touching GitHub or projects.toml!
    let mut no_policy_rev = valid_enroll_manifest.clone();
    no_policy_rev.policy_revision = None;
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_no_policy_rev",
                manifest: &no_policy_rev,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("manifest.policy_revision")
    ));
    let mut stale_policy_rev = valid_enroll_manifest.clone();
    stale_policy_rev.policy_revision = Some(compute_enrollment_policy_revision(
        &new_entry,
        &BTreeMap::from([("mikeacjones".to_string(), 999_u64)]),
    ));
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_stale_policy_rev",
                manifest: &stale_policy_rev,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("policy_revision mismatch")
    ));
    assert!(stub_reconciler.calls.lock().unwrap().is_empty());

    // 1a. Missing base_sha fails closed
    let mut no_sha = valid_enroll_manifest.clone();
    no_sha.base_sha = None;
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_no_sha",
                manifest: &no_sha,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("manifest.base_sha")
    ));

    // 1b. Short non-40-hex base_sha fails closed
    let mut short_sha = valid_enroll_manifest.clone();
    short_sha.base_sha = Some("deadbeef".into());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_short_sha",
                manifest: &short_sha,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("40-hex")
    ));

    // 1c. Target missing repo or wrong repo fails closed
    for bad_target in [
        "project:new-factory-app",
        "new-factory-app:mikeacjones/other-repo",
        "other-app:mikeacjones/new-factory-repo",
    ] {
        let mut bad_t = valid_enroll_manifest.clone();
        bad_t.target = bad_target.into();
        assert!(matches!(
            executor
                .execute(ApprovalExecutionContext {
                    operation_id: "op_bad_target",
                    manifest: &bad_t,
                    canonical_payload: &enroll_payload,
                    caller: &local_caller,
                    state: &state,
                })
                .await,
            ApprovalExecutionOutcome::Failed { reason } if reason.contains("manifest target")
        ));
    }

    // 1d. Live HEAD drift fails closed
    *stub_verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
        default_branch: "main".into(),
        head_sha: "2222222222222222222222222222222222222222".into(),
        tsf_toml_raw: VALID_TSF_TOML.to_string(),
        tsf_toml_sha256: tsf_toml_sha.clone(),
    });
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_head_drift",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("does not match manifest.base_sha")
    ));

    // 1e. Live .tsf.toml cross-config violation (`timeout_minutes > max_timeout_minutes`) fails closed
    *stub_verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
        default_branch: "main".into(),
        head_sha: head_sha.into(),
        tsf_toml_raw: OVER_TIMEOUT_TSF_TOML.to_string(),
        tsf_toml_sha256: sha256_hex(OVER_TIMEOUT_TSF_TOML.as_bytes()),
    });
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_cross_config_fail",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("max_timeout_minutes")
    ));

    // 1e2. Repo-only SHA (without cross-config project binding) fails closed against validation_evidence_sha256
    *stub_verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
        default_branch: "main".into(),
        head_sha: head_sha.into(),
        tsf_toml_raw: VALID_TSF_TOML.to_string(),
        tsf_toml_sha256: tsf_toml_sha.clone(),
    });
    let mut repo_only_evidence = valid_enroll_manifest.clone();
    repo_only_evidence.validation_evidence_sha256 = Some(tsf_toml_sha.clone());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_toml_drift",
                manifest: &repo_only_evidence,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("validation_evidence_sha256")
    ));

    // 1e3. Missing `ruleset_reconciler` (`None`) fails closed WITHOUT mutating `projects.toml`!
    let state_no_reconciler = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(test_projects())),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: state.ui_allowed_cidrs.clone(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 25,
        default_long_poll_timeout_ms: 200,
    })
    .with_state_dir(state_dir.clone())
    .with_repo_head_verifier(Arc::clone(&stub_verifier) as Arc<dyn OnboardingRepoHeadVerifier>);
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_no_reconciler",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state_no_reconciler,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("ruleset/branch-protection reconciler is not configured")
    ));
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_toml
    );

    // 1e4a. Failing dry-run preview fails closed as pre-commit `Failed` WITHOUT touching live GitHub or `projects.toml`.
    *stub_reconciler.fail_with.lock().unwrap() = Some("GitHub API 403 preview denied".into());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_reconciler_preview_err",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("GitHub API 403 preview denied")
    ));
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_toml
    );
    *stub_reconciler.fail_with.lock().unwrap() = None;
    stub_reconciler.calls.lock().unwrap().clear();

    // 1e4b. Failing LIVE (`dry_run: false`) GitHub rulesets reconciliation classifies as `Uncertain`
    // (never terminal `Failed`) because external GitHub protections may have partially mutated!
    *stub_reconciler.fail_live_with.lock().unwrap() =
        Some("GitHub API 502 mid-apply".into());
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_reconciler_live_err",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Uncertain { reason } if reason.contains("GitHub API 502 mid-apply")
    ));
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_toml
    );
    *stub_reconciler.fail_live_with.lock().unwrap() = None;
    stub_reconciler.calls.lock().unwrap().clear();

    // 1e4c. Default-branch HEAD advancing DURING live GitHub rulesets reconciliation is caught by
    // the immediate post-reconciliation HEAD recheck under `RegistryFlockGuard` and classified as
    // `Uncertain` WITHOUT mutating `projects.toml`!
    *stub_reconciler.advance_head_on_live.lock().unwrap() = Some(HeadAdvanceOnLive {
        verifier: Arc::clone(&stub_verifier),
        new_head: "4444444444444444444444444444444444444444".into(),
        raw_toml: VALID_TSF_TOML.to_string(),
        sha: tsf_toml_sha.clone(),
    });
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_head_drift_during_reconcile",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::UncertainConflict { code, reason }
            if code == "head_moved"
                && reason.contains("advanced to '4444444444444444444444444444444444444444'")
    ));
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_toml
    );
    *stub_reconciler.advance_head_on_live.lock().unwrap() = None;
    *stub_verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
        default_branch: "main".into(),
        head_sha: head_sha.into(),
        tsf_toml_raw: VALID_TSF_TOML.to_string(),
        tsf_toml_sha256: tsf_toml_sha.clone(),
    });
    stub_reconciler.calls.lock().unwrap().clear();

    // 1e5. Default-branch HEAD advance DURING `RegistryFlockGuard` contention fails closed!
    let held_reg_lock = RegistryFlockGuard::acquire(&state_dir).unwrap();
    let state_for_race = Arc::clone(&state);
    let manifest_for_race = valid_enroll_manifest.clone();
    let payload_for_race = enroll_payload.clone();
    let caller_for_race = local_caller.clone();
    let enroll_race_task = tokio::spawn(async move {
        DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op_flock_race",
                manifest: &manifest_for_race,
                canonical_payload: &payload_for_race,
                caller: &caller_for_race,
                state: &state_for_race,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    // Advance default-branch HEAD while `RegistryFlockGuard` is held, then release the flock!
    *stub_verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
        default_branch: "main".into(),
        head_sha: "3333333333333333333333333333333333333333".into(),
        tsf_toml_raw: VALID_TSF_TOML.to_string(),
        tsf_toml_sha256: tsf_toml_sha.clone(),
    });
    drop(held_reg_lock);
    let race_outcome = enroll_race_task.await.unwrap();
    assert!(
        matches!(
            race_outcome,
            ApprovalExecutionOutcome::Failed { ref reason } if reason.contains("does not match manifest.base_sha")
        ),
        "HEAD advance during RegistryFlockGuard contention must fail closed, got: {race_outcome:?}"
    );
    assert!(
        stub_reconciler.calls.lock().unwrap().is_empty(),
        "ruleset reconciler must not be invoked when live HEAD drifted under flock"
    );
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_toml
    );

    // Restore matching live HEAD & .tsf.toml SHA
    *stub_verifier.response.lock().unwrap() = Ok(VerifiedRepoHead {
        default_branch: "main".into(),
        head_sha: head_sha.into(),
        tsf_toml_raw: VALID_TSF_TOML.to_string(),
        tsf_toml_sha256: tsf_toml_sha.clone(),
    });

    // 2a. Mismatched / fake diff_sha256 fails closed WITHOUT mutating projects.toml!
    let mut bad_diff = valid_enroll_manifest.clone();
    bad_diff.diff_sha256 = sha256_hex(b"+fake unrelated diff\n");
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_bad_diff",
                manifest: &bad_diff,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Failed { reason } if reason.contains("diff_sha256 mismatch")
    ));
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_toml
    );

    // 1f + 2b. Fully bound enrollment previews (`dry_run: true`), reconciles live GitHub rulesets
    // (`dry_run: false`), rechecks HEAD under flock, and commits projects.toml!
    assert!(matches!(
        executor
            .execute(ApprovalExecutionContext {
                operation_id: "op_enroll_ok",
                manifest: &valid_enroll_manifest,
                canonical_payload: &enroll_payload,
                caller: &local_caller,
                state: &state,
            })
            .await,
        ApprovalExecutionOutcome::Executed { .. }
    ));
    {
        let calls = stub_reconciler.calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "expected dry_run preview + live reconcile");
        assert!(calls[0].dry_run);
        assert!(!calls[1].dry_run);
        assert_eq!(calls[1].owner, "mikeacjones");
        assert_eq!(calls[1].repo, "new-factory-repo");
    }
    let after_enroll_raw = fs::read_to_string(state_dir.join("projects.toml")).unwrap();
    assert!(after_enroll_raw.contains("new-factory-app"));
    let rev1 = format!("sha256:{}", sha256_hex(after_enroll_raw.as_bytes()));

    // ── Fix 3: Per-approval OS flock fences active execution from concurrent startup recovery ──
    let mut cfg_34 = ProjectsConfig::from_toml_str(&after_enroll_raw).unwrap();
    cfg_34.projects[0].max_timeout_minutes = 34;
    let diff_34 =
        render_projects_toml_canonical_diff(&after_enroll_raw, &cfg_34.to_toml_string().unwrap());
    let (_, apr_locked) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some(diff_34),
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 34
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev1.clone()),
                policy_revision: None,
                summary: "In-flight locked approval".into(),
                authorized_principal: local_caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 100,
            })
            .unwrap()
    };
    let _claimed_locked = {
        let guard = ledger.lock().unwrap();
        guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: sid.clone(),
                approval_id: apr_locked.approval_id.clone(),
                decision_idemp_key: "locked-in-flight".into(),
                caller_device_id: "dev_local_uds".into(),
                caller_principal: local_caller.principal(),
                caller_authority: CallerAuthority::LocalMacUds,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: apr_locked.nonce.clone(),
                    expected_diff_sha256: apr_locked.diff_sha256.clone(),
                    expected_base_sha: None,
                    expected_validation_evidence_sha256: None,
                    expected_registry_revision: Some(rev1.clone()),
                    expected_policy_revision: None,
                    writer_revision: 1,
                },
                now_ms: now_ms + 100,
            })
            .unwrap()
    };

    // Simulate another live process holding the per-approval OS flock right now!
    let live_flock =
        ApprovalExecutionFlockGuard::try_acquire(&state_dir, &apr_locked.approval_id)
            .unwrap()
            .expect("must acquire per-approval flock");

    // Startup recovery in a peer process (both blocking `with_state_dir` and async `reconcile_interrupted_approvals`)
    // MUST skip this approval without transitioning it out of `approved_executing`!
    let peer_state = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(test_projects())),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: state.ui_allowed_cidrs.clone(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 25,
        default_long_poll_timeout_ms: 200,
    })
    .with_state_dir(state_dir.clone());
    let async_rec = peer_state.reconcile_interrupted_approvals().await;
    assert_eq!(async_rec.skipped_locked, 1);
    assert_eq!(async_rec.recovered_to_uncertain, 0);
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_approval(&apr_locked.approval_id)
            .unwrap()
            .unwrap()
            .manifest
            .status,
        ApprovalStatus::ApprovedExecuting,
        "live locked approval MUST NOT be transitioned by concurrent startup recovery"
    );

    // Concurrent HTTP resolve while lock is held returns 409 `approval_in_progress`.
    let lock_conflict_body = serde_json::to_vec(&json!({
        "decision": "approve",
        "expected_nonce": apr_locked.nonce,
        "expected_diff_sha256": apr_locked.diff_sha256,
        "expected_registry_revision": rev1,
        "writer_revision": 1
    }))
    .unwrap();
    let mut lock_hdrs = local_hdrs.clone();
    lock_hdrs.insert("idempotency-key".to_string(), "apr-lock-conflict-1".to_string());
    let (st_locked_http, body_locked_http) = send_http1_over_uds(
        &helper_sock,
        "POST",
        &format!("/local/v1/sessions/{sid}/approvals/{}", apr_locked.approval_id),
        &lock_hdrs,
        Some(&lock_conflict_body),
    )
    .await
    .unwrap();
    assert_eq!(st_locked_http, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_locked_http).unwrap()["code"],
        "approval_in_progress"
    );

    let locked_op_id = match _claimed_locked {
        ClaimedApproval::Executing { operation_id, .. } => operation_id,
        other => panic!("expected executing, got {other:?}"),
    };

    // Release live lock -> startup recovery transitions `approved_executing -> uncertain_reconciling`
    // and keeps it safely in `UncertainReconciling` (NEVER declares `Failed` without explicit
    // failure evidence, even when `projects.toml` is still at `rev1`!).
    drop(live_flock);
    let after_unlock_rec = peer_state.reconcile_interrupted_approvals().await;
    assert_eq!(after_unlock_rec.recovered_to_uncertain, 1);
    assert_eq!(after_unlock_rec.reconciled_executed, 0);
    assert_eq!(after_unlock_rec.reconciled_failed, 0);
    assert_eq!(after_unlock_rec.still_uncertain, 1);
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_approval(&apr_locked.approval_id)
            .unwrap()
            .unwrap()
            .manifest
            .status,
        ApprovalStatus::UncertainReconciling,
        "missing durable evidence MUST stay in uncertain_reconciling (zero false failures)"
    );
    // Operator explicitly reconciles `apr_locked` so subsequent counts test `apr_ambig` cleanly.
    ledger
        .lock()
        .unwrap()
        .complete_approval_execution(
            &apr_locked.approval_id,
            &locked_op_id,
            false,
            "operator reconciled: verified not applied",
            now_ms + 150,
        )
        .unwrap();

    // ── Fix 4: Strict operation-specific reconciliation (zero false positives) ──
    let mut cfg_36 = ProjectsConfig::from_toml_str(&after_enroll_raw).unwrap();
    cfg_36.projects[0].max_timeout_minutes = 36;
    let toml_36 = cfg_36.to_toml_string().unwrap();
    let diff_36 = render_projects_toml_canonical_diff(&after_enroll_raw, &toml_36);
    let (_, apr_ambig) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some(diff_36),
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 36
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev1.clone()),
                policy_revision: None,
                summary: "Ambiguous independent write test".into(),
                authorized_principal: local_caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 200,
            })
            .unwrap()
    };
    let ambig_op_id = {
        let guard = ledger.lock().unwrap();
        match guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: sid.clone(),
                approval_id: apr_ambig.approval_id.clone(),
                decision_idemp_key: "ambig-no-evidence".into(),
                caller_device_id: "dev_local_uds".into(),
                caller_principal: local_caller.principal(),
                caller_authority: CallerAuthority::LocalMacUds,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: apr_ambig.nonce.clone(),
                    expected_diff_sha256: apr_ambig.diff_sha256.clone(),
                    expected_base_sha: None,
                    expected_validation_evidence_sha256: None,
                    expected_registry_revision: Some(rev1.clone()),
                    expected_policy_revision: None,
                    writer_revision: 1,
                },
                now_ms: now_ms + 200,
            })
            .unwrap()
        {
            ClaimedApproval::Executing { operation_id, .. } => operation_id,
            other => panic!("expected executing, got {other:?}"),
        }
    };
    // Independently mutate projects.toml to max_timeout_minutes = 36 WITHOUT writing `<ambig_op_id>.json`.
    fs::write(state_dir.join("projects.toml"), &toml_36).unwrap();
    let ambig_report = state.reconcile_interrupted_approvals().await;
    assert_eq!(ambig_report.reconciled_executed, 0);
    assert_eq!(ambig_report.still_uncertain, 1);
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_approval(&apr_ambig.approval_id)
            .unwrap()
            .unwrap()
            .manifest
            .status,
        ApprovalStatus::UncertainReconciling,
        "independent projects.toml write matching field values MUST NOT false-positive reconcile to Executed"
    );

    // Even writing an evidence file with mismatched payload_sha256 MUST stay UncertainReconciling!
    fs::create_dir_all(state_dir.join("approval-evidence")).unwrap();
    fs::write(
        state_dir
            .join("approval-evidence")
            .join(format!("{ambig_op_id}.json")),
        serde_json::to_vec_pretty(&json!({
            "operation_id": ambig_op_id,
            "approval_id": apr_ambig.approval_id,
            "operation": "projects.settings.patch",
            "target": "project:temporal-sdk-zig",
            "payload_sha256": "wrong_payload_sha",
            "diff_sha256": apr_ambig.diff_sha256,
            "project_id": "temporal-sdk-zig",
            "previous_registry_revision": rev1,
            "resulting_registry_revision": "sha256:new",
            "recorded_at_ms": now_ms + 250
        }))
        .unwrap(),
    )
    .unwrap();
    let mismatch_ev_report = state.reconcile_interrupted_approvals().await;
    assert_eq!(mismatch_ev_report.reconciled_executed, 0);
    assert_eq!(mismatch_ev_report.still_uncertain, 1);

    // ── Fix 5: Post-commit evidence failure records `uncertain_reconciling` (202), NEVER terminal `Failed` ──
    let rev2 = format!("sha256:{}", sha256_hex(toml_36.as_bytes()));
    let mut cfg_38 = ProjectsConfig::from_toml_str(&toml_36).unwrap();
    cfg_38.projects[0].max_timeout_minutes = 38;
    let toml_38 = cfg_38.to_toml_string().unwrap();
    let diff_38 = render_projects_toml_canonical_diff(&toml_36, &toml_38);
    let (_, apr_post_err) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some(diff_38),
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 38
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev2.clone()),
                policy_revision: None,
                summary: "Post-commit evidence write failure".into(),
                authorized_principal: local_caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 300,
            })
            .unwrap()
    };
    // Replace `approval-evidence` directory with a regular file so `write_projects_toml_rendered_unlocked`
    // succeeds atomically, then `write_approval_evidence_unlocked` fails post-commit!
    fs::remove_dir_all(state_dir.join("approval-evidence")).unwrap();
    fs::write(state_dir.join("approval-evidence"), b"blocker-file").unwrap();

    let post_err_body = serde_json::to_vec(&json!({
        "decision": "approve",
        "expected_nonce": apr_post_err.nonce,
        "expected_diff_sha256": apr_post_err.diff_sha256,
        "expected_registry_revision": rev2,
        "writer_revision": 1
    }))
    .unwrap();
    let mut post_err_hdrs = local_hdrs.clone();
    post_err_hdrs.insert("idempotency-key".to_string(), "apr-post-err-1".to_string());
    let (st_post_err, raw_post_err) = send_http1_over_uds(
        &helper_sock,
        "POST",
        &format!("/local/v1/sessions/{sid}/approvals/{}", apr_post_err.approval_id),
        &post_err_hdrs,
        Some(&post_err_body),
    )
    .await
    .unwrap();
    assert_eq!(
        st_post_err, 202,
        "post-commit error must return 202 Accepted (uncertain_reconciling), got {st_post_err}: {}",
        String::from_utf8_lossy(&raw_post_err)
    );
    let post_err_json: Value = serde_json::from_slice(&raw_post_err).unwrap();
    assert_eq!(post_err_json["status"], "uncertain_reconciling");
    assert!(
        fs::read_to_string(state_dir.join("projects.toml"))
            .unwrap()
            .contains("max_timeout_minutes = 38"),
        "projects.toml mutation already committed before evidence write failed"
    );
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_approval(&apr_post_err.approval_id)
            .unwrap()
            .unwrap()
            .manifest
            .status,
        ApprovalStatus::UncertainReconciling,
        "post-commit error MUST NEVER be recorded as terminal Failed"
    );

    // ── Fix 3 (Cancellation Safety): Dropping HTTP future mid-execution keeps flock held & finishes Phase-3 ──
    struct GatedApprovalExecutor {
        entered_tx: Mutex<Option<oneshot::Sender<()>>>,
        release_rx: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
    }
    impl ApprovalOperationExecutor for GatedApprovalExecutor {
        fn execute<'a>(
            &'a self,
            ctx: ApprovalExecutionContext<'a>,
        ) -> Pin<Box<dyn Future<Output = ApprovalExecutionOutcome> + Send + 'a>> {
            let op_id = ctx.operation_id.to_string();
            Box::pin(async move {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let rx_opt = self.release_rx.lock().await.take();
                if let Some(rx) = rx_opt {
                    let _ = rx.await;
                }
                ApprovalExecutionOutcome::Executed {
                    summary: format!("op={op_id} completed after client disconnect"),
                }
            })
        }
    }

    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let gated_exec = Arc::new(GatedApprovalExecutor {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: tokio::sync::Mutex::new(Some(release_rx)),
    });
    let gated_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: state.ui_allowed_cidrs.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 200,
        })
        .with_state_dir(state_dir.clone())
        .with_approval_executor(gated_exec),
    );

    let (_, apr_cancel) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "test.cancel_safe".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some("+cancel-safe\n".into()),
                canonical_payload: json!({ "k": "v" }).to_string(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Cancellation safety test".into(),
                authorized_principal: local_caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 400,
            })
            .unwrap()
    };

    let cancel_router = tsf_bin::ui::helper_uds::build_local_helper_router(
        Arc::clone(&gated_state),
        cap.clone(),
    );
    let cancel_req_body = serde_json::to_vec(&json!({
        "decision": "approve",
        "expected_nonce": apr_cancel.nonce,
        "expected_diff_sha256": apr_cancel.diff_sha256,
        "writer_revision": 1
    }))
    .unwrap();
    let cancel_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/local/v1/sessions/{sid}/approvals/{}", apr_cancel.approval_id))
        .header(LOCAL_CAPABILITY_HEADER, cap.as_str())
        .header("content-type", "application/json")
        .header("idempotency-key", "cancel-safe-apr-1")
        .body(Body::from(cancel_req_body))
        .unwrap();

    // Poll the HTTP handler future until Phase-2 executor has entered, then DROP the HTTP future!
    let mut req_fut = Box::pin(cancel_router.oneshot(cancel_req));
    let mut entered_rx = entered_rx;
    tokio::select! {
        _ = &mut req_fut => panic!("request finished before executor gate released"),
        _ = &mut entered_rx => {}
    }
    drop(req_fut);
    tokio::task::yield_now().await;

    // Detached task MUST STILL hold the per-approval OS flock even after HTTP request cancellation!
    assert!(
        ApprovalExecutionFlockGuard::try_acquire(&state_dir, &apr_cancel.approval_id)
            .unwrap()
            .is_none(),
        "detached approval task MUST continue holding OS flock after HTTP request cancellation"
    );
    // Concurrent startup recovery MUST skip it without transitioning out of `approved_executing`.
    let mid_cancel_rec = gated_state.reconcile_interrupted_approvals().await;
    assert_eq!(mid_cancel_rec.skipped_locked, 1);

    // Release the executor gate -> detached task completes Phase-3 finalize & releases flock!
    let _ = release_tx.send(());
    let mut finalized = false;
    for _ in 0..40 {
        if ledger
            .lock()
            .unwrap()
            .get_approval(&apr_cancel.approval_id)
            .unwrap()
            .unwrap()
            .manifest
            .status
            == ApprovalStatus::Executed
        {
            finalized = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        finalized,
        "detached approval task MUST finish Phase-3 finalize after HTTP disconnect"
    );
    assert!(
        ApprovalExecutionFlockGuard::try_acquire(&state_dir, &apr_cancel.approval_id)
            .unwrap()
            .is_some(),
        "per-approval flock MUST be released once detached task completes Phase-3 finalize"
    );

    // ── Fix 11: SQLite `BEGIN IMMEDIATE` contention cannot bypass approval expiry ──
    // Create an approval expiring ~200ms from now, block SQLite with a concurrent `BEGIN IMMEDIATE`
    // writer past expiry, and verify `claim_approval_for_execution_live` samples the wall clock
    // AFTER acquiring SQLite's write lock and rejects it as Expired.
    let live_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (_, apr_sql_contend) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: Some("-x\n+y\n".into()),
                canonical_payload: json!({ "project_id": "temporal-sdk-zig" }).to_string(),
                validation_evidence_sha256: None,
                registry_revision: Some(rev1.clone()),
                policy_revision: None,
                summary: "SQLite contention expiry test".into(),
                authorized_principal: local_caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: live_now - 900_000 + 200,
            })
            .unwrap()
    };
    let db_path = state_dir.join("runs-ledger.db");
    let (writer_locked_tx, writer_locked_rx) = oneshot::channel::<()>();
    let (release_writer_tx, release_writer_rx) = oneshot::channel::<()>();
    let writer_thread = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let _ = writer_locked_tx.send(());
        let _ = release_writer_rx.blocking_recv();
        conn.execute_batch("COMMIT;").unwrap();
    });
    writer_locked_rx.await.unwrap();

    let ledger_for_claim = Arc::clone(&ledger);
    let sid_for_claim = sid.clone();
    let apr_for_claim = apr_sql_contend.clone();
    let caller_for_claim = local_caller.clone();
    let claim_task = tokio::task::spawn_blocking(move || {
        let guard = ledger_for_claim.lock().unwrap();
        guard.claim_approval_for_execution_live(&ClaimApprovalParams {
            session_id: sid_for_claim,
            approval_id: apr_for_claim.approval_id.clone(),
            decision_idemp_key: "idemp-sql-contend".into(),
            caller_device_id: caller_for_claim.device_id.clone(),
            caller_principal: caller_for_claim.principal(),
            caller_authority: caller_for_claim.authority,
            request: ApprovalDecisionRequest {
                decision: ApprovalDecision::Approve,
                expected_nonce: apr_for_claim.nonce.clone(),
                expected_diff_sha256: apr_for_claim.diff_sha256.clone(),
                expected_base_sha: apr_for_claim.base_sha.clone(),
                expected_registry_revision: apr_for_claim.registry_revision.clone(),
                expected_policy_revision: apr_for_claim.policy_revision.clone(),
                expected_validation_evidence_sha256: apr_for_claim
                    .validation_evidence_sha256
                    .clone(),
                writer_revision: 1,
            },
            now_ms: 0,
        })
    });
    // Wait past `expires_at_ms` while SQLite writer lock is held, then release!
    tokio::time::sleep(Duration::from_millis(350)).await;
    let _ = release_writer_tx.send(());
    writer_thread.join().unwrap();
    let contend_res = claim_task.await.unwrap();
    assert!(
        contend_res.is_err(),
        "claim_approval_for_execution_live MUST reject approval that expired during SQLite contention: {contend_res:?}"
    );
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_approval(&apr_sql_contend.approval_id)
            .unwrap()
            .unwrap()
            .manifest
            .status,
        ApprovalStatus::Expired,
        "expired approval under SQLite contention must transition to Expired"
    );

    let _ = helper_tx.send(());
    let _ = helper_bound.server_task.await;
}

#[tokio::test]
async fn p3e_finding4_http_session_create_and_turn_submission_enforce_active_harness_policy() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "iPhone Harness Test",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_700_000_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf()),
    );

    let cap = Zeroizing::new("cap-finding4-harness-test".to_string());
    let local_router =
        tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&state), cap.clone());
    let remote_router = tsf_bin::ui::build_console_router(Arc::clone(&state));

    async fn call_local(
        router: &axum::Router,
        cap: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        static LOCAL_IDEMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let key = format!(
            "local-hp-{}",
            LOCAL_IDEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(LOCAL_CAPABILITY_HEADER, cap)
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (st, serde_json::from_slice(&bytes).unwrap_or(json!({})))
    }

    async fn call_remote(
        router: &axum::Router,
        token: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        static REMOTE_IDEMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let key = format!(
            "remote-hp-{}",
            REMOTE_IDEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("host", "127.0.0.1:7334")
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (st, serde_json::from_slice(&bytes).unwrap_or(json!({})))
    }

    // 1. `host_onboarding` + `agy` MUST be rejected with 400 `invalid_harness` BEFORE persistence.
    let (st_host_agy, body_host_agy) = call_local(
        &local_router,
        cap.as_str(),
        "/local/v1/sessions",
        json!({
            "profile": "host_onboarding",
            "title": "Bad host agy",
            "preferred_harness": "agy"
        }),
    )
    .await;
    assert_eq!(st_host_agy, StatusCode::BAD_REQUEST);
    assert_eq!(body_host_agy["code"], "invalid_harness");

    // 2. `host_onboarding` + `claude` MUST be rejected with 400 `invalid_harness`.
    let (st_host_claude, body_host_claude) = call_local(
        &local_router,
        cap.as_str(),
        "/local/v1/sessions",
        json!({
            "profile": "host_onboarding",
            "title": "Bad host claude",
            "preferred_harness": "claude"
        }),
    )
    .await;
    assert_eq!(st_host_claude, StatusCode::BAD_REQUEST);
    assert_eq!(body_host_claude["code"], "invalid_harness");

    // 3. `project_assist` + `claude` MUST be rejected with 400 `invalid_harness` under NeonAstraHighV2.
    let (st_proj_claude, body_proj_claude) = call_remote(
        &remote_router,
        &remote_token,
        "/api/v1/sessions",
        json!({
            "profile": "project_assist",
            "title": "Bad claude",
            "preferred_harness": "claude"
        }),
    )
    .await;
    assert_eq!(st_proj_claude, StatusCode::BAD_REQUEST);
    assert_eq!(body_proj_claude["code"], "invalid_harness");

    // Confirm ZERO invalid sessions were persisted.
    assert!(
        ledger
            .lock()
            .unwrap()
            .list_interactive_sessions(&tsf_adapters::ledger_sessions::SessionListFilter::default())
            .unwrap()
            .is_empty(),
        "rejected harness sessions must not be persisted to RunsLedger"
    );

    // 4. `host_onboarding` with omitted `preferred_harness` defaults to `codex`.
    let (st_host_ok, host_created) = call_local(
        &local_router,
        cap.as_str(),
        "/local/v1/sessions",
        json!({
            "profile": "host_onboarding",
            "title": "Valid host onboarding"
        }),
    )
    .await;
    assert_eq!(st_host_ok, StatusCode::CREATED);
    assert_eq!(host_created["session"]["harness"], "codex");
    let host_sid = host_created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let host_rev = host_created["writer_lease"]["writer_revision"]
        .as_i64()
        .unwrap();

    // 5. Turn submission on `host_onboarding` requesting `agy` or `claude` MUST fail with 400 `invalid_harness`
    //    without persisting a queued turn.
    for bad_harness in ["agy", "claude"] {
        let (st_turn_bad, body_turn_bad) = call_local(
            &local_router,
            cap.as_str(),
            &format!("/local/v1/sessions/{host_sid}/turns"),
            json!({
                "prompt": "Attempt disallowed harness",
                "harness": bad_harness,
                "writer_revision": host_rev
            }),
        )
        .await;
        assert_eq!(st_turn_bad, StatusCode::BAD_REQUEST);
        assert_eq!(body_turn_bad["code"], "invalid_harness");
    }
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_active_turn(&host_sid)
            .unwrap()
            .is_none(),
        "invalid_harness turn rejections must not persist queued turns"
    );

    // Default turn on `host_onboarding` uses `codex` and succeeds.
    let (st_host_turn_ok, host_turn) = call_local(
        &local_router,
        cap.as_str(),
        &format!("/local/v1/sessions/{host_sid}/turns"),
        json!({
            "prompt": "Check host bootstrap status",
            "writer_revision": host_rev
        }),
    )
    .await;
    assert_eq!(st_host_turn_ok, StatusCode::ACCEPTED);
    assert_eq!(host_turn["turn"]["harness"], "codex");

    // 6. `project_assist` defaults to `agy`, rejects `claude` turn submission, accepts `agy` / `codex`.
    let (st_proj_ok, proj_created) = call_remote(
        &remote_router,
        &remote_token,
        "/api/v1/sessions",
        json!({
            "profile": "project_assist",
            "title": "Valid project assist"
        }),
    )
    .await;
    assert_eq!(st_proj_ok, StatusCode::CREATED);
    assert_eq!(proj_created["session"]["harness"], "agy");
    let proj_sid = proj_created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let proj_rev = proj_created["writer_lease"]["writer_revision"]
        .as_i64()
        .unwrap();

    let (st_proj_claude_turn, body_proj_claude_turn) = call_remote(
        &remote_router,
        &remote_token,
        &format!("/api/v1/sessions/{proj_sid}/turns"),
        json!({
            "prompt": "Attempt claude turn",
            "harness": "claude",
            "writer_revision": proj_rev
        }),
    )
    .await;
    assert_eq!(st_proj_claude_turn, StatusCode::BAD_REQUEST);
    assert_eq!(body_proj_claude_turn["code"], "invalid_harness");
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_active_turn(&proj_sid)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn p3e_finding10_feature_http_to_temporal_wiring_and_merged_pr_child_notification() {
    use std::future::Future;
    use std::pin::Pin;
    use tsf_activities::webhook::{IncomingWebhookDelivery, WebhookProcessOutcome};
    use tsf_bin::ui::UiOrchestratorClient;
    use tsf_policy::workitem::WorkItemKind;
    use tsf_workflows::workitem::{
        ApproveFeaturePlanSignal, ApproveFeatureStageSignal, NotifyChildMergedSignal,
        RequestFeaturePlanChangesSignal, ResolveHumanBlockerSignal, StartFeaturePlanningSignal,
    };

    #[derive(Default)]
    struct RecordingFeatureOrchestrator {
        started: Mutex<Vec<(WorkItemWorkflowInput, StartFeaturePlanningSignal)>>,
        stages_approved: Mutex<Vec<(String, ApproveFeatureStageSignal)>>,
        approved: Mutex<Vec<(String, ApproveFeaturePlanSignal)>>,
        changes_requested: Mutex<Vec<(String, RequestFeaturePlanChangesSignal)>>,
        blockers_resolved: Mutex<Vec<(String, ResolveHumanBlockerSignal)>>,
        child_merges: Mutex<Vec<(String, NotifyChildMergedSignal)>>,
        fail_next_blocker_signal: Mutex<bool>,
        /// Optional `(ledger, feature_id)` hook to simulate a fast worker verifying & resolving
        /// the blocker inside `signal_resolve_human_blocker` BEFORE HTTP returns (#16)!
        fast_worker_resolve_hook: Mutex<Option<(Arc<Mutex<RunsLedger>>, String)>>,
    }

    impl UiOrchestratorClient for RecordingFeatureOrchestrator {
        fn start_inception_workflow<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            Box::pin(async move { Ok(input.workitem_id) })
        }

        fn pick_inception_slug<'a>(
            &'a self,
            _workflow_id: String,
            _choice: String,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn start_feature_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            signal: StartFeaturePlanningSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.started.lock().unwrap().push((input, signal));
            Box::pin(async { Ok(()) })
        }

        fn signal_approve_feature_stage<'a>(
            &'a self,
            workflow_id: String,
            signal: ApproveFeatureStageSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.stages_approved
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Box::pin(async { Ok(()) })
        }

        fn signal_approve_feature_plan<'a>(
            &'a self,
            workflow_id: String,
            signal: ApproveFeaturePlanSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.approved.lock().unwrap().push((workflow_id, signal));
            Box::pin(async { Ok(()) })
        }

        fn signal_request_feature_plan_changes<'a>(
            &'a self,
            workflow_id: String,
            signal: RequestFeaturePlanChangesSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.changes_requested
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Box::pin(async { Ok(()) })
        }

        fn signal_resolve_human_blocker<'a>(
            &'a self,
            workflow_id: String,
            signal: ResolveHumanBlockerSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let mut should_fail = self.fail_next_blocker_signal.lock().unwrap();
            if *should_fail {
                *should_fail = false;
                return Box::pin(async { Err("temporal rpc unavailable".to_string()) });
            }
            let hook = self.fast_worker_resolve_hook.lock().unwrap().take();
            if let Some((ledger, feature_id)) = hook {
                let guard = ledger.lock().unwrap();
                let before = guard
                    .get_human_only_blocker(&signal.blocker_id)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    before.status,
                    tsf_policy::console_contracts::ConsoleHumanOnlyBlockerStatus::Verifying,
                    "SQLite MUST transition open -> verifying BEFORE signaling Temporal (#16)"
                );
                guard
                    .resolve_human_only_blocker(
                        &feature_id,
                        &signal.blocker_id,
                        "worker",
                        "verified on worker",
                        1_700_000_000_999,
                    )
                    .expect("fast worker resolves blocker during signal");
            }
            self.blockers_resolved
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Box::pin(async { Ok(()) })
        }

        fn signal_notify_child_merged<'a>(
            &'a self,
            workflow_id: String,
            signal: NotifyChildMergedSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.child_merges
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Box::pin(async { Ok(()) })
        }
    }

    #[derive(Default)]
    struct RecordingMergeTrigger {
        child_merges: Mutex<Vec<(String, NotifyChildMergedSignal)>>,
    }

    impl WebhookTriggerClient for RecordingMergeTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            _input: WorkItemWorkflowInput,
            _signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn signal_existing_workitem<'a>(
            &'a self,
            _workflow_id: String,
            _signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            Box::pin(async { Ok(false) })
        }

        fn signal_notify_child_merged<'a>(
            &'a self,
            workflow_id: String,
            signal: NotifyChildMergedSignal,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            self.child_merges
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Box::pin(async { Ok(true) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Mac Feature Wiring",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                1_700_000_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let orch = Arc::new(RecordingFeatureOrchestrator::default());
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_orchestrator(Arc::clone(&orch) as Arc<dyn UiOrchestratorClient>),
    );
    let router = tsf_bin::ui::build_console_router(Arc::clone(&state));

    async fn post_api(
        router: &axum::Router,
        token: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        static API_IDEMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let key = format!(
            "api-td-{}",
            API_IDEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("host", "127.0.0.1:7334")
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (st, serde_json::from_slice(&bytes).unwrap_or(json!({})))
    }

    // 1. POST /api/v1/features -> invokes `start_feature_workitem` with exact workflow ID & payloads.
    let (st_create, created) = post_api(
        &router,
        &remote_token,
        "/api/v1/features",
        json!({
            "project_id": "temporal-sdk-zig",
            "parent_issue_number": 505,
            "request": "Add streaming batch worker support",
            "involvement": "checkpoint"
        }),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "body: {created}");
    let feature_id = created["feature_id"].as_str().unwrap().to_string();
    let workitem_id = created["workitem_id"].as_str().unwrap().to_string();
    assert_eq!(
        workitem_id,
        tsf_policy::webhook::workitem_issue_workflow_id("mikeacjones", "temporal-sdk-zig", 505),
        "feature with parent_issue_number > 0 must use canonical issue-keyed workflow ID"
    );

    {
        let started = orch.started.lock().unwrap();
        assert_eq!(started.len(), 1);
        let (wf_input, start_sig) = &started[0];
        assert_eq!(wf_input.workitem_id, workitem_id);
        assert_eq!(wf_input.project_id, "temporal-sdk-zig");
        assert_eq!(wf_input.owner, "mikeacjones");
        assert_eq!(wf_input.repo, "temporal-sdk-zig");
        assert_eq!(wf_input.kind, WorkItemKind::Planning);
        assert_eq!(start_sig.feature_request.feature_id, feature_id);
        assert_eq!(start_sig.feature_request.parent_issue_number, 505);
        assert_eq!(start_sig.request_prompt, "Add streaming batch worker support");
    }

    // 2. POST /api/v1/features/{id}/approve-plan -> invokes `signal_approve_feature_plan`.
    let plan_sha = "sha256-plan-wiring-10";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: plan_sha.to_string(),
                    spec_summary_md: "## Spec ok".into(),
                    accepted_decisions: Vec::new(),
                    child_issue_numbers: vec![101, 102],
                    prerequisites: Vec::new(),
                    assumptions_and_risks: Vec::new(),
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_700_000_000_100,
            )
            .unwrap();
    }
    let (st_approve, approve_body) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{feature_id}/approve-plan"),
        json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "approved_child_issue_numbers": [101, 102]
        }),
    )
    .await;
    assert_eq!(st_approve, StatusCode::OK, "body: {approve_body}");
    {
        let approved = orch.approved.lock().unwrap();
        assert_eq!(approved.len(), 1);
        assert_eq!(approved[0].0, workitem_id);
        assert_eq!(approved[0].1.planning_revision, 1);
        assert_eq!(approved[0].1.plan_sha256, plan_sha);
        assert_eq!(approved[0].1.approved_child_issue_numbers, vec![101, 102]);
        assert!(approved[0].1.operator_login.is_some());
    }

    // 3. POST /api/v1/features/{id}/blockers/{bid}/resolve -> fails cleanly on Temporal 503 leaving
    //    blocker open, then succeeds on retry and invokes `signal_resolve_human_blocker`.
    let blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feature_id.clone(),
                workitem_id: workitem_id.clone(),
                kind: ConsoleHumanOnlyBlockerKind::DecisionRoundCapExceeded,
                summary: "Choose batch flush default".into(),
                required_action: "Confirm with confirm-batch-505".into(),
                verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                    confirmation_key: "confirm-batch-505".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_700_000_000_200,
            })
            .unwrap()
    };

    *orch.fail_next_blocker_signal.lock().unwrap() = true;
    let (st_blk_503, body_blk_503) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{feature_id}/blockers/{}/resolve", blk.blocker_id),
        json!({ "verification_note": "confirm-batch-505" }),
    )
    .await;
    assert_eq!(st_blk_503, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_blk_503["code"], "orchestrator_dispatch_failed");
    // #16: Failed Temporal signal MUST roll back SQLite `verifying -> open` cleanly!
    {
        let guard = ledger.lock().unwrap();
        let row = guard.get_human_only_blocker(&blk.blocker_id).unwrap().unwrap();
        assert_eq!(
            row.status,
            tsf_policy::console_contracts::ConsoleHumanOnlyBlockerStatus::Open,
            "503 signal failure must roll back verifying -> open"
        );
    }

    let (st_blk_ok, body_blk_ok) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{feature_id}/blockers/{}/resolve", blk.blocker_id),
        json!({ "verification_note": "confirm-batch-505" }),
    )
    .await;
    assert_eq!(st_blk_ok, StatusCode::OK, "body: {body_blk_ok}");
    // #16: With a live orchestrator wired, HTTP transitions SQLite to `verifying` (NOT `resolved`),
    // letting authoritative worker verification mark `resolved` or reopen `open`!
    assert_eq!(body_blk_ok["status"], "verifying");
    {
        let guard = ledger.lock().unwrap();
        let row = guard.get_human_only_blocker(&blk.blocker_id).unwrap().unwrap();
        assert_eq!(
            row.status,
            tsf_policy::console_contracts::ConsoleHumanOnlyBlockerStatus::Verifying
        );
    }
    {
        let resolved = orch.blockers_resolved.lock().unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0, workitem_id);
        assert_eq!(resolved[0].1.blocker_id, blk.blocker_id);
        assert_eq!(resolved[0].1.resolution_note, "confirm-batch-505");
        assert!(resolved[0].1.verification_passed);
        assert!(resolved[0].1.resolved_by_principal.is_some());
    }

    // 4. Merged PR webhook delivery triggers `signal_notify_child_merged` on the matching parent
    //    feature `WorkItemWorkflow`, while closed-unmerged / missing-sha / non-default-branch PRs do NOT.
    let merge_trigger = Arc::new(RecordingMergeTrigger::default());
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::clone(&merge_trigger) as Arc<dyn WebhookTriggerClient>,
    );

    // Negative 4a: closed but unmerged PR -> NO notify_child_merged
    let _ = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "deliv-unmerged-101".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "closed",
                "repository": {
                    "name": "temporal-sdk-zig",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "pull_request": {
                    "number": 210,
                    "merged": false,
                    "merge_commit_sha": null,
                    "body": "Fixes #101",
                    "head": { "ref": "tsf/issue-101-impl", "sha": "head101" },
                    "base": { "ref": "main", "sha": "base101" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_700_000_000_300,
        })
        .await
        .unwrap();
    assert!(merge_trigger.child_merges.lock().unwrap().is_empty());

    // Negative 4b: merged PR targeting non-default branch -> NO notify_child_merged
    let _ = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "deliv-nondefault-101".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "closed",
                "repository": {
                    "name": "temporal-sdk-zig",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "pull_request": {
                    "number": 211,
                    "merged": true,
                    "merge_commit_sha": "abcdef1234567890abcdef1234567890abcdef12",
                    "body": "Fixes #101",
                    "head": { "ref": "tsf/issue-101-impl", "sha": "head101" },
                    "base": { "ref": "develop", "sha": "base101" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_700_000_000_350,
        })
        .await
        .unwrap();
    assert!(merge_trigger.child_merges.lock().unwrap().is_empty());

    // Negative 4c: merged PR missing valid `merge_commit_sha` -> NO notify_child_merged
    let _ = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "deliv-nosha-101".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "closed",
                "repository": {
                    "name": "temporal-sdk-zig",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "pull_request": {
                    "number": 212,
                    "merged": true,
                    "merge_commit_sha": "",
                    "body": "Fixes #101",
                    "head": { "ref": "tsf/issue-101-impl", "sha": "head101" },
                    "base": { "ref": "main", "sha": "base101" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_700_000_000_380,
        })
        .await
        .unwrap();
    assert!(merge_trigger.child_merges.lock().unwrap().is_empty());

    // Positive 4d: merged PR targeting `main` with valid `merge_commit_sha` and `Fixes #101`
    // MUST trigger `notify_child_merged` on the matching parent feature `WorkItemWorkflow`!
    let outcome = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "deliv-merged-101".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "closed",
                "repository": {
                    "name": "temporal-sdk-zig",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "pull_request": {
                    "number": 213,
                    "merged": true,
                    "merge_commit_sha": "abcdef1234567890abcdef1234567890abcdef12",
                    "body": "Implement streaming batch worker\n\nFixes #101",
                    "head": { "ref": "feat/streaming-worker", "sha": "head101" },
                    "base": { "ref": "main", "sha": "base101" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_700_000_000_400,
        })
        .await
        .unwrap();
    assert!(
        matches!(outcome, WebhookProcessOutcome::Dispatched { .. }),
        "expected Dispatched outcome when parent feature workflow was signaled, got {outcome:?}"
    );
    {
        let merges = merge_trigger.child_merges.lock().unwrap();
        assert_eq!(merges.len(), 1);
        assert_eq!(merges[0].0, workitem_id);
        assert_eq!(
            merges[0].1,
            NotifyChildMergedSignal {
                child_issue_number: 101,
                pr_number: 213,
                merged_commit_sha: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                target_branch: Some("main".into()),
            }
        );
    }

    // 5. Unified CommandProbe verification via HTTP (shares canonical `CommandProbeKind` with Worker):
    //    `projects_toml_valid` passes; unknown probes fail closed with 409 `blocker_verification_failed`.
    let probe_ok_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feature_id.clone(),
                workitem_id: workitem_id.clone(),
                kind: ConsoleHumanOnlyBlockerKind::ExternalDashboardSetup,
                summary: "Verify projects.toml".into(),
                required_action: "Ensure projects.toml parses".into(),
                verification: serde_json::to_value(VerificationRequirement::CommandProbe {
                    description: "Validate projects.toml".into(),
                    probe_id: "projects_toml_valid".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_700_000_000_500,
            })
            .unwrap()
    };
    let (st_probe_ok, body_probe_ok) = post_api(
        &router,
        &remote_token,
        &format!(
            "/api/v1/features/{feature_id}/blockers/{}/resolve",
            probe_ok_blk.blocker_id
        ),
        json!({}),
    )
    .await;
    assert_eq!(st_probe_ok, StatusCode::OK, "body: {body_probe_ok}");

    let probe_bad_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feature_id.clone(),
                workitem_id: workitem_id.clone(),
                kind: ConsoleHumanOnlyBlockerKind::ExternalDashboardSetup,
                summary: "Unregistered probe".into(),
                required_action: "Must fail closed".into(),
                verification: serde_json::to_value(VerificationRequirement::CommandProbe {
                    description: "Unknown probe".into(),
                    probe_id: "not_in_allowlist".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_700_000_000_600,
            })
            .unwrap()
    };
    let (st_probe_bad, body_probe_bad) = post_api(
        &router,
        &remote_token,
        &format!(
            "/api/v1/features/{feature_id}/blockers/{}/resolve",
            probe_bad_blk.blocker_id
        ),
        json!({}),
    )
    .await;
    assert_eq!(st_probe_bad, StatusCode::CONFLICT, "body: {body_probe_bad}");
    assert_eq!(body_probe_bad["code"], "blocker_verification_failed");

    // 6. #14: Production stage-approval path (`POST /api/v1/features/{id}/approve-stage`) for
    //    `HandsOn` features signals `WorkItemWorkflow::approve_feature_stage`, while rejecting
    //    non-`HandsOn` features, invalid stages, and stale `planning_revision`.
    let (st_ho_create, ho_created) = post_api(
        &router,
        &remote_token,
        "/api/v1/features",
        json!({
            "project_id": "temporal-sdk-zig",
            "parent_issue_number": 506,
            "request": "Hands-on stage approval test",
            "involvement": "hands_on"
        }),
    )
    .await;
    assert_eq!(st_ho_create, StatusCode::CREATED, "body: {ho_created}");
    let ho_feature_id = ho_created["feature_id"].as_str().unwrap().to_string();
    let ho_workitem_id = ho_created["workitem_id"].as_str().unwrap().to_string();

    // Non-HandsOn feature (checkpoint `feature_id`) must reject stage approval with 409.
    let (st_non_ho, _) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{feature_id}/approve-stage"),
        json!({ "stage": "wayfinder", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_non_ho, StatusCode::CONFLICT);

    // Invalid stage name -> 400.
    let (st_bad_stage, _) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "decompose", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_bad_stage, StatusCode::BAD_REQUEST);

    // Stale planning_revision -> 409.
    let (st_stale_rev, _) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "wayfinder", "planning_revision": 99 }),
    )
    .await;
    assert_eq!(st_stale_rev, StatusCode::CONFLICT);

    // #16: Premature `wayfinder` & `spec` stage approvals BEFORE the workflow reaches
    // `awaiting_wayfinder_approval` / `awaiting_spec_approval` MUST fail closed 409 `stage_not_ready`!
    let (st_wf_early, body_wf_early) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "wayfinder", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_wf_early, StatusCode::CONFLICT, "body: {body_wf_early}");
    assert_eq!(body_wf_early["code"], "stage_not_ready");

    let (st_spec_early, body_spec_early) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "spec", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_spec_early, StatusCode::CONFLICT, "body: {body_spec_early}");
    assert_eq!(body_spec_early["code"], "stage_not_ready");
    assert!(orch.stages_approved.lock().unwrap().is_empty());

    // Once workflow enters `awaiting_wayfinder_approval`, `spec` STILL rejects 409 while
    // `wayfinder` succeeds 200 and signals Temporal (and a second immediate `wayfinder` rejects 409)!
    ledger
        .lock()
        .unwrap()
        .record_feature_planning_stage(
            &ho_feature_id,
            1,
            "awaiting_wayfinder_approval",
            1_700_000_000_650,
        )
        .unwrap();
    let (st_spec_still_early, body_spec_still_early) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "spec", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_spec_still_early, StatusCode::CONFLICT);
    assert_eq!(body_spec_still_early["code"], "stage_not_ready");

    let (st_wf_ok, body_wf_ok) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "wayfinder", "planning_revision": 1, "note": "wayfinder looks good" }),
    )
    .await;
    assert_eq!(st_wf_ok, StatusCode::OK, "body: {body_wf_ok}");
    let (st_wf_dup, body_wf_dup) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "wayfinder", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_wf_dup, StatusCode::CONFLICT);
    assert_eq!(body_wf_dup["code"], "stage_not_ready");

    // Once workflow enters `awaiting_spec_approval`, `GET /api/v1/features/{id}` exposes
    // `planning_stage: "awaiting_spec_approval"` on `FeatureDetailResponse` (Swift #18 parity),
    // and `spec` approval succeeds 200 cleanly!
    ledger
        .lock()
        .unwrap()
        .record_feature_planning_stage(
            &ho_feature_id,
            1,
            "awaiting_spec_approval",
            1_700_000_000_660,
        )
        .unwrap();
    let get_feat_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/features/{ho_feature_id}"))
        .header("authorization", format!("Bearer {remote_token}"))
        .header("host", "127.0.0.1:7334")
        .body(Body::empty())
        .unwrap();
    let get_feat_resp = router.clone().oneshot(get_feat_req).await.unwrap();
    assert_eq!(get_feat_resp.status(), StatusCode::OK);
    let get_feat_bytes = axum::body::to_bytes(get_feat_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let feat_detail: FeatureDetailResponse = serde_json::from_slice(&get_feat_bytes).unwrap();
    assert_eq!(
        feat_detail.planning_stage.as_deref(),
        Some("awaiting_spec_approval"),
        "GET /api/v1/features/{{id}} must expose planning_stage for hands_on stage progression"
    );
    let (st_spec_ok, body_spec_ok) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "spec", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(st_spec_ok, StatusCode::OK, "body: {body_spec_ok}");
    {
        let stages = orch.stages_approved.lock().unwrap();
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0].0, ho_workitem_id);
        assert_eq!(
            stages[0].1.stage,
            tsf_policy::feature::FeaturePlanningStage::Wayfinder
        );
        assert_eq!(stages[0].1.planning_revision, 1);
        assert_eq!(stages[0].1.note.as_deref(), Some("wayfinder looks good"));
        assert_eq!(stages[1].0, ho_workitem_id);
        assert_eq!(
            stages[1].1.stage,
            tsf_policy::feature::FeaturePlanningStage::SpecAuthoring
        );
        assert_eq!(stages[1].1.planning_revision, 1);
    }

    // 7. #17: `GET /api/v1/features/{id}` returns complete Spec §8.6 checkpoint data
    //    (`blocked_by_edges`, `verification_contracts`, `pending_impasses`) when synced!
    {
        let mut extras = serde_json::Map::new();
        extras.insert(
            "blocked_by_edges".into(),
            json!([{ "issue_number": 102, "node_slug": "t2", "blocked_by_issue_number": 101 }]),
        );
        extras.insert(
            "verification_contracts".into(),
            json!([{ "issue_number": 101, "node_slug": "t1", "title": "T1", "contract_sha256": "c1" }]),
        );
        extras.insert(
            "pending_impasses".into(),
            json!([{ "blocker_id": "blk-imp-1", "summary": "Arbiter impasse" }]),
        );
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint_with_details(
                &CheckpointPackageDto {
                    feature_id: ho_feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: "sha256-ho-complete".into(),
                    spec_summary_md: "## Complete Spec".into(),
                    accepted_decisions: Vec::new(),
                    child_issue_numbers: vec![101, 102],
                    prerequisites: Vec::new(),
                    assumptions_and_risks: Vec::new(),
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                Some(&extras),
                1_700_000_000_700,
            )
            .unwrap();
    }
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/features/{ho_feature_id}"))
        .header("authorization", format!("Bearer {remote_token}"))
        .header("host", "127.0.0.1:7334")
        .body(Body::empty())
        .unwrap();
    let get_resp = router.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = axum::body::to_bytes(get_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let get_body: Value = serde_json::from_slice(&get_bytes).unwrap();
    assert_eq!(
        get_body["checkpoint"]["blocked_by_edges"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        get_body["checkpoint"]["verification_contracts"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        get_body["checkpoint"]["pending_impasses"].as_array().unwrap().len(),
        1
    );

    // #13: Once a pending checkpoint exists for `ho_feature_id` rev 1, `approve-stage` MUST reject 409!
    let (st_stage_after_cp, _) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/features/{ho_feature_id}/approve-stage"),
        json!({ "stage": "spec", "planning_revision": 1 }),
    )
    .await;
    assert_eq!(
        st_stage_after_cp,
        StatusCode::CONFLICT,
        "approve-stage must reject 409 once pending checkpoint is compiled"
    );

    // #16: Fast worker resolving SQLite `verifying -> resolved` DURING `signal_resolve_human_blocker`
    // MUST NOT fail HTTP with 409 or clobber SQLite back to `verifying`!
    let fast_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feature_id.clone(),
                workitem_id: workitem_id.clone(),
                kind: ConsoleHumanOnlyBlockerKind::ExternalDashboardSetup,
                summary: "Fast worker race test".into(),
                required_action: "Confirm fast-race-key".into(),
                verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                    confirmation_key: "fast-race-key".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_700_000_000_800,
            })
            .unwrap()
    };
    *orch.fast_worker_resolve_hook.lock().unwrap() = Some((Arc::clone(&ledger), feature_id.clone()));
    let (st_fast_ok, body_fast_ok) = post_api(
        &router,
        &remote_token,
        &format!(
            "/api/v1/features/{feature_id}/blockers/{}/resolve",
            fast_blk.blocker_id
        ),
        json!({ "verification_note": "fast-race-key" }),
    )
    .await;
    assert_eq!(st_fast_ok, StatusCode::OK, "body: {body_fast_ok}");
    {
        let guard = ledger.lock().unwrap();
        let row = guard
            .get_human_only_blocker(&fast_blk.blocker_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.status,
            tsf_policy::console_contracts::ConsoleHumanOnlyBlockerStatus::Resolved,
            "HTTP must NEVER overwrite fast worker's Resolved status back to Verifying!"
        );
    }

    // 8. #15: Idempotent `POST /api/v1/features` retry checks `RunsLedger` BEFORE invoking
    //    `gh_operator` so retries never create duplicate GitHub parent issues!
    struct CountingFailingGhOperator {
        verify_calls: std::sync::atomic::AtomicUsize,
    }
    impl tsf_adapters::gh_operator::OperatorGitHubClient for CountingFailingGhOperator {
        fn verify_operator_identity(
            &self,
        ) -> Result<String, tsf_adapters::gh_operator::GhOperatorError> {
            self.verify_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(tsf_adapters::gh_operator::GhOperatorError::CommandFailed {
                method: "POST".into(),
                endpoint: "issues".into(),
                code: 1,
                stderr: "must NOT invoke gh_operator on idempotent retry".into(),
            })
        }
        fn fetch_issue_state(
            &self,
            _owner: &str,
            _repo: &str,
            _issue_number: u64,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorIssueSnapshot,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unimplemented!()
        }
        fn fetch_pull_request_state(
            &self,
            _owner: &str,
            _repo: &str,
            _pr_number: u64,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorPullRequestSnapshot,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unimplemented!()
        }
        fn post_issue_comment(
            &self,
            _owner: &str,
            _repo: &str,
            _issue_number: u64,
            _body: &str,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorCommentReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unimplemented!()
        }
        fn promote_intake_to_ready(
            &self,
            _owner: &str,
            _repo: &str,
            _issue_number: u64,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorLabelPromotionReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unimplemented!()
        }
        fn submit_pull_request_review(
            &self,
            _req: &tsf_adapters::gh_operator::OperatorPrReviewRequest,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorPrReviewReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unimplemented!()
        }
        fn merge_pull_request(
            &self,
            _req: &tsf_adapters::gh_operator::OperatorPrMergeRequest,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorPrMergeReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unimplemented!()
        }
    }
    let counting_gh = Arc::new(CountingFailingGhOperator {
        verify_calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let state_with_gh = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_orchestrator(Arc::clone(&orch) as Arc<dyn UiOrchestratorClient>)
        .with_gh_operator(Arc::clone(&counting_gh) as Arc<dyn tsf_adapters::gh_operator::OperatorGitHubClient>),
    );
    let router_with_gh = tsf_bin::ui::build_console_router(state_with_gh);

    // First create with explicit parent issue #507 + Idempotency-Key.
    let first_idem_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/features")
        .header("authorization", format!("Bearer {remote_token}"))
        .header("host", "127.0.0.1:7334")
        .header("content-type", "application/json")
        .header("idempotency-key", "idem-no-dup-gh-507")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "project_id": "temporal-sdk-zig",
                "parent_issue_number": 507,
                "request": "Idempotent feature parent check",
                "involvement": "checkpoint"
            }))
            .unwrap(),
        ))
        .unwrap();
    let first_idem_resp = router_with_gh.clone().oneshot(first_idem_req).await.unwrap();
    assert_eq!(first_idem_resp.status(), StatusCode::CREATED);
    let first_idem_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(first_idem_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();

    // Retry with SAME Idempotency-Key and OMITTED `parent_issue_number`: MUST return existing
    // feature WITHOUT calling `gh_operator` to create a duplicate GitHub issue!
    let retry_idem_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/features")
        .header("authorization", format!("Bearer {remote_token}"))
        .header("host", "127.0.0.1:7334")
        .header("content-type", "application/json")
        .header("idempotency-key", "idem-no-dup-gh-507")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "project_id": "temporal-sdk-zig",
                "request": "Idempotent feature parent check",
                "involvement": "checkpoint"
            }))
            .unwrap(),
        ))
        .unwrap();
    let retry_idem_resp = router_with_gh.clone().oneshot(retry_idem_req).await.unwrap();
    assert_eq!(retry_idem_resp.status(), StatusCode::CREATED);
    let retry_idem_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(retry_idem_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(retry_idem_body["feature_id"], first_idem_body["feature_id"]);
    assert_eq!(retry_idem_body["parent_issue_number"], 507);
    assert_eq!(
        counting_gh
            .verify_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "idempotent retry must NEVER invoke gh_operator to create a duplicate parent issue"
    );

    // Mismatched payload reusing same Idempotency-Key MUST fail closed 409 WITHOUT invoking gh_operator!
    let conflict_idem_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/features")
        .header("authorization", format!("Bearer {remote_token}"))
        .header("host", "127.0.0.1:7334")
        .header("content-type", "application/json")
        .header("idempotency-key", "idem-no-dup-gh-507")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "project_id": "temporal-sdk-zig",
                "request": "Different feature body reusing key",
                "involvement": "checkpoint"
            }))
            .unwrap(),
        ))
        .unwrap();
    let conflict_idem_resp = router_with_gh.clone().oneshot(conflict_idem_req).await.unwrap();
    assert_eq!(conflict_idem_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        counting_gh
            .verify_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // #9: Concurrent `POST /api/v1/features` requests with the SAME `Idempotency-Key` and
    // omitted `parent_issue_number` claim SQLite (`BEGIN IMMEDIATE`) FIRST so AT MOST ONE
    // winning creator invokes `gh_operator` AND starts Temporal — a losing concurrent claimant
    // observing `parent_issue_number == 0` returns 201 immediately WITHOUT starting a racing
    // Temporal workflow!
    let started_before_concurrent = orch.started.lock().unwrap().len();
    let make_concurrent_req = || {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/features")
            .header("authorization", format!("Bearer {remote_token}"))
            .header("host", "127.0.0.1:7334")
            .header("content-type", "application/json")
            .header("idempotency-key", "idem-concurrent-single-gh-claim")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "project_id": "temporal-sdk-zig",
                    "request": "Concurrent feature creation single GitHub claim",
                    "involvement": "checkpoint"
                }))
                .unwrap(),
            ))
            .unwrap()
    };
    let (r1, r2) = tokio::join!(
        router_with_gh.clone().oneshot(make_concurrent_req()),
        router_with_gh.clone().oneshot(make_concurrent_req()),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_eq!(r1.status(), StatusCode::CREATED);
    assert_eq!(r2.status(), StatusCode::CREATED);
    let b1: Value = serde_json::from_slice(
        &axum::body::to_bytes(r1.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let b2: Value = serde_json::from_slice(
        &axum::body::to_bytes(r2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(b1["feature_id"], b2["feature_id"]);
    assert_eq!(
        counting_gh
            .verify_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "orchestrated POST /api/v1/features delegates parent creation solely to Temporal EnsureFeatureParentIssue (zero HTTP-vs-worker race)"
    );
    assert_eq!(
        orch.started.lock().unwrap().len(),
        started_before_concurrent + 1,
        "losing concurrent claimant with parent_issue_number == 0 must NOT start a racing Temporal workflow"
    );

    // #17: Concurrent blocker verification fencing (`open -> verifying` strictly fenced with 409)
    //      AND post-bootstrap B5 guard (`503 temporal_required` when orchestrator is None)!
    let fenced_blk = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feature_id.clone(),
                workitem_id: workitem_id.clone(),
                kind: ConsoleHumanOnlyBlockerKind::ExternalDashboardSetup,
                summary: "Concurrent verifying fence test".into(),
                required_action: "Confirm fence-key".into(),
                verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                    confirmation_key: "fence-key".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_700_000_000_900,
            })
            .unwrap()
    };
    {
        let guard = ledger.lock().unwrap();
        guard
            .mark_human_only_blocker_verifying(&feature_id, &fenced_blk.blocker_id, "mikeacjones", "ok")
            .expect("first open -> verifying succeeds");
        let second = guard.mark_human_only_blocker_verifying(
            &feature_id,
            &fenced_blk.blocker_id,
            "mikeacjones",
            "ok",
        );
        assert!(
            matches!(second, Err(tsf_adapters::ledger_sessions::SessionLedgerError::Conflict(_))),
            "second concurrent verifying transition must fail with Conflict, got {second:?}"
        );
    }
    let (st_verifying_409, body_verifying_409) = post_api(
        &router,
        &remote_token,
        &format!(
            "/api/v1/features/{feature_id}/blockers/{}/resolve",
            fenced_blk.blocker_id
        ),
        json!({ "verification_note": "fence-key" }),
    )
    .await;
    assert_eq!(
        st_verifying_409,
        StatusCode::CONFLICT,
        "HTTP resolve on already-verifying blocker must return 409: {body_verifying_409}"
    );

    // Reopen works ONLY on `verifying`, never on `resolved`!
    {
        let guard = ledger.lock().unwrap();
        let reopened = guard
            .reopen_human_only_blocker_after_failed_verification(&feature_id, &fenced_blk.blocker_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            reopened.status,
            tsf_policy::console_contracts::ConsoleHumanOnlyBlockerStatus::Open
        );
    }

    // Post-bootstrap B5 (`host.toml` present) with `orchestrator: None` MUST return 503
    // `temporal_required` instead of marking the blocker resolved in SQLite without Temporal!
    let b5_tmp = tempfile::tempdir().unwrap();
    std::fs::write(b5_tmp.path().join("host.toml"), "host_name = \"b5-host\"\n").unwrap();
    let state_b5_no_orch = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(b5_tmp.path().to_path_buf()),
    );
    let router_b5_no_orch = tsf_bin::ui::build_console_router(state_b5_no_orch);
    let (st_b5_503, body_b5_503) = post_api(
        &router_b5_no_orch,
        &remote_token,
        &format!(
            "/api/v1/features/{feature_id}/blockers/{}/resolve",
            fenced_blk.blocker_id
        ),
        json!({ "verification_note": "fence-key" }),
    )
    .await;
    assert_eq!(st_b5_503, StatusCode::SERVICE_UNAVAILABLE, "body: {body_b5_503}");
    assert_eq!(body_b5_503["code"], "temporal_required");
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_human_only_blocker(&fenced_blk.blocker_id)
            .unwrap()
            .unwrap()
            .status,
        tsf_policy::console_contracts::ConsoleHumanOnlyBlockerStatus::Open,
        "post-B5 blocker must remain Open when Temporal is unavailable"
    );
}

#[tokio::test]
async fn live_session_turn_dispatcher_routes_disposable_turns_to_temporal_and_keeps_bootstrap_local()
{
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tsf_adapters::session_runtime::{
        ExecuteTurnAttemptOutput, ExecuteTurnAttemptRequest, InteractiveSessionRuntime,
        SessionRuntimeError, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_bin::ui::{
        InteractiveTurnWorkflowClient, LiveSessionTurnDispatcher, SessionTurnDispatcher,
    };
    use tsf_policy::capacity::CliSlotKind;
    use tsf_policy::config::RunnerPool;
    use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile};
    use tsf_workflows::session_turn::{InteractiveTurnWorkflowInput, session_turn_workflow_id};

    #[derive(Default)]
    struct StubTemporalTurnClient {
        started: Mutex<Vec<InteractiveTurnWorkflowInput>>,
        interrupted: Mutex<Vec<(String, String)>>,
        signal_found: AtomicBool,
    }

    impl InteractiveTurnWorkflowClient for StubTemporalTurnClient {
        fn start_turn_workflow<'a>(
            &'a self,
            input: InteractiveTurnWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.started.lock().unwrap().push(input);
            Box::pin(async { Ok(()) })
        }

        fn signal_interrupt_turn<'a>(
            &'a self,
            workflow_id: &'a str,
            reason: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            self.interrupted
                .lock()
                .unwrap()
                .push((workflow_id.to_string(), reason.to_string()));
            let found = self.signal_found.load(Ordering::Acquire);
            Box::pin(async move { Ok(found) })
        }
    }

    struct StubLocalExecutor {
        executed: Arc<Mutex<Vec<ExecuteTurnAttemptRequest>>>,
        killed: Arc<Mutex<Vec<String>>>,
        hold_open: Arc<AtomicBool>,
    }

    impl SessionTurnExecutor for StubLocalExecutor {
        fn execute_attempt<'a>(
            &'a self,
            req: ExecuteTurnAttemptRequest,
            cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.executed.lock().unwrap().push(req);
            let hold = self.hold_open.load(Ordering::Acquire);
            Box::pin(async move {
                if hold {
                    while !cancel.is_cancelled() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    return Ok(ExecuteTurnAttemptOutput {
                        interrupted: true,
                        ..Default::default()
                    });
                }
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: vec![
                        r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_boot_1","model":"gpt-6.3-astra"}}"#.into(),
                        r#"{"jsonrpc":"2.0","method":"item/completed","params":{"item":{"id":"m1","type":"agentMessage","text":"ok"}}}"#.into(),
                        r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into(),
                    ],
                    exit_code: Some(0),
                    ..Default::default()
                })
            })
        }

        fn kill_container<'a>(
            &'a self,
            container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.killed.lock().unwrap().push(container_name.to_string());
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let local_executed = Arc::new(Mutex::new(Vec::new()));
    let local_killed = Arc::new(Mutex::new(Vec::new()));
    let hold_open = Arc::new(AtomicBool::new(false));
    let runtime = Arc::new(InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(StubLocalExecutor {
            executed: Arc::clone(&local_executed),
            killed: Arc::clone(&local_killed),
            hold_open: Arc::clone(&hold_open),
        }),
    ));
    let temporal = Arc::new(StubTemporalTurnClient {
        started: Mutex::new(Vec::new()),
        interrupted: Mutex::new(Vec::new()),
        signal_found: AtomicBool::new(true),
    });
    let dispatcher = Arc::new(
        LiveSessionTurnDispatcher::new(Arc::clone(&runtime))
            .with_temporal_client(Arc::clone(&temporal) as Arc<dyn InteractiveTurnWorkflowClient>),
    );

    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Mac Session Dispatch",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                1_700_000_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_session_dispatcher(Arc::clone(&dispatcher) as Arc<dyn SessionTurnDispatcher>),
    );
    let router = tsf_bin::ui::build_console_router(Arc::clone(&state));

    async fn post_api(
        router: &axum::Router,
        token: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        static API_IDEMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let key = format!(
            "api-td-{}",
            API_IDEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("host", "127.0.0.1:7334")
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (st, serde_json::from_slice(&bytes).unwrap_or(json!({})))
    }

    // 1. Create a DisposableRunner `project_assist` session & submit a turn over HTTP.
    let (st_create, body_create) = post_api(
        &router,
        &remote_token,
        "/api/v1/sessions",
        json!({
            "profile": "project_assist",
            "project_id": "demo-project",
            "title": "Temporal Turn Dispatch"
        }),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "body: {body_create}");
    let sid = body_create["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rev = body_create["session"]["writer_revision"].as_i64().unwrap();

    // 1a. Invalid harness (`claude` without opt-in) is synchronously rejected BEFORE Temporal dispatch.
    let (st_bad, body_bad) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/sessions/{sid}/turns"),
        json!({
            "prompt": "reject me",
            "harness": "claude",
            "writer_revision": rev
        }),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST, "body: {body_bad}");
    assert!(temporal.started.lock().unwrap().is_empty());

    // 1b. Valid `project_assist` DisposableRunner turn dispatches to Temporal `InteractiveTurnWorkflow`
    //     at `session-turn/<sid>/<tid>` with `CliSlotKind::Agy`, `RunnerPool::LinuxStandard`,
    //     and ZERO local in-process runtime slots consumed.
    let (st_turn, body_turn) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/sessions/{sid}/turns"),
        json!({
            "prompt": "summarize factory health",
            "harness": "agy",
            "writer_revision": rev
        }),
    )
    .await;
    assert_eq!(st_turn, StatusCode::ACCEPTED, "body: {body_turn}");
    let tid = body_turn["turn"]["turn_id"].as_str().unwrap().to_string();
    {
        let started = temporal.started.lock().unwrap();
        assert_eq!(started.len(), 1);
        assert_eq!(started[0].session_id, sid);
        assert_eq!(started[0].turn_id, tid);
        assert_eq!(started[0].project_id.as_deref(), Some("demo-project"));
        assert_eq!(started[0].profile, SessionProfile::ProjectAssist);
        assert_eq!(
            started[0].execution_mode,
            SessionExecutionMode::DisposableRunner
        );
        assert_eq!(started[0].pool, RunnerPool::LinuxStandard);
        assert_eq!(started[0].cli_slot, CliSlotKind::Agy);
        assert_eq!(started[0].max_duration_secs, None);
    }
    assert_eq!(
        runtime.active_turn_count(),
        0,
        "Temporal-dispatched turns must not leak local runtime slots"
    );
    assert!(local_executed.lock().unwrap().is_empty());

    // 1c. `POST /api/v1/sessions/{sid}/interrupt` signals `InteractiveTurnWorkflow::interrupt_turn`.
    let (st_int, body_int) = post_api(
        &router,
        &remote_token,
        &format!("/api/v1/sessions/{sid}/interrupt"),
        json!({
            "writer_revision": rev,
            "reason": "operator_clicked_stop"
        }),
    )
    .await;
    assert_eq!(st_int, StatusCode::OK, "body: {body_int}");
    {
        let signals = temporal.interrupted.lock().unwrap();
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].0, session_turn_workflow_id(&sid, &tid));
        assert_eq!(signals[0].1, "operator_clicked_stop");
    }

    // 2. Post-bootstrap `BootstrapContainer` (`host_onboarding`) MUST ALSO route through
    //    `InteractiveTurnWorkflow` when Temporal IS wired so P3 capacity admission is NEVER bypassed (#8)!
    let (boot_sid, boot_tid) = {
        let guard = ledger.lock().unwrap();
        let (sess, _att) = guard
            .create_interactive_session(
                &tsf_adapters::ledger_sessions::CreateSessionParams {
                    profile: SessionProfile::HostOnboarding,
                    project_id: None,
                    repo: None,
                    pinned_sha: None,
                    workitem_id: None,
                    title: "Post-Bootstrap Host".into(),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::BootstrapContainer,
                    created_by_device: "dev_local".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("boot-sess-1".into()),
                    now_ms: 1_700_000_001_000,
                },
            )
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local".into(),
                idempotency_key: "boot-turn-1".into(),
                prompt: "bootstrap host".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: sess.writer_revision,
                now_ms: 1_700_000_001_100,
            })
            .unwrap();
        (sess.session_id, turn.turn_id)
    };

    dispatcher
        .dispatch_turn(tsf_bin::ui::DispatchSessionTurnRequest {
            session_id: boot_sid.clone(),
            turn_id: boot_tid.clone(),
            project_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "bootstrap host".into(),
        })
        .await
        .expect("post-bootstrap host_onboarding turn dispatched to Temporal");

    {
        let started = temporal.started.lock().unwrap();
        assert_eq!(
            started.len(),
            2,
            "post-bootstrap host_onboarding MUST route through InteractiveTurnWorkflow when Temporal is live (#8)"
        );
        assert_eq!(started[1].session_id, boot_sid);
        assert_eq!(started[1].turn_id, boot_tid);
        assert_eq!(started[1].profile, SessionProfile::HostOnboarding);
        assert_eq!(started[1].execution_mode, SessionExecutionMode::BootstrapContainer);
        assert_eq!(started[1].cli_slot, CliSlotKind::Codex);
    }

    // 3. When Temporal is genuinely unavailable (pre-Temporal B0–B4) AND fail-closed helper mode
    //    (`with_require_temporal_for_disposable_runner(true)`) is enabled:
    //    - `BootstrapContainer` runs locally on `InteractiveSessionRuntime`
    //    - `DisposableRunner` fails closed with `TemporalRequired` (503 `temporal_required`)!
    hold_open.store(true, Ordering::Release);
    let pre_temporal_dispatcher = Arc::new(
        LiveSessionTurnDispatcher::new(Arc::clone(&runtime))
            .with_require_temporal_for_disposable_runner(true),
    );
    let pre_temporal_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_session_dispatcher(
            Arc::clone(&pre_temporal_dispatcher) as Arc<dyn SessionTurnDispatcher>,
        ),
    );
    let pre_temporal_router = tsf_bin::ui::build_console_router(Arc::clone(&pre_temporal_state));

    // 3a. DisposableRunner without Temporal MUST fail closed with 503 `temporal_required`!
    let (st_no_temp, body_no_temp) = post_api(
        &pre_temporal_router,
        &remote_token,
        &format!("/api/v1/sessions/{sid}/turns"),
        json!({
            "prompt": "must fail closed without Temporal",
            "harness": "agy",
            "writer_revision": rev
        }),
    )
    .await;
    assert_eq!(st_no_temp, StatusCode::SERVICE_UNAVAILABLE, "body: {body_no_temp}");
    assert_eq!(body_no_temp["code"], "temporal_required");

    // 3b. Pre-Temporal `BootstrapContainer` executes locally and cleans up on `/interrupt`.
    let (pre_sid, pre_tid) = {
        let guard = ledger.lock().unwrap();
        let (sess, _att) = guard
            .create_interactive_session(
                &tsf_adapters::ledger_sessions::CreateSessionParams {
                    profile: SessionProfile::HostOnboarding,
                    project_id: None,
                    repo: None,
                    pinned_sha: None,
                    workitem_id: None,
                    title: "Pre-Temporal Bootstrap".into(),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::BootstrapContainer,
                    created_by_device: "dev_local".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("pre-boot-sess-1".into()),
                    now_ms: 1_700_000_002_000,
                },
            )
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local".into(),
                idempotency_key: "pre-boot-turn-1".into(),
                prompt: "bootstrap before temporal".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: sess.writer_revision,
                now_ms: 1_700_000_002_100,
            })
            .unwrap();
        (sess.session_id, turn.turn_id)
    };
    pre_temporal_dispatcher
        .dispatch_turn(tsf_bin::ui::DispatchSessionTurnRequest {
            session_id: pre_sid.clone(),
            turn_id: pre_tid.clone(),
            project_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "bootstrap before temporal".into(),
        })
        .await
        .expect("pre-temporal BootstrapContainer turn dispatched locally");
    assert!(
        runtime
            .active_turn_workflow_id(&pre_sid, &pre_tid)
            .is_some(),
        "pre-Temporal BootstrapContainer turn must execute on local runtime"
    );
    let interrupted_local = pre_temporal_dispatcher
        .interrupt_turn(&pre_sid, Some(&pre_tid), "bootstrap_stop")
        .await
        .expect("local interrupt succeeded");
    assert!(interrupted_local);
    assert!(
        !local_killed.lock().unwrap().is_empty(),
        "local container kill must be invoked on pre-Temporal interrupt"
    );
}

#[tokio::test]
async fn session_close_and_interrupt_survive_ingress_restart_and_surface_temporal_signal_errors() {
    use std::future::Future;
    use std::pin::Pin;
    use tsf_adapters::ledger_sessions::CreateSessionParams;
    use tsf_adapters::session_runtime::{
        ExecuteTurnAttemptOutput, ExecuteTurnAttemptRequest, InteractiveSessionRuntime,
        SessionRuntimeError, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_bin::ui::{
        InteractiveTurnWorkflowClient, LiveSessionTurnDispatcher, SessionTurnDispatcher,
    };
    use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile, SessionState};
    use tsf_workflows::session_turn::{InteractiveTurnWorkflowInput, session_turn_workflow_id};

    struct ToggleErrorTemporalClient {
        mode: Mutex<Result<bool, String>>,
        signaled: Mutex<Vec<(String, String)>>,
    }

    impl InteractiveTurnWorkflowClient for ToggleErrorTemporalClient {
        fn start_turn_workflow<'a>(
            &'a self,
            _input: InteractiveTurnWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn signal_interrupt_turn<'a>(
            &'a self,
            workflow_id: &'a str,
            reason: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            self.signaled
                .lock()
                .unwrap()
                .push((workflow_id.to_string(), reason.to_string()));
            let res = self.mode.lock().unwrap().clone();
            Box::pin(async move { res })
        }
    }

    struct NoopExecutor;
    impl SessionTurnExecutor for NoopExecutor {
        fn execute_attempt<'a>(
            &'a self,
            _req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(ExecuteTurnAttemptOutput::default()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let remote_dev = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Restart Test Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                now_ms,
            )
            .unwrap()
    };
    let token = remote_dev.raw_token.to_string();

    // Seed an active session + queued turn directly in SQLite (simulating an ingress restart
    // where LiveSessionTurnDispatcher's in-memory `temporal_turns` map is completely EMPTY!).
    let (sid, tid, writer_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo-project".into()),
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Ingress Restart Test".into(),
                created_by_device: remote_dev.device.device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("restart-sess-1".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: remote_dev.device.device_id.clone(),
                idempotency_key: "restart-turn-1".into(),
                prompt: "still running across restart".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, turn.turn_id, att.writer_revision)
    };

    let temporal = Arc::new(ToggleErrorTemporalClient {
        mode: Mutex::new(Err("temporal gRPC transport unavailable".into())),
        signaled: Mutex::new(Vec::new()),
    });
    let runtime = Arc::new(InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        tmp.path(),
        Arc::new(NoopExecutor),
    ));
    let dispatcher = Arc::new(
        LiveSessionTurnDispatcher::new(runtime)
            .with_temporal_client(Arc::clone(&temporal) as Arc<dyn InteractiveTurnWorkflowClient>),
    );
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_session_dispatcher(dispatcher as Arc<dyn SessionTurnDispatcher>),
    );
    let router = tsf_bin::ui::build_console_router(state);

    let send_post = |uri: String, body: Value| {
        let router = router.clone();
        let token = token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("host", "127.0.0.1:7334")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (st, serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({})))
        }
    };

    // 1. `/interrupt` when Temporal returns a transport error MUST return 503 AND leave the
    //    turn active in SQLite so retries work (#9)!
    let (st_int_err, body_int_err) = send_post(
        format!("/api/v1/sessions/{sid}/interrupt"),
        json!({ "writer_revision": writer_rev, "reason": "stop_now" }),
    )
    .await;
    assert_eq!(st_int_err, StatusCode::SERVICE_UNAVAILABLE, "body: {body_int_err}");
    assert_eq!(body_int_err["code"], "interrupt_signal_failed");
    assert!(
        ledger.lock().unwrap().get_active_turn(&sid).unwrap().is_some(),
        "failed Temporal interrupt MUST NOT falsely clear active turn in SQLite"
    );

    // 2. `/close` when Temporal returns a transport error MUST discover the active turn from
    //    SQLite (even with empty in-memory map!), attempt to signal `session-turn/{sid}/{tid}`,
    //    return 503, and MUST NOT falsely transition the session to `closed` (#9)!
    let (st_close_err, body_close_err) = send_post(
        format!("/api/v1/sessions/{sid}/close"),
        json!({ "writer_revision": writer_rev, "reason": "done" }),
    )
    .await;
    assert_eq!(st_close_err, StatusCode::SERVICE_UNAVAILABLE, "body: {body_close_err}");
    assert_eq!(body_close_err["code"], "close_interrupt_failed");
    {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        assert_ne!(
            sess.state,
            SessionState::Closed,
            "session MUST NOT be marked closed while Temporal interrupt signal failed"
        );
        let signals = temporal.signaled.lock().unwrap();
        let expected_wf = session_turn_workflow_id(&sid, &tid);
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0], (expected_wf.clone(), "stop_now".into()));
        assert_eq!(signals[1], (expected_wf, "session_closed".into()));
    }

    // 3. When Temporal succeeds (`Ok(true)`), `/close` signals Temporal AND transitions to Closed (200 OK).
    *temporal.mode.lock().unwrap() = Ok(true);
    let (st_close_ok, body_close_ok) = send_post(
        format!("/api/v1/sessions/{sid}/close"),
        json!({ "writer_revision": writer_rev, "reason": "done" }),
    )
    .await;
    assert_eq!(st_close_ok, StatusCode::OK, "body: {body_close_ok}");
    assert_eq!(body_close_ok["state"], "closed");
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_interactive_session(&sid)
            .unwrap()
            .unwrap()
            .state,
        SessionState::Closed
    );

    // 4. Temporal `NotFound` (`Ok(false)`) on `/interrupt` succeeds cleanly (200 OK) without 503.
    let (sid2, _tid2, rev2) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo-project".into()),
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "NotFound OK Test".into(),
                created_by_device: remote_dev.device.device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("restart-sess-2".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: remote_dev.device.device_id.clone(),
                idempotency_key: "restart-turn-2".into(),
                prompt: "already completed wf".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: now_ms + 30,
            })
            .unwrap();
        (sess.session_id, turn.turn_id, att.writer_revision)
    };
    *temporal.mode.lock().unwrap() = Ok(false);
    let (st_nf, _) = send_post(
        format!("/api/v1/sessions/{sid2}/interrupt"),
        json!({ "writer_revision": rev2, "reason": "already_done" }),
    )
    .await;
    assert_eq!(st_nf, StatusCode::OK);
}

#[tokio::test]
async fn session_mutations_require_client_supplied_idempotency_key() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let remote_dev = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Idemp Test Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                1_700_000_000_000,
            )
            .unwrap()
    };
    let token = remote_dev.raw_token.to_string();
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf()),
    );
    let router = tsf_bin::ui::build_console_router(state);

    let call = |uri: String, idemp: Option<&str>, body: Value| {
        let router = router.clone();
        let token = token.clone();
        let idemp = idemp.map(str::to_string);
        async move {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("host", "127.0.0.1:7334")
                .header("content-type", "application/json");
            if let Some(k) = idemp {
                b = b.header("idempotency-key", k);
            }
            let req = b
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (st, serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({})))
        }
    };

    // 1. POST /api/v1/sessions rejects missing or blank Idempotency-Key with 400 `idempotency_key_required`.
    for bad_key in [None, Some("   ")] {
        let (st, body) = call(
            "/api/v1/sessions".into(),
            bad_key,
            json!({ "profile": "project_assist", "title": "No Key" }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["code"], "idempotency_key_required");
    }

    // Create a valid session with explicit Idempotency-Key.
    let (st_ok, created) = call(
        "/api/v1/sessions".into(),
        Some("idem-sess-req-1"),
        json!({ "profile": "project_assist", "title": "Has Key" }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::CREATED);
    let sid = created["session"]["session_id"].as_str().unwrap().to_string();
    let rev = created["writer_lease"]["writer_revision"].as_i64().unwrap();

    // 2. POST /api/v1/sessions/{id}/turns rejects missing or blank Idempotency-Key with 400.
    for bad_key in [None, Some("  ")] {
        let (st, body) = call(
            format!("/api/v1/sessions/{sid}/turns"),
            bad_key,
            json!({ "prompt": "Hello", "writer_revision": rev }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["code"], "idempotency_key_required");
    }

    // 3. POST /api/v1/sessions/{id}/approvals/{aid} rejects missing or blank Idempotency-Key with 400.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (_, manifest) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "workitem.create_issue".into(),
                target: "project:demo".into(),
                base_sha: None,
                diff_text: None,
                canonical_payload: r#"{"title":"x"}"#.into(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Test approval".into(),
                authorized_principal: format!("device:{}", remote_dev.device.device_id),
                required_authority: RequiredAuthority::AnyPaired,
                now_ms,
            })
            .unwrap()
    };
    for bad_key in [None, Some("")] {
        let (st, body) = call(
            format!("/api/v1/sessions/{sid}/approvals/{}", manifest.approval_id),
            bad_key,
            json!({
                "decision": "deny",
                "expected_nonce": manifest.nonce,
                "expected_diff_sha256": manifest.diff_sha256,
                "writer_revision": rev
            }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["code"], "idempotency_key_required");
    }
}

#[tokio::test]
async fn session_interrupt_and_close_fence_active_turn_ids_against_concurrent_new_turn() {
    use std::future::Future;
    use std::pin::Pin;
    use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
    use tsf_bin::ui::{
        DispatchSessionTurnRequest, SessionTurnDispatchError, SessionTurnDispatcher,
    };
    use tsf_policy::console_contracts::{
        SessionExecutionMode, SessionProfile, SessionState, SessionTurnState,
    };

    /// Dispatcher hook simulating the exact race window (#7): while signaling `turn_A`, `turn_A`
    /// finishes and a brand-new `turn_B` is submitted in SQLite before `/interrupt` or `/close`
    /// commits its SQLite transaction!
    struct RacingTurnSwapDispatcher {
        ledger: Arc<Mutex<RunsLedger>>,
        device_id: String,
        writer_revision: i64,
        next_replacement: Mutex<Option<(String, String)>>,
    }

    impl SessionTurnDispatcher for RacingTurnSwapDispatcher {
        fn dispatch_turn<'a>(
            &'a self,
            _req: DispatchSessionTurnRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), SessionTurnDispatchError>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }

        fn interrupt_turn<'a>(
            &'a self,
            session_id: &'a str,
            turn_id: Option<&'a str>,
            _reason: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, SessionTurnDispatchError>> + Send + 'a>>
        {
            if let (Some(signaled_tid), Some((idemp, prompt))) = (
                turn_id,
                self.next_replacement.lock().unwrap().take(),
            ) {
                let guard = self.ledger.lock().unwrap();
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64;
                // Turn A completes right as we signal it, and Turn B starts concurrently!
                guard
                    .mark_turn_completed(session_id, signaled_tid, "finished A", 10, None, None, now_ms)
                    .unwrap();
                guard
                    .submit_interactive_turn(&SubmitTurnParams {
                        session_id: session_id.to_string(),
                        caller_device_id: self.device_id.clone(),
                        idempotency_key: idemp,
                        prompt,
                        harness: "agy".into(),
                        model: None,
                        writer_revision: self.writer_revision,
                        now_ms: now_ms + 5,
                    })
                    .unwrap();
            }
            Box::pin(async { Ok(true) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let remote_dev = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Fence Test Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                now_ms,
            )
            .unwrap()
    };
    let token = remote_dev.raw_token.to_string();

    let (sid, turn_a_id, writer_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo-project".into()),
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Fence Race Test".into(),
                created_by_device: remote_dev.device.device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("fence-sess-1".into()),
                now_ms,
            })
            .unwrap();
        let turn_a = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: remote_dev.device.device_id.clone(),
                idempotency_key: "fence-turn-a".into(),
                prompt: "Turn A".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, turn_a.turn_id, att.writer_revision)
    };

    let dispatcher = Arc::new(RacingTurnSwapDispatcher {
        ledger: Arc::clone(&ledger),
        device_id: remote_dev.device.device_id.clone(),
        writer_revision: writer_rev,
        next_replacement: Mutex::new(Some(("fence-turn-b".into(), "Turn B".into()))),
    });
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_session_dispatcher(Arc::clone(&dispatcher) as Arc<dyn SessionTurnDispatcher>),
    );
    let router = tsf_bin::ui::build_console_router(state);

    let send_post = |uri: String, body: Value| {
        let router = router.clone();
        let token = token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("host", "127.0.0.1:7334")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (st, serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({})))
        }
    };

    // 1. `/interrupt` observes Turn A, signals Turn A, Turn A finishes & Turn B starts ->
    //    MUST return 409 Conflict (`active_turn_changed`) and leave Turn B untouched!
    let (st_int, body_int) = send_post(
        format!("/api/v1/sessions/{sid}/interrupt"),
        json!({ "writer_revision": writer_rev, "reason": "stop_a" }),
    )
    .await;
    assert_eq!(st_int, StatusCode::CONFLICT, "body: {body_int}");
    assert_eq!(body_int["code"], "active_turn_changed");
    let turn_b_id = {
        let guard = ledger.lock().unwrap();
        let active = guard
            .get_active_turn(&sid)
            .unwrap()
            .expect("Turn B MUST remain active and untouched");
        assert_ne!(active.turn_id, turn_a_id);
        assert_eq!(active.state, SessionTurnState::Queued);
        active.turn_id
    };

    // 2. `/close` observes Turn B, signals Turn B, Turn B finishes & Turn C starts ->
    //    MUST return 409 Conflict (`active_turn_changed`), leave session NOT closed, and leave Turn C untouched!
    *dispatcher.next_replacement.lock().unwrap() =
        Some(("fence-turn-c".into(), "Turn C".into()));
    let (st_close, body_close) = send_post(
        format!("/api/v1/sessions/{sid}/close"),
        json!({ "writer_revision": writer_rev, "reason": "close_after_b" }),
    )
    .await;
    assert_eq!(st_close, StatusCode::CONFLICT, "body: {body_close}");
    assert_eq!(body_close["code"], "active_turn_changed");
    {
        let guard = ledger.lock().unwrap();
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        assert_ne!(
            sess.state,
            SessionState::Closed,
            "fenced /close MUST NOT close session underneath unsignaled Turn C"
        );
        let active = guard
            .get_active_turn(&sid)
            .unwrap()
            .expect("Turn C MUST remain active and untouched");
        assert_ne!(active.turn_id, turn_b_id);
        assert_eq!(active.state, SessionTurnState::Queued);
    }

    // 3. Retry `/close` with no concurrent turn swap succeeds cleanly!
    let (st_close_ok, body_close_ok) = send_post(
        format!("/api/v1/sessions/{sid}/close"),
        json!({ "writer_revision": writer_rev, "reason": "close_clean" }),
    )
    .await;
    assert_eq!(st_close_ok, StatusCode::OK, "body: {body_close_ok}");
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_interactive_session(&sid)
            .unwrap()
            .unwrap()
            .state,
        SessionState::Closed
    );
}

#[tokio::test]
async fn dynamic_post_bootstrap_temporal_detection_and_offline_interrupt_fail_closed() {
    use std::future::Future;
    use std::pin::Pin;
    use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
    use tsf_adapters::session_runtime::{
        ExecuteTurnAttemptOutput, ExecuteTurnAttemptRequest, InteractiveSessionRuntime,
        SessionRuntimeError, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_bin::ui::console_routes::{BoxTemporalTurnClientFuture, TemporalTurnClientConnector};
    use tsf_bin::ui::{
        DispatchSessionTurnRequest, InteractiveTurnWorkflowClient, LiveSessionTurnDispatcher,
        SessionTurnDispatchError, SessionTurnDispatcher,
    };
    use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile, SessionState};
    use tsf_workflows::session_turn::InteractiveTurnWorkflowInput;

    struct RecordingTemporalClient {
        started: Mutex<Vec<InteractiveTurnWorkflowInput>>,
    }
    impl InteractiveTurnWorkflowClient for RecordingTemporalClient {
        fn start_turn_workflow<'a>(
            &'a self,
            input: InteractiveTurnWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.started.lock().unwrap().push(input);
            Box::pin(async { Ok(()) })
        }

        fn signal_interrupt_turn<'a>(
            &'a self,
            _workflow_id: &'a str,
            _reason: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            Box::pin(async { Ok(true) })
        }
    }

    struct DynamicConnector {
        client: Mutex<Option<Arc<dyn InteractiveTurnWorkflowClient>>>,
    }
    impl TemporalTurnClientConnector for DynamicConnector {
        fn connect<'a>(&'a self) -> BoxTemporalTurnClientFuture<'a> {
            let opt = self.client.lock().unwrap().clone();
            Box::pin(async move { opt })
        }
    }

    struct FastBootstrapExecutor {
        local_runs: Arc<Mutex<Vec<String>>>,
    }
    impl SessionTurnExecutor for FastBootstrapExecutor {
        fn execute_attempt<'a>(
            &'a self,
            req: ExecuteTurnAttemptRequest,
            _cancel: TurnCancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.local_runs.lock().unwrap().push(req.turn_id.clone());
            Box::pin(async move {
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: vec![
                        r#"{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_boot"}}"#.into(),
                        r#"{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"thr_boot"}}"#.into(),
                    ],
                    exit_code: Some(0),
                    ..Default::default()
                })
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let remote_dev = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Offline Helper Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                now_ms,
            )
            .unwrap()
    };
    let token = remote_dev.raw_token.to_string();

    let local_runs = Arc::new(Mutex::new(Vec::new()));
    let runtime = Arc::new(InteractiveSessionRuntime::new(
        Arc::clone(&ledger),
        state_dir,
        Arc::new(FastBootstrapExecutor {
            local_runs: Arc::clone(&local_runs),
        }),
    ));
    let connector = Arc::new(DynamicConnector {
        client: Mutex::new(None),
    });
    let dispatcher = Arc::new(
        LiveSessionTurnDispatcher::new(Arc::clone(&runtime))
            .with_require_temporal_for_disposable_runner(true)
            .with_state_dir(state_dir.to_path_buf())
            .with_temporal_connector(Arc::clone(&connector) as Arc<dyn TemporalTurnClientConnector>),
    );

    // 1. Pre-bootstrap (no host.toml, no ingress-control.sock, Temporal unavailable):
    //    `host_onboarding` (`BootstrapContainer`) executes locally.
    let (boot_sid, boot_tid1, boot_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "Bootstrap Dynamic Test".into(),
                created_by_device: "dev_local".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("dyn-boot-sess".into()),
                now_ms,
            })
            .unwrap();
        let t1 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local".into(),
                idempotency_key: "dyn-boot-t1".into(),
                prompt: "pre-bootstrap probe".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, t1.turn_id, att.writer_revision)
    };
    dispatcher
        .dispatch_turn(DispatchSessionTurnRequest {
            session_id: boot_sid.clone(),
            turn_id: boot_tid1.clone(),
            project_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "pre-bootstrap probe".into(),
        })
        .await
        .expect("pre-bootstrap BootstrapContainer runs locally");
    for _ in 0..40 {
        if local_runs.lock().unwrap().contains(&boot_tid1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(local_runs.lock().unwrap().contains(&boot_tid1));

    // 2a. P1 #13: B4 writes `host.toml` BEFORE B5 starts Temporal! While Temporal is not yet
    //     started and B5 (`host.install_and_start_services`) has NOT completed, `host_onboarding`
    //     (`BootstrapContainer`) MUST STILL dispatch via the local bootstrap container so
    //     Spec §5.1's updated-`HostFacts` loop completes B4 -> B5!
    std::fs::write(state_dir.join("host.toml"), "version = 1\n").unwrap();
    let boot_tid_b4 = {
        let guard = ledger.lock().unwrap();
        let t_b4 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: boot_sid.clone(),
                caller_device_id: "dev_local".into(),
                idempotency_key: "dyn-boot-t-b4".into(),
                prompt: "B4 updated HostFacts turn after host.toml written".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: boot_rev,
                now_ms: now_ms + 20,
            })
            .unwrap();
        t_b4.turn_id
    };
    dispatcher
        .dispatch_turn(DispatchSessionTurnRequest {
            session_id: boot_sid.clone(),
            turn_id: boot_tid_b4.clone(),
            project_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "B4 updated HostFacts turn after host.toml written".into(),
        })
        .await
        .expect("B4 host.toml alone MUST NOT disable pre-B5 host_onboarding local dispatch (P1 #13)");
    for _ in 0..40 {
        if local_runs.lock().unwrap().contains(&boot_tid_b4) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        local_runs.lock().unwrap().contains(&boot_tid_b4),
        "B4 host_onboarding turn must execute locally in BootstrapContainer even with host.toml present"
    );

    // 2b. Once Stage B5 (`host.install_and_start_services`) completes, while Temporal is
    //     unreachable, the host IS post-B5 and even `host_onboarding` (`BootstrapContainer`)
    //     MUST fail closed with `TemporalRequired` (503) rather than executing locally (#8)!
    let mut b5_ops = std::collections::BTreeMap::new();
    b5_ops.insert(
        "op_b5_install_verified".to_string(),
        tsf_adapters::session_runtime::BootstrapCheckpointOpRecord {
            operation_id: "op_b5_install_verified".into(),
            approval_id: "apr_b5_install".into(),
            stage: "B5".into(),
            step_id: "B5".into(),
            operation: "host.install_and_start_services".into(),
            target: "host:services".into(),
            payload_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
            diff_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
            status: "verified".into(),
            summary: "B5 services installed and started".into(),
            recorded_at_ms: now_ms + 30,
        },
    );
    tsf_adapters::session_runtime::write_bootstrap_checkpoint_file_atomic_0600(
        state_dir,
        &tsf_adapters::session_runtime::BootstrapCheckpointFile {
            version: 1,
            verified_bootstrap_image: None,
            verified_bootstrap_image_digest: None,
            verified_bootstrap_egress_network: None,
            b2_skipped: false,
            operations: b5_ops,
            updated_at_ms: now_ms + 30,
        },
    )
    .unwrap();
    let err_post_boot = dispatcher
        .dispatch_turn(DispatchSessionTurnRequest {
            session_id: boot_sid.clone(),
            turn_id: "turn_post_boot_offline".into(),
            project_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "must NOT bypass Temporal post-bootstrap".into(),
        })
        .await
        .expect_err("post-B5 host MUST reject local execution when Temporal is unreachable");
    assert!(
        matches!(err_post_boot, SessionTurnDispatchError::TemporalRequired(_)),
        "expected TemporalRequired, got: {err_post_boot:?}"
    );

    // 3. Offline-helper `/interrupt` and `/close`: when an active turn exists in SQLite
    //    (e.g. running on a remote Temporal worker) and Temporal is unavailable with NO local
    //    runtime handle matching that turn, BOTH `/interrupt` AND `/close` MUST return 503
    //    (`temporal_required`) and MUST NOT mark the turn interrupted or close the session (#8)!
    let (remote_sid, remote_tid, remote_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo-project".into()),
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Remote Active Turn Offline Helper".into(),
                created_by_device: remote_dev.device.device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("offline-remote-sess".into()),
                now_ms: now_ms + 100,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: remote_dev.device.device_id.clone(),
                idempotency_key: "offline-remote-turn".into(),
                prompt: "running on remote worker".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: now_ms + 110,
            })
            .unwrap();
        (sess.session_id, turn.turn_id, att.writer_revision)
    };
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.to_path_buf())
        .with_session_dispatcher(Arc::clone(&dispatcher) as Arc<dyn SessionTurnDispatcher>),
    );
    let router = tsf_bin::ui::build_console_router(state);

    let send_post = |uri: String, body: Value| {
        let router = router.clone();
        let token = token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("host", "127.0.0.1:7334")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (st, serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({})))
        }
    };

    let (st_int, body_int) = send_post(
        format!("/api/v1/sessions/{remote_sid}/interrupt"),
        json!({ "writer_revision": remote_rev, "reason": "offline_stop" }),
    )
    .await;
    assert_eq!(st_int, StatusCode::SERVICE_UNAVAILABLE, "body: {body_int}");
    assert_eq!(body_int["code"], "temporal_required");
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_active_turn(&remote_sid)
            .unwrap()
            .map(|t| t.turn_id),
        Some(remote_tid.clone()),
        "offline helper MUST NOT falsely mark remote active turn interrupted"
    );

    let (st_close, body_close) = send_post(
        format!("/api/v1/sessions/{remote_sid}/close"),
        json!({ "writer_revision": remote_rev, "reason": "offline_close" }),
    )
    .await;
    assert_eq!(st_close, StatusCode::SERVICE_UNAVAILABLE, "body: {body_close}");
    assert_eq!(body_close["code"], "temporal_required");
    assert_ne!(
        ledger
            .lock()
            .unwrap()
            .get_interactive_session(&remote_sid)
            .unwrap()
            .unwrap()
            .state,
        SessionState::Closed,
        "offline helper MUST NOT falsely close session with unowned active turn"
    );

    // 4. Temporal comes online dynamically on the SAME dispatcher instance (without restart!):
    //    `host_onboarding` turn now routes through `InteractiveTurnWorkflow` automatically!
    let live_temporal = Arc::new(RecordingTemporalClient {
        started: Mutex::new(Vec::new()),
    });
    *connector.client.lock().unwrap() =
        Some(Arc::clone(&live_temporal) as Arc<dyn InteractiveTurnWorkflowClient>);

    let _ = boot_rev;
    dispatcher
        .dispatch_turn(DispatchSessionTurnRequest {
            session_id: boot_sid.clone(),
            turn_id: "turn_post_boot_live_temporal".into(),
            project_id: None,
            profile: SessionProfile::HostOnboarding,
            execution_mode: SessionExecutionMode::BootstrapContainer,
            harness: "codex".into(),
            adapter_mode: Some("app_server".into()),
            model: None,
            prompt: "now routed via live Temporal".into(),
        })
        .await
        .expect("dynamically connected Temporal client routes post-bootstrap turn");
    let started = live_temporal.started.lock().unwrap();
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].turn_id, "turn_post_boot_live_temporal");
}

#[tokio::test]
async fn empty_set_interrupt_and_close_never_signal_concurrent_turn_and_fence_returns_409() {
    use std::future::Future;
    use std::pin::Pin;
    use tsf_adapters::ledger_sessions::{CreateSessionParams, SessionLedgerError, SubmitTurnParams};
    use tsf_bin::ui::{
        DispatchSessionTurnRequest, SessionTurnDispatchError, SessionTurnDispatcher,
    };
    use tsf_policy::console_contracts::{
        SessionExecutionMode, SessionProfile, SessionState, SessionTurnState,
    };

    type InterruptCallLog = Arc<Mutex<Vec<(String, Option<String>, String)>>>;

    struct RecordingNoWildcardInterruptDispatcher {
        interrupt_calls: InterruptCallLog,
    }

    impl SessionTurnDispatcher for RecordingNoWildcardInterruptDispatcher {
        fn dispatch_turn<'a>(
            &'a self,
            _req: DispatchSessionTurnRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), SessionTurnDispatchError>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }

        fn interrupt_turn<'a>(
            &'a self,
            session_id: &'a str,
            turn_id: Option<&'a str>,
            reason: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, SessionTurnDispatchError>> + Send + 'a>>
        {
            self.interrupt_calls.lock().unwrap().push((
                session_id.to_string(),
                turn_id.map(str::to_string),
                reason.to_string(),
            ));
            Box::pin(async { Ok(true) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let remote_dev = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Empty Fence Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                now_ms,
            )
            .unwrap()
    };
    let token = remote_dev.raw_token.to_string();

    let (sid, writer_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("demo-project".into()),
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Empty-Set Fence Test".into(),
                created_by_device: remote_dev.device.device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("empty-fence-sess-1".into()),
                now_ms,
            })
            .unwrap();
        (sess.session_id, att.writer_revision)
    };

    let interrupt_calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = Arc::new(RecordingNoWildcardInterruptDispatcher {
        interrupt_calls: Arc::clone(&interrupt_calls),
    });
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects()))
                as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_session_dispatcher(Arc::clone(&dispatcher) as Arc<dyn SessionTurnDispatcher>),
    );
    let router = tsf_bin::ui::build_console_router(state);

    let send_post = |uri: String, body: Value| {
        let router = router.clone();
        let token = token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("host", "127.0.0.1:7334")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (st, serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({})))
        }
    };

    // 1. Idle session (`active_turn_ids == []`): `/interrupt` MUST NOT call
    //    `dispatcher.interrupt_turn(&sid, None, ...)` (#10).
    let (st_int, body_int) = send_post(
        format!("/api/v1/sessions/{sid}/interrupt"),
        json!({ "writer_revision": writer_rev, "reason": "idle_stop" }),
    )
    .await;
    assert_eq!(st_int, StatusCode::OK, "body: {body_int}");
    assert!(
        interrupt_calls.lock().unwrap().is_empty(),
        "empty-set /interrupt MUST NOT call dispatcher.interrupt_turn(..., None, ...): {:?}",
        interrupt_calls.lock().unwrap()
    );

    // 2. Concurrent Turn B arrives right after empty discovery (`expected_active_turn_ids = &[]`):
    //    SQLite fenced `/interrupt` and `/close` MUST both return `Conflict("active_turn_changed")`
    //    without signaling Turn B, leaving Turn B queued and session unclosed (#10)!
    let turn_b_id = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sid.clone(),
                caller_device_id: remote_dev.device.device_id.clone(),
                idempotency_key: "empty-fence-turn-b".into(),
                prompt: "Concurrent Turn B".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: writer_rev,
                now_ms: now_ms + 50,
            })
            .unwrap()
            .turn_id
    };
    {
        let guard = ledger.lock().unwrap();
        let err_int = guard
            .interrupt_interactive_turn_fenced(
                &sid,
                &remote_dev.device.device_id,
                writer_rev,
                &[],
                "stale_empty_interrupt",
                now_ms + 60,
            )
            .expect_err("empty-set fenced interrupt MUST return 409 conflict when Turn B arrived");
        assert!(
            matches!(err_int, SessionLedgerError::Conflict(ref msg) if msg.contains("active_turn_changed")),
            "expected Conflict(active_turn_changed), got: {err_int:?}"
        );

        let err_close = guard
            .close_interactive_session_fenced(
                &sid,
                &remote_dev.device.device_id,
                writer_rev,
                &[],
                "stale_empty_close",
                now_ms + 70,
            )
            .expect_err("empty-set fenced close MUST return 409 conflict when Turn B arrived");
        assert!(
            matches!(err_close, SessionLedgerError::Conflict(ref msg) if msg.contains("active_turn_changed")),
            "expected Conflict(active_turn_changed), got: {err_close:?}"
        );

        let active = guard
            .get_active_turn(&sid)
            .unwrap()
            .expect("Turn B MUST remain active and untouched");
        assert_eq!(active.turn_id, turn_b_id);
        assert_eq!(active.state, SessionTurnState::Queued);
        let sess = guard.get_interactive_session(&sid).unwrap().unwrap();
        assert_ne!(sess.state, SessionState::Closed);

        // Complete Turn B so session is idle again before testing empty-set `/close` over HTTP.
        guard
            .mark_turn_completed(&sid, &turn_b_id, "done B", 10, None, None, now_ms + 80)
            .unwrap();
    }

    // 3. Idle session (`active_turn_ids == []`): `/close` MUST NOT call
    //    `dispatcher.interrupt_turn(&sid, None, ...)` (#10).
    let (st_close, body_close) = send_post(
        format!("/api/v1/sessions/{sid}/close"),
        json!({ "writer_revision": writer_rev, "reason": "idle_close" }),
    )
    .await;
    assert_eq!(st_close, StatusCode::OK, "body: {body_close}");
    assert!(
        interrupt_calls.lock().unwrap().is_empty(),
        "empty-set /close MUST NOT call dispatcher.interrupt_turn(..., None, ...): {:?}",
        interrupt_calls.lock().unwrap()
    );
}

#[tokio::test]
async fn lazy_temporal_ui_orchestrator_client_fails_closed_when_temporal_unreachable() {
    use tsf_bin::ui::UiOrchestratorClient;
    use tsf_bin::ui::actions::LazyTemporalUiOrchestratorClient;
    use tsf_workflows::workitem::ResolveHumanBlockerSignal;

    // Bind an ephemeral localhost port and drop it immediately so connection is guaranteed refused.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_addr = listener.local_addr().unwrap().to_string();
    drop(listener);

    let tmp = TempDir::new().unwrap();
    let lazy = LazyTemporalUiOrchestratorClient::new(
        Some(unused_addr.clone()),
        "factory",
        tmp.path().to_path_buf(),
    )
    .with_coordinator("factory-coordinator");

    let err = lazy
        .signal_resolve_human_blocker(
            "feature-wf-1".to_string(),
            ResolveHumanBlockerSignal {
                blocker_id: "blk_1".to_string(),
                resolution_note: "resolved".to_string(),
                resolved_by_principal: Some("device:dev_local".to_string()),
                verification_passed: true,
            },
        )
        .await
        .expect_err("LazyTemporalUiOrchestratorClient MUST return Err when Temporal is unreachable (#12)");
    assert!(
        err.contains("Temporal orchestrator") && err.contains(&unused_addr),
        "expected clear unreachable error mentioning address '{unused_addr}', got: {err}"
    );
}

#[test]
fn console_doctor_readiness_uses_shared_evaluate_host_readiness_summary() {
    use tsf_adapters::host_checks::{CheckStatus, HostCheckResult};
    use tsf_bin::ui::console_routes::build_doctor_report_from_checks;

    // 1. Codex-only ready (AGY failing) + positive Temporal & Keychain checks ->
    //    BOTH `infrastructure_ready` and `agent_providers_ready` MUST be `true`!
    let codex_only = build_doctor_report_from_checks(
        Ok(vec![
            HostCheckResult {
                name: "temporal_grpc_endpoint".into(),
                status: CheckStatus::Pass,
                detail: "reachable".into(),
            },
            HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Pass,
                detail: "unlocked".into(),
            },
            HostCheckResult {
                name: "agy_credentials".into(),
                status: CheckStatus::Fail,
                detail: "not configured".into(),
            },
            HostCheckResult {
                name: "codex_credentials".into(),
                status: CheckStatus::Pass,
                detail: "authenticated".into(),
            },
        ]),
        1_765_500_000_000,
    );
    assert!(codex_only.infrastructure_ready);
    assert!(codex_only.agent_providers_ready);

    // 2. Missing positive `temporal_grpc_endpoint` or `keychain_read` even with zero `Fail`
    //    checks -> `infrastructure_ready` MUST be `false`!
    let missing_positive = build_doctor_report_from_checks(
        Ok(vec![
            HostCheckResult {
                name: "ssd_free_space".into(),
                status: CheckStatus::Pass,
                detail: "200 GiB".into(),
            },
            HostCheckResult {
                name: "agy_credentials".into(),
                status: CheckStatus::Pass,
                detail: "authenticated".into(),
            },
        ]),
        1_765_500_000_000,
    );
    assert!(
        !missing_positive.infrastructure_ready,
        "infrastructure_ready MUST require positive temporal_grpc_endpoint and keychain_read"
    );
    assert!(missing_positive.agent_providers_ready);

    // 3. Both agent providers failing while Temporal & Keychain pass ->
    //    `infrastructure_ready == true` and `agent_providers_ready == false` (independent!).
    let no_providers = build_doctor_report_from_checks(
        Ok(vec![
            HostCheckResult {
                name: "temporal_grpc_endpoint".into(),
                status: CheckStatus::Pass,
                detail: "reachable".into(),
            },
            HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Pass,
                detail: "unlocked".into(),
            },
            HostCheckResult {
                name: "agy_credentials".into(),
                status: CheckStatus::Fail,
                detail: "missing".into(),
            },
            HostCheckResult {
                name: "codex_credentials".into(),
                status: CheckStatus::Fail,
                detail: "missing".into(),
            },
        ]),
        1_765_500_000_000,
    );
    assert!(no_providers.infrastructure_ready);
    assert!(!no_providers.agent_providers_ready);

    // 4. Host check collection error fails closed for BOTH readiness flags.
    let err_rep = build_doctor_report_from_checks(Err("boom".into()), 1_765_500_000_000);
    assert!(!err_rep.infrastructure_ready);
    assert!(!err_rep.agent_providers_ready);
}

#[test]
fn console_doctor_preserves_orbstack_and_ingress_health_infrastructure_checks() {
    use tsf_adapters::host_checks::{CheckStatus, HostCheckResult};
    use tsf_bin::ui::console_routes::build_doctor_report_from_checks;

    let all_pass = build_doctor_report_from_checks(
        Ok(vec![
            HostCheckResult {
                name: "temporal_grpc_endpoint".into(),
                status: CheckStatus::Pass,
                detail: "reachable".into(),
            },
            HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Pass,
                detail: "unlocked".into(),
            },
            HostCheckResult {
                name: "orbstack".into(),
                status: CheckStatus::Pass,
                detail: "OrbStack / Docker daemon healthy".into(),
            },
            HostCheckResult {
                name: "ingress_health".into(),
                status: CheckStatus::Pass,
                detail: "https://127.0.0.1:7334/ui/health reachable".into(),
            },
            HostCheckResult {
                name: "codex_credentials".into(),
                status: CheckStatus::Pass,
                detail: "authenticated".into(),
            },
        ]),
        1_765_500_000_000,
    );
    assert!(all_pass.infrastructure_ready);
    assert!(all_pass.agent_providers_ready);
    let orb = all_pass
        .checks
        .iter()
        .find(|c| c.name == "orbstack")
        .expect("orbstack check must be preserved without filtering");
    assert_eq!(orb.category, "infrastructure");
    assert_eq!(orb.status, "pass");
    assert!(!orb.informational_only);
    let ing = all_pass
        .checks
        .iter()
        .find(|c| c.name == "ingress_health")
        .expect("ingress_health check must be preserved without filtering");
    assert_eq!(ing.category, "infrastructure");
    assert_eq!(ing.status, "pass");
    assert!(!ing.informational_only);

    // Failing `orbstack` or `ingress_health` MUST flip `infrastructure_ready` to `false`.
    for failing_name in ["orbstack", "ingress_health"] {
        let rep = build_doctor_report_from_checks(
            Ok(vec![
                HostCheckResult {
                    name: "temporal_grpc_endpoint".into(),
                    status: CheckStatus::Pass,
                    detail: "reachable".into(),
                },
                HostCheckResult {
                    name: "keychain_read".into(),
                    status: CheckStatus::Pass,
                    detail: "unlocked".into(),
                },
                HostCheckResult {
                    name: failing_name.into(),
                    status: CheckStatus::Fail,
                    detail: "unavailable".into(),
                },
                HostCheckResult {
                    name: "codex_credentials".into(),
                    status: CheckStatus::Pass,
                    detail: "authenticated".into(),
                },
            ]),
            1_765_500_000_000,
        );
        assert!(
            !rep.infrastructure_ready,
            "failing '{failing_name}' must mark infrastructure_ready=false"
        );
        assert!(rep.agent_providers_ready);
    }
}

#[tokio::test]
async fn codex_p2_10_startup_recovery_records_failed_transition_errors_in_report() {
    use tsf_adapters::ledger_sessions::{
        ClaimApprovalParams, CreateProposalAndApprovalParams, CreateSessionParams,
    };
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ProposalKind, ProposalOrigin, RequiredAuthority,
        SessionExecutionMode, SessionProfile,
    };

    let tmp = TempDir::new().unwrap();
    let ledger_path = tmp.path().join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&ledger_path).unwrap()));
    let now_ms = 1_700_000_000_000_i64;

    // Create an approval and claim it into `ApprovedExecuting` (simulating a mid-flight crash).
    let approval_id = {
        let guard = ledger.lock().unwrap();
        let (sess, _lease) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                pinned_sha: None,
                workitem_id: None,
                title: "Recovery failure reporting test".into(),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("p2-10-sess".into()),
                now_ms,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "project:temporal-sdk-zig".into(),
                base_sha: None,
                diff_text: None,
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 31
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Crashed before write".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 100,
            })
            .unwrap();
        guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: sess.session_id,
                approval_id: apr.approval_id.clone(),
                decision_idemp_key: "p2-10-transition-err".into(),
                caller_device_id: "dev_local_uds".into(),
                caller_principal: "device:dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: apr.nonce.clone(),
                    expected_diff_sha256: apr.diff_sha256.clone(),
                    expected_base_sha: None,
                    expected_validation_evidence_sha256: None,
                    expected_registry_revision: None,
                    expected_policy_revision: None,
                    writer_revision: 1,
                },
                now_ms: now_ms + 200,
            })
            .unwrap();
        apr.approval_id
    };

    // Inject a SQLite BEFORE UPDATE trigger on `approvals` so `recover_interrupted_approval_by_id`
    // returns an Err(...) instead of succeeding.
    {
        let raw_conn = rusqlite::Connection::open(&ledger_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_recovery_transition
                 BEFORE UPDATE ON interactive_approvals
                 BEGIN
                     SELECT RAISE(ABORT, 'injected recovery transition failure');
                 END;",
            )
            .unwrap();
    }

    let state = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(test_projects())),
        secret_store: Arc::new(InMemorySecretStore::default()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 500,
    })
    .with_state_dir(tmp.path().to_path_buf());

    // 1. Async startup recovery MUST record `failed_transitions == 1`, `still_uncertain == 1`,
    //    and preserve the error diagnostic in `transition_errors` (NEVER silently swallow Err)!
    let async_report = state.reconcile_interrupted_approvals().await;
    assert_eq!(async_report.recovered_to_uncertain, 0);
    assert_eq!(async_report.failed_transitions, 1);
    assert_eq!(async_report.still_uncertain, 1);
    assert_eq!(async_report.transition_errors.len(), 1);
    assert!(
        async_report.transition_errors[0].contains(&approval_id)
            && async_report.transition_errors[0].contains("injected recovery transition failure"),
        "P2 #10: async recovery report must surface transition error diagnostic, got: {:?}",
        async_report.transition_errors
    );

    // 2. Blocking startup recovery MUST identically record and surface the transition error!
    let blocking_report = state.reconcile_interrupted_approvals_blocking();
    assert_eq!(blocking_report.recovered_to_uncertain, 0);
    assert_eq!(blocking_report.failed_transitions, 1);
    assert_eq!(blocking_report.still_uncertain, 1);
    assert_eq!(blocking_report.transition_errors.len(), 1);
    assert!(
        blocking_report.transition_errors[0].contains(&approval_id)
            && blocking_report.transition_errors[0].contains("injected recovery transition failure"),
        "P2 #10: blocking recovery report must surface transition error diagnostic, got: {:?}",
        blocking_report.transition_errors
    );
}

#[tokio::test]
async fn codex_r2_p1_2_p1_3_p2_11_console_enrollment_flock_ordering_digest_recheck_and_409_head_drift() {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tsf_activities::automerge::RulesetProtectionReconciler;
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::gh_rulesets::{
        ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
        RulesetReconcileOutcome,
    };
    use tsf_adapters::host_checks::HostConfigFlockGuard;
    use tsf_adapters::ledger_sessions::{CreateProposalAndApprovalParams, CreateSessionParams};
    use tsf_adapters::time::current_unix_ms;
    use tsf_bin::ui::auth::AuthenticatedCaller;
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor, OnboardingDryRunCheckReceipt, OnboardingRepoHeadVerifier,
        VerifiedRepoHead, compute_enrollment_policy_revision,
        compute_enrollment_validation_evidence, dry_run_onboarding_registry_merge,
        preview_onboarding_rulesets, render_projects_toml_canonical_diff,
        write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole,
        ScheduledTicketPolicy,
    };
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalManifest, ApprovalStatus, ProposalKind,
        ProposalOrigin, RequiredAuthority, SessionExecutionMode, SessionProfile,
    };
    use zeroize::Zeroizing;

    const VALID_TSF: &str = r#"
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
cmd = "cargo test"
"#;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let host_toml_v1 = r#"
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
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0

[signing]
committer_name = "Test Operator"
committer_email = "test@example.com"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = "a0842f8d64a90604d6eb5ecf412c265bffca4d79"

[github.apps.mikeacjones]
app_slug = "tsf-test-app"
app_id = 111111
installation_id = 222222
private_key_keychain_account = "github-app-pem-mikeacjones"
webhook_secret_keychain_account = "github-webhook-secret-mikeacjones"

[observability]
ops_repo = "mikeacjones/temporal-software-factory"
desktop_notifications = false
"#;
    let host_toml_v2 = host_toml_v1.replace("app_id = 111111", "app_id = 999999");
    fs::write(state_dir.join("host.toml"), host_toml_v1).unwrap();

    let initial_projects = r#"version = 1

[[projects]]
project_id = "existing-app"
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
name = "existing-app"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), initial_projects).unwrap();
    let rev0 = format!("sha256:{}", sha256_hex(initial_projects.as_bytes()));

    let entry = ProjectEntry {
        project_id: "enroll-r2-app".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 30,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: "mikeacjones".into(),
            name: "enroll-r2-repo".into(),
            role: RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };

    let head_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let moved_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let tsf_sha = sha256_hex(VALID_TSF.as_bytes());
    let dry_run_checks_sha = write_onboarding_dry_run_check_receipt(
        &state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/enroll-r2-repo".into(),
            base_sha: head_sha.into(),
            repo_toml_sha256: tsf_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    struct HookedHeadVerifier {
        head: Mutex<String>,
    }
    impl OnboardingRepoHeadVerifier for HookedHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
            let head = self.head.lock().unwrap().clone();
            let sha = sha256_hex(VALID_TSF.as_bytes());
            Box::pin(async move {
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha: head,
                    tsf_toml_raw: VALID_TSF.into(),
                    tsf_toml_sha256: sha,
                })
            })
        }
    }

    enum LiveReconcileHook {
        None,
        MutateProjectsToml(PathBuf, String),
        AdvanceHead(Arc<HookedHeadVerifier>, String),
        WaitForGate {
            entered: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
        },
    }

    struct HookedReconciler {
        live_calls: AtomicUsize,
        hook: Mutex<LiveReconcileHook>,
    }
    impl RulesetProtectionReconciler for HookedReconciler {
        fn reconcile_protections(
            &self,
            req: &ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            if !req.dry_run {
                self.live_calls.fetch_add(1, Ordering::SeqCst);
                let mut guard = self.hook.lock().unwrap();
                match &*guard {
                    LiveReconcileHook::None => {}
                    LiveReconcileHook::MutateProjectsToml(path, new_contents) => {
                        fs::write(path, new_contents).unwrap();
                    }
                    LiveReconcileHook::AdvanceHead(verifier, new_head) => {
                        *verifier.head.lock().unwrap() = new_head.clone();
                    }
                    LiveReconcileHook::WaitForGate { entered, release } => {
                        entered.store(true, Ordering::SeqCst);
                        while !release.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
                *guard = LiveReconcileHook::None;
            }
            Ok(RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    ruleset_id: Some(11),
                    action: "create".into(),
                    applied: !req.dry_run,
                },
                immutable_tags: RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    ruleset_id: Some(12),
                    action: "create".into(),
                    applied: !req.dry_run,
                },
                immutable_releases: ImmutableReleasesOutcome {
                    action: "enabled".into(),
                    applied: !req.dry_run,
                },
            })
        }
    }

    let verifier = Arc::new(HookedHeadVerifier {
        head: Mutex::new(head_sha.into()),
    });
    let reconciler = Arc::new(HookedReconciler {
        live_calls: AtomicUsize::new(0),
        hook: Mutex::new(LiveReconcileHook::None),
    });

    let app_ids_v1 = BTreeMap::from([("mikeacjones".to_string(), 111111_u64)]);
    let preview = preview_onboarding_rulesets(&entry, reconciler.as_ref(), &app_ids_v1).unwrap();
    let dry_run_reg_sha = dry_run_onboarding_registry_merge(&state_dir, &entry).unwrap();
    let validation_sha = compute_enrollment_validation_evidence(
        VALID_TSF,
        &entry,
        &preview,
        &dry_run_reg_sha,
        &dry_run_checks_sha,
    )
    .unwrap();
    let policy_rev_v1 = compute_enrollment_policy_revision(&entry, &app_ids_v1);
    let enroll_payload = serde_json::to_string(&entry).unwrap();
    let mut after_cfg = ProjectsConfig::from_toml_str(initial_projects).unwrap();
    after_cfg.projects.push(entry.clone());
    let enroll_diff = render_projects_toml_canonical_diff(
        initial_projects,
        &after_cfg.to_toml_string().unwrap(),
    );

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_app_ids_by_owner(app_ids_v1.clone())
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
        .with_repo_head_verifier(Arc::clone(&verifier) as Arc<dyn OnboardingRepoHeadVerifier>),
    );
    let local_caller = AuthenticatedCaller::local_uds();
    let now_ms = current_unix_ms();

    let make_manifest = |approval_id: &str| ApprovalManifest {
        approval_id: approval_id.into(),
        nonce: format!("nce_{approval_id}"),
        authorized_principal: local_caller.principal(),
        session_id: "ses_r2_enroll".into(),
        proposal_id: format!("prp_{approval_id}"),
        operation: "onboarding.enroll".into(),
        target: "enroll-r2-app:mikeacjones/enroll-r2-repo".into(),
        base_sha: Some(head_sha.into()),
        diff_sha256: sha256_hex(enroll_diff.as_bytes()),
        payload_sha256: sha256_hex(enroll_payload.as_bytes()),
        validation_evidence_sha256: Some(validation_sha.clone()),
        registry_revision: Some(rev0.clone()),
        policy_revision: Some(policy_rev_v1.clone()),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: now_ms + 600_000,
        status: ApprovalStatus::ApprovedExecuting,
    };

    // ── P1 #3: Hold HostConfigFlockGuard, rotate host.toml App ID, release -> enrollment MUST
    //    block on HostConfigFlockGuard, detect policy_revision mismatch, and fail closed with
    //    ZERO live GitHub mutations!
    let held_host_lock = HostConfigFlockGuard::acquire(&state_dir).unwrap();
    let state_p1_3 = Arc::clone(&state);
    let manifest_p1_3 = make_manifest("apr_p1_3_app_rotate");
    let payload_p1_3 = enroll_payload.clone();
    let caller_p1_3 = local_caller.clone();
    let p1_3_task = tokio::spawn(async move {
        DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op_p1_3_app_rotate",
                manifest: &manifest_p1_3,
                canonical_payload: &payload_p1_3,
                caller: &caller_p1_3,
                state: &state_p1_3,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        reconciler.live_calls.load(Ordering::SeqCst),
        0,
        "P1 #3: enrollment MUST block on HostConfigFlockGuard before touching GitHub!"
    );
    fs::write(state_dir.join("host.toml"), &host_toml_v2).unwrap();
    drop(held_host_lock);
    let p1_3_outcome = p1_3_task.await.unwrap();
    assert!(
        matches!(
            p1_3_outcome,
            ApprovalExecutionOutcome::Failed { ref reason } if reason.contains("policy_revision mismatch")
        ),
        "P1 #3: rotated host.toml App ID MUST be rejected fail-closed, got: {p1_3_outcome:?}"
    );
    assert_eq!(reconciler.live_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_projects
    );
    // Restore host.toml v1.
    fs::write(state_dir.join("host.toml"), host_toml_v1).unwrap();

    // ── P1 #2: Modify projects.toml between initial check inside RegistryFlockGuard and commit
    //    (simulated during live GitHub reconciliation) -> enrollment MUST re-read projects.toml
    //    immediately before write, detect digest drift, return UncertainConflict(registry_conflict),
    //    and NEVER overwrite the concurrent edit!
    let concurrent_projects = initial_projects.replace("max_timeout_minutes = 30", "max_timeout_minutes = 40");
    *reconciler.hook.lock().unwrap() = LiveReconcileHook::MutateProjectsToml(
        state_dir.join("projects.toml"),
        concurrent_projects.clone(),
    );
    let p1_2_outcome = DefaultApprovalOperationExecutor
        .execute(ApprovalExecutionContext {
            operation_id: "op_p1_2_concurrent_edit",
            manifest: &make_manifest("apr_p1_2_concurrent_edit"),
            canonical_payload: &enroll_payload,
            caller: &local_caller,
            state: &state,
        })
        .await;
    assert!(
        matches!(
            p1_2_outcome,
            ApprovalExecutionOutcome::UncertainConflict { ref code, ref reason }
                if code == "registry_conflict" && reason.contains("projects.toml registry_revision changed before enrollment commit")
        ),
        "P1 #2: concurrent projects.toml edit before commit MUST return UncertainConflict(registry_conflict), got: {p1_2_outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        concurrent_projects,
        "P1 #2: concurrent projects.toml edit MUST NEVER be overwritten by stale enrollment render!"
    );
    // Restore original projects.toml for P2 #11 HTTP end-to-end test.
    fs::write(state_dir.join("projects.toml"), initial_projects).unwrap();

    // ── P2 #11: HTTP `POST /local/v1/sessions/{id}/approvals/{approval_id}` when post-reconciliation
    //    HEAD drift occurs MUST return HTTP `409 Conflict` with `code = "head_moved"` AND preserve
    //    `status = "uncertain_reconciling"` in the ledger!
    let (sid, apr_id, apr_nonce, writer_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("enroll-r2-app".into()),
                repo: Some("mikeacjones/enroll-r2-repo".into()),
                workitem_id: None,
                pinned_sha: Some(head_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "P2 #11 HTTP 409 head_moved test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("p2-11-sess".into()),
                now_ms,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "enroll-r2-app:mikeacjones/enroll-r2-repo".into(),
                summary: "Enroll enroll-r2-app".into(),
                diff_text: Some(enroll_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(head_sha.into()),
                validation_evidence_sha256: Some(validation_sha.clone()),
                registry_revision: Some(rev0.clone()),
                policy_revision: Some(policy_rev_v1.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, att.writer_revision)
    };

    *reconciler.hook.lock().unwrap() =
        LiveReconcileHook::AdvanceHead(Arc::clone(&verifier), moved_sha.into());

    let cap = Zeroizing::new("cap-r2-p2-11-secret".to_string());
    let router = tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&state), cap.clone());
    let decision_req = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: apr_nonce,
        expected_diff_sha256: sha256_hex(enroll_diff.as_bytes()),
        expected_base_sha: Some(head_sha.into()),
        expected_validation_evidence_sha256: Some(validation_sha.clone()),
        expected_registry_revision: Some(rev0.clone()),
        expected_policy_revision: Some(policy_rev_v1.clone()),
        writer_revision: writer_rev,
    };
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/local/v1/sessions/{sid}/approvals/{apr_id}"))
        .header("x-tsf-local-capability", cap.as_str())
        .header("idempotency-key", "idemp-p2-11-head-moved")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&decision_req).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "P2 #11: post-reconciliation HEAD drift MUST return HTTP 409 Conflict!"
    );
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body_json: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(
        body_json["code"], "head_moved",
        "P2 #11: response body MUST carry code=\"head_moved\", got: {body_json}"
    );
    assert_eq!(
        body_json["status"], "uncertain_reconciling",
        "P2 #11: response body MUST preserve status=\"uncertain_reconciling\", got: {body_json}"
    );
    let stored = ledger.lock().unwrap().get_approval(&apr_id).unwrap().unwrap();
    assert_eq!(
        stored.manifest.status,
        ApprovalStatus::UncertainReconciling,
        "P2 #11: ledger approval record MUST remain in uncertain_reconciling!"
    );
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_projects
    );

    // Also verify P1 #3 lock hold: while enrollment is inside live GitHub reconciliation, a
    // concurrent `HostConfigFlockGuard::acquire` MUST block until AFTER `projects.toml` commits!
    *verifier.head.lock().unwrap() = head_sha.into();
    let gate_entered = Arc::new(AtomicBool::new(false));
    let gate_release = Arc::new(AtomicBool::new(false));
    *reconciler.hook.lock().unwrap() = LiveReconcileHook::WaitForGate {
        entered: Arc::clone(&gate_entered),
        release: Arc::clone(&gate_release),
    };
    let state_hold = Arc::clone(&state);
    let manifest_hold = make_manifest("apr_p1_3_hold");
    let payload_hold = enroll_payload.clone();
    let caller_hold = local_caller.clone();
    let enroll_hold_task = tokio::spawn(async move {
        DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op_p1_3_hold",
                manifest: &manifest_hold,
                canonical_payload: &payload_hold,
                caller: &caller_hold,
                state: &state_hold,
            })
            .await
    });
    while !gate_entered.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let host_lock_acquired = Arc::new(AtomicBool::new(false));
    let host_lock_flag = Arc::clone(&host_lock_acquired);
    let state_dir_bg = state_dir.clone();
    let bg_host_waiter = std::thread::spawn(move || {
        let _g = HostConfigFlockGuard::acquire(&state_dir_bg).unwrap();
        host_lock_flag.store(true, Ordering::SeqCst);
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !host_lock_acquired.load(Ordering::SeqCst),
        "P1 #3: HostConfigFlockGuard MUST stay held across live GitHub reconciliation through projects.toml commit!"
    );
    gate_release.store(true, Ordering::SeqCst);
    let hold_res = enroll_hold_task.await.unwrap();
    assert!(matches!(hold_res, ApprovalExecutionOutcome::Executed { .. }), "got: {hold_res:?}");
    bg_host_waiter.join().unwrap();
    assert!(host_lock_acquired.load(Ordering::SeqCst));
}

#[tokio::test]
async fn codex_r2_p2_9_startup_reconciliation_records_failed_complete_approval_transitions() {
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::ledger_sessions::{
        ClaimApprovalParams, CreateProposalAndApprovalParams, CreateSessionParams,
    };
    use tsf_adapters::time::current_unix_ms;
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalStatus, ProposalKind, ProposalOrigin,
        RequiredAuthority, SessionExecutionMode, SessionProfile,
    };

    let tmp = TempDir::new().unwrap();
    let ledger_path = tmp.path().join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&ledger_path).unwrap()));
    let now_ms = current_unix_ms();

    // Seed an `uncertain_reconciling` approval whose durable evidence already exists on disk so
    // `reconcile_uncertain` returns `ApprovalReconciliationOutcome::Executed`.
    let initial_projects = r#"version = 1

[[projects]]
project_id = "demo-p2-9"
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
name = "demo-p2-9"
role = "primary"
"#;
    fs::write(tmp.path().join("projects.toml"), initial_projects).unwrap();
    let rev0 = format!("sha256:{}", sha256_hex(initial_projects.as_bytes()));
    let payload = json!({
        "project_id": "demo-p2-9",
        "max_timeout_minutes": 35,
        "expected_registry_revision": rev0,
    })
    .to_string();
    let diff = "--- a/projects.toml\n+++ b/projects.toml\n-max_timeout_minutes = 30\n+max_timeout_minutes = 35\n";

    let (approval_id, op_id) = {
        let guard = ledger.lock().unwrap();
        let (sess, _att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: Some("demo-p2-9".into()),
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: None,
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "P2 #9 transition failure test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("p2-9-sess".into()),
                now_ms,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "projects.settings.patch".into(),
                target: "demo-p2-9".into(),
                summary: "Update timeout".into(),
                diff_text: Some(diff.into()),
                canonical_payload: payload.clone(),
                base_sha: None,
                validation_evidence_sha256: None,
                registry_revision: Some(rev0.clone()),
                policy_revision: None,
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: "device:local-uds".into(),
                now_ms: now_ms + 10,
            })
            .unwrap();
        let claimed = guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: sess.session_id,
                approval_id: apr.approval_id.clone(),
                decision_idemp_key: "p2-9-claim".into(),
                caller_device_id: "dev_local_uds".into(),
                caller_principal: "device:local-uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: apr.nonce,
                    expected_diff_sha256: apr.diff_sha256.clone(),
                    expected_base_sha: None,
                    expected_validation_evidence_sha256: None,
                    expected_registry_revision: Some(rev0.clone()),
                    expected_policy_revision: None,
                    writer_revision: 1,
                },
                now_ms: now_ms + 20,
            })
            .unwrap();
        let op_id = match claimed {
            tsf_adapters::ledger_sessions::ClaimedApproval::Executing { operation_id, .. } => {
                operation_id
            }
            other => panic!("expected Executing claim, got: {other:?}"),
        };
        guard
            .mark_approval_uncertain(&apr.approval_id, &op_id, "simulated crash", now_ms + 30)
            .unwrap();
        (apr.approval_id, op_id)
    };

    // Write matching durable execution evidence so reconciliation decides `Executed`!
    let ev_dir = tmp.path().join("approval-evidence");
    fs::create_dir_all(&ev_dir).unwrap();
    let updated_projects = initial_projects.replace("max_timeout_minutes = 30", "max_timeout_minutes = 35");
    fs::write(tmp.path().join("projects.toml"), &updated_projects).unwrap();
    let rev1 = format!("sha256:{}", sha256_hex(updated_projects.as_bytes()));
    let ev_json = json!({
        "operation_id": op_id,
        "approval_id": approval_id,
        "operation": "projects.settings.patch",
        "target": "demo-p2-9",
        "payload_sha256": sha256_hex(payload.as_bytes()),
        "diff_sha256": sha256_hex(diff.as_bytes()),
        "project_id": "demo-p2-9",
        "previous_registry_revision": rev0,
        "resulting_registry_revision": rev1,
        "reconciled_repos": [],
        "recorded_at_ms": now_ms + 25
    });
    fs::write(
        ev_dir.join(format!("{op_id}.json")),
        serde_json::to_vec_pretty(&ev_json).unwrap(),
    )
    .unwrap();

    // Inject a SQLite trigger blocking transition to `executed` / `failed` so
    // `complete_approval_execution` returns Err(...)!
    {
        let raw_conn = rusqlite::Connection::open(&ledger_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_complete_approval_transition
                 BEFORE UPDATE ON interactive_approvals
                 WHEN NEW.status IN ('executed', 'failed')
                 BEGIN
                     SELECT RAISE(ABORT, 'injected complete_approval_execution failure');
                 END;",
            )
            .unwrap();
    }

    let state = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(test_projects())),
        secret_store: Arc::new(InMemorySecretStore::default()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 500,
    })
    .with_state_dir(tmp.path().to_path_buf());

    let report = state.reconcile_interrupted_approvals_blocking();
    assert_eq!(report.reconciled_executed, 0);
    assert_eq!(report.reconciled_failed, 0);
    assert_eq!(
        report.failed_transitions, 1,
        "P2 #9: failed complete_approval_execution MUST increment failed_transitions, got: {report:?}"
    );
    assert_eq!(
        report.still_uncertain, 1,
        "P2 #9: failed complete_approval_execution MUST increment still_uncertain, got: {report:?}"
    );
    assert_eq!(report.transition_errors.len(), 1);
    assert!(
        report.transition_errors[0].contains(&approval_id)
            && report.transition_errors[0].contains("injected complete_approval_execution failure"),
        "P2 #9: transition_errors must contain diagnostic, got: {:?}",
        report.transition_errors
    );
    let rec = ledger.lock().unwrap().get_approval(&approval_id).unwrap().unwrap();
    assert_eq!(rec.manifest.status, ApprovalStatus::UncertainReconciling);
}

#[tokio::test]
async fn codex_r3_p2_7_and_p2_8_companion_head_move_with_deleted_toml_and_malformed_concurrent_registry_return_409()
{
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_activities::automerge::RulesetProtectionReconciler;
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::gh_rulesets::{
        ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
        RulesetReconcileOutcome,
    };
    use tsf_adapters::ledger_sessions::{CreateProposalAndApprovalParams, CreateSessionParams};
    use tsf_adapters::time::current_unix_ms;
    use tsf_bin::ui::auth::AuthenticatedCaller;
    use tsf_bin::ui::console_routes::{
        LiveGhOnboardingRepoHeadVerifier, OnboardingDryRunCheckReceipt,
        OnboardingRepoHeadVerifier, compute_enrollment_policy_revision,
        compute_enrollment_validation_evidence_with_companions, dry_run_onboarding_registry_merge,
        preview_onboarding_rulesets, render_projects_toml_canonical_diff,
        write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole,
        ScheduledTicketPolicy,
    };
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalStatus, ProposalKind, ProposalOrigin,
        RequiredAuthority, SessionExecutionMode, SessionProfile,
    };
    use zeroize::Zeroizing;

    const VALID_TSF: &str = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let primary_sha = "1111111111111111111111111111111111111111";
    let comp_sha_1 = "2222222222222222222222222222222222222222";
    let comp_sha_2 = "3333333333333333333333333333333333333333";
    let toml_sha = sha256_hex(VALID_TSF.as_bytes());

    let gh_mode_path = tmp.path().join("gh_companion_mode.txt");
    fs::write(&gh_mode_path, "initial").unwrap();
    let tsf_fixture_path = tmp.path().join("valid_tsf.toml");
    fs::write(&tsf_fixture_path, VALID_TSF).unwrap();

    // Real fake `gh` CLI exercised through `LiveGhOnboardingRepoHeadVerifier`!
    // When `gh_mode_path` contains `"moved_deleted"`, companion HEAD moves to `comp_sha_2` AND
    // fetching `contents/.tsf.toml?ref=comp_sha_2` returns HTTP 404 (deleted `.tsf.toml`)!
    let fake_gh = tmp.path().join("fake_gh_p2_7.py");
    fs::write(
        &fake_gh,
        format!(
            r#"#!/usr/bin/env python3
import json, sys

MODE_FILE = {mode_file:?}
TSF_FILE = {tsf_file:?}
PRIMARY_SHA = {primary_sha:?}
COMP_SHA_1 = {comp_sha_1:?}
COMP_SHA_2 = {comp_sha_2:?}

args = sys.argv[1:]
endpoint = args[-1].lstrip("/")
mode = open(MODE_FILE).read().strip()

if endpoint in ("repos/mikeacjones/p27-primary", "repos/mikeacjones/p27-companion"):
    sys.stdout.write(json.dumps({{"default_branch": "main"}}))
    sys.exit(0)

if endpoint == "repos/mikeacjones/p27-primary/git/ref/heads/main":
    sys.stdout.write(json.dumps({{"ref": "refs/heads/main", "object": {{"type": "commit", "sha": PRIMARY_SHA}}}}))
    sys.exit(0)

if endpoint == "repos/mikeacjones/p27-companion/git/ref/heads/main":
    sha = COMP_SHA_2 if mode == "moved_deleted" else COMP_SHA_1
    sys.stdout.write(json.dumps({{"ref": "refs/heads/main", "object": {{"type": "commit", "sha": sha}}}}))
    sys.exit(0)

if endpoint == f"repos/mikeacjones/p27-primary/contents/.tsf.toml?ref={{PRIMARY_SHA}}":
    sys.stdout.write(open(TSF_FILE).read())
    sys.exit(0)

if endpoint == f"repos/mikeacjones/p27-companion/contents/.tsf.toml?ref={{COMP_SHA_1}}":
    sys.stdout.write(open(TSF_FILE).read())
    sys.exit(0)

if endpoint == f"repos/mikeacjones/p27-companion/contents/.tsf.toml?ref={{COMP_SHA_2}}":
    sys.stderr.write("gh: Not Found (HTTP 404)\n")
    sys.exit(1)

sys.stderr.write(f"unexpected endpoint: {{endpoint}}\n")
sys.exit(1)
"#,
            mode_file = gh_mode_path.to_str().unwrap(),
            tsf_file = tsf_fixture_path.to_str().unwrap(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let initial_projects = r#"version = 1

[[projects]]
project_id = "existing-app"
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
name = "existing-app"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), initial_projects).unwrap();
    let rev0 = format!("sha256:{}", sha256_hex(initial_projects.as_bytes()));

    let entry = ProjectEntry {
        project_id: "p27-proj".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 35,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 2,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![
            ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "p27-primary".into(),
                role: RepoRole::Primary,
                git_host: None,
                repository: None,
            },
            ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "p27-companion".into(),
                role: RepoRole::CompanionWorking,
                git_host: None,
                repository: None,
            },
        ],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };

    let dry_run_checks_sha = write_onboarding_dry_run_check_receipt(
        &state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/p27-primary".into(),
            base_sha: primary_sha.into(),
            repo_toml_sha256: toml_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    enum ReconcileHook {
        None,
        MoveCompanionAndDeleteToml(PathBuf),
        CorruptProjectsToml(PathBuf, String),
        CreateDanglingSymlink(PathBuf, PathBuf),
    }
    struct HookedReconciler {
        hook: Mutex<ReconcileHook>,
    }
    impl RulesetProtectionReconciler for HookedReconciler {
        fn reconcile_protections(
            &self,
            req: &ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            // Trigger hook only during live reconciliation (never dry_run preview).
            if !req.dry_run && req.repo == "p27-companion" {
                match &*self.hook.lock().unwrap() {
                    ReconcileHook::None => {}
                    ReconcileHook::MoveCompanionAndDeleteToml(mode_file) => {
                        fs::write(mode_file, "moved_deleted").unwrap();
                    }
                    ReconcileHook::CorruptProjectsToml(path, bad_toml) => {
                        fs::write(path, bad_toml).unwrap();
                    }
                    ReconcileHook::CreateDanglingSymlink(link_path, nonexistent_target) => {
                        std::os::unix::fs::symlink(nonexistent_target, link_path).unwrap();
                    }
                }
            }
            Ok(RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    ruleset_id: Some(1),
                    action: "create".into(),
                    applied: !req.dry_run,
                },
                immutable_tags: RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    ruleset_id: Some(2),
                    action: "create".into(),
                    applied: !req.dry_run,
                },
                immutable_releases: ImmutableReleasesOutcome {
                    action: "enable".into(),
                    applied: !req.dry_run,
                },
            })
        }
    }

    let reconciler = Arc::new(HookedReconciler {
        hook: Mutex::new(ReconcileHook::None),
    });

    let app_ids = BTreeMap::from([("mikeacjones".to_string(), 111111_u64)]);
    let policy_rev = compute_enrollment_policy_revision(&entry, &app_ids);
    let existing_cfg = ProjectsConfig::from_toml_str(initial_projects).unwrap();
    let mut after_cfg = existing_cfg.clone();
    after_cfg.projects.push(entry.clone());
    let after_toml = after_cfg.to_toml_string().unwrap();
    let enroll_diff = render_projects_toml_canonical_diff(initial_projects, &after_toml);
    let enroll_payload = serde_json::to_string(&entry).unwrap();
    let dry_run_sha = dry_run_onboarding_registry_merge(&state_dir, &entry).unwrap();
    let ruleset_preview = preview_onboarding_rulesets(&entry, reconciler.as_ref(), &app_ids).unwrap();
    let companion_evidence = vec![(
        "mikeacjones/p27-companion".to_string(),
        comp_sha_1.to_string(),
        toml_sha.clone(),
    )];
    let validation_sha = compute_enrollment_validation_evidence_with_companions(
        VALID_TSF,
        &entry,
        &ruleset_preview,
        &dry_run_sha,
        &dry_run_checks_sha,
        &companion_evidence,
    )
    .unwrap();

    *reconciler.hook.lock().unwrap() =
        ReconcileHook::MoveCompanionAndDeleteToml(gh_mode_path.clone());

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_app_ids_by_owner(app_ids)
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
        .with_repo_head_verifier(
            Arc::new(LiveGhOnboardingRepoHeadVerifier::new(&fake_gh))
                as Arc<dyn OnboardingRepoHeadVerifier>,
        ),
    );
    let local_caller = AuthenticatedCaller::local_uds();
    let cap = Zeroizing::new("cap-r3-p2-7-8-secret".to_string());
    let now_ms = current_unix_ms();

    // ── P2 #7: Companion HEAD moves to a commit that DELETES `.tsf.toml` -> HTTP 409 `head_moved`
    //    (NOT HTTP 202!) and ledger preserves `uncertain_reconciling`!
    let (sid_7, apr_7, nonce_7, rev_7) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("p27-proj".into()),
                repo: Some("mikeacjones/p27-primary".into()),
                workitem_id: None,
                pinned_sha: Some(primary_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "P2 #7 companion HEAD move + deleted .tsf.toml".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r3-p2-7-sess".into()),
                now_ms,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "p27-proj:mikeacjones/p27-primary".into(),
                summary: "Enroll p27-proj".into(),
                diff_text: Some(enroll_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(primary_sha.into()),
                validation_evidence_sha256: Some(validation_sha.clone()),
                registry_revision: Some(rev0.clone()),
                policy_revision: Some(policy_rev.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, att.writer_revision)
    };

    let router = tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&state), cap.clone());
    let dec_7 = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: nonce_7,
        expected_diff_sha256: sha256_hex(enroll_diff.as_bytes()),
        expected_base_sha: Some(primary_sha.into()),
        expected_validation_evidence_sha256: Some(validation_sha.clone()),
        expected_registry_revision: Some(rev0.clone()),
        expected_policy_revision: Some(policy_rev.clone()),
        writer_revision: rev_7,
    };
    let resp_7 = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/local/v1/sessions/{sid_7}/approvals/{apr_7}"))
                .header("x-tsf-local-capability", cap.as_str())
                .header("idempotency-key", "idemp-r3-p2-7")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dec_7).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_7.status(),
        StatusCode::CONFLICT,
        "P2 #7: companion HEAD move deleting .tsf.toml MUST return HTTP 409 Conflict (NOT 202)!"
    );
    let body_7: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_7.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_7["code"], "head_moved",
        "P2 #7: response body MUST carry code=\"head_moved\", got: {body_7}"
    );
    assert_eq!(
        body_7["status"], "uncertain_reconciling",
        "P2 #7: response body MUST preserve uncertain_reconciling, got: {body_7}"
    );
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_approval(&apr_7)
            .unwrap()
            .unwrap()
            .manifest
            .status,
        ApprovalStatus::UncertainReconciling
    );
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        initial_projects
    );

    // ── P2 #8: Malformed concurrent `projects.toml` write during reconciliation MUST return
    //    HTTP 409 Conflict (`code = "registry_conflict"`) (NOT HTTP 202!) and NEVER overwrite!
    fs::write(&gh_mode_path, "initial").unwrap();
    let malformed_toml = "[[[malformed concurrent edit ====\n";
    *reconciler.hook.lock().unwrap() = ReconcileHook::CorruptProjectsToml(
        state_dir.join("projects.toml"),
        malformed_toml.to_string(),
    );

    let (sid_8, apr_8, nonce_8, rev_8) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("p27-proj".into()),
                repo: Some("mikeacjones/p27-primary".into()),
                workitem_id: None,
                pinned_sha: Some(primary_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "P2 #8 malformed concurrent projects.toml".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r3-p2-8-sess".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "p27-proj:mikeacjones/p27-primary".into(),
                summary: "Enroll p27-proj".into(),
                diff_text: Some(enroll_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(primary_sha.into()),
                validation_evidence_sha256: Some(validation_sha.clone()),
                registry_revision: Some(rev0.clone()),
                policy_revision: Some(policy_rev.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 30,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, att.writer_revision)
    };

    let router_8 =
        tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&state), cap.clone());
    let dec_8 = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: nonce_8,
        expected_diff_sha256: sha256_hex(enroll_diff.as_bytes()),
        expected_base_sha: Some(primary_sha.into()),
        expected_validation_evidence_sha256: Some(validation_sha.clone()),
        expected_registry_revision: Some(rev0.clone()),
        expected_policy_revision: Some(policy_rev.clone()),
        writer_revision: rev_8,
    };
    let resp_8 = router_8
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/local/v1/sessions/{sid_8}/approvals/{apr_8}"))
                .header("x-tsf-local-capability", cap.as_str())
                .header("idempotency-key", "idemp-r3-p2-8")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dec_8).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_8.status(),
        StatusCode::CONFLICT,
        "P2 #8: malformed concurrent projects.toml edit MUST return HTTP 409 Conflict (NOT 202)!"
    );
    let body_8: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_8.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_8["code"], "registry_conflict",
        "P2 #8: response body MUST carry code=\"registry_conflict\", got: {body_8}"
    );
    assert_eq!(
        body_8["status"], "uncertain_reconciling",
        "P2 #8: response body MUST preserve uncertain_reconciling, got: {body_8}"
    );
    assert_eq!(
        fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
        malformed_toml,
        "P2 #8: malformed concurrent projects.toml MUST NOT be overwritten!"
    );

    // ── Codex R4 P2 #8: First enrollment (absent `projects.toml`) MUST distinguish `NotFound`
    //    from an existing 0-byte `projects.toml` and return HTTP 409 (`code = "registry_conflict"`)
    //    if a concurrent actor creates a 0-byte `projects.toml` during reconciliation!
    let first_dir = tempfile::tempdir().unwrap();
    let first_state_dir = first_dir.path().to_path_buf();
    let first_projects_path = first_state_dir.join("projects.toml");
    assert!(
        !first_projects_path.exists(),
        "precondition: projects.toml must be absent for first enrollment"
    );
    let absent_rev = tsf_adapters::crypto::projects_registry_revision(None);
    let zero_byte_rev = tsf_adapters::crypto::projects_registry_revision(Some(b""));
    assert_ne!(
        absent_rev, zero_byte_rev,
        "P2 #8: absent projects.toml revision must differ from 0-byte file revision"
    );

    let first_dry_checks_sha = write_onboarding_dry_run_check_receipt(
        &first_state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/p27-primary".into(),
            base_sha: primary_sha.into(),
            repo_toml_sha256: toml_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    let mut first_after_cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    first_after_cfg.projects.push(entry.clone());
    let first_after_toml = first_after_cfg.to_toml_string().unwrap();
    let first_diff = render_projects_toml_canonical_diff("", &first_after_toml);
    let first_dry_run_sha = dry_run_onboarding_registry_merge(&first_state_dir, &entry).unwrap();
    let first_validation_sha = compute_enrollment_validation_evidence_with_companions(
        VALID_TSF,
        &entry,
        &ruleset_preview,
        &first_dry_run_sha,
        &first_dry_checks_sha,
        &companion_evidence,
    )
    .unwrap();

    fs::write(&gh_mode_path, "initial").unwrap();
    *reconciler.hook.lock().unwrap() =
        ReconcileHook::CorruptProjectsToml(first_projects_path.clone(), String::new());

    let first_ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let first_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&first_ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(first_state_dir.clone())
        .with_app_ids_by_owner(BTreeMap::from([("mikeacjones".to_string(), 111111_u64)]))
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
        .with_repo_head_verifier(
            Arc::new(LiveGhOnboardingRepoHeadVerifier::new(&fake_gh))
                as Arc<dyn OnboardingRepoHeadVerifier>,
        ),
    );

    let (sid_first, apr_first, nonce_first, rev_first) = {
        let guard = first_ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("p27-proj".into()),
                repo: Some("mikeacjones/p27-primary".into()),
                workitem_id: None,
                pinned_sha: Some(primary_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R4 P2 #8 concurrent 0-byte projects.toml on first enrollment".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r4-p2-8-first-sess".into()),
                now_ms: now_ms + 40,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "p27-proj:mikeacjones/p27-primary".into(),
                summary: "First enrollment of p27-proj".into(),
                diff_text: Some(first_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(primary_sha.into()),
                validation_evidence_sha256: Some(first_validation_sha.clone()),
                registry_revision: Some(absent_rev.clone()),
                policy_revision: Some(policy_rev.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 50,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, att.writer_revision)
    };

    let router_first =
        tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&first_state), cap.clone());
    let dec_first = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: nonce_first,
        expected_diff_sha256: sha256_hex(first_diff.as_bytes()),
        expected_base_sha: Some(primary_sha.into()),
        expected_validation_evidence_sha256: Some(first_validation_sha.clone()),
        expected_registry_revision: Some(absent_rev.clone()),
        expected_policy_revision: Some(policy_rev.clone()),
        writer_revision: rev_first,
    };
    let resp_first = router_first
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/local/v1/sessions/{sid_first}/approvals/{apr_first}"
                ))
                .header("x-tsf-local-capability", cap.as_str())
                .header("idempotency-key", "idemp-r4-p2-8-first")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dec_first).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_first.status(),
        StatusCode::CONFLICT,
        "R4 P2 #8: concurrent 0-byte projects.toml during first enrollment MUST return HTTP 409 Conflict!"
    );
    let body_first: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_first.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_first["code"], "registry_conflict",
        "R4 P2 #8: response body MUST carry code=\"registry_conflict\", got: {body_first}"
    );
    assert_eq!(
        body_first["status"], "uncertain_reconciling",
        "R4 P2 #8: response body MUST preserve uncertain_reconciling, got: {body_first}"
    );
    assert_eq!(
        fs::read(&first_projects_path).unwrap(),
        b"",
        "R4 P2 #8: concurrent 0-byte projects.toml MUST NOT be overwritten!"
    );

    // ── Codex R5 P2 #4: First enrollment (absent `projects.toml`) MUST detect a concurrently
    //    created DANGLING SYMLINK at `projects.toml` via `symlink_metadata`, return HTTP `409 Conflict`
    //    (`code = "registry_conflict"`, `status = "uncertain_reconciling"`), and preserve the
    //    dangling symlink untouched (NEVER treating it as `NotFound` and NEVER overwriting it)!
    let sym_dir = tempfile::tempdir().unwrap();
    let sym_state_dir = sym_dir.path().to_path_buf();
    let sym_projects_path = sym_state_dir.join("projects.toml");
    let dangling_target = sym_state_dir.join("does-not-exist-target.toml");
    assert!(
        fs::symlink_metadata(&sym_projects_path).is_err(),
        "precondition: projects.toml must be absent before first enrollment"
    );

    let sym_dry_checks_sha = write_onboarding_dry_run_check_receipt(
        &sym_state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/p27-primary".into(),
            base_sha: primary_sha.into(),
            repo_toml_sha256: toml_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();
    let sym_dry_run_sha = dry_run_onboarding_registry_merge(&sym_state_dir, &entry).unwrap();
    let sym_validation_sha = compute_enrollment_validation_evidence_with_companions(
        VALID_TSF,
        &entry,
        &ruleset_preview,
        &sym_dry_run_sha,
        &sym_dry_checks_sha,
        &companion_evidence,
    )
    .unwrap();

    fs::write(&gh_mode_path, "initial").unwrap();
    *reconciler.hook.lock().unwrap() = ReconcileHook::CreateDanglingSymlink(
        sym_projects_path.clone(),
        dangling_target.clone(),
    );

    let sym_ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let sym_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&sym_ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(sym_state_dir.clone())
        .with_app_ids_by_owner(BTreeMap::from([("mikeacjones".to_string(), 111111_u64)]))
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
        .with_repo_head_verifier(
            Arc::new(LiveGhOnboardingRepoHeadVerifier::new(&fake_gh))
                as Arc<dyn OnboardingRepoHeadVerifier>,
        ),
    );

    let (sid_sym, apr_sym, nonce_sym, rev_sym) = {
        let guard = sym_ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("p27-proj".into()),
                repo: Some("mikeacjones/p27-primary".into()),
                workitem_id: None,
                pinned_sha: Some(primary_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R5 P2 #4 concurrent dangling symlink at projects.toml on first enrollment"
                    .into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r5-p2-4-sym-sess".into()),
                now_ms: now_ms + 60,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "p27-proj:mikeacjones/p27-primary".into(),
                summary: "First enrollment of p27-proj (symlink race)".into(),
                diff_text: Some(first_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(primary_sha.into()),
                validation_evidence_sha256: Some(sym_validation_sha.clone()),
                registry_revision: Some(absent_rev.clone()),
                policy_revision: Some(policy_rev.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 70,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, att.writer_revision)
    };

    let router_sym =
        tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&sym_state), cap.clone());
    let dec_sym = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: nonce_sym,
        expected_diff_sha256: sha256_hex(first_diff.as_bytes()),
        expected_base_sha: Some(primary_sha.into()),
        expected_validation_evidence_sha256: Some(sym_validation_sha.clone()),
        expected_registry_revision: Some(absent_rev.clone()),
        expected_policy_revision: Some(policy_rev.clone()),
        writer_revision: rev_sym,
    };
    let resp_sym = router_sym
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/local/v1/sessions/{sid_sym}/approvals/{apr_sym}"))
                .header("x-tsf-local-capability", cap.as_str())
                .header("idempotency-key", "idemp-r5-p2-4-sym")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dec_sym).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_sym.status(),
        StatusCode::CONFLICT,
        "R5 P2 #4: concurrent dangling symlink at projects.toml during first enrollment MUST return HTTP 409 Conflict!"
    );
    let body_sym: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_sym.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_sym["code"], "registry_conflict",
        "R5 P2 #4: response body MUST carry code=\"registry_conflict\", got: {body_sym}"
    );
    assert_eq!(
        body_sym["status"], "uncertain_reconciling",
        "R5 P2 #4: response body MUST preserve uncertain_reconciling, got: {body_sym}"
    );
    let sym_meta = fs::symlink_metadata(&sym_projects_path)
        .expect("R5 P2 #4: dangling symlink at projects.toml MUST remain present");
    assert!(
        sym_meta.file_type().is_symlink(),
        "R5 P2 #4: dangling symlink at projects.toml MUST NOT be overwritten with a regular file!"
    );
    assert_eq!(
        fs::read_link(&sym_projects_path).unwrap(),
        dangling_target,
        "R5 P2 #4: dangling symlink target MUST remain untouched!"
    );

    // Also verify dry-run merge helper rejects an existing dangling symlink fail-closed!
    let dry_merge_err = dry_run_onboarding_registry_merge(&sym_state_dir, &entry)
        .expect_err("R5 P2 #4: dry_run_onboarding_registry_merge MUST reject dangling symlink");
    assert!(
        dry_merge_err.iter().any(|m| m.contains("symlink")),
        "R5 P2 #4: expected symlink error from dry_run_onboarding_registry_merge, got: {dry_merge_err:?}"
    );

    // ── Codex R6 P2 #5: Pre-reconciliation conflicts (symlink OR registry_revision mismatch BEFORE
    //    GitHub reconciliation) MUST record terminal `status = "failed"`, MUST NOT run ruleset
    //    reconciliation, AND MUST preserve HTTP `409 Conflict` with `"code": "registry_conflict"`!
    let pre_dir = tempfile::tempdir().unwrap();
    let pre_state_dir = pre_dir.path().to_path_buf();
    let pre_projects_path = pre_state_dir.join("projects.toml");
    let pre_sym_target = pre_state_dir.join("pre-existing-real.toml");
    fs::write(&pre_sym_target, "version = 1\nprojects = []\n").unwrap();
    std::os::unix::fs::symlink(&pre_sym_target, &pre_projects_path).unwrap();

    *reconciler.hook.lock().unwrap() = ReconcileHook::None;
    let pre_ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let pre_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&pre_ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects())),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(pre_state_dir.clone())
        .with_app_ids_by_owner(BTreeMap::from([("mikeacjones".to_string(), 111111_u64)]))
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>)
        .with_repo_head_verifier(
            Arc::new(LiveGhOnboardingRepoHeadVerifier::new(&fake_gh))
                as Arc<dyn OnboardingRepoHeadVerifier>,
        ),
    );

    let (sid_pre, apr_pre, nonce_pre, rev_pre) = {
        let guard = pre_ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("p27-proj".into()),
                repo: Some("mikeacjones/p27-primary".into()),
                workitem_id: None,
                pinned_sha: Some(primary_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R6 P2 #5 pre-reconciliation symlink conflict".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r6-p2-5-pre-sym-sess".into()),
                now_ms: now_ms + 80,
            })
            .unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "p27-proj:mikeacjones/p27-primary".into(),
                summary: "Pre-reconciliation symlink conflict".into(),
                diff_text: Some(first_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(primary_sha.into()),
                validation_evidence_sha256: Some(sym_validation_sha.clone()),
                registry_revision: Some(absent_rev.clone()),
                policy_revision: Some(policy_rev.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 90,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, att.writer_revision)
    };

    let router_pre =
        tsf_bin::ui::helper_uds::build_local_helper_router(Arc::clone(&pre_state), cap.clone());
    let dec_pre = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: nonce_pre,
        expected_diff_sha256: sha256_hex(first_diff.as_bytes()),
        expected_base_sha: Some(primary_sha.into()),
        expected_validation_evidence_sha256: Some(sym_validation_sha.clone()),
        expected_registry_revision: Some(absent_rev.clone()),
        expected_policy_revision: Some(policy_rev.clone()),
        writer_revision: rev_pre,
    };
    let resp_pre = router_pre
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/local/v1/sessions/{sid_pre}/approvals/{apr_pre}"))
                .header("x-tsf-local-capability", cap.as_str())
                .header("idempotency-key", "idemp-r6-p2-5-pre-sym")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dec_pre).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_pre.status(),
        StatusCode::CONFLICT,
        "R6 P2 #5: pre-reconciliation symlink conflict MUST return HTTP 409 Conflict"
    );
    let body_pre: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_pre.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_pre["code"], "registry_conflict",
        "R6 P2 #5: pre-reconciliation symlink conflict MUST preserve code=\"registry_conflict\", got: {body_pre}"
    );
    assert_eq!(
        body_pre["status"], "failed",
        "R6 P2 #5: pre-reconciliation conflict must record terminal failed, got: {body_pre}"
    );

    // Pre-reconciliation `registry_revision` mismatch (regular file present with different rev)
    // MUST ALSO return HTTP 409 + `status = "failed"` + `code = "registry_conflict"`!
    fs::remove_file(&pre_projects_path).unwrap();
    fs::write(&pre_projects_path, "version = 1\nprojects = []\n").unwrap();
    let (apr_rev_id, nonce_rev) = {
        let guard = pre_ledger.lock().unwrap();
        let (_prop, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sid_pre.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "p27-proj:mikeacjones/p27-primary".into(),
                summary: "Pre-reconciliation rev mismatch conflict".into(),
                diff_text: Some(first_diff.clone()),
                canonical_payload: enroll_payload.clone(),
                base_sha: Some(primary_sha.into()),
                validation_evidence_sha256: Some(sym_validation_sha.clone()),
                registry_revision: Some(absent_rev.clone()),
                policy_revision: Some(policy_rev.clone()),
                required_authority: RequiredAuthority::LocalUds,
                authorized_principal: local_caller.principal(),
                now_ms: now_ms + 100,
            })
            .unwrap();
        (apr.approval_id, apr.nonce)
    };
    let dec_rev = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: nonce_rev,
        expected_diff_sha256: sha256_hex(first_diff.as_bytes()),
        expected_base_sha: Some(primary_sha.into()),
        expected_validation_evidence_sha256: Some(sym_validation_sha.clone()),
        expected_registry_revision: Some(absent_rev.clone()),
        expected_policy_revision: Some(policy_rev.clone()),
        writer_revision: rev_pre,
    };
    let resp_rev = router_pre
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/local/v1/sessions/{sid_pre}/approvals/{apr_rev_id}"))
                .header("x-tsf-local-capability", cap.as_str())
                .header("idempotency-key", "idemp-r6-p2-5-pre-rev")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dec_rev).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rev.status(), StatusCode::CONFLICT);
    let body_rev: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_rev.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_rev["code"], "registry_conflict",
        "R6 P2 #5: pre-reconciliation registry_revision mismatch MUST preserve code=\"registry_conflict\", got: {body_rev}"
    );
    assert_eq!(body_rev["status"], "failed");

    // Wizard enrollment proposal conflict when project is already enrolled MUST also preserve
    // `code = "registry_conflict"` (NOT generic `onboarding_enroll_precondition_failed`)!
    let _ = write_onboarding_dry_run_check_receipt(
        &pre_state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/p27-primary".into(),
            base_sha: primary_sha.into(),
            repo_toml_sha256: toml_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();
    fs::write(&pre_projects_path, &first_after_toml).unwrap();
    let resp_wiz_dup = router_pre
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/local/v1/onboarding/enroll")
                .header("x-tsf-local-capability", cap.as_str())
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "repo": "mikeacjones/p27-primary",
                        "enrolled_base_sha": primary_sha,
                        "project_entry": entry,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_wiz_dup.status(),
        StatusCode::CONFLICT,
        "R6 P2 #5: wizard enroll when project already enrolled must return 409 Conflict"
    );
    let body_wiz_dup: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_wiz_dup.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body_wiz_dup["code"], "registry_conflict",
        "R6 P2 #5: wizard enroll conflict MUST preserve code=\"registry_conflict\", got: {body_wiz_dup}"
    );
}
