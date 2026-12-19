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
use tsf_adapters::console_auth::{
    compute_der_cert_spki_sha256_hex, ensure_console_tls_identity,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, CreateHumanOnlyBlockerParams, CreateProposalAndApprovalParams,
};
use tsf_adapters::skills_pack::embedded_skills_pack;
use tsf_bin::auth::DEFAULT_UI_SECRET_ACCOUNT;
use tsf_bin::ctl_contract::{SchemaTarget, render_schema_json};
use tsf_bin::ingress::{
    ConsoleTlsAcceptor, IngressRuntimeConfig, RustlsConsoleTlsAcceptor, UiListenerState,
    build_ui_router_with_console, run_ingress_servers_with_tls,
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
    spawn_ingress_control_server,
};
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
    let (st_host, body_host) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/sessions",
        &local_hdrs,
        Some(br#"{"profile":"host_onboarding","title":"Local Host Setup"}"#),
    )
    .await
    .unwrap();
    assert_eq!(st_host, 201);
    let host_sid = serde_json::from_slice::<Value>(&body_host).unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_repo, body_repo) = send_http1_over_uds(
        &helper_sock,
        "POST",
        "/local/v1/sessions",
        &local_hdrs,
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
    let (st_unwired, raw_unwired) = send_http1_over_uds(
        &helper_sock,
        "POST",
        &format!("/local/v1/sessions/{host_sid}/approvals/{}", unwired_manifest.approval_id),
        &local_hdrs,
        Some(&unwired_body),
    )
    .await
    .unwrap();
    assert_eq!(st_unwired, 501, "unwired approval operation must return 501 Not Implemented");
    let unwired_json: Value = serde_json::from_slice(&raw_unwired).unwrap();
    assert_eq!(unwired_json["status"], "failed");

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
                diff_text: Some("+max_timeout_minutes = 35\n".into()),
                canonical_payload: json!({
                    "project_id": "temporal-sdk-zig",
                    "max_timeout_minutes": 35
                })
                .to_string(),
                validation_evidence_sha256: None,
                registry_revision: None,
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
        "writer_revision": 1
    }))
    .unwrap();
    let (st_exec, raw_exec) = send_http1_over_uds(
        &helper_sock,
        "POST",
        &format!("/local/v1/sessions/{host_sid}/approvals/{}", settings_manifest.approval_id),
        &local_hdrs,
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
