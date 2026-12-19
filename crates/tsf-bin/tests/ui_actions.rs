use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tsf_activities::webhook::{
    StaticProjectsProvider, TemporalTriggerClient, WebhookProcessor, WebhookTriggerClient,
};
use tsf_adapters::crypto::compute_github_webhook_signature;
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::{EventInsert, RunsLedger};
use tsf_bin::ingress::{
    IngressRuntimeConfig, UiListenerState, WebhookListenerState, build_ui_router_with_console,
    build_webhook_router, run_ingress_servers_with_ui,
};
use tsf_bin::ui::actions::{TemporalUiOrchestratorClient, UiOrchestratorClient};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::helper_uds::build_local_helper_router;
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::config::{ProjectsConfig, RunnerPool};
use tsf_policy::console_contracts::{
    CallerAuthority, ConsoleDevicePlatform, ERROR_CODE_LOCAL_UDS_REQUIRED,
};
use tsf_policy::harness::QuotaReserves;
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::ui::{CHECK_FAILURE_BLOCK_SCHEMA, INCEPTION_OPTIONS_BLOCK_SCHEMA};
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
        .insert(ConnectInfo(SocketAddr::new(ip, 52345)));
    req
}

#[derive(Default)]
struct RecordingOrchestrator {
    workitem_signals: Mutex<Vec<(String, WorkItemSignal)>>,
    started_inceptions: Mutex<Vec<WorkItemWorkflowInput>>,
    picked_slugs: Mutex<Vec<(String, String)>>,
}

impl WebhookTriggerClient for RecordingOrchestrator {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.workitem_signals
                .lock()
                .unwrap()
                .push((input.workitem_id, signal));
            Ok(())
        })
    }

    fn signal_existing_workitem<'a>(
        &'a self,
        workflow_id: String,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            self.workitem_signals
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(true)
        })
    }
}

impl UiOrchestratorClient for RecordingOrchestrator {
    fn start_inception_workflow<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let wf_id = input.workitem_id.clone();
            self.started_inceptions.lock().unwrap().push(input);
            Ok(wf_id)
        })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        workflow_id: String,
        choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.picked_slugs
                .lock()
                .unwrap()
                .push((workflow_id, choice));
            Ok(())
        })
    }
}

fn write_stateful_fake_gh(dir: &Path, body_file: &Path, log_file: &Path) -> PathBuf {
    let script_path = dir.join("fake-gh");
    let script = format!(
        r#"#!/bin/sh
set -eu
BODY_FILE="{body_file}"
LOG_FILE="{log_file}"

ARGS="$*"
STDIN_PAYLOAD=""
case "$ARGS" in
  *"--input -"*)
    STDIN_PAYLOAD="$(cat)"
    ;;
esac
printf '%s | %s\n' "$ARGS" "$STDIN_PAYLOAD" >> "$LOG_FILE"

ISSUE_BODY="$(cat "$BODY_FILE")"

case "$ARGS" in
  "api --method GET user"|"api user")
    printf '{{"login":"mikeacjones"}}\n'
    ;;
  "api --method GET repos/mikeacjones/temporal-sdk-zig/issues/44")
    printf '{{"number":44,"state":"open","title":"UI write-through","body":"%s","labels":[{{"name":"tsf:intake"}},{{"name":"needs-human"}}]}}\n' "$ISSUE_BODY"
    ;;
  "api --method GET repos/mikeacjones/temporal-sdk-zig/issues/44/comments?per_page=100")
    printf '[]\n'
    ;;
  "api --method GET repos/mikeacjones/temporal-sdk-zig/pulls/88")
    printf '{{"number":88,"state":"open","draft":false,"merged":false,"body":"<!-- tsf-workitem: issue/44 -->\\nCloses #44","head":{{"sha":"head-sha-88","ref":"tsf/issue-44-write-through"}},"base":{{"sha":"base-sha-88"}}}}\n'
    ;;
  "api --method POST repos/mikeacjones/temporal-sdk-zig/issues/44/comments --input -")
    CNT="$(wc -l < "$LOG_FILE" | tr -d ' ')"
    CID=$((90000 + CNT))
    printf '{{"id":%d,"html_url":"https://github.com/mikeacjones/temporal-sdk-zig/issues/44#issuecomment-%d","user":{{"login":"mikeacjones"}}}}\n' "$CID" "$CID"
    ;;
  "api --method POST repos/mikeacjones/temporal-sdk-zig/issues/88/comments --input -")
    CNT="$(wc -l < "$LOG_FILE" | tr -d ' ')"
    CID=$((95000 + CNT))
    printf '{{"id":%d,"html_url":"https://github.com/mikeacjones/temporal-sdk-zig/pull/88#issuecomment-%d","user":{{"login":"mikeacjones"}}}}\n' "$CID" "$CID"
    ;;
  "api --method POST repos/mikeacjones/temporal-sdk-zig/issues/44/labels --input -")
    printf '[{{"name":"tsf:ready"}}]\n'
    ;;
  "api --method DELETE repos/mikeacjones/temporal-sdk-zig/issues/44/labels/tsf%3Aintake")
    printf '[]\n'
    ;;
  "api --method POST repos/mikeacjones/temporal-sdk-zig/pulls/88/reviews --input -")
    CNT="$(wc -l < "$LOG_FILE" | tr -d ' ')"
    RID=$((80000 + CNT))
    printf '{{"id":%d,"state":"APPROVED","html_url":"https://github.com/mikeacjones/temporal-sdk-zig/pull/88#pullrequestreview-%d","user":{{"login":"mikeacjones"}}}}\n' "$RID" "$RID"
    ;;
  "api --method PUT repos/mikeacjones/temporal-sdk-zig/pulls/88/merge --input -")
    case "$STDIN_PAYLOAD" in
      *"stale-head-sha"*)
        printf '409 Conflict: Head branch was modified\n' >&2
        exit 1
        ;;
      *)
        printf '{{"sha":"squash-sha-88","merged":true,"message":"Pull Request successfully merged"}}\n'
        ;;
    esac
    ;;
  *)
    printf 'unexpected gh call: %s\n' "$ARGS" >&2
    exit 1
    ;;
esac
"#,
        body_file = body_file.display(),
        log_file = log_file.display(),
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();
    script_path
}

#[tokio::test]
async fn attention_inbox_triage_syncs_read_unread_and_early_wake_snooze_across_desktop_and_mobile_sessions()
 {
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token_owned = ledger
        .lock()
        .unwrap()
        .provision_console_device(
            "Test Inbox Device",
            ConsoleDevicePlatform::MacosLan,
            CallerAuthority::RemotePairedDevice,
            None,
            1_797_695_000_000,
        )
        .unwrap()
        .raw_token
        .to_string();
    let token = token_owned.as_str();

    let cidrs = vec![
        "127.0.0.0/8".to_string(),
        "192.168.3.0/24".to_string(),
        "192.168.1.0/24".to_string(),
    ];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let orch = Arc::new(RecordingOrchestrator::default());
    let processor = Arc::new(WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::clone(&orch) as Arc<dyn WebhookTriggerClient>,
    ));

    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 3_000,
        })
        .with_webhook_processor(Arc::clone(&processor))
        .with_orchestrator(orch),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = run_ingress_servers_with_ui(
        IngressRuntimeConfig {
            webhook_bind: "127.0.0.1:0".into(),
            ui_bind: "127.0.0.1:0".into(),
            trusted_webhook_proxies: vec!["127.0.0.1".into()],
            ui_allowed_cidrs: cidrs,
            webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(b"wh-secret".to_vec()))],
            processor,
            startup_replayer: None,
            startup_replay_lookback_minutes: 60,
        },
        Some(Arc::clone(&console)),
        shutdown_rx,
    )
    .await
    .unwrap();

    let base_url = format!("http://{}", bound.ui_addr);
    let thread = "workitem/mikeacjones/temporal-sdk-zig/issue/44";

    let c1 = ledger
        .lock()
        .unwrap()
        .append_event(&EventInsert {
            project_id: "temporal-sdk-zig".into(),
            channel_path: "temporal-sdk-zig/prs".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(1),
            issue_body_sha256: Some("sha-1".into()),
            payload_json: r#"{"failing_step":"zig-test"}"#.into(),
            created_at_ms: 1_790_000_000_000,
        })
        .unwrap();

    // Create two independent stateless native clients (Desktop + Mobile) authenticating via Keychain Bearer token
    let desktop = reqwest::Client::new();
    let mobile = reqwest::Client::new();

    // Missing Bearer on state-changing inbox POST returns 401 Unauthorized; browser Origin returns 403 Forbidden
    let no_auth = desktop
        .post(format!("{base_url}/api/v1/inbox"))
        .json(&json!({ "action": "mark_read", "thread_id": thread }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let browser_origin = desktop
        .post(format!("{base_url}/api/v1/inbox"))
        .header("Origin", &base_url)
        .bearer_auth(token)
        .json(&json!({ "action": "mark_read", "thread_id": thread }))
        .send()
        .await
        .unwrap();
    assert_eq!(browser_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Mobile starts long-poll at current cursor `c1`; Desktop marks thread read -> Mobile wakes immediately with empty inbox!
    let mobile_poll_url = format!("{base_url}/api/v1/events?after={c1}&timeout_ms=4000");
    let mobile_poll = tokio::spawn({
        let mobile = mobile.clone();
        let m_tok = token.to_string();
        async move {
            mobile
                .get(mobile_poll_url)
                .bearer_auth(m_tok)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let read_resp = desktop
        .post(format!("{base_url}/api/v1/inbox"))
        .bearer_auth(token)
        .json(&json!({
            "action": "mark_read",
            "thread_id": thread,
            "cursor_id": c1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), reqwest::StatusCode::OK);

    let mobile_delta = tokio::time::timeout(Duration::from_secs(2), mobile_poll)
        .await
        .expect("mobile long-poll must wake immediately on desktop inbox triage")
        .unwrap();
    assert_eq!(
        mobile_delta["attention_inbox"].as_array().unwrap().len(),
        0,
        "mobile client must immediately reflect desktop mark_read"
    );

    // Desktop marks unread -> reappears; Desktop snoozes for 1h -> disappears; newer actionable event wakes snooze early!
    let unread_resp: Value = desktop
        .post(format!("{base_url}/api/v1/inbox"))
        .bearer_auth(token)
        .json(&json!({
            "action": "mark_unread",
            "thread_id": thread,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unread_resp["attention_inbox"].as_array().unwrap().len(), 1);

    let snooze_resp: Value = desktop
        .post(format!("{base_url}/api/v1/inbox"))
        .bearer_auth(token)
        .json(&json!({
            "action": "snooze",
            "thread_id": thread,
            "duration_ms": 3_600_000,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snooze_resp["attention_inbox"].as_array().unwrap().len(), 0);

    // Newer actionable event wakes snooze early on Mobile snapshot!
    ledger
        .lock()
        .unwrap()
        .append_event(&EventInsert {
            project_id: "temporal-sdk-zig".into(),
            channel_path: "temporal-sdk-zig/prs".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(2),
            issue_body_sha256: Some("sha-2".into()),
            payload_json: r#"{"failing_step":"zig-integration"}"#.into(),
            created_at_ms: 1_790_000_005_000,
        })
        .unwrap();

    let m_snap: Value = mobile
        .get(format!("{base_url}/api/v1/snapshot"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let m_inbox = m_snap["attention_inbox"].as_array().unwrap();
    assert_eq!(m_inbox.len(), 1);
    assert_eq!(m_inbox[0]["early_woken_from_snooze"], Value::Bool(true));

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn hitl_write_through_enforces_prompt_concurrency_executes_via_host_gh_mikeacjones_and_deduplicates_webhooks()
 {
    let dir = TempDir::new().unwrap();
    let body_file = dir.path().join("issue-body.txt");
    let log_file = dir.path().join("gh-calls.log");
    fs::write(&body_file, "Initial ticket body v1").unwrap();
    fs::write(&log_file, "").unwrap();
    let body_v1_sha = compute_issue_body_sha256("Initial ticket body v1");

    let gh_script = write_stateful_fake_gh(dir.path(), &body_file, &log_file);
    let gh_operator = Arc::new(GhCliOperatorClient::new(&gh_script, "mikeacjones"));

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let op_token = ledger
        .lock()
        .unwrap()
        .provision_console_device(
            "Test Actions Device",
            ConsoleDevicePlatform::MacosLan,
            CallerAuthority::RemotePairedDevice,
            None,
            1_797_695_000_000,
        )
        .unwrap()
        .raw_token
        .to_string();

    let cidrs = vec![
        "127.0.0.0/8".to_string(),
        "192.168.3.0/24".to_string(),
    ];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let orch = Arc::new(RecordingOrchestrator::default());
    let processor = Arc::new(WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::clone(&orch) as Arc<dyn WebhookTriggerClient>,
    ));

    let workitem_id = "workitem/mikeacjones/temporal-sdk-zig/issue/44";
    let inception_wf_id = "workitem/inception/01JINCEPTIONTEST0000000044";
    {
        let g = ledger.lock().unwrap();
        g.append_event(&EventInsert {
            project_id: "temporal-sdk-zig".into(),
            channel_path: "temporal-sdk-zig/tickets".into(),
            thread_id: workitem_id.into(),
            workitem_id: Some(workitem_id.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(2),
            issue_body_sha256: Some(body_v1_sha.clone()),
            payload_json: r#"{"question_md":"Use Zig 0.14 or 0.15?","options":["Zig 0.14","Zig 0.15"]}"#.into(),
            created_at_ms: 1_795_000_000_000,
        })
        .unwrap();

        g.append_event(&EventInsert {
            project_id: "_inception".into(),
            channel_path: "inception/".into(),
            thread_id: inception_wf_id.into(),
            workitem_id: Some(inception_wf_id.into()),
            run_ulid: None,
            block_schema: INCEPTION_OPTIONS_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: None,
            issue_body_sha256: None,
            payload_json: json!({
                "summary_md": "Pick a repo slug",
                "candidates": [
                    { "slug": "zig-flow", "rationale": "Short" },
                    { "slug": "temporal-zig-lite", "rationale": "Descriptive" },
                    { "slug": "zworkflow", "rationale": "Compact" }
                ]
            })
            .to_string(),
            created_at_ms: 1_795_000_001_000,
        })
        .unwrap();
    }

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
        .with_gh_operator(gh_operator)
        .with_webhook_processor(Arc::clone(&processor))
        .with_orchestrator(Arc::clone(&orch) as Arc<dyn UiOrchestratorClient>),
    );

    let ui_router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(Arc::clone(&console)),
    );
    let wh_secret = b"top-secret-webhook-key".to_vec();
    let wh_router = build_webhook_router(Arc::new(WebhookListenerState {
        trusted_webhook_proxies: vec!["127.0.0.1".into()],
        webhook_secrets: vec![("mikeacjones".into(), Zeroizing::new(wh_secret.clone()))],
        processor: Arc::clone(&processor),
    }));

    let bearer_header = format!("Bearer {op_token}");

    let post_ui = |uri: &str, payload: Value| {
        let router = ui_router.clone();
        let bearer = bearer_header.clone();
        let uri = uri.to_string();
        async move {
            let resp = router
                .oneshot(req_with_peer(
                    Method::POST,
                    &uri,
                    "192.168.3.10",
                    &[
                        ("host", "192.168.3.1:7334"),
                        ("authorization", &bearer),
                        ("content-type", "application/json"),
                    ],
                    serde_json::to_vec(&payload).unwrap(),
                ))
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 256 * 1024)
                .await
                .unwrap();
            let json_val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
            (status, json_val)
        }
    };

    let deliver_webhook = |guid: &str, event: &str, payload: Value| {
        let wh_router = wh_router.clone();
        let secret = wh_secret.clone();
        let guid = guid.to_string();
        let event = event.to_string();
        async move {
            let raw = serde_json::to_vec(&payload).unwrap();
            let sig = compute_github_webhook_signature(&secret, &raw);
            let resp = wh_router
                .oneshot(req_with_peer(
                    Method::POST,
                    "/webhooks/github",
                    "127.0.0.1",
                    &[
                        ("x-hub-signature-256", &sig),
                        ("x-github-event", &event),
                        ("x-github-delivery", &guid),
                        ("content-type", "application/json"),
                    ],
                    raw,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 128 * 1024)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            (status, val)
        }
    };

    // 1. Stale prompt_rev on NeedsClarification -> 409 Conflict, zero gh comments, zero signals!
    let (st_stale_rev, body_stale_rev) = post_ui(
        "/api/v1/actions/clarification",
        json!({
            "project_id": "temporal-sdk-zig",
            "issue_number": 44,
            "answer": "Zig 0.15",
            "concurrency": {
                "prompt_rev": 1,
                "issue_body_sha256": body_v1_sha,
            }
        }),
    )
    .await;
    assert_eq!(st_stale_rev, StatusCode::CONFLICT);
    assert_eq!(body_stale_rev["code"], "prompt_concurrency_conflict");
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), 0);

    // 2. Live GitHub issue body edited externally -> 409 Conflict on mismatched `issue_body_sha256`!
    fs::write(&body_file, "Edited ticket body v2 on GitHub").unwrap();
    let (st_stale_sha, body_stale_sha) = post_ui(
        "/api/v1/actions/clarification",
        json!({
            "project_id": "temporal-sdk-zig",
            "issue_number": 44,
            "answer": "Zig 0.15",
            "concurrency": {
                "prompt_rev": 2,
                "issue_body_sha256": body_v1_sha,
            }
        }),
    )
    .await;
    assert_eq!(st_stale_sha, StatusCode::CONFLICT);
    assert_eq!(body_stale_sha["code"], "prompt_concurrency_conflict");
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), 0);

    // Restore body v1 and submit valid NeedsClarification answer -> 200 OK, stamped comment via gh, 1 signal, webhook echo deduplicated!
    fs::write(&body_file, "Initial ticket body v1").unwrap();
    let (st_clarify, clarify_json) = post_ui(
        "/api/v1/actions/clarification",
        json!({
            "project_id": "temporal-sdk-zig",
            "issue_number": 44,
            "thread_id": workitem_id,
            "answer": "Target Zig 0.15 exclusively.",
            "concurrency": {
                "prompt_rev": 2,
                "issue_body_sha256": body_v1_sha,
            }
        }),
    )
    .await;
    assert_eq!(st_clarify, StatusCode::OK, "clarify body: {clarify_json}");
    assert_eq!(clarify_json["actor"], "mikeacjones");
    let clarify_comment_id = clarify_json["comment_id"].as_u64().unwrap();
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), 1);
    assert!(
        orch.workitem_signals.lock().unwrap()[0]
            .1
            .comment_body
            .as_deref()
            .unwrap()
            .contains("<!-- tsf-clarification: prompt_rev=2")
    );
    // Inbox state recorded `last_reply_cursor`
    let inbox_st = ledger
        .lock()
        .unwrap()
        .get_ui_inbox_state(workitem_id)
        .unwrap()
        .expect("ui_inbox_state updated after reply");
    assert!(!inbox_st.is_unread);
    assert!(inbox_st.last_reply_cursor.is_some());

    // Inbound :7335 webhook echo for that comment is deduplicated (`0` extra signals)!
    let (_, echo_resp) = deliver_webhook(
        "gh-guid-clarify-echo",
        "issue_comment",
        json!({
            "action": "created",
            "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
            "issue": { "number": 44, "body": "Initial ticket body v1" },
            "comment": { "id": clarify_comment_id, "body": "Target Zig 0.15 exclusively." },
            "sender": { "login": "mikeacjones" }
        }),
    )
    .await;
    assert_eq!(echo_resp["status"], "duplicate");
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), 1);

    // 3. Promote `tsf:intake` -> `tsf:ready` + webhook echo deduplication
    let (st_promo, promo_json) = post_ui(
        "/api/v1/actions/promote-intake",
        json!({
            "project_id": "temporal-sdk-zig",
            "issue_number": 44,
            "concurrency": {
                "prompt_rev": 2,
                "issue_body_sha256": body_v1_sha,
            }
        }),
    )
    .await;
    assert_eq!(st_promo, StatusCode::OK, "promo: {promo_json}");
    assert_eq!(promo_json["actor"], "mikeacjones");
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), 2);

    let (_, promo_echo) = deliver_webhook(
        "gh-guid-promo-echo",
        "issues",
        json!({
            "action": "labeled",
            "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
            "issue": { "number": 44, "body": "Initial ticket body v1", "labels": [{ "name": "tsf:ready" }] },
            "label": { "name": "tsf:ready" },
            "sender": { "login": "mikeacjones" }
        }),
    )
    .await;
    assert_eq!(promo_echo["status"], "duplicate");
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), 2);

    // 4. Post `/tsf {retry,rework,review,verify,pause}` via host gh + webhook echo deduplication
    for cmd in [
        "/tsf retry",
        "/tsf rework tighten timeout handling",
        "/tsf review",
        "/tsf verify",
        "/tsf pause",
    ] {
        let before = orch.workitem_signals.lock().unwrap().len();
        let (st_cmd, cmd_json) = post_ui(
            "/api/v1/actions/slash-command",
            json!({
                "project_id": "temporal-sdk-zig",
                "target_number": 88,
                "is_pr": true,
                "command": cmd,
            }),
        )
        .await;
        assert_eq!(st_cmd, StatusCode::OK, "cmd {cmd}: {cmd_json}");
        assert_eq!(cmd_json["actor"], "mikeacjones");
        let cid = cmd_json["comment_id"].as_u64().unwrap();
        assert_eq!(orch.workitem_signals.lock().unwrap().len(), before + 1);

        let (_, cmd_echo) = deliver_webhook(
            &format!("gh-guid-cmd-{cid}"),
            "issue_comment",
            json!({
                "action": "created",
                "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
                "issue": {
                    "number": 88,
                    "body": "<!-- tsf-workitem: issue/44 -->\nCloses #44",
                    "pull_request": { "url": "https://api.github.com/repos/mikeacjones/temporal-sdk-zig/pulls/88" }
                },
                "comment": { "id": cid, "body": cmd },
                "sender": { "login": "mikeacjones" }
            }),
        )
        .await;
        assert_eq!(cmd_echo["status"], "duplicate");
        assert_eq!(orch.workitem_signals.lock().unwrap().len(), before + 1);
    }

    // 5. PR review (`approve` & `request_changes`) and PR merge (`squash` with `expected_head_sha` guard)
    let before_rev = orch.workitem_signals.lock().unwrap().len();
    let (st_rev, rev_json) = post_ui(
        "/api/v1/actions/pr/review",
        json!({
            "project_id": "temporal-sdk-zig",
            "pr_number": 88,
            "decision": "request_changes",
            "body": "Add negative test for malformed frame header",
            "expected_head_sha": "head-sha-88",
        }),
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK, "rev: {rev_json}");
    let review_id = rev_json["review_id"].as_u64().unwrap();
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), before_rev + 1);

    let (_, rev_echo) = deliver_webhook(
        "gh-guid-rev-echo",
        "pull_request_review",
        json!({
            "action": "submitted",
            "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
            "pull_request": {
                "number": 88,
                "body": "<!-- tsf-workitem: issue/44 -->\nCloses #44",
                "head": { "ref": "tsf/issue-44-write-through", "sha": "head-sha-88" },
                "base": { "ref": "main", "sha": "base-sha-88" }
            },
            "review": { "id": review_id, "state": "changes_requested", "body": "Add negative test" },
            "sender": { "login": "mikeacjones" }
        }),
    )
    .await;
    assert_eq!(rev_echo["status"], "duplicate");
    assert_eq!(orch.workitem_signals.lock().unwrap().len(), before_rev + 1);

    let (st_stale_merge, _) = post_ui(
        "/api/v1/actions/pr/merge",
        json!({
            "project_id": "temporal-sdk-zig",
            "pr_number": 88,
            "merge_method": "squash",
            "expected_head_sha": "stale-head-sha",
        }),
    )
    .await;
    assert_eq!(st_stale_merge, StatusCode::CONFLICT);

    let before_merge = orch.workitem_signals.lock().unwrap().len();
    let (st_merge, merge_json) = post_ui(
        "/api/v1/actions/pr/merge",
        json!({
            "project_id": "temporal-sdk-zig",
            "pr_number": 88,
            "merge_method": "squash",
            "expected_head_sha": "head-sha-88",
        }),
    )
    .await;
    assert_eq!(st_merge, StatusCode::OK, "merge: {merge_json}");
    assert_eq!(merge_json["merge_commit_sha"], "squash-sha-88");
    assert_eq!(merge_json["actor"], "mikeacjones");
    assert_eq!(
        orch.workitem_signals.lock().unwrap().len(),
        before_merge + 1
    );

    let (_, merge_echo) = deliver_webhook(
        "gh-guid-merge-echo",
        "pull_request",
        json!({
            "action": "closed",
            "repository": { "name": "temporal-sdk-zig", "owner": { "login": "mikeacjones" } },
            "pull_request": {
                "number": 88,
                "merged": true,
                "merge_commit_sha": "squash-sha-88",
                "body": "<!-- tsf-workitem: issue/44 -->\nCloses #44",
                "head": { "ref": "tsf/issue-44-write-through", "sha": "head-sha-88" },
                "base": { "ref": "main", "sha": "base-sha-88" }
            },
            "sender": { "login": "mikeacjones" }
        }),
    )
    .await;
    assert_eq!(merge_echo["status"], "duplicate");
    assert_eq!(
        orch.workitem_signals.lock().unwrap().len(),
        before_merge + 1
    );

    // 6. Greenfield `New Project` composer (default linux-standard + explicit macos-xcode pool) & Stage-1 inception slug selection
    let (st_new_proj, new_proj_json) = post_ui(
        "/api/v1/actions/inception/new",
        json!({
            "idea": "Deterministic Zig replay debugger for Temporal histories",
            "owner": "mikeacjones",
            "visibility": "private",
            "auto_accept_first": false,
        }),
    )
    .await;
    assert_eq!(st_new_proj, StatusCode::ACCEPTED, "new proj: {new_proj_json}");
    assert_eq!(new_proj_json["actor"], "mikeacjones");
    assert_eq!(new_proj_json["pool"], "linux-standard");
    assert!(
        new_proj_json["workflow_id"]
            .as_str()
            .unwrap()
            .starts_with("workitem/inception/")
    );

    let (st_macos_proj, macos_proj_json) = post_ui(
        "/api/v1/actions/inception/new",
        json!({
            "idea": "Dedicated multiplatform SwiftUI Operator console for TSF",
            "owner": "mikeacjones",
            "visibility": "private",
            "auto_accept_first": false,
            "pool": "macos-xcode",
        }),
    )
    .await;
    assert_eq!(st_macos_proj, StatusCode::ACCEPTED, "macos proj: {macos_proj_json}");
    assert_eq!(macos_proj_json["pool"], "macos-xcode");
    {
        let started = orch.started_inceptions.lock().unwrap();
        assert_eq!(started.len(), 2);
        assert_eq!(
            started[0].inception.as_ref().unwrap().pool,
            RunnerPool::LinuxStandard
        );
        assert_eq!(started[0].default_pool, RunnerPool::LinuxStandard);
        assert_eq!(
            started[1].inception.as_ref().unwrap().pool,
            RunnerPool::MacosXcode
        );
        assert_eq!(started[1].default_pool, RunnerPool::MacosXcode);
    }

    // Spec §3.1: Remote `:7334` callers are denied `inception/pick` (403 local_uds_required)
    // because picking an inception slug triggers `projects.toml` enrollment; Local Mac UDS succeeds.
    let (st_remote_pick, remote_pick_json) = post_ui(
        "/api/v1/actions/inception/pick",
        json!({
            "workflow_id": inception_wf_id,
            "choice": "2",
        }),
    )
    .await;
    assert_eq!(st_remote_pick, StatusCode::FORBIDDEN);
    assert_eq!(remote_pick_json["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);

    let local_cap = Zeroizing::new("local_test_capability_0123456789abcdef0123456789abcdef".to_string());
    let local_router = build_local_helper_router(Arc::clone(&console), local_cap.clone());
    let post_local = |path: &'static str, body: Value| {
        let local_router = local_router.clone();
        let cap = local_cap.to_string();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(LOCAL_CAPABILITY_HEADER, cap)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = local_router.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, val)
        }
    };

    let (st_bad_slug, _) = post_local(
        "/local/v1/actions/inception/pick",
        json!({
            "workflow_id": inception_wf_id,
            "choice": "nonexistent-slug",
        }),
    )
    .await;
    assert_eq!(st_bad_slug, StatusCode::BAD_REQUEST);

    let (st_pick_slug, pick_json) = post_local(
        "/local/v1/actions/inception/pick",
        json!({
            "workflow_id": inception_wf_id,
            "thread_id": inception_wf_id,
            "choice": "2",
        }),
    )
    .await;
    assert_eq!(st_pick_slug, StatusCode::OK, "pick: {pick_json}");
    assert_eq!(pick_json["selected_slug"], "temporal-zig-lite");
    assert_eq!(
        orch.picked_slugs.lock().unwrap().as_slice(),
        &[(inception_wf_id.to_string(), "temporal-zig-lite".to_string())]
    );
}

struct BlockingDrainStep {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl tsf_activities::RunnerStepExecutor for BlockingDrainStep {
    fn execute<'a>(
        &'a self,
        _ctx: temporalio_sdk::activities::ActivityContext,
        step: String,
        _drain_deadline_expired: Arc<std::sync::atomic::AtomicBool>,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<String, temporalio_sdk::activities::ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.entered.notify_waiters();
            self.release.notified().await;
            Ok(format!("done:{step}"))
        })
    }
}

struct NoopImplementPublisher;

impl tsf_activities::implement::ImplementEffectsPublisher for NoopImplementPublisher {
    fn publish_implement_effects<'a>(
        &'a self,
        input: tsf_workflows::activities::PublishImplementEffectsInput,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_workflows::activities::PublishImplementEffectsOutput,
                        temporalio_sdk::activities::ActivityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(tsf_workflows::activities::PublishImplementEffectsOutput {
                run_id: input.run_id,
                published_pr: false,
                pr_number: None,
                pr_url: None,
                head_sha: None,
                base_sha: None,
                branch_name: None,
                pinned_comment_id: Some(1),
                fault_code: None,
                fault_detail: None,
                observed_remote_head_sha: None,
                published_repos: Vec::new(),
                force_human_merge: false,
            })
        })
    }
}

struct ReleaseOnDrop(Arc<tokio::sync::Notify>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ui_reads_and_write_through_actions_remain_operational_during_40m_tsf_worker_phased_drain() {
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
    use tsf_workflows::workitem::WorkItemWorkflow;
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

    let body_file = dir.path().join("issue-body.txt");
    let log_file = dir.path().join("gh-drain.log");
    fs::write(&body_file, "Drain resilience spec").unwrap();
    fs::write(&log_file, "").unwrap();
    let gh_script = write_stateful_fake_gh(dir.path(), &body_file, &log_file);
    let gh_operator = Arc::new(GhCliOperatorClient::new(&gh_script, "mikeacjones"));

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let runner_impl =
        RunnerActivitiesImpl::default().with_executor(Arc::new(BlockingDrainStep {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }));

    let mut worker_cfg = WorkerSupervisorConfig::production(
        "0.1.0+ui44draintest".into(),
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
    worker_cfg.reconcile_prune_caches_schedule = false;
    worker_cfg.runner_graceful_shutdown_period = Duration::from_secs(60);
    worker_cfg.orchestrator_graceful_shutdown_period = Duration::from_secs(10);
    worker_cfg.coordinator_timing = WorkflowTimingConfig::fast_test();

    let (ready_tx, ready_rx) = oneshot::channel();
    let (worker_shutdown_tx, worker_shutdown_rx) = oneshot::channel();
    let worker_client = client.clone();

    let driver_ledger = Arc::clone(&shared_ledger);
    let driver = tokio::spawn(async move {
        let _guard = ReleaseOnDrop(Arc::clone(&release));
        ready_rx.await.unwrap();

        let entered_fut = entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();

        let run_id = RunId::from_parts(1_798_000_000_000, 44);
        let wf_id = run_id.workflow_id();
        let run_handle = client
            .start_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id,
                    project_id: "temporal-sdk-zig".into(),
                    workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/44".into()),
                    task_kind: RunTaskKind::RunnerStep {
                        task_queue: RUNNER_LINUX_TASK_QUEUE.into(),
                        payload: "long-40m-drain-build".into(),
                    },
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
            )
            .await
            .unwrap();

        entered_fut.await;

        // Initiate 40m Stage-A worker drain while Runner activity is in flight!
        let _ = worker_shutdown_tx.send(());
        let coord =
            client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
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
            assert!(
                tokio::time::Instant::now() < deadline,
                "coordinator never entered draining"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Spin up `:7334` `tsf ui` bound to real TemporalTriggerClient + TemporalUiOrchestratorClient + host gh!
        let projects = Arc::new(StaticProjectsProvider::new(test_projects()));
        let secrets = Arc::new(InMemorySecretStore::new());
        let op_tok_owned = driver_ledger
            .lock()
            .unwrap()
            .provision_console_device(
                "Test Drain Actions Device",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_695_000_000,
            )
            .unwrap()
            .raw_token
            .to_string();
        let op_tok = op_tok_owned.as_str();
        let cidrs = vec!["127.0.0.0/8".to_string()];
        let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();

        let trigger = Arc::new(
            TemporalTriggerClient::new(client.clone())
                .with_timing(WorkflowTimingConfig::fast_test())
                .with_coordinator(COORDINATOR_WORKFLOW_ID),
        );
        let processor = Arc::new(WebhookProcessor::new(
            Arc::clone(&driver_ledger),
            Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            trigger,
        ));
        let live_orch = Arc::new(
            TemporalUiOrchestratorClient::new(client.clone())
                .with_timing(WorkflowTimingConfig::fast_test())
                .with_coordinator(COORDINATOR_WORKFLOW_ID),
        );

        let console = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger: Arc::clone(&driver_ledger),
                projects,
                secret_store: secrets,
                ui_allowed_cidrs: allowlist,
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 25,
                default_long_poll_timeout_ms: 1_000,
            })
            .with_gh_operator(gh_operator)
            .with_webhook_processor(Arc::clone(&processor))
            .with_orchestrator(live_orch),
        );

        let (ing_shutdown_tx, ing_shutdown_rx) = oneshot::channel();
        let bound = run_ingress_servers_with_ui(
            IngressRuntimeConfig {
                webhook_bind: "127.0.0.1:0".into(),
                ui_bind: "127.0.0.1:0".into(),
                trusted_webhook_proxies: vec!["127.0.0.1".into()],
                ui_allowed_cidrs: cidrs,
                webhook_secrets: vec![(
                    "mikeacjones".into(),
                    Zeroizing::new(b"drain-secret".to_vec()),
                )],
                processor,
                startup_replayer: None,
                startup_replay_lookback_minutes: 60,
            },
            Some(console),
            ing_shutdown_rx,
        )
        .await
        .unwrap();

        let ui_url = format!("http://{}", bound.ui_addr);
        let http = reqwest::Client::new();

        let t0 = tokio::time::Instant::now();

        // 1. Read snapshot via stateless Bearer auth & confirm legacy web assets return 404
        let snap_resp = http
            .get(format!("{ui_url}/api/v1/snapshot"))
            .bearer_auth(op_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(snap_resp.status(), reqwest::StatusCode::OK);
        let _: Value = snap_resp.json().await.unwrap();

        let legacy_js = http
            .get(format!("{ui_url}/ui/app.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(legacy_js.status(), reqwest::StatusCode::NOT_FOUND);

        // 2. Write-through `/tsf pause` executes via host `gh` and signals live `WorkItemWorkflow` while draining!
        let cmd_resp = http
            .post(format!("{ui_url}/api/v1/actions/slash-command"))
            .bearer_auth(op_tok)
            .json(&json!({
                "project_id": "temporal-sdk-zig",
                "target_number": 44,
                "is_pr": false,
                "command": "/tsf pause",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(cmd_resp.status(), reqwest::StatusCode::OK);
        let _: Value = cmd_resp.json().await.unwrap();

        // 3. `New Project` composer starts `workitem/inception/<ulid>` in `< 1s` without waiting on drained Runner leases!
        let new_resp = http
            .post(format!("{ui_url}/api/v1/actions/inception/new"))
            .bearer_auth(op_tok)
            .json(&json!({
                "idea": "Live drain-time greenfield project",
                "owner": "mikeacjones",
                "visibility": "private",
                "auto_accept_first": false,
                "pool": "macos-xcode",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(new_resp.status(), reqwest::StatusCode::ACCEPTED);
        let new_json: Value = new_resp.json().await.unwrap();
        let inc_wf_id = new_json["workflow_id"].as_str().unwrap().to_string();
        drop(http);

        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "read + write-through actions must complete sub-second/promptly during 40m worker drain, took {:?}",
            t0.elapsed()
        );

        // Wait briefly for orchestrator to process `/tsf pause` signal and verify `paused == true`
        let wi_handle = client.get_workflow_handle::<WorkItemWorkflow>(
            "workitem/mikeacjones/temporal-sdk-zig/issue/44",
        );
        let pause_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let wi_snap = wi_handle
                .query(
                    WorkItemWorkflow::snapshot,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            if wi_snap.paused {
                break;
            }
            assert!(
                tokio::time::Instant::now() < pause_deadline,
                "WorkItemWorkflow did not observe /tsf pause signal: {wi_snap:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        wi_handle
            .signal(WorkItemWorkflow::close, (), Default::default())
            .await
            .unwrap();
        let wi_done = wi_handle.get_result(Default::default()).await.unwrap();
        assert!(wi_done.closed);

        let inc_handle = client.get_workflow_handle::<WorkItemWorkflow>(&inc_wf_id);
        inc_handle
            .signal(WorkItemWorkflow::close, (), Default::default())
            .await
            .unwrap();
        let _ = inc_handle.get_result(Default::default()).await.unwrap();

        let _ = ing_shutdown_tx.send(());
        let _ = bound.server_task.await;

        // Release the blocked Runner activity so Stage A -> Stage B drain finishes cleanly
        release.notify_waiters();
        let out = run_handle.get_result(Default::default()).await.unwrap();
        assert!(out.succeeded);
    });

    let orch_impl =
        OrchestratorActivitiesImpl::default().with_implement_publisher(Arc::new(NoopImplementPublisher));
    let report = run_worker_supervisor(
        worker_client,
        worker_cfg,
        orch_impl,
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
