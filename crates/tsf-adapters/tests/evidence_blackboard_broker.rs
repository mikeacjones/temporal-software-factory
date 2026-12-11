use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tsf_adapters::ledger::{CiHealthRow, RunsLedger};
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, HostMcpBroker, HostMcpBrokerConfig,
    NoopGuestProposalValidator,
};
use tsf_policy::evidence::{CI_HEALTH_ROLLING_WINDOW_MS, DISCOVERY_BLOCK_SCHEMA, DISCOVERY_TTL_MS};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

struct EmptyGuestFiles;

impl GuestFileReader for EmptyGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        let p = guest_path.to_string();
        Box::pin(async move { Err(format!("not found: {p}")) })
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

async fn send_rpc<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    writer: &mut W,
    reader: &mut R,
    msg: Value,
) -> Value {
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await.unwrap();
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(&resp_line).unwrap()
}

async fn connect_broker(
    broker: HostMcpBroker,
) -> (
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
    BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    tokio::task::JoinHandle<()>,
) {
    let (srv, cli) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let running = broker.serve(srv).await.unwrap();
        let _ = running.waiting().await;
    });
    let (r, mut w) = tokio::io::split(cli);
    let mut r = BufReader::new(r);
    let _ = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "blackboard-test", "version": "1.0" }
            }
        }),
    )
    .await;
    let mut notif = serde_json::to_string(
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .unwrap();
    notif.push('\n');
    w.write_all(notif.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    (w, r, task)
}

#[tokio::test]
async fn record_discovery_fsyncs_discovery_v1_events_enforces_1kib_and_non_empty_paths_and_paginates_blackboard_streams() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let ts = now_ms();

    // Seed rolling 30d ci_health sightings across two org/companion repos (with ZERO `runs` rows!)
    // plus one expired >30d sighting that MUST NOT appear in get_context(kind="ci_health").
    {
        let g = ledger.lock().unwrap();
        g.record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "fieldkit".into(),
            repo: "temporal-sa/fieldkit-core".into(),
            step_name: "cargo-test".into(),
            event_kind: "fail".into(),
            duration_ms: 800,
            failure_sig_hash: Some("expired-sig".into()),
            fault_code: Some("CheckFailed".into()),
            run_ulid: "01EXPIRED".into(),
            recorded_at_ms: ts - CI_HEALTH_ROLLING_WINDOW_MS - 60_000,
        })
        .unwrap();

        for i in 0..3 {
            g.record_ci_health(&CiHealthRow {
                sighting_id: 0,
                project_id: "fieldkit".into(),
                repo: if i % 2 == 0 {
                    "temporal-sa/fieldkit-core".into()
                } else {
                    "temporal-sa/fieldkit-ios".into()
                },
                step_name: format!("step-{i}"),
                event_kind: if i == 1 { "flake".into() } else { "pass".into() },
                duration_ms: 250 + i * 50,
                failure_sig_hash: (i == 1).then(|| "flake-sig".into()),
                fault_code: None,
                run_ulid: format!("01CI{i}"),
                recorded_at_ms: ts - (3 - i) * 1_000,
            })
            .unwrap();
        }
    }

    let scout_broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(ts as u64, 10),
        project_id: "fieldkit".into(),
        role: AgentTaskRole::Scout,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 2,
        immutable_globs: vec![],
        ledger: Arc::clone(&ledger),
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(EmptyGuestFiles),
        proposal_validator: Arc::new(NoopGuestProposalValidator),
        on_heartbeat: None,
    })
    .with_workitem_id(Some("workitem/temporal-sa/fieldkit-core/issue/5".into()));

    let (mut w, mut r, srv_task) = connect_broker(scout_broker).await;

    // 1. Over-1-KiB summary is rejected synchronously.
    let too_large = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "record_discovery",
                "arguments": {
                    "kind": "invariant",
                    "repo": "temporal-sa/fieldkit-core",
                    "paths": ["src/lib.rs"],
                    "summary": "a".repeat(1025)
                }
            }
        }),
    )
    .await;
    assert_eq!(too_large["result"]["isError"], json!(true));

    // 2. Empty `paths` is rejected so every discovery is anchored for base-branch staleness sweeping.
    let empty_paths = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "record_discovery",
                "arguments": {
                    "kind": "invariant",
                    "repo": "temporal-sa/fieldkit-core",
                    "paths": ["  ", "./"],
                    "summary": "Unanchored note"
                }
            }
        }),
    )
    .await;
    assert_eq!(empty_paths["result"]["isError"], json!(true));

    // 3. Deduplication across reordered / `./`-prefixed paths + immediate `discovery@1` event fsync!
    let d1 = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "record_discovery",
                "arguments": {
                    "kind": "root_cause",
                    "repo": "temporal-sa/fieldkit-core",
                    "paths": ["./src/b.rs", "src/a.rs"],
                    "symbol": "sync_batch",
                    "summary": "First wording"
                }
            }
        }),
    )
    .await;
    assert!(d1["result"]["isError"] != json!(true), "d1 failed: {d1}");

    let d1_dup = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "record_discovery",
                "arguments": {
                    "kind": "root_cause",
                    "repo": "temporal-sa/fieldkit-core",
                    "paths": ["src/a.rs", "src/b.rs"],
                    "symbol": " sync_batch ",
                    "summary": "Refined wording on same anchor"
                }
            }
        }),
    )
    .await;
    assert!(d1_dup["result"]["isError"] != json!(true));

    // Record 2 more distinct discoveries so total active discoveries == 3 (for pagination test).
    for (idx, kind) in [(14, "dead_end"), (15, "repro_cmd")] {
        let resp = send_rpc(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {
                    "name": "record_discovery",
                    "arguments": {
                        "kind": kind,
                        "repo": "temporal-sa/fieldkit-core",
                        "paths": [format!("src/mod_{idx}.rs")],
                        "summary": format!("Note {idx}")
                    }
                }
            }),
        )
        .await;
        assert!(resp["result"]["isError"] != json!(true));
    }

    // Reopen `runs-ledger.db` on a separate SQLite connection while the Run is still active
    // to verify immediate WAL fsync (`discovery@1` events + `+30d` deduplicated discoveries)!
    {
        let separate_reader = RunsLedger::open(&db_path).unwrap();
        let active = separate_reader
            .list_active_discoveries("fieldkit", ts, 20)
            .unwrap();
        assert_eq!(active.len(), 3, "expected 3 deduplicated active discoveries");
        assert!(active.iter().all(|row| row.expires_at_ms >= ts + DISCOVERY_TTL_MS - 5_000));

        let events = separate_reader.list_events_after(0, 20).unwrap();
        let disc_events: Vec<_> = events
            .iter()
            .filter(|e| e.block_schema == DISCOVERY_BLOCK_SCHEMA)
            .collect();
        assert_eq!(disc_events.len(), 4, "every record_discovery call emits discovery@1");
        assert_eq!(
            disc_events[0].workitem_id.as_deref(),
            Some("workitem/temporal-sa/fieldkit-core/issue/5")
        );
    }

    // 4. Paginated `get_context(kind = "discoveries", cursor, limit)`
    let disc_p1 = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "discoveries", "cursor": 0, "limit": 2 }
            }
        }),
    )
    .await;
    let p1_json: Value =
        serde_json::from_str(disc_p1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p1_json["total"], json!(3));
    assert_eq!(p1_json["items"].as_array().unwrap().len(), 2);
    assert_eq!(p1_json["next_cursor"], json!(2));

    let disc_p2 = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "discoveries", "cursor": 2, "limit": 2 }
            }
        }),
    )
    .await;
    let p2_json: Value =
        serde_json::from_str(disc_p2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(p2_json["items"].as_array().unwrap().len(), 1);
    assert!(p2_json["next_cursor"].is_null());

    // 5. Paginated `get_context(kind = "ci_health")` returns ONLY rolling 30d rows (3, excluding expired 4th!)
    let ci_p1 = send_rpc(
        &mut w,
        &mut r,
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": { "kind": "ci_health", "cursor": 0, "limit": 2 }
            }
        }),
    )
    .await;
    let ci_json: Value =
        serde_json::from_str(ci_p1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        ci_json["total"],
        json!(3),
        "rolling 30d ci_health must include both temporal-sa repos and exclude >30d expired rows: {ci_json}"
    );
    assert_eq!(ci_json["next_cursor"], json!(2));

    drop(w);
    drop(r);
    let _ = srv_task.await;
}

#[tokio::test]
async fn stage_2_adversarial_verify_and_all_planning_roles_enforce_exact_blackboard_grants_over_rmcp() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ts = now_ms();

    let cases = [
        // (role, allow_discoveries_read, allow_ci_health_read, allow_record_discovery)
        (AgentTaskRole::AutomatedReview, false, false, false),
        (AgentTaskRole::AdversarialVerify, false, false, false),
        (AgentTaskRole::Implement, true, false, true),
        (AgentTaskRole::Rework, true, false, true),
        (AgentTaskRole::Explore, true, false, true),
        (AgentTaskRole::Decompose, true, false, false),
        (AgentTaskRole::Wayfinder, true, false, false),
        (AgentTaskRole::Scout, true, true, true),
        (AgentTaskRole::Ratchet, true, true, true),
        (AgentTaskRole::Retro, true, true, false),
        (AgentTaskRole::PublicRelease, false, false, false),
        (AgentTaskRole::Inception, false, false, false),
    ];

    for (idx, (role, can_disc, can_ci, can_rec)) in cases.into_iter().enumerate() {
        let broker = HostMcpBroker::new(HostMcpBrokerConfig {
            run_id: RunId::from_parts(ts as u64, 100 + idx as u128),
            project_id: "matrix-proj".into(),
            role,
            state_dir: tmp.path().to_path_buf(),
            max_screenshots: 1,
            immutable_globs: vec![],
            ledger: Arc::clone(&ledger),
            context_data: BrokerContextData::default(),
            guest_files: Arc::new(EmptyGuestFiles),
            proposal_validator: Arc::new(NoopGuestProposalValidator),
            on_heartbeat: None,
        });
        let (mut w, mut r, task) = connect_broker(broker).await;

        let disc_read = send_rpc(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": { "name": "get_context", "arguments": { "kind": "discoveries" } }
            }),
        )
        .await;
        if can_disc {
            assert!(
                disc_read.get("error").is_none(),
                "role {role} should read discoveries: {disc_read}"
            );
        } else {
            assert!(
                disc_read.to_string().contains("PermissionDenied"),
                "role {role} MUST receive PermissionDenied on discoveries: {disc_read}"
            );
        }

        let ci_read = send_rpc(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": { "name": "get_context", "arguments": { "kind": "ci_health" } }
            }),
        )
        .await;
        if can_ci {
            assert!(
                ci_read.get("error").is_none(),
                "role {role} should read ci_health: {ci_read}"
            );
        } else {
            assert!(
                ci_read.to_string().contains("PermissionDenied"),
                "role {role} MUST receive PermissionDenied on ci_health: {ci_read}"
            );
        }

        let rec = send_rpc(
            &mut w,
            &mut r,
            json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "record_discovery",
                    "arguments": {
                        "kind": "invariant",
                        "repo": "mikeacjones/matrix-proj",
                        "paths": ["src/lib.rs"],
                        "summary": format!("Recorded by {role}")
                    }
                }
            }),
        )
        .await;
        if can_rec {
            assert!(
                rec.get("error").is_none() && rec["result"]["isError"] != json!(true),
                "role {role} should record_discovery: {rec}"
            );
        } else {
            assert!(
                rec.to_string().contains("PermissionDenied"),
                "role {role} MUST receive PermissionDenied on record_discovery: {rec}"
            );
        }

        drop(w);
        drop(r);
        let _ = task.await;
    }
}
