use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tsf_adapters::ledger::{RunsLedger, TicketDedupeRow};
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, GuestGitValidation, GuestProposalValidator, HostMcpBroker,
    HostMcpBrokerConfig,
};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

struct EmptyGuestFiles;

impl GuestFileReader for EmptyGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move { Err(format!("file not found: {guest_path}")) })
    }
}

struct PublicDocsGitValidator {
    changed_paths: Mutex<Vec<String>>,
}

impl GuestProposalValidator for PublicDocsGitValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async move {
            let paths = self.changed_paths.lock().unwrap().clone();
            Ok(GuestGitValidation {
                working_tree_clean: true,
                dirty_files: Vec::new(),
                has_commits_ahead_of_base: !paths.is_empty(),
                changed_paths: paths,
                modified_tsf_toml: None,
            })
        })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        _repo: &'a str,
        _path: &'a str,
        _start_line: i64,
        _end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

async fn send_jsonrpc<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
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

#[tokio::test]
async fn host_mcp_broker_restricts_public_release_role_strictly_to_public_owned_paths() {
    let temp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(temp.path().join("runs-ledger.db")).unwrap(),
    ));
    let validator = Arc::new(PublicDocsGitValidator {
        changed_paths: Mutex::new(vec!["changelog.md".into(), "SpokenShelf/Player.swift".into()]),
    });

    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_770_000_000_000, 45),
        project_id: "audiobookshelf-ios".into(),
        role: AgentTaskRole::PublicRelease,
        state_dir: temp.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: Vec::new(),
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(EmptyGuestFiles),
        proposal_validator: validator.clone(),
        on_heartbeat: None,
    })
    .with_allowed_write_globs(vec![
        "LICENSE".into(),
        "README.md".into(),
        "changelog.md".into(),
    ]);

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let broker_for_srv = broker.clone();
    let srv_handle = tokio::spawn(async move {
        let running = broker_for_srv.serve(server_stream).await.unwrap();
        let _ = running.waiting().await;
    });

    let (rd, mut wr) = tokio::io::split(client_stream);
    let mut reader = BufReader::new(rd);

    let _ = send_jsonrpc(
        &mut wr,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }),
    )
    .await;
    let mut init_notif =
        serde_json::to_string(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .unwrap();
    init_notif.push('\n');
    wr.write_all(init_notif.as_bytes()).await.unwrap();
    wr.flush().await.unwrap();

    let proposal_args = json!({
        "proposal": {
            "kind": "code_change",
            "pr_title": "Release 1.2.0",
            "change_kind": "chore",
            "summary_md": "## Summary\n- Document SpokenShelf 1.2.0 changes.",
            "evidence_md": "## Evidence\n- Updated changelog.md and README.md.",
            "merge_danger_md": "## Merge Danger\n- Low: documentation update only."
        }
    });

    // 1. Touching `SpokenShelf/Player.swift` outside `public_owned_paths` must fail in-turn.
    let rejected = send_jsonrpc(
        &mut wr,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": proposal_args
            }
        }),
    )
    .await;
    assert_eq!(rejected["result"]["isError"], Value::Bool(true));
    let err_text = rejected["result"]["content"].to_string();
    assert!(
        err_text.contains("ForbiddenPath") && err_text.contains("SpokenShelf/Player.swift"),
        "expected ForbiddenPath rejection for SpokenShelf/Player.swift, got: {err_text}"
    );
    assert!(broker.accepted_proposal().is_none());

    // 2. Restricting commits strictly to `public_owned_paths` succeeds.
    *validator.changed_paths.lock().unwrap() = vec!["changelog.md".into(), "README.md".into()];
    let accepted = send_jsonrpc(
        &mut wr,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": proposal_args
            }
        }),
    )
    .await;
    assert_ne!(accepted["result"]["isError"], Value::Bool(true));
    assert!(broker.accepted_proposal().is_some());

    drop(wr);
    drop(reader);
    let _ = srv_handle.await;
}

#[test]
fn ledger_ticket_dedupe_permanently_preserves_not_planned_tombstone() {
    let temp = TempDir::new().unwrap();
    let ledger = RunsLedger::open(temp.path().join("runs-ledger.db")).unwrap();

    ledger
        .upsert_ticket_dedupe(&TicketDedupeRow {
            project_id: "audiobookshelf-ios".into(),
            source_kind: "public_issue".into(),
            dedupe_key: "mikeacjones/SpokenShelf#42".into(),
            issue_number: 105,
            issue_state: "open".into(),
            evidence_sha256: "sha1".into(),
            last_supplemented_at_ms: None,
            created_at_ms: 1_000,
        })
        .unwrap();

    // Closing primary #105 as `not_planned` tombstones the dedupe row.
    let updated = ledger
        .update_ticket_dedupe_issue_state_by_number("audiobookshelf-ios", 105, "not_planned")
        .unwrap();
    assert_eq!(updated, 1);
    assert_eq!(
        ledger
            .get_ticket_dedupe(
                "audiobookshelf-ios",
                "public_issue",
                "mikeacjones/SpokenShelf#42"
            )
            .unwrap()
            .unwrap()
            .issue_state,
        "not_planned"
    );

    // Even if someone later reopens primary #105, the `not_planned` tombstone stays permanent.
    let reopened = ledger
        .update_ticket_dedupe_issue_state_by_number("audiobookshelf-ios", 105, "open")
        .unwrap();
    assert_eq!(reopened, 0);
    assert_eq!(
        ledger
            .get_ticket_dedupe(
                "audiobookshelf-ios",
                "public_issue",
                "mikeacjones/SpokenShelf#42"
            )
            .unwrap()
            .unwrap()
            .issue_state,
        "not_planned"
    );
}
