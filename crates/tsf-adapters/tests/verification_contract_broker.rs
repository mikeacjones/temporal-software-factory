use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, GuestFileReader, GuestGitValidation, GuestProposalValidator, HostMcpBroker,
    HostMcpBrokerConfig,
};
use tsf_policy::config::{AutonomyMode, RepoConfig};
use tsf_policy::contract::VerificationContract;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, ChangeKind};

struct NoopGuestFiles;

impl GuestFileReader for NoopGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move { Err(format!("not found: {guest_path}")) })
    }
}

struct MutableGitValidator {
    changed_paths: Mutex<Vec<String>>,
    modified_tsf_toml: Mutex<Option<String>>,
}

impl GuestProposalValidator for MutableGitValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async move {
            Ok(GuestGitValidation {
                working_tree_clean: true,
                dirty_files: Vec::new(),
                has_commits_ahead_of_base: true,
                changed_paths: self.changed_paths.lock().unwrap().clone(),
                modified_tsf_toml: self.modified_tsf_toml.lock().unwrap().clone(),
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
async fn submit_proposal_enforces_verification_contract_and_base_anchored_floor_synchronously() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    let base_toml = r#"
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
cmd = "cargo test --lib"
[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
allow_untested_globs = ["docs/**"]
probe = "autonomous_only"
"#;
    let base_cfg = RepoConfig::from_toml_str(base_toml).unwrap();

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: Vec::new(),
        must_touch_globs: vec!["src/timer/**".into(), "tests/timer_*.rs".into()],
        must_not_modify_globs: vec!["tests/golden/**".into()],
        behavioral_criteria: vec!["Timer clamps at zero.".into()],
    };

    let validator = Arc::new(MutableGitValidator {
        changed_paths: Mutex::new(vec![
            "src/timer/countdown.rs".into(),
            "tests/golden/expected.json".into(),
        ]),
        modified_tsf_toml: Mutex::new(None),
    });

    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_400_000_000, 1),
        project_id: "demo".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 4,
        immutable_globs: Vec::new(),
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(NoopGuestFiles),
        proposal_validator: Arc::clone(&validator) as Arc<dyn GuestProposalValidator>,
        on_heartbeat: None,
    })
    .with_verification_contract(Some(contract))
    .with_base_repo_policy(Some(base_cfg), AutonomyMode::AutonomousSquash);

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let broker_srv = broker.clone();
    let _srv = tokio::spawn(async move {
        let running = broker_srv.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });

    let (client_r, mut client_w) = tokio::io::split(client_io);
    let mut client_r = BufReader::new(client_r);

    let _ = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        }),
    )
    .await;
    let mut notif = serde_json::to_string(
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .unwrap();
    notif.push('\n');
    client_w.write_all(notif.as_bytes()).await.unwrap();

    // 1. Downgraded change_kind + missing must_touch_globs + violated must_not_modify_globs -> rejected in-turn!
    let resp1 = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "code_change",
                        "pr_title": "Fix timer",
                        "summary_md": "Fixed.",
                        "evidence_md": "Tested.",
                        "merge_danger_md": "Low.",
                        "change_kind": "refactor"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(resp1["result"]["isError"], Value::Bool(true));
    let err_text1 = resp1["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text1.contains("expected_change_kind"), "{err_text1}");
    assert!(err_text1.contains("tests/timer_*.rs"), "{err_text1}");
    assert!(err_text1.contains("tests/golden/**"), "{err_text1}");
    assert!(broker.accepted_proposal().is_none());

    // 2. Valid globs & change_kind, but relaxing .tsf.toml under AutonomousSquash -> rejected with ForbiddenPath!
    *validator.changed_paths.lock().unwrap() = vec![
        "src/timer/countdown.rs".into(),
        "tests/timer_repro.rs".into(),
        ".tsf.toml".into(),
    ];
    *validator.modified_tsf_toml.lock().unwrap() = Some(
        base_toml.replace("enabled = true", "enabled = false"),
    );

    let resp2 = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "code_change",
                        "pr_title": "Fix timer",
                        "summary_md": "Fixed.",
                        "evidence_md": "Tested.",
                        "merge_danger_md": "Low.",
                        "change_kind": "bugfix"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(resp2["result"]["isError"], Value::Bool(true));
    let err_text2 = resp2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text2.contains("ForbiddenPath"), "{err_text2}");

    // 3. Strictly additive .tsf.toml + matching change_kind + valid globs -> accepted!
    *validator.modified_tsf_toml.lock().unwrap() = Some(format!(
        "{base_toml}\n[[checks]]\nname = \"timer-repro\"\ntier = \"hermetic\"\ncmd = \"cargo test timer_repro\"\n"
    ));
    let resp3 = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "code_change",
                        "pr_title": "Fix timer",
                        "summary_md": "Fixed.",
                        "evidence_md": "Tested.",
                        "merge_danger_md": "Low.",
                        "change_kind": "bugfix"
                    }
                }
            }
        }),
    )
    .await;
    assert_ne!(resp3["result"]["isError"], Value::Bool(true), "{resp3}");
    assert!(broker.accepted_proposal().is_some());
}
