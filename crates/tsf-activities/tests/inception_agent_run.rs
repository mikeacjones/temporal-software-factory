use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_policy::config::{GitHubAppConfig, RunnerPool};
use tsf_policy::harness::RoutingTier;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_workflows::activities::ExecuteAgentRunInput;

struct HealthyAgyUsageRunner;

impl AgyUsageRunner for HealthyAgyUsageRunner {
    fn run_usage_json<'a>(
        &'a self,
        _auth_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(r#"{
                "conversation_id": "",
                "status": "SUCCESS",
                "response": "",
                "duration_seconds": 0,
                "num_turns": 0,
                "usage": {"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0},
                "command": {
                    "name": "usage",
                    "data": {
                        "description": "Quota usage",
                        "groups": [
                            {
                                "name": "Gemini Models",
                                "buckets": [
                                    {"id": "gemini-5h", "name": "5h", "window": "5h", "remaining_fraction": 0.90, "reset_time": "2026-12-10T01:00:00Z"}
                                ]
                            },
                            {
                                "name": "Claude and GPT models",
                                "buckets": [
                                    {"id": "3p-5h", "name": "5h", "window": "5h", "remaining_fraction": 0.95, "reset_time": "2026-12-10T02:00:00Z"}
                                ]
                            }
                        ]
                    }
                }
            }"#.to_string())
        })
    }
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    fs::read(&priv_path).unwrap()
}

#[derive(Default)]
struct MockGitHubRepos {
    existing: BTreeSet<String>,
    probed: Vec<String>,
}

#[tokio::test]
async fn execute_agent_run_inception_runs_in_empty_workspace_without_mirror_checks_live_collisions_and_persists_event()
 {
    if !docker_available() {
        eprintln!("skipping OrbStack inception agent run test: docker unavailable");
        return;
    }

    let gh_state = Arc::new(Mutex::new(MockGitHubRepos {
        existing: BTreeSet::from(["already-taken-slug".to_string()]),
        probed: Vec::new(),
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_inception_agent_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(
                |State(st): State<Arc<Mutex<MockGitHubRepos>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let mut g = st.lock().unwrap();
                    g.probed.push(format!("{owner}/{repo}"));
                    if g.existing.contains(&repo) {
                        (StatusCode::OK, Json(json!({"name": repo})))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            ),
        )
        .with_state(Arc::clone(&gh_state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("host-home");
    fs::create_dir_all(host_home.join(".claude").join("skills")).unwrap();
    fs::create_dir_all(host_home.join(".gemini").join("config").join("skills")).unwrap();
    fs::create_dir_all(state_dir.join("auth").join("agy-runner")).unwrap();
    fs::write(
        state_dir
            .join("auth")
            .join("agy-runner")
            .join("antigravity-oauth-token"),
        "dummy-oauth",
    )
    .unwrap();
    fs::write(
        state_dir
            .join("auth")
            .join("agy-runner")
            .join("credential-user-scope"),
        "dummy-scope",
    )
    .unwrap();

    // Notice: ZERO bare mirror exists in `state_dir/mirrors/` AND `sync_mirror_before_checkout = true`!
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"dummy-token")
        .unwrap();
    secrets
        .set_secret("gh-app-mikeacjones", &generate_test_rsa_pem())
        .unwrap();

    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 99,
            app_slug: "tsf-factory".into(),
            installation_id: 777,
            private_key_keychain_account: "gh-app-mikeacjones".into(),
            webhook_secret_keychain_account: "wh-mikeacjones".into(),
        },
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(apps, Arc::clone(&secrets) as Arc<dyn SecretStore>)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let docker = DockerRunner::new(DockerRunnerConfig::default());
    docker
        .reconcile_egress_guard()
        .await
        .expect("reconcile DOCKER-USER");

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    // Inside container: verify `/workspace` is an empty non-git scratch directory,
    // first submit a colliding slug (`already-taken-slug`) and assert in-turn MCP error,
    // then resubmit 3 collision-free slugs and succeed!
    let synthetic_cli_script = r#"set -e
test "$(pwd)" = "/workspace"
test ! -d .git

python3 - <<'PY'
import json, subprocess

p = subprocess.Popen(
    ["/usr/local/bin/tsf-mcp-relay", "connect", "/tmp/tsf-mcp.sock"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
)
def rpc(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    assert line, "EOF from relay"
    return json.loads(line)

init = rpc({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2026-07-28",
        "capabilities": {},
        "clientInfo": {"name": "inception-guest", "version": "1.0"}
    }
})
assert "result" in init
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
p.stdin.flush()

first = rpc({
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
        "name": "submit_proposal",
        "arguments": {
            "proposal": {
                "kind": "inception_slugs",
                "candidates": [
                    {"slug": "already-taken-slug", "rationale": "Taken on GitHub."},
                    {"slug": "chronicle-forge", "rationale": "Available B."},
                    {"slug": "durable-ledger-cli", "rationale": "Available C."}
                ],
                "summary_md": "First attempt with collision."
            }
        }
    }
})
assert first["result"].get("isError") is True, f"expected collision error: {first}"
assert "already-taken-slug" in first["result"]["content"][0]["text"]

second = rpc({
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
        "name": "submit_proposal",
        "arguments": {
            "proposal": {
                "kind": "inception_slugs",
                "candidates": [
                    {"slug": "temporal-chronicle", "rationale": "Available A."},
                    {"slug": "chronicle-forge", "rationale": "Available B."},
                    {"slug": "durable-ledger-cli", "rationale": "Available C."}
                ],
                "summary_md": "Verified 3 greenfield slugs."
            }
        }
    }
})
assert "result" in second and not second["result"].get("isError"), f"second submit failed: {second}"
p.stdin.close()
p.wait(timeout=5)
PY

printf '{"event":"init","conversation_id":"conv-inc","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
printf '{"event":"step_update","conversation_id":"conv-inc","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
printf '{"event":"result","conversation_id":"conv-inc","result":{"conversation_id":"conv-inc","status":"SUCCESS","response":"done","duration_seconds":0.4,"num_turns":2,"usage":{"input_tokens":80,"output_tokens":40,"thinking_tokens":10,"cache_read_tokens":0,"total_tokens":130}}}\n'
printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> /run/hooks.ndjson
"#;

    let mut cfg = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir,
        host_home,
        docker,
        Arc::clone(&ledger),
    );
    cfg.sync_mirror_before_checkout = true; // Must NOT fail even though zero mirror exists!
    cfg.github_client = Some(gh_client);
    cfg.secret_store = Some(secrets);
    cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);
    cfg.override_guest_cli_script = Some(synthetic_cli_script.to_string());
    cfg.deadline_budget_override = Some(Duration::from_secs(25));

    let executor = RunnerAgentRunExecutor::new(cfg);
    let run_id = RunId::from_parts(1_765_500_000_000, 101);
    let workitem_id = "workitem/inception/01JFG8K3N4P5Q6R7S8T9V0WXYZ";
    let out = executor
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id,
                workitem_id: Some(workitem_id.into()),
                project_id: "_inception".into(),
                owner: "mikeacjones".into(),
                repo: "_inception".into(),
                git_host: None,
                role: AgentTaskRole::Inception,
                tier: RoutingTier::Standard,
                base_sha: String::new(),
                head_sha: None,
                system_prompt: "Propose 3 available repository slugs.".into(),
                prompt: "Idea: Build a local-first durable event chronicle CLI in Rust.".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: vec![],
                checkout_target: None,
                immutable_globs: vec![],
                max_screenshots: Some(0),
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                codex_in_flight: 0,
                routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::LegacyDualCli,
                broker_context: Default::default(),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .expect("execute inception agent run");

    assert!(out.succeeded, "expected inception Run to succeed, got: {out:?}");
    assert!(
        out.bundle_path.is_none(),
        "read-only Inception Run must not emit a git bundle"
    );
    match &out.proposal {
        Some(RunProposal::InceptionSlugs(p)) => {
            let slugs: Vec<&str> = p.candidates.iter().map(|c| c.slug.as_str()).collect();
            assert_eq!(
                slugs,
                vec!["temporal-chronicle", "chronicle-forge", "durable-ledger-cli"]
            );
        }
        other => panic!("expected InceptionSlugs proposal, got: {other:?}"),
    }

    // Verify `inception-options@1` event + `runs` row persisted in `RunsLedger`!
    {
        let g = ledger.lock().unwrap();
        let detail = g
            .get_run(&run_id.to_string())
            .unwrap()
            .expect("persisted inception run record");
        assert_eq!(detail.run.task, "inception");
        assert_eq!(detail.run.workitem_id, workitem_id);
        assert!(
            detail
                .events
                .iter()
                .any(|e| e.block_schema == "inception-options@1" && e.channel_path == "inception/"),
            "expected inception-options@1 event in RunsLedger, got: {:?}",
            detail.events
        );
    }

    let probed = gh_state.lock().unwrap().probed.clone();
    assert!(probed.contains(&"mikeacjones/already-taken-slug".to_string()));
    assert!(probed.contains(&"mikeacjones/temporal-chronicle".to_string()));
    assert!(probed.contains(&"mikeacjones/chronicle-forge".to_string()));
    assert!(probed.contains(&"mikeacjones/durable-ledger-cli".to_string()));

    server_handle.abort();
}
