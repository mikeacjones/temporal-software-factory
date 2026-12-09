use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowStartOptions};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tsf_activities::agent::{
    AgentRunExecutor, DeadlineYieldOutcome, OrbStackAgentRunConfig, OrbStackAgentRunExecutor,
    run_child_with_deadline_yield,
};
use tsf_activities::check::ReapOrphanRunExecutor;
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::keychain::{FactoryKeychain, InMemorySecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig, decode_zstd_bytes};
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_policy::config::RunnerPool;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{HarnessKind, RoutingTier};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::triage::RunnerFailureKind;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
};
use tsf_workflows::run::{
    RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput, RunWorkflowOutput,
};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig};

struct CrashingAgentExecutor {
    calls: AtomicUsize,
}

impl AgentRunExecutor for CrashingAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        _input: ExecuteAgentRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder("simulated worker crash / heartbeat timeout")
                    .type_name(FaultCode::RunnerReaped.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            )))
        })
    }
}

struct MockOomReapExecutor {
    calls: AtomicUsize,
}

impl ReapOrphanRunExecutor for MockOomReapExecutor {
    fn reap_and_classify<'a>(
        &'a self,
        input: ReapOrphanRunInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReapOrphanRunOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ReapOrphanRunOutput {
                run_id: input.run_id,
                failure_kind: RunnerFailureKind::RunnerOom,
                container_removed: true,
                detail: "container OOMKilled=true".into(),
            })
        })
    }
}

struct ExhaustedAgyUsageRunner;

impl AgyUsageRunner for ExhaustedAgyUsageRunner {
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
                                    {"id": "gemini-5h", "name": "5h", "window": "5h", "remaining_fraction": 0.10, "reset_time": "2026-12-10T01:00:00Z"}
                                ]
                            },
                            {
                                "name": "Claude and GPT models",
                                "buckets": [
                                    {"id": "3p-5h", "name": "5h", "window": "5h", "remaining_fraction": 0.0, "reset_time": "2026-12-10T02:00:00Z"}
                                ]
                            }
                        ]
                    }
                }
            }"#.to_string())
        })
    }
}

#[tokio::test]
async fn execute_agent_run_maximum_attempts_one_routes_crash_to_reap_and_classify_orphan_run() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let agent_exec = Arc::new(CrashingAgentExecutor {
        calls: AtomicUsize::new(0),
    });
    let reap_exec = Arc::new(MockOomReapExecutor {
        calls: AtomicUsize::new(0),
    });

    let runner_impl = RunnerActivitiesImpl::default()
        .with_agent_executor(agent_exec.clone())
        .with_reap_executor(reap_exec.clone());

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(runner_impl)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let run_id = RunId::from_parts(1_765_300_500_000, 1);
            let input = RunWorkflowInput {
                run_id,
                workitem_id: Some("workitem/mikeacjones/demo/issue/42".into()),
                project_id: "demo".into(),
                task_kind: RunTaskKind::Agent(RunAgentTaskInput {
                    owner: "mikeacjones".into(),
                    repo: "demo".into(),
                    role: AgentTaskRole::Implement,
                    tier: RoutingTier::Standard,
                    base_sha: "deadbeef".into(),
                    head_sha: None,
                    system_prompt: "sys".into(),
                    prompt: "do task".into(),
                    context_markdown: None,
                    pool: RunnerPool::LinuxStandard,
                    timeout_minutes: Some(10),
                    extra_refspecs: vec![],
                    immutable_globs: vec![],
                    max_screenshots: Some(5),
                    agy_in_flight: 0,
                    claude_in_flight: 0,
                    cli_slot: None,
                    broker_context: Default::default(),
                    priority: tsf_policy::capacity::LeasePriority::P3,
                    max_project_workitems: 2,
                }),
                coordinator_workflow_id: None,
                timing: WorkflowTimingConfig::fast_test(),
            };

            let handle = client
                .start_workflow(
                    RunWorkflow::run,
                    input,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_id.workflow_id())
                        .build(),
                )
                .await
                .unwrap();

            let out: RunWorkflowOutput = handle.get_result(Default::default()).await.unwrap();
            assert!(!out.succeeded);
            let agent_out = out.agent_outcome.expect("synthesized agent outcome");
            assert_eq!(agent_out.runner_failure, Some(RunnerFailureKind::RunnerOom));
            assert_eq!(agent_out.fault_code, Some(FaultCode::RunnerOom));
            assert_eq!(agent_out.failure_bucket, Some(FailureBucket::RunnerFault));

            // Strictly maximum_attempts = 1 on ExecuteAgentRun, followed by 1 ReapAndClassifyOrphanRun
            assert_eq!(agent_exec.calls.load(Ordering::SeqCst), 1);
            assert_eq!(reap_exec.calls.load(Ordering::SeqCst), 1);

            runner_shutdown();
            orch_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn deadline_yield_sends_sigint_with_grace_before_sigterm() {
    // 1. Process traps SIGINT and exits cleanly -> must NOT escalate to SIGTERM!
    let mut cmd_sigint_ok = tokio::process::Command::new("sh");
    cmd_sigint_ok.args([
        "-c",
        "trap 'echo CAUGHT_SIGINT; exit 0' INT; while true; do sleep 0.05; done",
    ]);
    let res = run_child_with_deadline_yield(
        cmd_sigint_ok,
        Duration::from_millis(120),
        Duration::from_millis(800),
    )
    .await
    .expect("run sigint-trapping child");
    assert!(res.deadline_exceeded);
    assert!(res.sent_sigint);
    assert!(!res.sent_sigterm);
    assert_eq!(res.exit_code, Some(0));
    assert!(res.stdout.contains("CAUGHT_SIGINT"));

    // 2. Process ignores SIGINT -> escalates to SIGTERM after grace period!
    let mut cmd_ignores_sigint = tokio::process::Command::new("sh");
    cmd_ignores_sigint.args([
        "-c",
        "trap '' INT; trap 'echo CAUGHT_SIGTERM; exit 143' TERM; while true; do sleep 0.05; done",
    ]);
    let res2: DeadlineYieldOutcome = run_child_with_deadline_yield(
        cmd_ignores_sigint,
        Duration::from_millis(120),
        Duration::from_millis(150),
    )
    .await
    .expect("run sigint-ignoring child");
    assert!(res2.deadline_exceeded);
    assert!(res2.sent_sigint);
    assert!(res2.sent_sigterm);
}

#[tokio::test]
async fn execute_agent_run_returns_quota_exhausted_without_starting_container_when_all_pools_below_reserve() {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    // Mark claude:max as rejected in ledger so ALL 3 candidates (agy:gemini 10% < 15%, claude:max rejected, agy:3p 0%) are exhausted!
    {
        let g = ledger.lock().unwrap();
        g.insert_quota_snapshot(&tsf_adapters::ledger::QuotaSnapshotRow {
            snapshot_id: "qs-claude-rejected".into(),
            captured_at_ms: 1_765_300_000_000,
            pool: "claude:max".into(),
            remaining_fraction: 0.0,
            resets_at_ms: Some(1_796_868_000_000),
            source_run_ulid: None,
        })
        .unwrap();
    }

    let mut cfg = OrbStackAgentRunConfig::new(
        tmp.path().join("state"),
        tmp.path().join("cache"),
        tmp.path().join("host-home"),
        DockerRunner::new(DockerRunnerConfig::default()),
        ledger,
    );
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    cfg.agy_usage_runner = Arc::new(ExhaustedAgyUsageRunner);
    cfg.secret_store = Some(Arc::new(InMemorySecretStore::new()));

    let executor = OrbStackAgentRunExecutor::new(cfg);

    let run_id = RunId::from_parts(1_765_300_600_000, 7);
    let out = executor
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id,
                workitem_id: Some("workitem/mikeacjones/demo/issue/9".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha: "deadbeef".into(),
                head_sha: None,
                system_prompt: "sys".into(),
                prompt: "do work".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: vec![],
                immutable_globs: vec![],
                max_screenshots: Some(5),
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                broker_context: Default::default(),
            },
            None,
        )
        .await
        .expect("quota exhausted returns Ok outcome");

    assert!(!out.succeeded);
    assert_eq!(out.fault_code, Some(FaultCode::QuotaExhausted));
    assert_eq!(out.failure_bucket, Some(FailureBucket::PolicyStop));
    assert!(out.quota_exhausted_reset_ms.is_some());
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn init_local_agent_repo(dir: &Path) -> String {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "--initial-branch=main"]);
    fs::write(
        dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "test -f README.md"
"#,
    )
    .unwrap();
    fs::write(dir.join("README.md"), "# Agent Runner Smoke Repo\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial commit"]);
    run_git(&["rev-parse", "HEAD"])
}

#[tokio::test]
async fn orbstack_streams_musl_relay_runs_mcp_roundtrip_and_extracts_clean_bundle_zero_agents_leak() {
    if !docker_available() {
        eprintln!("skipping OrbStack host integration test: docker unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let origin_dir = tmp.path().join("origin");
    fs::create_dir_all(&origin_dir).unwrap();
    let base_sha = init_local_agent_repo(&origin_dir);

    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("host-home");
    fs::create_dir_all(host_home.join(".claude").join("skills")).unwrap();
    fs::create_dir_all(host_home.join(".gemini").join("config").join("skills")).unwrap();
    fs::create_dir_all(state_dir.join("auth").join("agy-runner")).unwrap();
    fs::write(
        state_dir.join("auth").join("agy-runner").join("antigravity-oauth-token"),
        "dummy-oauth",
    )
    .unwrap();
    fs::write(
        state_dir.join("auth").join("agy-runner").join("credential-user-scope"),
        "dummy-scope",
    )
    .unwrap();

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "agent-smoke".into(),
            remote_url: origin_dir.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .expect("sync mirror");

    let docker = DockerRunner::new(DockerRunnerConfig::default());
    docker
        .reconcile_egress_guard()
        .await
        .expect("reconcile DOCKER-USER");

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let secrets = Arc::new(InMemorySecretStore::new());
    tsf_adapters::keychain::SecretStore::set_secret(
        secrets.as_ref(),
        CLAUDE_OAUTH_KEYCHAIN_ACCOUNT,
        b"dummy-token",
    )
    .unwrap();

    // Inject a deterministic in-container script acting as the CLI so we always test
    // static musl tsf-mcp-relay streaming, TSFMCP01 handshake, 5-tool HostMcpBroker over
    // docker exec -i, record_discovery, submit_proposal(CodeChange), .agents/* cleanup,
    // git bundle extraction, and atomic host fsync!
    let synthetic_cli_script = r#"set -e
# Confirm .agents/mcp_config.json and .agents/hooks.json exist before wipe (for agy hygiene check)
mkdir -p .agents
echo '{"temp":true}' > .agents/extra-temp.json

# 1. Create a real committed code change inside /workspace/agent-smoke
echo "hello from mcp agent" > feature.txt
git config user.name "Runner Agent"
git config user.email "agent@example.local"
git add feature.txt
git commit -m "feat: add feature.txt" >/dev/null

# 2. Talk real MCP JSON-RPC over /usr/local/bin/tsf-mcp-relay connect /tmp/tsf-mcp.sock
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
        "clientInfo": {"name": "guest-smoke", "version": "1.0"}
    }
})
assert "result" in init, f"init failed: {init}"
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
p.stdin.flush()

disc = rpc({
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
        "name": "record_discovery",
        "arguments": {
            "kind": "invariant",
            "repo": "mikeacjones/agent-smoke",
            "paths": ["feature.txt"],
            "summary": "Verified musl relay inside OrbStack container"
        }
    }
})
assert "result" in disc and not disc["result"].get("isError"), f"discovery failed: {disc}"

prop = rpc({
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
        "name": "submit_proposal",
        "arguments": {
            "proposal": {
                "kind": "code_change",
                "pr_title": "feat: add feature.txt",
                "summary_md": "Adds feature.txt verified via MCP.",
                "evidence_md": "Ran in-container MCP roundtrip.",
                "merge_danger_md": "None; single new file.",
                "change_kind": "new_feature",
                "review_replies": []
            }
        }
    }
})
assert "result" in prop and not prop["result"].get("isError"), f"submit_proposal failed: {prop}"
p.stdin.close()
p.wait(timeout=5)
PY

# 3. Emit valid Agy stream-json terminal envelope + Stop hook
printf '{"event":"init","conversation_id":"conv-smoke","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
printf '{"event":"step_update","conversation_id":"conv-smoke","step_update":{"step_index":1,"state":"DONE","step_type":"finish"}}\n'
printf '{"event":"result","conversation_id":"conv-smoke","result":{"conversation_id":"conv-smoke","status":"SUCCESS","response":"done","duration_seconds":0.5,"num_turns":1,"usage":{"input_tokens":100,"output_tokens":50,"thinking_tokens":10,"cache_read_tokens":0,"total_tokens":150}}}\n'
printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> /run/hooks.ndjson
"#;

    let mut cfg = OrbStackAgentRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        host_home,
        docker.clone(),
        Arc::clone(&ledger),
    );
    cfg.sync_mirror_before_checkout = false;
    cfg.secret_store = Some(secrets);
    cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);
    cfg.override_guest_cli_script = Some(synthetic_cli_script.to_string());
    cfg.deadline_budget_override = Some(Duration::from_secs(20));

    let executor = OrbStackAgentRunExecutor::new(cfg);
    let run_id = RunId::from_parts(1_765_300_700_000, 99);
    let out = executor
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id,
                workitem_id: Some("workitem/mikeacjones/agent-smoke/issue/1".into()),
                project_id: "agent-smoke".into(),
                owner: "mikeacjones".into(),
                repo: "agent-smoke".into(),
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha: base_sha.clone(),
                head_sha: None,
                system_prompt: "Implement feature.txt".into(),
                prompt: "Create feature.txt, record_discovery, and submit_proposal.".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: vec![],
                immutable_globs: vec![],
                max_screenshots: Some(5),
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                broker_context: Default::default(),
            },
            None,
        )
        .await
        .expect("execute agent run");

    assert!(out.succeeded, "expected succeeded, got: {out:?}");
    assert_eq!(out.harness, Some(HarnessKind::Agy));
    assert_eq!(out.discoveries_recorded, 1);
    assert!(matches!(out.proposal, Some(RunProposal::CodeChange(_))));

    // Verify all 5 host archive files were atomically persisted!
    let transcript_path = out.transcript_path.as_ref().expect("transcript.ndjson.zst");
    let hooks_path = out.hooks_path.as_ref().expect("hooks.ndjson");
    let proposal_path = out.proposal_path.as_ref().expect("proposal.json");
    let bundle_path = out.bundle_path.as_ref().expect("workspace-<repo>.bundle");
    let manifest_path = out.manifest_path.as_ref().expect("manifest.json");
    assert!(Path::new(transcript_path).is_file());
    assert!(Path::new(hooks_path).is_file());
    assert!(Path::new(proposal_path).is_file());
    assert!(Path::new(bundle_path).is_file());
    assert!(Path::new(manifest_path).is_file());

    // Verify zstd transcript decompresses cleanly
    let raw_transcript = decode_zstd_bytes(&fs::read(transcript_path).unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&raw_transcript).contains("conv-smoke"));

    // Verify discovery persisted in RunsLedger
    {
        let g = ledger.lock().unwrap();
        let discs = g.list_active_discoveries("agent-smoke", 0, 10).unwrap();
        assert_eq!(discs.len(), 1);
        assert!(discs[0].summary.contains("Verified musl relay"));
    }

    // Verify extracted git bundle has `feature.txt` AND ZERO `.agents/*` leakage!
    let verify_repo = tmp.path().join("verify-bundle");
    let clone_out = Command::new("git")
        .args(["clone", origin_dir.to_str().unwrap(), verify_repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clone_out.status.success());

    let fetch_bundle = Command::new("git")
        .args(["-C", verify_repo.to_str().unwrap(), "fetch", bundle_path, "HEAD:refs/heads/agent-out"])
        .output()
        .unwrap();
    assert!(
        fetch_bundle.status.success(),
        "git fetch from bundle failed: {}",
        String::from_utf8_lossy(&fetch_bundle.stderr)
    );

    let files_list = Command::new("git")
        .args(["-C", verify_repo.to_str().unwrap(), "ls-tree", "-r", "--name-only", "refs/heads/agent-out"])
        .output()
        .unwrap();
    let tree_files = String::from_utf8_lossy(&files_list.stdout);
    assert!(tree_files.contains("feature.txt"), "bundle missing feature.txt:\n{tree_files}");
    assert!(
        !tree_files.contains(".agents"),
        "bundle MUST NOT leak .agents/* files:\n{tree_files}"
    );

    // Verify ephemeral active-runs/<ulid>/ credentials were wiped immediately and container removed!
    assert!(
        !cache_dir.join("active-runs").join(run_id.to_string()).exists(),
        "active-runs/<ulid> must be wiped on exit"
    );
    let ps = Command::new("docker")
        .args(["ps", "-a", "--filter", &format!("name={}", run_id.runner_name()), "--format", "{{.Names}}"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&ps.stdout).trim().is_empty(),
        "container must be destroyed after Run"
    );
}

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

/// Live 1-turn headless CLI roundtrip inside OrbStack (Acceptance Criterion 4).
///
/// Uses an isolated temp `state_dir`/`cache_dir` (NEVER mutates host `~/Library/Application Support/tsf/`
/// or real GitHub repos). Runs live against host `agy` or `claude` credentials when `TSF_LIVE_CLI_TEST=1`
/// is set (and skips cleanly in default offline/CI `cargo test --workspace` runs unless explicitly enabled
/// or invoked directly).
#[tokio::test]
async fn orbstack_live_one_turn_cli_roundtrip_records_discovery_and_submits_code_change() {
    if std::env::var("TSF_LIVE_CLI_TEST").as_deref() != Ok("1") {
        eprintln!("skipping live LLM CLI test (set TSF_LIVE_CLI_TEST=1 to run against real claude/agy)");
        return;
    }
    if !docker_available() {
        eprintln!("skipping live CLI test: docker unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let origin_dir = tmp.path().join("origin");
    fs::create_dir_all(&origin_dir).unwrap();
    let base_sha = init_local_agent_repo(&origin_dir);

    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let real_home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap();
    let real_state_dir = real_home
        .join("Library")
        .join("Application Support")
        .join("tsf");

    // Copy factory agy credentials (read-only copy into temp state_dir so host state_dir is never mutated!)
    let real_agy_auth = real_state_dir.join("auth").join("agy-runner");
    if real_agy_auth.join("antigravity-oauth-token").is_file() {
        let tmp_agy_auth = state_dir.join("auth").join("agy-runner");
        fs::create_dir_all(&tmp_agy_auth).unwrap();
        let _ = fs::copy(
            real_agy_auth.join("antigravity-oauth-token"),
            tmp_agy_auth.join("antigravity-oauth-token"),
        );
        let _ = fs::copy(
            real_agy_auth.join("credential-user-scope"),
            tmp_agy_auth.join("credential-user-scope"),
        );
    }

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "live-cli-smoke".into(),
            remote_url: origin_dir.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .expect("sync mirror");

    let docker = DockerRunner::new(DockerRunnerConfig::default());
    docker.reconcile_egress_guard().await.expect("reconcile DOCKER-USER");

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let mut cfg = OrbStackAgentRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        real_home,
        docker,
        Arc::clone(&ledger),
    );
    cfg.sync_mirror_before_checkout = false;
    if real_state_dir.join("tsf.keychain-db").is_file() {
        cfg.secret_store = Some(Arc::new(FactoryKeychain::in_dir(&real_state_dir)));
    }

    let executor = OrbStackAgentRunExecutor::new(cfg);
    let run_id = RunId::from_parts(1_765_300_800_000, 101);
    let out = executor
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id,
                workitem_id: Some("workitem/mikeacjones/live-cli-smoke/issue/1".into()),
                project_id: "live-cli-smoke".into(),
                owner: "mikeacjones".into(),
                repo: "live-cli-smoke".into(),
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha: base_sha.clone(),
                head_sha: None,
                system_prompt: "You are a factory agent running in /workspace/live-cli-smoke. Follow instructions strictly and finish in minimal turns.".into(),
                prompt: "1. Create a file named `hello_tsf.txt` containing `hello from live tsf`. 2. Run `git config user.name 'TSF Agent' && git config user.email 'tsf@example.local' && git add hello_tsf.txt && git commit -m 'feat: add hello_tsf.txt'`. 3. Call the MCP tool `record_discovery` with kind='invariant', repo='mikeacjones/live-cli-smoke', paths=['hello_tsf.txt'], summary='Created hello_tsf.txt in live smoke test'. 4. Call the MCP tool `submit_proposal` with kind='code_change', pr_title='feat: add hello_tsf.txt', summary_md='Added hello_tsf.txt.', evidence_md='Verified git commit cleanly.', merge_danger_md='None.', change_kind='new_feature'. Then stop.".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(4),
                extra_refspecs: vec![],
                immutable_globs: vec![],
                max_screenshots: Some(5),
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                broker_context: Default::default(),
            },
            None,
        )
        .await
        .expect("live execute agent run");

    assert!(out.succeeded, "live CLI run failed: {out:?}");
    assert!(out.discoveries_recorded >= 1, "expected record_discovery call");
    assert!(matches!(out.proposal, Some(RunProposal::CodeChange(_))));

    let bundle_path = out.bundle_path.as_ref().expect("bundle_path");
    let verify_repo = tmp.path().join("verify-live-bundle");
    assert!(Command::new("git")
        .args(["clone", origin_dir.to_str().unwrap(), verify_repo.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args(["-C", verify_repo.to_str().unwrap(), "fetch", bundle_path, "HEAD:refs/heads/live-out"])
        .output()
        .unwrap()
        .status
        .success());
    let tree = String::from_utf8_lossy(
        &Command::new("git")
            .args(["-C", verify_repo.to_str().unwrap(), "ls-tree", "-r", "--name-only", "refs/heads/live-out"])
            .output()
            .unwrap()
            .stdout,
    )
    .to_string();
    assert!(tree.contains("hello_tsf.txt"), "bundle missing hello_tsf.txt:\n{tree}");
    assert!(!tree.contains(".agents"), "bundle MUST NOT leak .agents/*:\n{tree}");
    let _ = BTreeMap::<String, String>::new();
}

#[test]
fn build_broker_context_data_hydrates_input_slices_prior_attempts_and_archived_check_logs() {
    use tsf_activities::agent::build_broker_context_data;
    use tsf_adapters::ledger::RunRecord;
    use tsf_adapters::runner::{RunArchiveManifest, write_check_archive_zst};
    use tsf_workflows::activities::{BrokerContextItemDto, BrokerContextSnapshot};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    let prior_check_run = RunId::from_parts(1_765_400_000_000, 11);
    {
        let guard = ledger.lock().unwrap();
        guard
            .upsert_run(
                &RunRecord {
                    run_ulid: prior_check_run.to_string(),
                    workitem_id: "workitem/mikeacjones/demo/issue/7".into(),
                    project_id: "demo".into(),
                    repo: "mikeacjones/demo".into(),
                    task: "check".into(),
                    tier: "standard".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: Some("base000".into()),
                    head_sha: Some("head111".into()),
                    failure_bucket: Some("task_failure".into()),
                    fault_code: Some("CheckFailed".into()),
                    failure_sig_hash: Some("sig123".into()),
                    duration_ms: Some(1200),
                    turns: None,
                    input_tokens: None,
                    output_tokens: None,
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: 1_765_400_000_000,
                    finished_at_ms: Some(1_765_400_001_200),
                },
                None,
            )
            .unwrap();
    }
    write_check_archive_zst(
        &state_dir,
        prior_check_run,
        b"FAIL src/parser.rs:42 expected token ';'\n",
        &RunArchiveManifest {
            run_id: prior_check_run.to_string(),
            workitem_id: Some("workitem/mikeacjones/demo/issue/7".into()),
            project_id: "demo".into(),
            task: "check".into(),
            head_sha: Some("head111".into()),
            base_sha: Some("base000".into()),
            passed: false,
            fault_code: Some("CheckFailed".into()),
            duration_ms: 1200,
            started_at_ms: 1_765_400_000_000,
            finished_at_ms: 1_765_400_001_200,
        },
    )
    .unwrap();

    let input = ExecuteAgentRunInput {
        run_id: RunId::from_parts(1_765_400_010_000, 12),
        workitem_id: Some("workitem/mikeacjones/demo/issue/7".into()),
        project_id: "demo".into(),
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        role: AgentTaskRole::Implement,
        tier: RoutingTier::Standard,
        base_sha: "base000".into(),
        head_sha: Some("head111".into()),
        system_prompt: "sys".into(),
        prompt: "fix parser".into(),
        context_markdown: None,
        pool: RunnerPool::LinuxStandard,
        timeout_minutes: Some(5),
        extra_refspecs: vec![],
        immutable_globs: vec![],
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        granted_cli_slot: None,
        broker_context: BrokerContextSnapshot {
            issue_comments: vec![BrokerContextItemDto {
                id: "comment-1".into(),
                summary: "@mikeacjones: please preserve backwards compatibility".into(),
                unresolved: false,
            }],
            pr_threads: vec![BrokerContextItemDto {
                id: "thread-1".into(),
                summary: "Add missing semicolon handling".into(),
                unresolved: true,
            }],
            commits: vec![BrokerContextItemDto {
                id: "head111".into(),
                summary: "wip commit".into(),
                unresolved: false,
            }],
            pr_prose: vec![],
            check_logs: BTreeMap::new(),
        },
    };

    let hydrated = build_broker_context_data(&input, &ledger, &state_dir);
    assert_eq!(hydrated.issue_comments.len(), 1);
    assert!(hydrated.issue_comments[0].summary.contains("backwards compatibility"));
    assert_eq!(hydrated.pr_threads.len(), 1);
    assert!(hydrated.pr_threads[0].unresolved);
    assert_eq!(hydrated.commits.len(), 1);
    assert_eq!(hydrated.prior_attempts.len(), 1);
    assert_eq!(hydrated.prior_attempts[0].id, prior_check_run.to_string());
    assert!(
        hydrated
            .check_logs
            .values()
            .any(|log| log.contains("FAIL src/parser.rs:42")),
        "expected archived check.log.zst hydrated into check_logs: {:?}",
        hydrated.check_logs
    );
}

#[tokio::test]
async fn execute_agent_run_classifies_cli_spawn_failure_as_ok_start_failed_and_never_writes_worker_pid() {
    use std::path::PathBuf;
    use tsf_adapters::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError, locate_or_build_native_relay_binary};
    use tsf_adapters::process::OnSpawnCallback;
    use tsf_adapters::reaper::ActiveRunLease;
    use tsf_adapters::runner::{
        ContainerExecOutput, DockerContainerSpec, DockerOomInspect, EgressGuardStatus, Runner,
        RunnerCliExecRequest, RunnerError,
    };

    struct SpawnFailMockRunner {
        cache_dir: PathBuf,
        observed_lease: Arc<Mutex<Option<ActiveRunLease>>>,
    }

    impl Runner for SpawnFailMockRunner {
        fn image(&self) -> &str {
            "mock-image"
        }
        fn reconcile_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn verify_egress_guard<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(EgressGuardStatus::Verified) })
        }
        fn start_container<'a>(
            &'a self,
            spec: &'a DockerContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
            let lease_path = self
                .cache_dir
                .join("active-runs")
                .join(spec.run_id.to_string())
                .join("lease.json");
            let observed = Arc::clone(&self.observed_lease);
            let name = spec.run_id.runner_name();
            Box::pin(async move {
                if let Ok(bytes) = std::fs::read(&lease_path)
                    && let Ok(lease) = serde_json::from_slice::<ActiveRunLease>(&bytes)
                {
                    *observed.lock().unwrap() = Some(lease);
                }
                Ok(name)
            })
        }
        fn stream_tar_to_workspace<'a>(
            &'a self,
            _container_name: &'a str,
            _tar_bytes: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn stream_file_to_guest<'a>(
            &'a self,
            _container_name: &'a str,
            _guest_path: &'a str,
            _bytes: &'a [u8],
            _mode: &'a str,
            _owner: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn stream_tar_to_path<'a>(
            &'a self,
            _container_name: &'a str,
            _target_dir: &'a str,
            _tar_bytes: &'a [u8],
            _owner: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn read_file_from_guest<'a>(
            &'a self,
            _container_name: &'a str,
            _guest_path: &'a str,
            _max_bytes: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn exec_shell<'a>(
            &'a self,
            _container_name: &'a str,
            _workdir: Option<&'a str>,
            _script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
            Box::pin(async {
                Ok(ContainerExecOutput {
                    exit_code: Some(0),
                    combined_output: String::new(),
                })
            })
        }
        fn exec_shell_isolated<'a>(
            &'a self,
            _container_name: &'a str,
            _workdir: Option<&'a str>,
            _script: &'a str,
            _on_spawn: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
            Box::pin(async {
                Ok(ContainerExecOutput {
                    exit_code: Some(0),
                    combined_output: String::new(),
                })
            })
        }
        fn exec_cli_with_deadline<'a>(
            &'a self,
            _req: RunnerCliExecRequest<'a>,
            _on_spawn: Option<OnSpawnCallback>,
        ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
            Box::pin(async {
                Err(RunnerError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "simulated docker exec spawn failure",
                )))
            })
        }
        fn spawn_mcp_relay<'a>(
            &'a self,
            _container_name: &'a str,
            _user: Option<&'a str>,
            _relay_guest_path: &'a str,
            _sock_path: &'a str,
            broker: HostMcpBroker,
        ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
            let sock = self.cache_dir.join("mock-relay.sock");
            Box::pin(async move {
                let relay_bin = locate_or_build_native_relay_binary()?;
                let mut cmd = tokio::process::Command::new(relay_bin);
                cmd.arg("serve").arg(&sock);
                McpRelaySession::spawn_command(cmd, broker).await
            })
        }
        fn inspect_oom<'a>(
            &'a self,
            _container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
            Box::pin(async {
                Ok(DockerOomInspect {
                    oom_killed: false,
                    exit_code: Some(0),
                })
            })
        }
        fn remove_container<'a>(
            &'a self,
            _container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("home");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&host_home).unwrap();

    // Seed bare mirror with 1 commit
    let origin_dir = tmp.path().join("origin.git");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();
    let run_git = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&work_dir, &["init", "--initial-branch=main"]);
    std::fs::write(work_dir.join("a.txt"), "hi\n").unwrap();
    run_git(&work_dir, &["add", "."]);
    run_git(&work_dir, &["commit", "-m", "init"]);
    let base_sha = run_git(&work_dir, &["rev-parse", "HEAD"]);
    std::fs::create_dir_all(&origin_dir).unwrap();
    run_git(&origin_dir, &["init", "--bare"]);
    run_git(&work_dir, &["push", origin_dir.to_str().unwrap(), "main"]);
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "mock-repo".into(),
            remote_url: origin_dir.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .unwrap();

    // Stage fake agy auth files so StageRunnerHome succeeds
    let agy_auth = state_dir.join("auth").join("agy-runner");
    std::fs::create_dir_all(&agy_auth).unwrap();
    std::fs::write(agy_auth.join("antigravity-oauth-token"), "tok").unwrap();
    std::fs::write(agy_auth.join("credential-user-scope"), "{}").unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let observed_lease = Arc::new(Mutex::new(None));
    let mock_runner: Arc<dyn Runner> = Arc::new(SpawnFailMockRunner {
        cache_dir: cache_dir.clone(),
        observed_lease: Arc::clone(&observed_lease),
    });

    let mut cfg = OrbStackAgentRunConfig::new(
        state_dir,
        cache_dir,
        host_home,
        mock_runner,
        ledger,
    );
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    cfg.embedded_linux_musl_relay = Some(Arc::from(&b"\x7fELFmock"[..]));
    cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);

    let executor = OrbStackAgentRunExecutor::new(cfg);
    let out = executor
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id: RunId::from_parts(1_765_400_020_000, 15),
                workitem_id: Some("workitem/mikeacjones/mock-repo/issue/1".into()),
                project_id: "mock-repo".into(),
                owner: "mikeacjones".into(),
                repo: "mock-repo".into(),
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha,
                head_sha: None,
                system_prompt: "sys".into(),
                prompt: "do".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: vec![],
                immutable_globs: vec![],
                max_screenshots: None,
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                broker_context: Default::default(),
            },
            None,
        )
        .await
        .expect("ADR-0010: CLI spawn failure MUST return Ok(ExecuteAgentRunOutput), NOT Err(ActivityError)");

    assert!(!out.succeeded);
    assert_eq!(out.failure_bucket, Some(FailureBucket::RunnerFault));
    assert_eq!(out.fault_code, Some(FaultCode::StartFailed));
    assert_eq!(out.runner_failure, Some(RunnerFailureKind::StartFailed));

    // Verify lease.json recorded pgid: 0 initially and NEVER recorded std::process::id()!
    let lease = observed_lease
        .lock()
        .unwrap()
        .clone()
        .expect("initial lease.json must have been written");
    assert_eq!(lease.pgid, 0, "initial lease.json must have pgid == 0 (never worker PID)");
    assert_ne!(lease.pgid, std::process::id() as i32);
}
