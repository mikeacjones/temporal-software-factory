use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::net::TcpListener as StdTcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowSignalOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::task::LocalSet;
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::inception::{LiveProvisionRepositoryConfig, LiveProvisionRepositoryExecutor};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_bin::project::NewProjectReport;
use tsf_bin::relay_assets::EMBEDDED_LINUX_MUSL_RELAY;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{
    AutonomyMode, GitHubAppConfig, ProjectsConfig, RepoConfig, RunnerCache, RunnerPool,
};
use tsf_policy::inception::INCEPTION_WAYFINDER_LABEL;
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::WorkItemWorkflow;
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

fn tsf_bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_tsf")
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn pick_free_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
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

fn create_pilot3_fake_gh(dir: &Path, remotes_dir: &Path) -> (PathBuf, PathBuf) {
    let state_path = dir.join("pilot3_gh_state.json");
    let script_path = dir.join("pilot3_fake_gh");
    fs::write(&state_path, r#"{"next_id": 1, "repos": {}}"#).unwrap();

    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys

STATE = {state:?}
REMOTES = {remotes:?}

def load_state():
    with open(STATE, "r") as f:
        return json.load(f)

def save_state(st):
    with open(STATE, "w") as f:
        json.dump(st, f)

args = sys.argv[1:]
if len(args) >= 3 and args[0] == "repo" and args[1] == "create":
    slug_arg = args[2]
    flags = args[3:]
    owner, repo = slug_arg.split("/", 1)
    bare_dir = os.path.join(REMOTES, owner, f"{{repo}}.git")
    if os.path.exists(bare_dir):
        sys.stderr.write("Name already exists on this account\n")
        sys.exit(1)
    os.makedirs(bare_dir, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "--initial-branch=main", bare_dir], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    st = load_state()
    st["repos"].setdefault(slug_arg, {{"rulesets": {{}}, "immutable_releases": False, "flags": flags}})
    save_state(st)
    sys.stdout.write(f"https://github.com/{{slug_arg}}\n")
    sys.exit(0)

method = "GET"
read_stdin = False
endpoint = None
i = 1
while i < len(args):
    a = args[i]
    if a in ("-X", "--method"):
        method = args[i + 1].upper()
        i += 2
    elif a in ("-H", "--header"):
        i += 2
    elif a == "--input":
        read_stdin = (args[i + 1] == "-")
        i += 2
    else:
        endpoint = a.lstrip("/")
        i += 1

body = None
if read_stdin:
    raw = sys.stdin.read()
    body = json.loads(raw) if raw.strip() else None

if endpoint == "user" and method == "GET":
    sys.stdout.write(json.dumps({{"login": "mikeacjones"}}))
    sys.exit(0)
st = load_state()
parts = endpoint.split("/")
repo_key = f"{{parts[1]}}/{{parts[2]}}"
repo = st["repos"].setdefault(repo_key, {{"rulesets": {{}}, "immutable_releases": False}})

if parts[3] == "immutable-releases":
    if method == "GET":
        sys.stdout.write(json.dumps({{"enabled": repo["immutable_releases"]}}))
        sys.exit(0)
    if method == "PUT":
        repo["immutable_releases"] = True
        save_state(st)
        sys.exit(0)

if parts[3] == "rulesets":
    if len(parts) == 4 and method == "GET":
        summaries = [
            {{"id": int(rid), "name": rs["name"], "target": rs["target"], "enforcement": rs["enforcement"]}}
            for rid, rs in sorted(repo["rulesets"].items(), key=lambda kv: int(kv[0]))
        ]
        sys.stdout.write(json.dumps(summaries))
        sys.exit(0)
    if len(parts) == 5 and method == "GET":
        rid = parts[4]
        rs = dict(repo["rulesets"][rid])
        rs["id"] = int(rid)
        sys.stdout.write(json.dumps(rs))
        sys.exit(0)
    if len(parts) == 4 and method == "POST":
        rid = str(st["next_id"])
        st["next_id"] += 1
        repo["rulesets"][rid] = body
        save_state(st)
        out = dict(body)
        out["id"] = int(rid)
        sys.stdout.write(json.dumps(out))
        sys.exit(0)
    if len(parts) == 5 and method == "PUT":
        rid = parts[4]
        repo["rulesets"][rid] = body
        save_state(st)
        out = dict(body)
        out["id"] = int(rid)
        sys.stdout.write(json.dumps(out))
        sys.exit(0)

sys.exit(1)
"#,
        state = state_path.to_string_lossy(),
        remotes = remotes_dir.to_string_lossy(),
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    (script_path, state_path)
}

#[derive(Default)]
struct Pilot3GitHubState {
    remotes_dir: PathBuf,
    preexisting_repos: BTreeSet<String>,
    probed: Vec<String>,
    issues: BTreeMap<String, Vec<Value>>,
}

#[tokio::test]
async fn pilot3_tsf_ctl_project_new_end_to_end_supports_interactive_pick_and_auto_yes() {
    if !docker_available() {
        eprintln!("skipping Pilot 3 OrbStack CLI end-to-end test: docker unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("host-home");
    let remotes_dir = tmp.path().join("remotes");
    fs::create_dir_all(&remotes_dir).unwrap();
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

    let (fake_gh, gh_state_path) = create_pilot3_fake_gh(tmp.path(), &remotes_dir);

    let gh_state = Arc::new(Mutex::new(Pilot3GitHubState {
        remotes_dir: remotes_dir.clone(),
        preexisting_repos: BTreeSet::from(["mikeacjones/taken-chronicle".to_string()]),
        probed: Vec::new(),
        issues: BTreeMap::new(),
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_pilot3_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(
                |State(st): State<Arc<Mutex<Pilot3GitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let mut g = st.lock().unwrap();
                    let full = format!("{owner}/{repo}");
                    g.probed.push(full.clone());
                    let bare = g.remotes_dir.join(&owner).join(format!("{repo}.git"));
                    if g.preexisting_repos.contains(&full) || bare.exists() {
                        (StatusCode::OK, Json(json!({"name": repo, "full_name": full})))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{branch}",
            get(
                |State(st): State<Arc<Mutex<Pilot3GitHubState>>>,
                 AxumPath((owner, repo, branch)): AxumPath<(String, String, String)>| async move {
                    let bare = st
                        .lock()
                        .unwrap()
                        .remotes_dir
                        .join(&owner)
                        .join(format!("{repo}.git"));
                    if !bare.exists() {
                        return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})));
                    }
                    let out = Command::new("git")
                        .arg("--git-dir")
                        .arg(&bare)
                        .args(["rev-parse", "--verify", &format!("refs/heads/{branch}")])
                        .output()
                        .unwrap();
                    if out.status.success() {
                        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        (
                            StatusCode::OK,
                            Json(json!({"object": {"sha": sha, "type": "commit"}})),
                        )
                    } else {
                        (
                            StatusCode::CONFLICT,
                            Json(json!({"message": "Git Repository is empty."})),
                        )
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/labels",
            post(|| async { (StatusCode::CREATED, Json(json!({"name": "wayfinder:map"}))) }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(
                |State(st): State<Arc<Mutex<Pilot3GitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let g = st.lock().unwrap();
                    let list = g
                        .issues
                        .get(&format!("{owner}/{repo}"))
                        .cloned()
                        .unwrap_or_default();
                    (StatusCode::OK, Json(json!(list)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<Pilot3GitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let list = g.issues.entry(format!("{owner}/{repo}")).or_default();
                    let num = (list.len() + 1) as u64;
                    let labels: Vec<Value> = body["labels"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|v| v.as_str().map(|s| json!({"name": s})))
                        .collect();
                    let created = json!({
                        "number": num,
                        "title": body["title"],
                        "body": body["body"],
                        "html_url": format!("https://github.com/{owner}/{repo}/issues/{num}"),
                        "labels": labels,
                    });
                    list.push(created.clone());
                    (StatusCode::CREATED, Json(created))
                },
            ),
        )
        .with_state(Arc::clone(&gh_state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gh_addr = listener.local_addr().unwrap();
    let gh_server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let signing_key = generate_ed25519_signing_key("mikeacjones@users.noreply.github.com").unwrap();
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"dummy-token")
        .unwrap();
    secrets
        .set_secret("gh-app-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    secrets
        .set_secret(
            "github-ssh-signing-ed25519",
            signing_key.private_key_openssh_pem.as_bytes(),
        )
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
            .with_api_base_url(format!("http://{gh_addr}")),
    );

    let docker = DockerRunner::new(DockerRunnerConfig::default());
    docker.reconcile_egress_guard().await.unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    // Synthetic Stage-1 guest script inside real OrbStack container:
    // First tries `taken-chronicle` (rejected by live `GET /repos/mikeacjones/taken-chronicle` 200 OK!),
    // then submits 3 available candidates (`pilot3-alpha`, `pilot3-beta`, `pilot3-gamma`).
    let guest_script = r#"set -e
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
    return json.loads(p.stdout.readline())

rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"pilot3","version":"1.0"}}})
p.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"}) + "\n")
p.stdin.flush()

r1 = rpc({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
    "kind":"inception_slugs",
    "candidates":[
        {"slug":"taken-chronicle","rationale":"Collides on GitHub."},
        {"slug":"pilot3-beta","rationale":"Beta greenfield candidate."},
        {"slug":"pilot3-gamma","rationale":"Gamma greenfield candidate."}
    ],
    "summary_md":"First try"
}}}})
assert r1["result"].get("isError") is True

r2 = rpc({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
    "kind":"inception_slugs",
    "candidates":[
        {"slug":"pilot3-alpha","rationale":"Alpha greenfield candidate."},
        {"slug":"pilot3-beta","rationale":"Beta greenfield candidate."},
        {"slug":"pilot3-gamma","rationale":"Gamma greenfield candidate."}
    ],
    "summary_md":"Verified 3 greenfield slugs"
}}}})
if r2["result"].get("isError"):
    # After Run 1 provisions `pilot3-beta`, Run 2 detects `pilot3-beta` colliding and replaces it with `pilot3-delta`!
    r3 = rpc({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"submit_proposal","arguments":{"proposal":{
        "kind":"inception_slugs",
        "candidates":[
            {"slug":"pilot3-alpha","rationale":"Alpha greenfield candidate."},
            {"slug":"pilot3-delta","rationale":"Delta greenfield candidate."},
            {"slug":"pilot3-gamma","rationale":"Gamma greenfield candidate."}
        ],
        "summary_md":"Verified 3 greenfield slugs after Run 1"
    }}}})
    assert not r3["result"].get("isError"), f"r3 failed: {r3}"
p.stdin.close()
p.wait(timeout=5)
PY
printf '{"event":"init","conversation_id":"c-p3","init":{"model":"gemini-4-neon-high","tools":[]}}\n'
printf '{"event":"result","conversation_id":"c-p3","result":{"conversation_id":"c-p3","status":"SUCCESS","response":"ok","duration_seconds":0.3,"num_turns":2,"usage":{"input_tokens":50,"output_tokens":30,"thinking_tokens":5,"cache_read_tokens":0,"total_tokens":85}}}\n'
printf '{"event":"Stop","payload":{"terminationReason":"TERMINAL_STEP_TYPE"}}\n' >> /run/hooks.ndjson
"#;

    let mut agent_cfg = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir,
        host_home,
        docker,
        Arc::clone(&ledger),
    );
    agent_cfg.github_client = Some(Arc::clone(&gh_client));
    agent_cfg.secret_store = Some(Arc::clone(&secrets) as Arc<dyn SecretStore>);
    agent_cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);
    agent_cfg.embedded_linux_musl_relay = Some(Arc::from(EMBEDDED_LINUX_MUSL_RELAY));
    agent_cfg.override_guest_cli_script = Some(guest_script.to_string());
    agent_cfg.deadline_budget_override = Some(Duration::from_secs(30));

    let runner_impl = RunnerActivitiesImpl::default()
        .with_agent_executor(Arc::new(RunnerAgentRunExecutor::new(agent_cfg)));

    let orch_impl = OrchestratorActivitiesImpl::default().with_provision_repository(Arc::new(
        LiveProvisionRepositoryExecutor::new(LiveProvisionRepositoryConfig {
            state_dir: state_dir.clone(),
            github: gh_client as Arc<dyn HumanSurface>,
            secret_store: secrets,
            signing_key_account: "github-ssh-signing-ed25519".into(),
            committer_name: "Mike Jones".into(),
            committer_email: "mikeacjones@users.noreply.github.com".into(),
            gh_bin: Some(fake_gh),
            git_remote_base_url: Some(remotes_dir.display().to_string()),
            app_integration_id: Some(99),
        }),
    ));

    let temporal_port = pick_free_port();
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .port(temporal_port)
            .build(),
    )
    .await
    .expect("start local Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<WorkItemWorkflow>()
        .unwrap()
        .register_workflow::<RunWorkflow>()
        .unwrap()
        .register_activities(orch_impl)
        .build();
    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_activities(runner_impl)
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let temporal_addr = format!("http://127.0.0.1:{temporal_port}");
    let state_dir_for_cli = state_dir.clone();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord_handle = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // Run 1: Interactive `tsf ctl project new` subprocess piping `"2\n"` on stdin -> picks `pilot3-beta`!
            let addr1 = temporal_addr.clone();
            let sd1 = state_dir_for_cli.clone();
            let interactive_out = tokio::task::spawn_blocking(move || {
                let mut child = Command::new(tsf_bin_path())
                    .args([
                        "ctl",
                        "project",
                        "--state-dir",
                        sd1.to_str().unwrap(),
                        "new",
                        "Build a local-first durable event chronicle CLI in Rust.",
                        "--owner",
                        "mikeacjones",
                        "--visibility",
                        "private",
                        "--address",
                        &addr1,
                        "--namespace",
                        "factory",
                        "--json",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn tsf ctl project new");
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(b"2\n")
                    .expect("write selection 2");
                child.wait_with_output().unwrap()
            })
            .await
            .unwrap();

            assert!(
                interactive_out.status.success(),
                "interactive tsf ctl project new failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&interactive_out.stdout),
                String::from_utf8_lossy(&interactive_out.stderr)
            );
            let report1: NewProjectReport =
                serde_json::from_slice(&interactive_out.stdout).expect("parse JSON report 1");
            assert_eq!(report1.selected_slug, "pilot3-beta");
            assert_eq!(report1.wayfinder_issue_number, 1);
            assert!(!report1.auto_accepted);

            // Run 2: Non-interactive `tsf ctl project new ... --yes --json` -> auto-picks `#1` (`pilot3-alpha`)!
            // Note `pilot3-beta` is now ALREADY provisioned & enrolled, so Run 2's Stage 1 automatically
            // catches the live collision on `pilot3-beta`, swaps in `pilot3-delta`, and `--yes` picks `#1` (`pilot3-alpha`)!
            let addr2 = temporal_addr.clone();
            let sd2 = state_dir_for_cli.clone();
            let auto_yes_out = tokio::task::spawn_blocking(move || {
                Command::new(tsf_bin_path())
                    .args([
                        "ctl",
                        "project",
                        "--state-dir",
                        sd2.to_str().unwrap(),
                        "new",
                        "Build an autonomous deterministic trace replay verifier.",
                        "--owner",
                        "mikeacjones",
                        "--visibility",
                        "private",
                        "--pool",
                        "macos-xcode",
                        "--yes",
                        "--address",
                        &addr2,
                        "--namespace",
                        "factory",
                        "--json",
                    ])
                    .output()
                    .expect("run tsf ctl project new --pool macos-xcode --yes")
            })
            .await
            .unwrap();

            assert!(
                auto_yes_out.status.success(),
                "tsf ctl project new --pool macos-xcode --yes failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&auto_yes_out.stdout),
                String::from_utf8_lossy(&auto_yes_out.stderr)
            );
            let report2: NewProjectReport =
                serde_json::from_slice(&auto_yes_out.stdout).expect("parse JSON report 2");
            assert_eq!(report2.selected_slug, "pilot3-alpha");
            assert_eq!(report2.pool, RunnerPool::MacosXcode);
            assert_eq!(report2.wayfinder_issue_number, 1);
            assert!(report2.auto_accepted);
            coord_handle
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord_handle.get_result(Default::default()).await;

            orch_shutdown();
            runner_shutdown();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    // Verify all Pilot 3 artifacts on host & fake GitHub:
    // 1. Seed commit on `mikeacjones/pilot3-beta` is cryptographically Verified via `git verify-commit`!
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    let mirror_path = mirrors
        .repo_mirror_path("mikeacjones", "pilot3-beta")
        .unwrap();
    let head_sha = mirrors
        .resolve_commit_sha("mikeacjones", "pilot3-beta", "refs/heads/main")
        .unwrap();
    let allowed_signers = tmp.path().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!(
            "mikeacjones@users.noreply.github.com {}\n",
            signing_key.public_key_openssh
        ),
    )
    .unwrap();
    let verify_out = Command::new("git")
        .arg("--git-dir")
        .arg(&mirror_path)
        .args([
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("gpg.ssh.allowedSignersFile={}", allowed_signers.display()),
            "verify-commit",
            &head_sha,
        ])
        .output()
        .unwrap();
    assert!(verify_out.status.success());

    // 2. Seeded `.tsf.toml` v1, `README.md`, and `AGENTS.md` exist in mirror (default linux-standard on pilot3-beta, macos-xcode on pilot3-alpha).
    let raw_toml = String::from_utf8(
        mirrors
            .read_blob("mikeacjones", "pilot3-beta", &head_sha, ".tsf.toml")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let beta_cfg = RepoConfig::from_toml_str(&raw_toml).unwrap();
    assert_eq!(beta_cfg.runner.pool, RunnerPool::LinuxStandard);

    let alpha_sha = mirrors
        .resolve_commit_sha("mikeacjones", "pilot3-alpha", "refs/heads/main")
        .unwrap();
    let alpha_toml = String::from_utf8(
        mirrors
            .read_blob("mikeacjones", "pilot3-alpha", &alpha_sha, ".tsf.toml")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let alpha_cfg = RepoConfig::from_toml_str(&alpha_toml).unwrap();
    assert_eq!(alpha_cfg.runner.pool, RunnerPool::MacosXcode);
    assert_eq!(alpha_cfg.runner.timeout_minutes, 35);
    assert_eq!(alpha_cfg.runner.caches, vec![RunnerCache::Swiftpm]);
    assert_eq!(
        alpha_cfg.preflight.unwrap().require_bins,
        vec!["xcodebuild", "xcrun", "xcodegen"]
    );

    // 3. All 3 default immutability protections enforced (`tsf-default-branch`, `tsf-immutable-tags`, `immutable_releases`).
    let gh_final: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let prot = &gh_final["repos"]["mikeacjones/pilot3-beta"];
    assert_eq!(prot["immutable_releases"], json!(true));
    assert_eq!(prot["flags"], json!(["--private"]));
    let rs_names: Vec<&str> = prot["rulesets"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|v| v["name"].as_str())
        .collect();
    assert!(rs_names.contains(&"tsf-default-branch"));
    assert!(rs_names.contains(&"tsf-immutable-tags"));

    // 4. `projects.toml` registered `pilot3-beta` with `autonomy_mode = "human_merge"`.
    let projects_cfg =
        ProjectsConfig::from_toml_str(&fs::read_to_string(state_dir.join("projects.toml")).unwrap())
            .unwrap();
    let (proj, _) = projects_cfg
        .find_enrolled_repo("mikeacjones", "pilot3-beta")
        .expect("enrolled pilot3-beta");
    assert_eq!(proj.autonomy_mode, AutonomyMode::HumanMerge);
    let (proj_alpha, _) = projects_cfg
        .find_enrolled_repo("mikeacjones", "pilot3-alpha")
        .expect("enrolled pilot3-alpha");
    assert_eq!(proj_alpha.autonomy_mode, AutonomyMode::HumanMerge);

    // 5. Issue #1 `wayfinder:map` seeded with operator idea.
    {
        let g = gh_state.lock().unwrap();
        let issues = g.issues.get("mikeacjones/pilot3-beta").unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0]["number"], json!(1));
        assert_eq!(
            issues[0]["labels"],
            json!([{"name": INCEPTION_WAYFINDER_LABEL}])
        );
    }

    gh_server.abort();
}
