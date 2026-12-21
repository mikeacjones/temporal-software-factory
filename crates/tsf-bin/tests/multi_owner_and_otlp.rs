//! End-to-end verification for Issue #53:
//! 1. Multi-owner GitHub App routing (`mikeacjones` + `temporal-sa`) across `tsf auth bootstrap`,
//!    Keychain lookup, `:7335` raw-body HMAC + owner binding, missed-delivery replay, downscoped
//!    token minting, `gh` Rulesets, `tsf ctl project onboard`, `tsf ctl project new --owner temporal-sa`,
//!    and `tsf doctor` active-owner (`host.toml` + `projects.toml`) JWT/installation checks.
//! 2. Opt-in host-side `TSF_OTLP_ENDPOINT` W3C `"_tracer-data"` + `gen_ai.*` span export (and
//!    zero background tasks / zero connections when unset).

use std::fs;
use std::future::Future;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::ClientOptions;
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::task::LocalSet;
use tower::ServiceExt as _;
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::inception::{LiveProvisionRepositoryConfig, LiveProvisionRepositoryExecutor};
use tsf_activities::webhook::{
    FileProjectsProvider, GitHubWebhookReplayer, WebhookProcessor, WebhookTriggerClient,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::crypto::compute_github_webhook_signature;
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::host_checks::CheckStatus;
use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_bin::doctor_host::{HostDoctorOptions, collect_host_checks};
use tsf_bin::ingress::{WebhookListenerState, build_webhook_router};
use tsf_bin::project::{
    ProjectNewArgs, ProjectOnboardArgs, onboard_project, resolve_onboard_git_auth,
    run_project_new_with_io,
};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{AutonomyMode, HostConfig, ProjectsConfig, RepoRole};
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::inception::{InceptionOwner, InceptionVisibility};
use tsf_policy::mcp::{InceptionSlugsProposal, RunProposal, SlugOption};
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ReplayMissedWebhooksInput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};
use zeroize::Zeroizing;

fn tsf_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tsf")
}

fn decode_base64url(seg: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in seg.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn verify_rs256_jwt(token: &str, pub_pem_path: &Path) -> Option<String> {
    use std::io::Write as _;
    let mut parts = token.split('.');
    let hdr = parts.next()?;
    let payload = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let sig_bytes = decode_base64url(sig_b64)?;
    let sig_tmp = pub_pem_path.with_extension(format!("sig.{}", std::process::id()));
    fs::write(&sig_tmp, &sig_bytes).ok()?;
    let signing_input = format!("{hdr}.{payload}");
    let mut child = Command::new("/usr/bin/openssl")
        .args([
            "dgst",
            "-sha256",
            "-verify",
            pub_pem_path.to_str()?,
            "-signature",
            sig_tmp.to_str()?,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(signing_input.as_bytes());
    }
    let status = child.wait().ok()?;
    let _ = fs::remove_file(&sig_tmp);
    if !status.success() {
        return None;
    }
    let payload_json: Value = serde_json::from_slice(&decode_base64url(payload)?).ok()?;
    payload_json.get("iss")?.as_str().map(str::to_string)
}

fn generate_rsa_keypair(dir: &Path, prefix: &str) -> (PathBuf, PathBuf) {
    let priv_path = dir.join(format!("{prefix}.pem"));
    let pub_path = dir.join(format!("{prefix}.pub.pem"));
    assert!(
        Command::new("/usr/bin/openssl")
            .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
            .status()
            .expect("openssl genrsa")
            .success()
    );
    assert!(
        Command::new("/usr/bin/openssl")
            .args([
                "rsa",
                "-in",
                priv_path.to_str().unwrap(),
                "-pubout",
                "-out",
                pub_path.to_str().unwrap(),
            ])
            .status()
            .expect("openssl rsa -pubout")
            .success()
    );
    (priv_path, pub_path)
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "TSF Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "TSF Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn create_working_bare_repo(remotes_dir: &Path, work_dir: &Path, owner: &str, name: &str) -> PathBuf {
    let owner_dir = remotes_dir.join(owner);
    fs::create_dir_all(&owner_dir).unwrap();
    let bare = owner_dir.join(format!("{name}.git"));
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "--initial-branch=main"]);

    let clone_dir = work_dir.join(format!("{owner}__{name}"));
    git(
        work_dir,
        &[
            "-c",
            "protocol.file.allow=always",
            "clone",
            bare.to_str().unwrap(),
            clone_dir.to_str().unwrap(),
        ],
    );
    fs::write(
        clone_dir.join(".tsf.toml"),
        r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#,
    )
    .unwrap();
    git(&clone_dir, &["add", ".tsf.toml"]);
    git(&clone_dir, &["commit", "-m", "init .tsf.toml"]);
    git(&clone_dir, &["push", "origin", "HEAD:main"]);
    bare
}

fn create_multi_owner_fake_gh(dir: &Path, remotes_dir: &Path) -> (PathBuf, PathBuf) {
    let state_path = dir.join("multi_owner_gh_state.json");
    let script_path = dir.join("multi_owner_fake_gh");
    fs::write(&state_path, r#"{"next_id": 500, "repos": {}}"#).unwrap();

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
if len(args) >= 2 and args[0] == "auth" and args[1] == "status":
    sys.stdout.write("Logged in to github.com account mikeacjones\n")
    sys.exit(0)

if len(args) >= 3 and args[0] == "repo" and args[1] == "create":
    slug_arg = args[2]
    flags = args[3:]
    owner, repo = slug_arg.split("/", 1)
    bare_dir = os.path.join(REMOTES, owner, f"{{repo}}.git")
    os.makedirs(bare_dir, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "--initial-branch=main", bare_dir], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    st = load_state()
    st["repos"].setdefault(slug_arg, {{"rulesets": {{}}, "immutable_releases": False, "flags": flags}})
    save_state(st)
    sys.stdout.write(f"https://github.com/{{slug_arg}}\n")
    sys.exit(0)

if not args or args[0] != "api":
    sys.stderr.write(f"unsupported gh command: {{args}}\n")
    sys.exit(2)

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

sys.stderr.write(f"unhandled gh api {{method}} {{endpoint}}\n")
sys.exit(1)
"#,
        state = state_path.display(),
        remotes = remotes_dir.display()
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    (script_path, state_path)
}

#[derive(Default)]
struct RecordingTriggerClient {
    dispatches: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.dispatches.lock().unwrap().push((input, signal));
            Ok(())
        })
    }
}

fn webhook_req(
    peer_ip: &str,
    sig: &str,
    event: &str,
    delivery_id: &str,
    body: Vec<u8>,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/github")
        .header("x-hub-signature-256", sig)
        .header("x-github-event", event)
        .header("x-github-delivery", delivery_id)
        .body(Body::from(body))
        .unwrap();
    let ip: IpAddr = peer_ip.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 50000)));
    req
}

struct StubInceptionAgentExecutor;

impl AgentRunExecutor for StubInceptionAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: temporalio_sdk::activities::ActivityContext,
        input: ExecuteAgentRunInput,
        _drain: Arc<std::sync::atomic::AtomicBool>,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ExecuteAgentRunOutput, temporalio_sdk::activities::ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            assert_eq!(input.owner, "temporal-sa");
            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::InceptionSlugs(InceptionSlugsProposal {
                    summary_md: "Proposed temporal-sa slugs".into(),
                    candidates: vec![
                        SlugOption {
                            slug: "temporal-fieldkit-new".into(),
                            rationale: "Primary org fieldkit platform".into(),
                        },
                        SlugOption {
                            slug: "temporal-sa-starter".into(),
                            rationale: "Starter alternative".into(),
                        },
                        SlugOption {
                            slug: "temporal-sa-demo".into(),
                            rationale: "Demo alternative".into(),
                        },
                    ],
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 100,
                started_at_ms: 1000,
                finished_at_ms: 1100,
            })
        })
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn multi_owner_mikeacjones_and_temporal_sa_operate_cleanly_end_to_end() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let remotes_dir = dir.path().join("remotes");
    let work_dir = dir.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();

    let test_exe = std::env::current_exe().unwrap();

    // 1. Bootstrap isolated Keychain + import BOTH `mikeacjones` and `Temporal-SA` Apps
    let init_out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--bin-path",
            test_exe.to_str().unwrap(),
            "--init-keychain",
            "--init-ledger",
            "--skip-codesign",
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let (pem_p_path, pub_p) = generate_rsa_keypair(dir.path(), "mikeacjones");
    let (pem_o_path, pub_o) = generate_rsa_keypair(dir.path(), "temporal-sa");

    let imp_personal = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--bin-path",
            test_exe.to_str().unwrap(),
            "--import-github-app",
            "--owner",
            "mikeacjones",
            "--app-slug",
            "tsf-factory",
            "--app-id",
            "11001",
            "--installation-id",
            "22001",
            "--pem-file",
            pem_p_path.to_str().unwrap(),
            "--delete-pem",
            "--skip-codesign",
        ])
        .env("TSF_WEBHOOK_SECRET", "whsec-personal-111")
        .output()
        .unwrap();
    assert!(imp_personal.status.success());

    let imp_org = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--bin-path",
            test_exe.to_str().unwrap(),
            "--import-github-app",
            "--owner",
            "Temporal-SA",
            "--app-slug",
            "tsf-factory-temporal-sa",
            "--app-id",
            "33002",
            "--installation-id",
            "44002",
            "--pem-file",
            pem_o_path.to_str().unwrap(),
            "--delete-pem",
            "--skip-codesign",
        ])
        .env("TSF_WEBHOOK_SECRET", "whsec-temporal-sa-222")
        .output()
        .unwrap();
    assert!(imp_org.status.success());

    // Verify canonical lowercase [github.apps.mikeacjones] & [github.apps.temporal-sa] + Keychain secrets
    let host_cfg =
        HostConfig::from_toml_str(&fs::read_to_string(state_dir.join("host.toml")).unwrap())
            .unwrap();
    assert_eq!(host_cfg.github.apps.len(), 2);
    let app_p = host_cfg.github.apps.get("mikeacjones").expect("mikeacjones app");
    let app_o = host_cfg.github.apps.get("temporal-sa").expect("canonical lowercase temporal-sa app");
    assert_eq!(app_p.app_id, 11001);
    assert_eq!(app_o.app_id, 33002);

    let kc = Arc::new(FactoryKeychain::in_dir(&state_dir));
    assert_eq!(
        kc.read_secret(&app_p.webhook_secret_keychain_account)
            .unwrap()
            .as_slice(),
        b"whsec-personal-111"
    );
    assert_eq!(
        kc.read_secret(&app_o.webhook_secret_keychain_account)
            .unwrap()
            .as_slice(),
        b"whsec-temporal-sa-222"
    );

    // 2. Start multi-owner mock GitHub REST API verifying distinct RS256 JWT signatures,
    //    per-owner installations, downscoped token minting, hook deliveries, and inception issues.
    let token_requests: Arc<Mutex<Vec<(u64, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let created_issues: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let remotes_for_api = remotes_dir.clone();
    let tok_reqs_cl = Arc::clone(&token_requests);
    let issues_cl = Arc::clone(&created_issues);

    let verify_owner_jwt = {
        let pub_p = pub_p.clone();
        let pub_o = pub_o.clone();
        move |headers: &HeaderMap| -> Option<&'static str> {
            let bearer = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))?;
            if verify_rs256_jwt(bearer, &pub_p).as_deref() == Some("11001") {
                return Some("mikeacjones");
            }
            if verify_rs256_jwt(bearer, &pub_o).as_deref() == Some("33002") {
                return Some("temporal-sa");
            }
            None
        }
    };
    let jwt_fn_1 = verify_owner_jwt.clone();
    let jwt_fn_2 = verify_owner_jwt.clone();
    let jwt_fn_3 = verify_owner_jwt.clone();
    let jwt_fn_4 = verify_owner_jwt.clone();
    let jwt_fn_5 = verify_owner_jwt;

    let gh_api = Router::new()
        .route(
            "/app",
            get(move |headers: HeaderMap| {
                let jwt_fn = jwt_fn_1.clone();
                async move {
                    match jwt_fn(&headers) {
                        Some("mikeacjones") => (
                            StatusCode::OK,
                            Json(json!({"id": 11001, "slug": "tsf-factory"})),
                        ),
                        Some("temporal-sa") => (
                            StatusCode::OK,
                            Json(json!({"id": 33002, "slug": "tsf-factory-temporal-sa"})),
                        ),
                        _ => (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad jwt"}))),
                    }
                }
            }),
        )
        .route(
            "/app/installations/{inst_id}",
            get(move |headers: HeaderMap, AxumPath(inst_id): AxumPath<u64>| {
                let jwt_fn = jwt_fn_2.clone();
                async move {
                    match (jwt_fn(&headers), inst_id) {
                        (Some("mikeacjones"), 22001) => (
                            StatusCode::OK,
                            Json(json!({"id": 22001, "account": {"login": "mikeacjones"}})),
                        ),
                        (Some("temporal-sa"), 44002) => (
                            StatusCode::OK,
                            Json(json!({"id": 44002, "account": {"login": "temporal-sa"}})),
                        ),
                        _ => (StatusCode::NOT_FOUND, Json(json!({"message": "wrong installation"}))),
                    }
                }
            }),
        )
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(
                move |headers: HeaderMap,
                      AxumPath(inst_id): AxumPath<u64>,
                      Json(body): Json<Value>| {
                    let jwt_fn = jwt_fn_3.clone();
                    let tok_reqs = Arc::clone(&tok_reqs_cl);
                    async move {
                        let valid = matches!(
                            (jwt_fn(&headers), inst_id),
                            (Some("mikeacjones"), 22001) | (Some("temporal-sa"), 44002)
                        );
                        if !valid {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"message": "jwt/inst mismatch"})),
                            );
                        }
                        tok_reqs.lock().unwrap().push((inst_id, body));
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "token": format!("ghs_token_for_{inst_id}"),
                                "expires_at": "2030-01-01T00:00:00Z"
                            })),
                        )
                    }
                },
            ),
        )
        .route(
            "/app/hook/deliveries",
            get(move |headers: HeaderMap| {
                let jwt_fn = jwt_fn_4.clone();
                async move {
                    match jwt_fn(&headers) {
                        Some("mikeacjones") => (
                            StatusCode::OK,
                            Json(json!([
                                {
                                    "id": 901,
                                    "guid": "guid-personal-replay-1",
                                    "delivered_at": "2026-12-10T20:55:00Z",
                                    "status_code": 502,
                                    "event": "issues"
                                }
                            ])),
                        ),
                        Some("temporal-sa") => (
                            StatusCode::OK,
                            Json(json!([
                                {
                                    "id": 902,
                                    "guid": "guid-org-replay-1",
                                    "delivered_at": "2026-12-10T20:56:00Z",
                                    "status_code": 502,
                                    "event": "issues"
                                }
                            ])),
                        ),
                        _ => (StatusCode::UNAUTHORIZED, Json(json!([]))),
                    }
                }
            }),
        )
        .route(
            "/app/hook/deliveries/{delivery_id}",
            get(move |headers: HeaderMap, AxumPath(delivery_id): AxumPath<u64>| {
                let jwt_fn = jwt_fn_5.clone();
                async move {
                    match (jwt_fn(&headers), delivery_id) {
                        (Some("mikeacjones"), 901) => (
                            StatusCode::OK,
                            Json(json!({
                                "id": 901,
                                "guid": "guid-personal-replay-1",
                                "delivered_at": "2026-12-10T20:55:00Z",
                                "event": "issues",
                                "status_code": 502,
                                "request": {
                                    "headers": {},
                                    "payload": {
                                        "action": "labeled",
                                        "label": {"name": "tsf:ready"},
                                        "repository": {"name": "temporal-sdk-zig", "owner": {"login": "mikeacjones"}},
                                        "issue": {"number": 5, "body": "spec", "labels": [{"name": "tsf:ready"}]},
                                        "sender": {"login": "mikeacjones"}
                                    }
                                }
                            })),
                        ),
                        (Some("temporal-sa"), 902) => (
                            StatusCode::OK,
                            Json(json!({
                                "id": 902,
                                "guid": "guid-org-replay-1",
                                "delivered_at": "2026-12-10T20:56:00Z",
                                "event": "issues",
                                "status_code": 502,
                                "request": {
                                    "headers": {},
                                    "payload": {
                                        "action": "labeled",
                                        "label": {"name": "tsf:ready"},
                                        "repository": {"name": "temporal-fieldkit-platform", "owner": {"login": "temporal-sa"}},
                                        "issue": {"number": 9, "body": "org spec", "labels": [{"name": "tsf:ready"}]},
                                        "sender": {"login": "mikeacjones"}
                                    }
                                }
                            })),
                        ),
                        _ => (StatusCode::NOT_FOUND, Json(json!({}))),
                    }
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get({
                let remotes = remotes_for_api.clone();
                move |AxumPath((owner, repo)): AxumPath<(String, String)>| {
                    let remotes = remotes.clone();
                    async move {
                        if remotes.join(&owner).join(format!("{repo}.git")).exists() {
                            (StatusCode::OK, Json(json!({"full_name": format!("{owner}/{repo}")})))
                        } else {
                            (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                        }
                    }
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{branch}",
            get({
                let remotes = remotes_for_api;
                move |AxumPath((owner, repo, branch)): AxumPath<(String, String, String)>| {
                    let remotes = remotes.clone();
                    async move {
                        let bare = remotes.join(&owner).join(format!("{repo}.git"));
                        if !bare.exists() {
                            return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})));
                        }
                        let out = Command::new("git")
                            .arg("--git-dir")
                            .arg(&bare)
                            .args(["rev-parse", &format!("refs/heads/{branch}")])
                            .output()
                            .unwrap();
                        if out.status.success() {
                            let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                            (StatusCode::OK, Json(json!({"object": {"sha": sha}})))
                        } else {
                            (StatusCode::NOT_FOUND, Json(json!({"message": "unborn"})))
                        }
                    }
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}/labels",
            post(|| async { (StatusCode::CREATED, Json(json!({"name": "wayfinder:map"}))) }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get({
                let issues = Arc::clone(&issues_cl);
                move |AxumPath((owner, repo)): AxumPath<(String, String)>| {
                    let issues = Arc::clone(&issues);
                    async move {
                        let list: Vec<Value> = issues
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|(o, r, _)| o == &owner && r == &repo)
                            .map(|(_, _, v)| v.clone())
                            .collect();
                        (StatusCode::OK, Json(Value::Array(list)))
                    }
                }
            })
            .post({
                let issues = Arc::clone(&issues_cl);
                move |AxumPath((owner, repo)): AxumPath<(String, String)>,
                      Json(body): Json<Value>| {
                    let issues = Arc::clone(&issues);
                    async move {
                        let mut guard = issues.lock().unwrap();
                        let num = (guard
                            .iter()
                            .filter(|(o, r, _)| o == &owner && r == &repo)
                            .count()
                            + 1) as u64;
                        let item = json!({
                            "number": num,
                            "title": body["title"],
                            "body": body["body"],
                            "html_url": format!("https://github.com/{owner}/{repo}/issues/{num}"),
                            "labels": [{"name": "wayfinder:map"}],
                        });
                        guard.push((owner, repo, item.clone()));
                        (StatusCode::CREATED, Json(item))
                    }
                }
            }),
        );

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_base_url = format!("http://{}", api_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(api_listener, gh_api).await.unwrap();
    });

    // 3. Onboard BOTH `mikeacjones/temporal-sdk-zig` AND `temporal-sa/temporal-fieldkit-platform`
    let personal_bare =
        create_working_bare_repo(&remotes_dir, &work_dir, "mikeacjones", "temporal-sdk-zig");
    let org_bare = create_working_bare_repo(
        &remotes_dir,
        &work_dir,
        "temporal-sa",
        "temporal-fieldkit-platform",
    );
    let (fake_gh, gh_state_path) = create_multi_owner_fake_gh(dir.path(), &remotes_dir);

    let rep_personal = onboard_project(
        &state_dir,
        ProjectOnboardArgs {
            project_id: None,
            primary: "mikeacjones/temporal-sdk-zig".into(),
            companions: Vec::new(),
            public_release: None,
            include_paths: Vec::new(),
            public_owned_paths: Vec::new(),
            forbidden_patterns: Vec::new(),
            public_pages_urls: Vec::new(),
            ingest_public_issues: false,
            max_timeout_minutes: 30,
            max_concurrent_workitems: 2,
            max_scheduled_runs_per_day: 4,
            paused: false,
            dry_run: false,
            gh_bin: Some(fake_gh.clone()),
            repo_urls: vec![format!(
                "mikeacjones/temporal-sdk-zig={}",
                personal_bare.display()
            )],
            json: false,
        },
    )
    .expect("onboard mikeacjones/temporal-sdk-zig");
    assert!(rep_personal.registry_applied);

    let rep_org = onboard_project(
        &state_dir,
        ProjectOnboardArgs {
            project_id: None,
            primary: "temporal-sa/temporal-fieldkit-platform".into(),
            companions: Vec::new(),
            public_release: None,
            include_paths: Vec::new(),
            public_owned_paths: Vec::new(),
            forbidden_patterns: Vec::new(),
            public_pages_urls: Vec::new(),
            ingest_public_issues: false,
            max_timeout_minutes: 30,
            max_concurrent_workitems: 2,
            max_scheduled_runs_per_day: 4,
            paused: false,
            dry_run: false,
            gh_bin: Some(fake_gh.clone()),
            repo_urls: vec![format!(
                "temporal-sa/temporal-fieldkit-platform={}",
                org_bare.display()
            )],
            json: false,
        },
    )
    .expect("onboard temporal-sa/temporal-fieldkit-platform");
    assert!(rep_org.registry_applied);

    // Verify `gh` Ruleset reconciliation pinned each owner's distinct GitHub App integration_id!
    let gh_state: Value = serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let find_integration_id = |state: &Value, repo_slug: &str| -> Option<u64> {
        let rulesets = state["repos"][repo_slug]["rulesets"].as_object()?;
        for rs in rulesets.values() {
            if rs["name"] == "tsf-default-branch" {
                for rule in rs["rules"].as_array()? {
                    if rule["type"] == "required_status_checks" {
                        return rule["parameters"]["required_status_checks"][0]["integration_id"]
                            .as_u64();
                    }
                }
            }
        }
        None
    };
    assert_eq!(
        find_integration_id(&gh_state, "mikeacjones/temporal-sdk-zig"),
        Some(11001)
    );
    assert_eq!(
        find_integration_id(&gh_state, "temporal-sa/temporal-fieldkit-platform"),
        Some(33002),
        "temporal-sa Ruleset MUST pin [github.apps.temporal-sa].app_id (33002)"
    );

    // Verify downscoped `contents: read` installation token minting during onboarding for `temporal-sa`
    let _ = resolve_onboard_git_auth(
        &state_dir,
        "https://github.com/temporal-sa/temporal-fieldkit-platform.git",
        "Temporal-SA",
        "temporal-fieldkit-platform",
        Some(&fake_gh),
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(host_cfg.github.apps.clone(), kc.clone())
            .unwrap()
            .with_api_base_url(&api_base_url),
    );
    let org_tok = gh_client
        .installation_token(
            "temporal-sa",
            &tsf_adapters::github::TokenScope::for_repo("temporal-fieldkit-platform")
                .with_permission("contents", "read"),
            1_796_900_000,
        )
        .await
        .expect("mint downscoped token for temporal-sa");
    assert_eq!(org_tok.as_str(), "ghs_token_for_44002");

    // 4. Verify `:7335` multi-owner raw-body HMAC + per-owner binding + missed-delivery replay
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let trigger_client = Arc::new(RecordingTriggerClient::default());
    let processor = Arc::new(
        WebhookProcessor::new(
            Arc::clone(&ledger),
            Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml"))),
            Arc::clone(&trigger_client) as Arc<dyn WebhookTriggerClient>,
        )
        .with_state_dir(state_dir.clone()),
    );
    let webhook_router = build_webhook_router(Arc::new(WebhookListenerState {
        trusted_webhook_proxies: vec!["127.0.0.1".into()],
        webhook_secrets: vec![
            (
                "mikeacjones".into(),
                Zeroizing::new(b"whsec-personal-111".to_vec()),
            ),
            (
                "temporal-sa".into(),
                Zeroizing::new(b"whsec-temporal-sa-222".to_vec()),
            ),
        ],
        processor: Arc::clone(&processor),
    }));

    let org_payload = br#"{"action":"labeled","label":{"name":"tsf:ready"},"repository":{"name":"temporal-fieldkit-platform","owner":{"login":"temporal-sa"}},"issue":{"number":41,"body":"org feature","labels":[{"name":"tsf:ready"}]},"sender":{"login":"mikeacjones"}}"#;

    // Cross-owner forgery attempt: temporal-sa payload signed with mikeacjones's secret MUST return 401!
    let cross_forged_sig = compute_github_webhook_signature(b"whsec-personal-111", org_payload);
    let forged_resp = webhook_router
        .clone()
        .oneshot(webhook_req(
            "127.0.0.1",
            &cross_forged_sig,
            "issues",
            "guid-cross-owner-forged",
            org_payload.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(forged_resp.status(), StatusCode::UNAUTHORIZED);

    // Valid temporal-sa HMAC dispatches `workitem/temporal-sa/temporal-fieldkit-platform/issue/41`
    let valid_org_sig = compute_github_webhook_signature(b"whsec-temporal-sa-222", org_payload);
    let ok_org_resp = webhook_router
        .clone()
        .oneshot(webhook_req(
            "127.0.0.1",
            &valid_org_sig,
            "issues",
            "guid-org-live-41",
            org_payload.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(ok_org_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        trigger_client.dispatches.lock().unwrap()[0].0.workitem_id,
        "workitem/temporal-sa/temporal-fieldkit-platform/issue/41"
    );

    // Missed-delivery replay across BOTH `mikeacjones` and `temporal-sa`
    let replayer = GitHubWebhookReplayer::new(gh_client.clone(), Arc::clone(&processor));
    let now_secs = tsf_adapters::github::parse_rfc3339_utc_secs("2026-12-10T21:00:00Z").unwrap();
    let replay_out = replayer
        .replay_at(
            ReplayMissedWebhooksInput {
                owner_filter: None,
                lookback_minutes: 120,
            },
            now_secs,
        )
        .await
        .expect("multi-owner missed-webhook replay");
    assert_eq!(replay_out.scanned, 2);
    assert_eq!(replay_out.replayed, 2);
    let dispatched_ids: Vec<String> = trigger_client
        .dispatches
        .lock()
        .unwrap()
        .iter()
        .map(|(inp, _)| inp.workitem_id.clone())
        .collect();
    assert!(dispatched_ids.contains(&"workitem/mikeacjones/temporal-sdk-zig/issue/5".to_string()));
    assert!(
        dispatched_ids
            .contains(&"workitem/temporal-sa/temporal-fieldkit-platform/issue/9".to_string())
    );

    // 5. Verify `tsf doctor` validates JWT + installation health for EVERY active owner in
    //    `host.toml` AND active (`enabled = true`) projects in `projects.toml`!
    {
        let conn = Connection::open(state_dir.join("temporal.db")).unwrap();
        let _: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
            .unwrap();
    }
    let agy_dir = state_dir.join("auth/agy-runner");
    fs::create_dir_all(&agy_dir).unwrap();
    for f in ["antigravity-oauth-token", "credential-user-scope"] {
        let p = agy_dir.join(f);
        fs::write(&p, b"ok").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let fake_tart = dir.path().join("tart-ok");
    fs::write(&fake_tart, "#!/bin/sh\necho 'tsf-macos-xcode-27.2'\nexit 0\n").unwrap();
    fs::set_permissions(&fake_tart, fs::Permissions::from_mode(0o755)).unwrap();

    let temporal_stub = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let temporal_addr = temporal_stub.local_addr().unwrap().to_string();

    // Stub SWAG listener (`GET /` -> 404, unsigned `POST /webhooks/github` -> 401)
    let swag_app = Router::new().route(
        "/webhooks/github",
        post(|| async { StatusCode::UNAUTHORIZED }),
    );
    let swag_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let swag_url = format!("http://{}/webhooks/github", swag_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(swag_listener, swag_app).await.unwrap();
    });

    let base_doctor_opts = HostDoctorOptions {
        state_dir: Some(state_dir.clone()),
        softnet_path: Some(dir.path().join("nonroot-softnet")),
        gh_bin: Some(fake_gh.clone()),
        tart_bin: Some(fake_tart),
        tart_base_image: None,
        ssd_floor_gib: Some(1),
        temporal_address: Some(temporal_addr),
        temporal_config_path: None,
        verify_live: true,
        github_api_base_url: Some(api_base_url.clone()),
        swag_webhook_url: swag_url,
        json: true,
    };

    let checks = collect_host_checks(&base_doctor_opts).await.unwrap();
    let find_status = |list: &[tsf_adapters::host_checks::HostCheckResult], name: &str| {
        list.iter().find(|c| c.name == name).map(|c| c.status)
    };
    assert_eq!(find_status(&checks, "github_app:mikeacjones"), Some(CheckStatus::Pass));
    assert_eq!(find_status(&checks, "github_app:temporal-sa"), Some(CheckStatus::Pass));

    // Now add an ACTIVE project in `projects.toml` owned by `missing-org` (not in `host.toml`):
    // `tsf doctor` MUST fail `github_app:missing-org`!
    let mut projs =
        ProjectsConfig::from_toml_str(&fs::read_to_string(state_dir.join("projects.toml")).unwrap())
            .unwrap();
    let mut missing_entry = projs.projects[0].clone();
    missing_entry.project_id = "missing-org-proj".into();
    missing_entry.enabled = true;
    missing_entry.repos = vec![tsf_policy::config::ProjectRepoEntry {
        owner: "missing-org".into(),
        name: "unconfigured-repo".into(),
        role: RepoRole::Primary,
        git_host: None,
        repository: None,
    }];
    projs.upsert_project(missing_entry).unwrap();
    fs::write(state_dir.join("projects.toml"), projs.to_toml_string().unwrap()).unwrap();

    let checks_with_missing = collect_host_checks(&base_doctor_opts).await.unwrap();
    assert_eq!(
        find_status(&checks_with_missing, "github_app:missing-org"),
        Some(CheckStatus::Fail),
        "active owner in projects.toml missing from host.toml MUST fail tsf doctor"
    );

    // Pausing `missing-org-proj` (`enabled = false`) makes `missing-org` inactive so doctor skips it!
    projs.set_project_enabled("missing-org-proj", false).unwrap();
    fs::write(state_dir.join("projects.toml"), projs.to_toml_string().unwrap()).unwrap();
    let checks_paused = collect_host_checks(&base_doctor_opts).await.unwrap();
    assert_eq!(find_status(&checks_paused, "github_app:missing-org"), None);
    drop(temporal_stub);

    // 6. Verify `tsf ctl project new --owner temporal-sa --yes` provisions `temporal-sa/temporal-fieldkit-new`
    let temporal_exe = if Path::new("/opt/homebrew/bin/temporal").exists() {
        EphemeralExe::ExistingPath("/opt/homebrew/bin/temporal".into())
    } else {
        EphemeralExe::default()
    };
    let free_port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(temporal_exe)
            .port(free_port)
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let client = env.client().clone();

    let prov_exec = Arc::new(
        LiveProvisionRepositoryExecutor::new(LiveProvisionRepositoryConfig {
            state_dir: state_dir.clone(),
            github: gh_client.clone() as Arc<dyn HumanSurface>,
            secret_store: kc.clone() as Arc<dyn SecretStore>,
            signing_key_account: host_cfg.signing.ssh_signing_keychain_account.clone(),
            committer_name: host_cfg.signing.committer_name.clone(),
            committer_email: host_cfg.signing.committer_email.clone(),
            gh_bin: Some(fake_gh),
            git_remote_base_url: Some(remotes_dir.display().to_string()),
            app_integration_id: None,
        })
        .with_app_ids_by_owner(host_cfg.github.app_ids_by_owner()),
    );
    let orch_acts = OrchestratorActivitiesImpl::default().with_provision_repository(prov_exec);
    let runner_acts =
        RunnerActivitiesImpl::default().with_agent_executor(Arc::new(StubInceptionAgentExecutor));

    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(orch_acts)
            .build(),
    )
    .unwrap();
    let mut runner_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(runner_acts)
            .build(),
    )
    .unwrap();
    let orch_sh = orch_worker.shutdown_handle();
    let run_sh = runner_worker.shutdown_handle();

    let fast_timing = WorkflowTimingConfig::default();

    let local = LocalSet::new();
    let report = local
        .run_until(async {
            let ot = tokio::task::spawn_local(async move { orch_worker.run().await });
            let rt = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
                .signal_with_start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: fast_timing,
                        budget: CapacityBudget::default(),
                    },
                    CapacityCoordinatorWorkflow::set_draining,
                    false,
                    temporalio_client::WorkflowStartOptions::new(
                        ORCHESTRATOR_TASK_QUEUE,
                        COORDINATOR_WORKFLOW_ID,
                    )
                    .build(),
                )
                .await
                .unwrap();

            let mut empty_in = Cursor::new(Vec::<u8>::new());
            let mut prompt_out = Vec::<u8>::new();
            let rep = run_project_new_with_io(
                &client,
                &ProjectNewArgs {
                    idea: "Multi-owner Temporal SA FieldKit platform".into(),
                    owner: InceptionOwner::TemporalSa,
                    visibility: InceptionVisibility::Private,
                    pool: tsf_policy::config::RunnerPool::LinuxStandard,
                    yes: true,
                    json: true,
                    profile: "factory".into(),
                    address: None,
                    namespace: None,
                    inception_id: Some("01JQ0000000000000000000053".into()),
                },
                fast_timing,
                &mut empty_in,
                &mut prompt_out,
            )
            .await
            .expect("tsf ctl project new --owner temporal-sa --yes");

            run_sh();
            orch_sh();
            let _ = rt.await;
            let _ = ot.await;
            rep
        })
        .await;

    let _ = env.shutdown().await;

    assert_eq!(report.owner, InceptionOwner::TemporalSa);
    assert_eq!(report.selected_slug, "temporal-fieldkit-new");
    assert_eq!(
        report.repo_url,
        "https://github.com/temporal-sa/temporal-fieldkit-new"
    );
    assert_eq!(report.wayfinder_issue_number, 1);

    let final_projects =
        ProjectsConfig::from_toml_str(&fs::read_to_string(state_dir.join("projects.toml")).unwrap())
            .unwrap();
    let provisioned_proj = final_projects
        .projects
        .iter()
        .find(|p| p.project_id == "temporal-fieldkit-new")
        .expect("enrolled in projects.toml");
    assert_eq!(provisioned_proj.repos[0].owner, "temporal-sa");
    assert_eq!(provisioned_proj.autonomy_mode, AutonomyMode::HumanMerge);

    let final_gh_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let new_rs_int_id = find_integration_id(&final_gh_state, "temporal-sa/temporal-fieldkit-new");
    assert_eq!(
        new_rs_int_id,
        Some(33002),
        "greenfield temporal-sa repo MUST pin [github.apps.temporal-sa].app_id (33002)"
    );
}

struct TraceTreeAgentExecutor;

impl AgentRunExecutor for TraceTreeAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: temporalio_sdk::activities::ActivityContext,
        input: ExecuteAgentRunInput,
        _drain: Arc<std::sync::atomic::AtomicBool>,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ExecuteAgentRunOutput, temporalio_sdk::activities::ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            tsf_activities::telemetry::record_current_run_tool_calls(4);
            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: false,
                harness: Some(HarnessKind::Claude),
                model: Some("claude-opus-4-6".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: None,
                failure_bucket: Some(tsf_policy::fault::FailureBucket::TaskFailure),
                fault_code: Some(tsf_policy::fault::FaultCode::SchemaProposalInvalid),
                error_detail: Some("missing summary_md".into()),
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 1,
                num_turns: 2,
                usage: UsageStats {
                    input_tokens: 4_200,
                    output_tokens: 1_100,
                    thinking_tokens: 300,
                    cache_read_tokens: 2_000,
                    cache_creation_tokens: 500,
                    total_tokens: 8_100,
                    cost_usd: None,
                },
                duration_ms: 850,
                started_at_ms: 1_765_400_500_000,
                finished_at_ms: 1_765_400_500_850,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_tsf_otlp_endpoint_exports_correlated_tracer_data_workflow_activity_and_gen_ai_spans_and_zero_overhead_when_unset() {
    use std::collections::BTreeSet;
    use tokio::sync::oneshot;
    use tsf_adapters::telemetry::OtlpExporter;
    use tsf_bin::telemetry::init_host_otlp_exporter_with_env;
    use tsf_bin::worker::{WorkerSupervisorConfig, run_worker_supervisor_with_telemetry};
    use tsf_policy::capacity::LeasePriority;
    use tsf_policy::harness::RoutingTier;
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::AgentTaskRole;
    use tsf_workflows::activities::BrokerContextSnapshot;
    use tsf_workflows::run::{RunAgentTaskInput, RunTaskKind, RunWorkflowInput};

    // 1. AC #4: When TSF_OTLP_ENDPOINT is unset and host.toml otlp_endpoint is None,
    //    zero background tasks or HTTP connections are started.
    let before_tasks = OtlpExporter::active_background_tasks();
    let disabled = init_host_otlp_exporter_with_env(None, None, "0.1.0+unset");
    assert!(disabled.is_none());
    assert_eq!(OtlpExporter::active_background_tasks(), before_tasks);

    // 2. AC #3: When TSF_OTLP_ENDPOINT is set, `tsf worker` exports W3C `_tracer-data`-correlated
    //    workflow -> activity -> `gen_ai.*` Run spans sharing one end-to-end traceId.
    let collected_spans: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let spans_cl = Arc::clone(&collected_spans);
    let collector_app = Router::new().route(
        "/v1/traces",
        post(move |Json(body): Json<Value>| {
            let spans_cl = Arc::clone(&spans_cl);
            async move {
                if let Some(arr) = body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array() {
                    spans_cl.lock().unwrap().extend(arr.iter().cloned());
                }
                (StatusCode::OK, Json(json!({})))
            }
        }),
    );
    let collector_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp_endpoint = format!("http://{}", collector_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(collector_listener, collector_app).await.unwrap();
    });

    let exporter = init_host_otlp_exporter_with_env(Some(&otlp_endpoint), None, "0.1.0+otlp")
        .expect("TSF_OTLP_ENDPOINT enables host OTLP exporter");

    let temporal_exe = if Path::new("/opt/homebrew/bin/temporal").exists() {
        EphemeralExe::ExistingPath("/opt/homebrew/bin/temporal".into())
    } else {
        EphemeralExe::default()
    };
    let free_port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(temporal_exe)
            .port(free_port)
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();

    let dir = TempDir::new().unwrap();
    let mut sup_cfg = WorkerSupervisorConfig::production(
        "0.1.0+issue53otlp".into(),
        "factory".into(),
        dir.path().to_path_buf(),
    );
    sup_cfg.verify_cli_contracts_on_startup = false;
    sup_cfg.enable_runner_macos = false;
    sup_cfg.runner_graceful_shutdown_period = std::time::Duration::from_secs(5);
    sup_cfg.orchestrator_graceful_shutdown_period = std::time::Duration::from_secs(5);
    sup_cfg.reap_grace_period = std::time::Duration::from_secs(2);
    sup_cfg.coordinator_timing = WorkflowTimingConfig::fast_test();
    sup_cfg.reconcile_egress_guard_on_startup = false;
    sup_cfg.reconcile_orphans_on_startup = false;
    sup_cfg.reconcile_hot_backups_schedule = false;
    sup_cfg.reconcile_webhook_replay_schedule = false;
    sup_cfg.reconcile_orphans_schedule = false;
    sup_cfg.reconcile_prune_caches_schedule = false;

    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let runner_impl =
        RunnerActivitiesImpl::default().with_agent_executor(Arc::new(TraceTreeAgentExecutor));
    let orch_impl = OrchestratorActivitiesImpl::default();
    let maint_impl = tsf_activities::MaintenanceActivitiesImpl::default();

    let run_id = RunId::from_parts(1_765_400_500_000, 0x5353_5353_5353);
    let wf_id = run_id.workflow_id();
    let workitem_id = "workitem/temporal-sa/temporal-fieldkit-platform/issue/53";

    let client_for_driver = client.clone();
    let driver = tokio::spawn(async move {
        ready_rx.await.expect("worker supervisor ready");

        let handle = client_for_driver
            .start_workflow(
                RunWorkflow::run,
                RunWorkflowInput {
                    run_id,
                    workitem_id: Some(workitem_id.into()),
                    project_id: "temporal-fieldkit-platform".into(),
                    task_kind: RunTaskKind::Agent(RunAgentTaskInput {
                        owner: "temporal-sa".into(),
                        repo: "temporal-fieldkit-platform".into(),
                        git_host: None,
                        role: AgentTaskRole::Implement,
                        tier: RoutingTier::Standard,
                        base_sha: "abc1234".into(),
                        head_sha: None,
                        system_prompt: "sys".into(),
                        prompt: "implement #53".into(),
                        context_markdown: None,
                        pool: tsf_policy::config::RunnerPool::LinuxStandard,
                        checkout_target: None,
                        resolved_plan: None,
                        timeout_minutes: Some(15),
                        extra_refspecs: Vec::new(),
                        immutable_globs: Vec::new(),
                        max_screenshots: None,
                        agy_in_flight: 0,
                        claude_in_flight: 0,
                        cli_slot: None,
                        broker_context: Box::new(BrokerContextSnapshot::default()),
                        priority: LeasePriority::P3,
                        max_project_workitems: 2,
                        verification_contract: None,
                        contract_sha256: None,
                        autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                    }),
                    coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
                    timing: WorkflowTimingConfig::fast_test(),
                },
                temporalio_client::WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id)
                    .build(),
            )
            .await
            .unwrap();

        let _outcome = handle.get_result(Default::default()).await.unwrap();
        let _ = shutdown_tx.send(());
    });

    let shutdown_report = run_worker_supervisor_with_telemetry(
        client,
        sup_cfg,
        orch_impl,
        maint_impl,
        runner_impl,
        Some(exporter),
        Some(ready_tx),
        shutdown_rx,
    )
    .await
    .expect("clean worker drain");
    driver.await.unwrap();
    assert!(!shutdown_report.drain_stalled);
    let _ = env.shutdown().await;

    // Verify exported spans include workflow, activity, and gen_ai.run correlated under ONE traceId!
    let spans = collected_spans.lock().unwrap();
    let gen_ai_span = spans
        .iter()
        .find(|s| {
            s["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("gen_ai.run "))
        })
        .expect("exported gen_ai.run span");
    let trace_id = gen_ai_span["traceId"].as_str().unwrap();
    assert_eq!(trace_id.len(), 32);

    let same_trace_names: BTreeSet<String> = spans
        .iter()
        .filter(|s| s["traceId"].as_str() == Some(trace_id))
        .filter_map(|s| s["name"].as_str().map(str::to_string))
        .collect();

    assert!(
        same_trace_names.iter().any(|n| n.starts_with("RunWorkflow:")),
        "expected RunWorkflow span in same traceId, got {same_trace_names:?}"
    );
    assert!(
        same_trace_names
            .iter()
            .any(|n| n.starts_with("StartActivity:")),
        "expected StartActivity span in same traceId, got {same_trace_names:?}"
    );
    assert!(
        same_trace_names
            .iter()
            .any(|n| n.starts_with("RunActivity:")),
        "expected RunActivity span in same traceId, got {same_trace_names:?}"
    );

    // Verify gen_ai.run parentSpanId links directly to RunActivity:execute_agent_run's spanId!
    let run_act_span = spans
        .iter()
        .find(|s| {
            s["traceId"].as_str() == Some(trace_id)
                && s["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("RunActivity:") && n.contains("agent"))
        })
        .expect("RunActivity span for execute_agent_run");
    assert_eq!(gen_ai_span["parentSpanId"], run_act_span["spanId"]);

    let attrs = gen_ai_span["attributes"].as_array().unwrap();
    let get_str = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .and_then(|a| a["value"]["stringValue"].as_str())
    };
    let get_int = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .and_then(|a| a["value"]["intValue"].as_str())
            .and_then(|s| s.parse::<i64>().ok())
    };
    assert_eq!(get_str("gen_ai.request.model"), Some("claude-opus-4-6"));
    assert_eq!(get_int("gen_ai.usage.input_tokens"), Some(4_200));
    assert_eq!(get_int("gen_ai.usage.output_tokens"), Some(1_100));
    assert_eq!(get_int("gen_ai.usage.total_tokens"), Some(8_100));
    assert_eq!(get_int("gen_ai.tool.call_count"), Some(4));
    assert_eq!(get_str("run_ulid"), Some(run_id.to_string().as_str()));
    assert_eq!(get_str("workitem_id"), Some(workitem_id));
    assert_eq!(get_str("fault_code"), Some("SchemaProposalInvalid"));
}

