#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::task::LocalSet;
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::decompose::{
    LiveDecomposeConfig, LiveDecomposeExecutor, MutationPacer,
};
use tsf_activities::inception::{
    LiveProvisionRepositoryConfig, LiveProvisionRepositoryExecutor, ProvisionRepositoryExecutor,
};
use tsf_activities::wayfinder::{LiveWayfinderConfig, LiveWayfinderExecutor};
use tsf_activities::webhook::{
    FileProjectsProvider, IncomingWebhookDelivery, LiveBlockerDependencyResolver,
    TemporalTriggerClient, WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{RunListFilter, RunsLedger};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{CheckTier, GitHubAppConfig};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats};
use tsf_policy::implement::{clarification_marker, compute_issue_body_sha256};
use tsf_policy::inception::{InceptionOwner, InceptionVisibility};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ChildSpec, DecomposePlanProposal, RunProposal, WayfinderAction,
    WayfinderTurnProposal,
};
use tsf_policy::wayfinder::{
    WAYFINDER_DECISION_MARKER_PREFIX, WAYFINDER_RESEARCH_REPORT_MARKER_PREFIX, WayfinderChildKind,
    WayfinderTicketMode, infer_wayfinder_mode_from_prompt, is_wayfinder_destination_spec_ready,
};
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ProvisionRepositoryInput,
};
use tsf_workflows::coordinator::{
    CapacityCoordinatorWorkflow, CoordinatorInput, CoordinatorStatus,
};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemWorkflow, WorkItemWorkflowSnapshot, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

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

fn sample_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "slice-test".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![".tsf.toml".into()],
        behavioral_criteria: vec![
            "Positive: slice passes verification check.".into(),
            "Negative: slice preserves existing invariants.".into(),
        ],
    }
}

struct ZeroDelayPacer;

impl MutationPacer for ZeroDelayPacer {
    fn pace<'a>(&'a self, _delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

fn create_fake_gh_for_inception(dir: &Path, remotes_dir: &Path) -> PathBuf {
    let state_path = dir.join("gh_state.json");
    let script_path = dir.join("fake_gh");

    fs::write(&state_path, r#"{"next_id": 100, "repos": {}}"#).unwrap();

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
    owner, repo = slug_arg.split("/", 1)
    bare_dir = os.path.join(REMOTES, owner, f"{{repo}}.git")
    if os.path.exists(bare_dir):
        sys.exit(1)
    os.makedirs(bare_dir, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "--initial-branch=main", bare_dir], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    st = load_state()
    st["repos"].setdefault(slug_arg, {{"rulesets": {{}}, "immutable_releases": False}})
    save_state(st)
    sys.stdout.write(f"https://github.com/{{slug_arg}}\n")
    sys.exit(0)

if not args or args[0] != "api":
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

sys.exit(1)
"#,
        state = state_path.to_string_lossy(),
        remotes = remotes_dir.to_string_lossy(),
    );

    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();
    script_path
}

fn create_git_bundle_on_base(
    bare_remote_dir: &Path,
    base_sha: &str,
    files: &[(&str, &str)],
    commit_msg: &str,
    out_bundle_path: &Path,
) {
    let work = TempDir::new().unwrap();
    let clone_status = Command::new("git")
        .args([
            "clone",
            "--quiet",
            bare_remote_dir.to_str().unwrap(),
            work.path().to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(clone_status.success());

    let co = Command::new("git")
        .current_dir(work.path())
        .args(["checkout", "--quiet", "-b", "guest-turn", base_sha])
        .status()
        .unwrap();
    assert!(co.success());

    for (rel_path, contents) in files {
        let full = work.path().join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, contents).unwrap();
    }

    for args in [
        vec!["config", "user.name", "Wayfinder Guest"],
        vec!["config", "user.email", "guest@tsf.local"],
        vec!["add", "-A"],
        vec!["commit", "--quiet", "-m", commit_msg],
    ] {
        let st = Command::new("git")
            .current_dir(work.path())
            .args(&args)
            .status()
            .unwrap();
        assert!(st.success());
    }

    if let Some(parent) = out_bundle_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let bundle_st = Command::new("git")
        .current_dir(work.path())
        .args([
            "bundle",
            "create",
            out_bundle_path.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ])
        .status()
        .unwrap();
    assert!(bundle_st.success());
}

fn verify_git_commit_signed_by(
    bare_repo: &Path,
    rev: &str,
    public_key_openssh: &str,
    signer_email: &str,
) {
    let tmp = TempDir::new().unwrap();
    let allowed_signers = tmp.path().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("{signer_email} {public_key_openssh}\n"),
    )
    .unwrap();
    let out = Command::new("git")
        .arg("-C")
        .arg(bare_repo)
        .args([
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("gpg.ssh.allowedSignersFile={}", allowed_signers.display()),
            "verify-commit",
            "--raw",
            rev,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git verify-commit failed on {rev}: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn read_git_blob_str(bare_repo: &Path, rev: &str, path: &str) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(bare_repo)
        .args(["show", &format!("{rev}:{path}")])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git show {rev}:{path} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[derive(Clone, Debug)]
struct MockPrRecord {
    number: u64,
    head_branch: String,
    base_branch: String,
    head_sha: String,
    title: String,
    body: String,
    draft: bool,
}

struct MockWayfinderGitHubState {
    remotes_dir: PathBuf,
    next_issue_number: u64,
    next_comment_id: u64,
    next_pr_number: u64,
    issues: BTreeMap<u64, SubIssueSummary>,
    comments_by_issue: BTreeMap<u64, Vec<(u64, String, bool)>>,
    sub_issues_by_parent: BTreeMap<u64, Vec<u64>>,
    blocked_by_db_ids: BTreeMap<u64, Vec<u64>>,
    labels_defined: BTreeMap<String, String>,
    open_prs: Vec<MockPrRecord>,
}

impl MockWayfinderGitHubState {
    fn new(remotes_dir: PathBuf) -> Self {
        Self {
            remotes_dir,
            next_issue_number: 0,
            next_comment_id: 5000,
            next_pr_number: 100,
            issues: BTreeMap::new(),
            comments_by_issue: BTreeMap::new(),
            sub_issues_by_parent: BTreeMap::new(),
            blocked_by_db_ids: BTreeMap::new(),
            labels_defined: BTreeMap::new(),
            open_prs: Vec::new(),
        }
    }

    fn bare_repo_path(&self, owner: &str, repo: &str) -> PathBuf {
        self.remotes_dir.join(owner).join(format!("{repo}.git"))
    }

    fn git_branch_sha(&self, owner: &str, repo: &str, branch: &str) -> Option<String> {
        let bare = self.bare_repo_path(owner, repo);
        if !bare.exists() {
            return None;
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(&bare)
            .args(["rev-parse", "--verify", &format!("refs/heads/{branch}")])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!sha.is_empty()).then_some(sha)
    }
}

fn issue_json(iss: &SubIssueSummary, owner: &str, repo: &str) -> Value {
    let labels_json: Vec<Value> = iss.labels.iter().map(|l| json!({ "name": l })).collect();
    json!({
        "id": iss.id,
        "number": iss.number,
        "title": iss.title,
        "body": iss.body,
        "state": iss.state,
        "html_url": format!("https://github.com/{owner}/{repo}/issues/{}", iss.number),
        "labels": labels_json,
    })
}

async fn start_mock_wayfinder_github(state: Arc<Mutex<MockWayfinderGitHubState>>) -> String {
    let app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_wayfinder_e2e_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let guard = st.lock().unwrap();
                    if guard.bare_repo_path(&owner, &repo).exists() {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "full_name": format!("{owner}/{repo}"),
                                "default_branch": "main"
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/{*ref_tail}",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, ref_tail)): AxumPath<(String, String, String)>| async move {
                    let branch = ref_tail.strip_prefix("heads/").unwrap_or(&ref_tail);
                    let guard = st.lock().unwrap();
                    match guard.git_branch_sha(&owner, &repo, branch) {
                        Some(sha) => (
                            StatusCode::OK,
                            Json(json!({
                                "ref": format!("refs/heads/{branch}"),
                                "object": { "sha": sha, "type": "commit" }
                            })),
                        ),
                        None => (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "Not Found" })),
                        ),
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/labels",
            post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 Json(body): Json<Value>| async move {
                    let name = body["name"].as_str().unwrap_or("").to_string();
                    let color = body["color"].as_str().unwrap_or("ededed").to_string();
                    let mut guard = st.lock().unwrap();
                    if guard.labels_defined.contains_key(&name) {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({ "message": "already_exists" })),
                        );
                    }
                    guard.labels_defined.insert(name.clone(), color.clone());
                    (
                        StatusCode::CREATED,
                        Json(json!({ "name": name, "color": color })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let guard = st.lock().unwrap();
                    let list: Vec<Value> = guard
                        .issues
                        .values()
                        .map(|iss| issue_json(iss, &owner, &repo))
                        .collect();
                    (StatusCode::OK, Json(json!(list)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    guard.next_issue_number += 1;
                    let num = guard.next_issue_number;
                    let db_id = 900_000 + num;
                    let labels: Vec<String> = body["labels"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let summary = SubIssueSummary {
                        id: db_id,
                        number: num,
                        title: body["title"].as_str().unwrap_or("").to_string(),
                        body: body["body"].as_str().unwrap_or("").to_string(),
                        state: "open".into(),
                        labels,
                    };
                    let out = issue_json(&summary, &owner, &repo);
                    guard.issues.insert(num, summary);
                    (StatusCode::CREATED, Json(out))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, number)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    match guard.issues.get(&number) {
                        Some(iss) => (StatusCode::OK, Json(issue_json(iss, &owner, &repo))),
                        None => (StatusCode::NOT_FOUND, Json(json!({ "message": "missing" }))),
                    }
                },
            )
            .patch(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let Some(iss) = guard.issues.get_mut(&number) else {
                        return (StatusCode::NOT_FOUND, Json(json!({ "message": "missing" })));
                    };
                    if let Some(t) = body["title"].as_str() {
                        iss.title = t.to_string();
                    }
                    if let Some(b) = body["body"].as_str() {
                        iss.body = b.to_string();
                    }
                    if let Some(s) = body["state"].as_str() {
                        iss.state = s.to_string();
                    }
                    let out = issue_json(iss, &owner, &repo);
                    (StatusCode::OK, Json(out))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/labels",
            post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((_owner, _repo, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let added: Vec<String> = body["labels"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(iss) = guard.issues.get_mut(&number) {
                        for l in added {
                            if !iss.labels.contains(&l) {
                                iss.labels.push(l);
                            }
                        }
                    }
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/labels/{label}",
            delete(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((_owner, _repo, number, label)): AxumPath<(
                    String,
                    String,
                    u64,
                    String,
                )>| async move {
                    let mut guard = st.lock().unwrap();
                    if let Some(iss) = guard.issues.get_mut(&number) {
                        iss.labels.retain(|l| l != &label);
                    }
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/sub_issues",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, number)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let sub_nums = guard
                        .sub_issues_by_parent
                        .get(&number)
                        .cloned()
                        .unwrap_or_default();
                    let items: Vec<Value> = sub_nums
                        .into_iter()
                        .filter_map(|n| guard.issues.get(&n))
                        .map(|iss| issue_json(iss, &owner, &repo))
                        .collect();
                    (StatusCode::OK, Json(json!(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, parent_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let sub_db_id = body["sub_issue_id"].as_u64().expect("numeric sub_issue_id");
                    let mut guard = st.lock().unwrap();
                    let Some(child_num) = guard
                        .issues
                        .values()
                        .find(|i| i.id == sub_db_id)
                        .map(|i| i.number)
                    else {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "sub_issue_id not found" })),
                        );
                    };
                    let entry = guard.sub_issues_by_parent.entry(parent_num).or_default();
                    if !entry.contains(&child_num) {
                        entry.push(child_num);
                    }
                    let out = issue_json(&guard.issues[&child_num], &owner, &repo);
                    (StatusCode::CREATED, Json(out))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, number)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let db_ids = guard
                        .blocked_by_db_ids
                        .get(&number)
                        .cloned()
                        .unwrap_or_default();
                    let blockers: Vec<Value> = db_ids
                        .into_iter()
                        .filter_map(|db_id| guard.issues.values().find(|i| i.id == db_id))
                        .map(|iss| issue_json(iss, &owner, &repo))
                        .collect();
                    (StatusCode::OK, Json(json!(blockers)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo, child_num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let blocker_db_id = body["issue_id"].as_u64().expect("numeric issue_id");
                    let mut guard = st.lock().unwrap();
                    let Some(blocker_num) = guard
                        .issues
                        .values()
                        .find(|i| i.id == blocker_db_id)
                        .map(|i| i.number)
                    else {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "blocker issue_id not found" })),
                        );
                    };
                    let entry = guard.blocked_by_db_ids.entry(child_num).or_default();
                    if !entry.contains(&blocker_db_id) {
                        entry.push(blocker_db_id);
                    }
                    let out = issue_json(&guard.issues[&blocker_num], &owner, &repo);
                    (StatusCode::CREATED, Json(out))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/comments",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((_owner, _repo, number)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let list: Vec<Value> = guard
                        .comments_by_issue
                        .get(&number)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|(cid, body, is_bot)| {
                            json!({
                                "id": cid,
                                "body": body,
                                "user": {
                                    "login": if is_bot { "tsf-factory[bot]" } else { "mikeacjones" },
                                    "type": if is_bot { "Bot" } else { "User" }
                                }
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(json!(list)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((_owner, _repo, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    guard.next_comment_id += 1;
                    let cid = guard.next_comment_id;
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    guard
                        .comments_by_issue
                        .entry(number)
                        .or_default()
                        .push((cid, text.clone(), true));
                    (StatusCode::CREATED, Json(json!({ "id": cid, "body": text })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{comment_id}",
            patch(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((_owner, _repo, comment_id)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    for list in guard.comments_by_issue.values_mut() {
                        for (cid, existing, _) in list.iter_mut() {
                            if *cid == comment_id {
                                *existing = text.clone();
                            }
                        }
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "id": comment_id, "body": text })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 axum::extract::Query(params): axum::extract::Query<BTreeMap<String, String>>| async move {
                    let head_filter = params.get("head").cloned().unwrap_or_default();
                    let branch_only = head_filter
                        .split_once(':')
                        .map(|(_, b)| b)
                        .unwrap_or(&head_filter);
                    let guard = st.lock().unwrap();
                    let items: Vec<Value> = guard
                        .open_prs
                        .iter()
                        .filter(|pr| branch_only.is_empty() || pr.head_branch == branch_only)
                        .map(|pr| {
                            let sha = guard
                                .git_branch_sha(&owner, &repo, &pr.head_branch)
                                .unwrap_or_else(|| pr.head_sha.clone());
                            json!({
                                "number": pr.number,
                                "html_url": format!("https://github.com/{owner}/{repo}/pull/{}", pr.number),
                                "draft": pr.draft,
                                "title": pr.title,
                                "body": pr.body,
                                "head": { "ref": pr.head_branch, "sha": sha },
                                "base": { "ref": pr.base_branch }
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(json!(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockWayfinderGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    guard.next_pr_number += 1;
                    let pr_num = guard.next_pr_number;
                    let head_branch = body["head"].as_str().unwrap_or("").to_string();
                    let base_branch = body["base"].as_str().unwrap_or("main").to_string();
                    let head_sha = guard
                        .git_branch_sha(&owner, &repo, &head_branch)
                        .unwrap_or_else(|| "pr-head-sha".into());
                    let rec = MockPrRecord {
                        number: pr_num,
                        head_branch: head_branch.clone(),
                        base_branch: base_branch.clone(),
                        head_sha: head_sha.clone(),
                        title: body["title"].as_str().unwrap_or("").to_string(),
                        body: body["body"].as_str().unwrap_or("").to_string(),
                        draft: body["draft"].as_bool().unwrap_or(true),
                    };
                    guard.open_prs.push(rec.clone());
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "number": pr_num,
                            "html_url": format!("https://github.com/{owner}/{repo}/pull/{pr_num}"),
                            "draft": rec.draft,
                            "title": rec.title,
                            "body": rec.body,
                            "head": { "ref": head_branch, "sha": head_sha },
                            "base": { "ref": base_branch }
                        })),
                    )
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

struct StubWayfinderAgentExecutor {
    state_dir: PathBuf,
    remotes_dir: PathBuf,
    recorded_inputs: Arc<Mutex<Vec<ExecuteAgentRunInput>>>,
    map_turns: Arc<Mutex<usize>>,
    grilling_turns: Arc<Mutex<usize>>,
}

impl AgentRunExecutor for StubWayfinderAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            self.recorded_inputs.lock().unwrap().push(input.clone());

            let run_dir = self.state_dir.join("runs").join(input.run_id.to_string());
            fs::create_dir_all(&run_dir).unwrap();
            let bare_remote = self
                .remotes_dir
                .join(&input.owner)
                .join(format!("{}.git", input.repo));

            let mut bundle_path: Option<String> = None;
            let proposal = match input.role {
                AgentTaskRole::Wayfinder => {
                    assert_eq!(input.tier, RoutingTier::Heavy);
                    match infer_wayfinder_mode_from_prompt(&input.system_prompt)
                        .expect("wayfinder mode in system prompt")
                    {
                        WayfinderTicketMode::Map => {
                            let turn_num = {
                                let mut g = self.map_turns.lock().unwrap();
                                *g += 1;
                                *g
                            };
                            if turn_num == 1 {
                                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                                    action: WayfinderAction::AskRound,
                                    markdown_body: "1. Should checkpoint snapshots run locally on SQLite WAL?\n2. Should retention default to 30 days?".into(),
                                    new_tickets: vec![
                                        ChildSpec {
                                            id: "research-sqlite-wal".into(),
                                            title: "Research: SQLite WAL checkpoint fsync guarantees".into(),
                                            body_md: "Verify primary SQLite WAL checkpoint documentation.".into(),
                                            depends_on: vec![],
                                            external_blocked_by: Vec::new(),
                                            contract: None,
                                        },
                                        ChildSpec {
                                            id: "research-temporal-can".into(),
                                            title: "Research: Temporal Continue-As-New history limits".into(),
                                            body_md: "Verify primary Temporal Continue-As-New thresholds.".into(),
                                            depends_on: vec![],
                                            external_blocked_by: Vec::new(),
                                            contract: None,
                                        },
                                        ChildSpec {
                                            id: "grill-storage-adr".into(),
                                            title: "Grilling: Storage & ADR-0001 boundary".into(),
                                            body_md: "Stress-test single-writer SQLite WAL storage invariants.".into(),
                                            depends_on: vec![],
                                            external_blocked_by: Vec::new(),
                                            contract: None,
                                        },
                                    ],
                                    child_modes: BTreeMap::from([
                                        ("research-sqlite-wal".into(), WayfinderChildKind::Research),
                                        ("research-temporal-can".into(), WayfinderChildKind::Research),
                                        ("grill-storage-adr".into(), WayfinderChildKind::Grilling),
                                    ]),
                                    map_ready_for_decompose: false,
                                })
                            } else {
                                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                                    action: WayfinderAction::ResolveTicket,
                                    markdown_body: "# Destination Specification: Wayfinder Lab\n\n## Architecture & Domain Invariants\n- Single-node SQLite WAL storage (`ADR-0001`).\n- Proactive Continue-As-New at 500 events.\n\n## Delivery Slices\n1. `wal-store` (`src/wal.rs`)\n2. `can-guard` (`src/workflow.rs`)".into(),
                                    new_tickets: Vec::new(),
                                    child_modes: BTreeMap::new(),
                                    map_ready_for_decompose: true,
                                })
                            }
                        }
                        WayfinderTicketMode::Research => {
                            if input.prompt.contains("SQLite WAL") {
                                // Research #1 commits a primary-source Markdown file in git bundle!
                                let bp = run_dir.join(format!("workspace-{}.bundle", input.repo));
                                create_git_bundle_on_base(
                                    &bare_remote,
                                    &input.base_sha,
                                    &[(
                                        "docs/research/sqlite-wal.md",
                                        "# SQLite WAL Research\n\nCited primary source: https://www.sqlite.org/wal.html\n",
                                    )],
                                    "docs(research): cite SQLite WAL primary documentation",
                                    &bp,
                                );
                                bundle_path = Some(bp.display().to_string());
                                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                                    action: WayfinderAction::ResolveTicket,
                                    markdown_body: "SQLite WAL guarantees atomic checkpointing under `FULL` synchronous mode (`https://www.sqlite.org/wal.html`).".into(),
                                    new_tickets: Vec::new(),
                                    child_modes: BTreeMap::new(),
                                    map_ready_for_decompose: false,
                                })
                            } else {
                                // Research #2 submits cited findings strictly via `markdown_body` (host synthesizes signed commit on `research/<slug>`)!
                                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                                    action: WayfinderAction::ResolveTicket,
                                    markdown_body: "Temporal recommends proactive `Continue-As-New` well below the 51,200 event ceiling (`https://docs.temporal.io/workflows#continue-as-new`).".into(),
                                    new_tickets: Vec::new(),
                                    child_modes: BTreeMap::new(),
                                    map_ready_for_decompose: false,
                                })
                            }
                        }
                        WayfinderTicketMode::Grilling => {
                            let turn_num = {
                                let mut g = self.grilling_turns.lock().unwrap();
                                *g += 1;
                                *g
                            };
                            if turn_num == 1 {
                                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                                    action: WayfinderAction::AskRound,
                                    markdown_body: "1. Confirm `PRAGMA journal_mode = WAL;` with `busy_timeout = 5000`?".into(),
                                    new_tickets: Vec::new(),
                                    child_modes: BTreeMap::new(),
                                    map_ready_for_decompose: false,
                                })
                            } else {
                                let bp = run_dir.join(format!("workspace-{}.bundle", input.repo));
                                create_git_bundle_on_base(
                                    &bare_remote,
                                    &input.base_sha,
                                    &[
                                        (
                                            "GLOSSARY.md",
                                            "# Glossary\n\n- **Checkpoint Ledger**: Single-writer SQLite WAL store.\n",
                                        ),
                                        (
                                            "docs/adr/0001-sqlite-wal.md",
                                            "# ADR 0001: Single-Writer SQLite WAL\n\nStatus: Accepted.\n",
                                        ),
                                    ],
                                    "docs(domain): record GLOSSARY.md and ADR-0001 from Wayfinder grilling",
                                    &bp,
                                );
                                bundle_path = Some(bp.display().to_string());
                                RunProposal::WayfinderTurn(WayfinderTurnProposal {
                                    action: WayfinderAction::ResolveTicket,
                                    markdown_body: "Locked ADR-0001: SQLite WAL with `busy_timeout = 5000ms` and `Checkpoint Ledger` domain term.".into(),
                                    new_tickets: Vec::new(),
                                    child_modes: BTreeMap::new(),
                                    map_ready_for_decompose: false,
                                })
                            }
                        }
                    }
                }
                AgentTaskRole::Decompose => RunProposal::DecomposePlan(DecomposePlanProposal {
                    rationale_md: Some("Decomposing self-contained Wayfinder destination specification.".into()),
                    children: vec![
                        ChildSpec {
                            id: "wal-store".into(),
                            title: "Implement Checkpoint Ledger SQLite WAL store".into(),
                            body_md: "Deliver `Checkpoint Ledger` per ADR-0001.".into(),
                            depends_on: vec![],
                            external_blocked_by: Vec::new(),
                            contract: Some(sample_contract("cargo test -- wal")),
                        },
                        ChildSpec {
                            id: "can-guard".into(),
                            title: "Wire 500-event Continue-As-New workflow guard".into(),
                            body_md: "Trigger proactive Continue-As-New at 500 events.".into(),
                            depends_on: vec!["wal-store".into()],
                            external_blocked_by: Vec::new(),
                            contract: Some(sample_contract("cargo test -- can")),
                        },
                    ],
                }),
                other => panic!("unexpected role in wayfinder_e2e: {other:?}"),
            };

            let proposal_path = run_dir.join("proposal.json");
            fs::write(&proposal_path, serde_json::to_vec_pretty(&proposal).unwrap()).unwrap();

            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Claude),
                model: Some("claude-opus-4-6".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(proposal),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path,
                proposal_path: Some(proposal_path.display().to_string()),
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 3,
                usage: UsageStats {
                    input_tokens: 1_800,
                    output_tokens: 650,
                    cache_read_tokens: 400,
                    thinking_tokens: 300,
                    cost_usd: Some(0.09),
                    ..Default::default()
                },
                duration_ms: 420,
                started_at_ms: 1_700_000_000_000,
                finished_at_ms: 1_700_000_000_420,
            })
        })
    }
}

async fn wait_for_snapshot<F>(
    client: &temporalio_client::Client,
    workflow_id: &str,
    pred: F,
) -> WorkItemWorkflowSnapshot
where
    F: Fn(&WorkItemWorkflowSnapshot) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last_snap = None;
    loop {
        let handle = client.get_workflow_handle::<WorkItemWorkflow>(workflow_id.to_string());
        if let Ok(snap) = handle
            .query(
                WorkItemWorkflow::snapshot,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
        {
            if pred(&snap) {
                return snap;
            }
            last_snap = Some(snap);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for snapshot condition on {workflow_id}; last_snap={last_snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wayfinder_e2e_greenfield_inception_parallel_research_grilling_adr_and_decompose_handoff() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_dir = tmp.path().join("remotes");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&remotes_dir).unwrap();

    let fake_gh = create_fake_gh_for_inception(tmp.path(), &remotes_dir);
    let gh_state = Arc::new(Mutex::new(MockWayfinderGitHubState::new(
        remotes_dir.clone(),
    )));
    let api_base = start_mock_wayfinder_github(Arc::clone(&gh_state)).await;

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-app-key", &generate_test_rsa_pem())
        .unwrap();
    let ssh_key = generate_ed25519_signing_key("wayfinder-e2e@tsf.local").unwrap();
    secrets
        .set_secret(
            "github-ssh-signing-ed25519",
            ssh_key.private_key_openssh_pem.as_bytes(),
        )
        .unwrap();

    let mut gh_apps = BTreeMap::new();
    gh_apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-wayfinder-e2e".into(),
            app_id: 77,
            installation_id: 88,
            private_key_keychain_account: "gh-app-key".into(),
            webhook_secret_keychain_account: "gh-wh-secret".into(),
        },
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(gh_apps, secrets.clone())
            .unwrap()
            .with_api_base_url(&api_base),
    );

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("tsf-wayfinder-e2e-test").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let client = env.client().clone();

    let trigger_client = Arc::new(
        TemporalTriggerClient::new(client.clone()).with_coordinator(COORDINATOR_WORKFLOW_ID),
    );

    let provision_exec = Arc::new(
        LiveProvisionRepositoryExecutor::new(LiveProvisionRepositoryConfig {
            state_dir: state_dir.clone(),
            github: gh_client.clone(),
            secret_store: secrets.clone(),
            signing_key_account: "github-ssh-signing-ed25519".into(),
            committer_name: "TSF Wayfinder".into(),
            committer_email: "wayfinder@tsf.local".into(),
            gh_bin: Some(fake_gh),
            git_remote_base_url: Some(remotes_dir.display().to_string()),
            app_integration_id: Some(77),
        })
        .with_trigger_client(trigger_client.clone()),
    );

    let wayfinder_exec = Arc::new(
        LiveWayfinderExecutor::new(LiveWayfinderConfig {
            state_dir: state_dir.clone(),
            ledger: Arc::clone(&ledger),
            github: gh_client.clone(),
            secret_store: secrets.clone(),
            signing_key_account: "github-ssh-signing-ed25519".into(),
            committer_name: "TSF Wayfinder".into(),
            committer_email: "wayfinder@tsf.local".into(),
            git_remote_base_url: Some(remotes_dir.display().to_string()),
            trigger_client: Some(trigger_client.clone()),
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(ZeroDelayPacer)),
    );

    let decompose_exec = Arc::new(
        LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: state_dir.clone(),
            ledger: Arc::clone(&ledger),
            github: gh_client.clone(),
            trigger_client: Some(trigger_client.clone()),
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(ZeroDelayPacer)),
    );

    let recorded_inputs = Arc::new(Mutex::new(Vec::new()));
    let agent_exec = Arc::new(StubWayfinderAgentExecutor {
        state_dir: state_dir.clone(),
        remotes_dir: remotes_dir.clone(),
        recorded_inputs: Arc::clone(&recorded_inputs),
        map_turns: Arc::new(Mutex::new(0)),
        grilling_turns: Arc::new(Mutex::new(0)),
    });

    let orch_acts = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_provision_repository(provision_exec.clone())
        .with_wayfinder_executor(wayfinder_exec)
        .with_decompose_executor(decompose_exec);
    let runner_acts = RunnerActivitiesImpl::default().with_agent_executor(agent_exec);

    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(FileProjectsProvider::new(state_dir.join("projects.toml"))),
        trigger_client.clone(),
    )
    .with_dependency_resolver(Arc::new(LiveBlockerDependencyResolver::new(
        gh_client.clone(),
    )))
    .with_state_dir(state_dir.clone());

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_activities(orch_acts)
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(runner_acts)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_sd = orch_worker.shutdown_handle();
            let runner_sd = runner_worker.shutdown_handle();
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // 1. Complete greenfield `Inception` provisioning (`wayfinder-lab`) -> creates Issue #1
            //    (`wayfinder:map`) and automatically dispatches Round 1 of stateless `Wayfinder`!
            let prov_out = provision_exec
                .provision_repository(ProvisionRepositoryInput {
                    inception_id: "01JWAYFINDERINCEPTION00001".into(),
                    workitem_id: "workitem/inception/01JWAYFINDERINCEPTION00001".into(),
                    owner: InceptionOwner::Mikeacjones,
                    slug: "wayfinder-lab".into(),
                    idea: "Build a durable SQLite WAL + Temporal workflow service".into(),
                    rationale: "Focused single-node durability experiment".into(),
                    visibility: InceptionVisibility::Private,
                    pool: tsf_policy::config::RunnerPool::LinuxStandard,
                })
                .await
                .expect("greenfield provision_repository succeeds");
            assert_eq!(prov_out.wayfinder_issue_number, 1);

            let map_wf_id = workitem_issue_workflow_id("mikeacjones", "wayfinder-lab", 1);
            let map_snap_r1 = wait_for_snapshot(&client, &map_wf_id, |s| {
                s.phase_label == "awaiting_wayfinder_reply" && s.completed_wayfinder_runs == 1
            })
            .await;
            assert_eq!(map_snap_r1.prompt_rev, 1);
            assert_eq!(map_snap_r1.wayfinder_spawned_issues.len(), 3);

            // Wait for the 2 parallel AFK `wayfinder:research` workflows (#2 and #3) to finish & close,
            // AND for the `wayfinder:grilling` workflow (#4) to post its Round 1 frontier question!
            let r1_wf_id = workitem_issue_workflow_id("mikeacjones", "wayfinder-lab", 2);
            let r2_wf_id = workitem_issue_workflow_id("mikeacjones", "wayfinder-lab", 3);
            let grill_wf_id = workitem_issue_workflow_id("mikeacjones", "wayfinder-lab", 4);

            let r1_done: WorkItemWorkflowSnapshot = client
                .get_workflow_handle::<WorkItemWorkflow>(r1_wf_id)
                .get_result(Default::default())
                .await
                .expect("AFK research #2 workflow terminates immediately after PublishWayfinderEffects");
            assert!(r1_done.closed);
            let r1_branch = r1_done
                .wayfinder_research_branch
                .expect("research #2 branch recorded");
            assert!(r1_branch.starts_with("research/"));

            let r2_done: WorkItemWorkflowSnapshot = client
                .get_workflow_handle::<WorkItemWorkflow>(r2_wf_id)
                .get_result(Default::default())
                .await
                .expect("AFK research #3 workflow terminates immediately after PublishWayfinderEffects");
            assert!(r2_done.closed);
            let r2_branch = r2_done
                .wayfinder_research_branch
                .expect("research #3 branch recorded");
            assert!(r2_branch.starts_with("research/"));

            let grill_snap_r1 = wait_for_snapshot(&client, &grill_wf_id, |s| {
                s.phase_label == "awaiting_wayfinder_reply" && s.completed_wayfinder_runs == 1
            })
            .await;
            assert_eq!(grill_snap_r1.prompt_rev, 1);

            // AC 1: While both Map #1 and Grilling #4 wait on human replies, 0 Runner RAM and
            // 0 CLI concurrency slots are held on `CapacityCoordinatorWorkflow`!
            let coord_status: CoordinatorStatus = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(coord_status.active_leases.is_empty());
            assert_eq!(coord_status.used_linux_gib, 0);
            assert_eq!(coord_status.used_agy_slots, 0);
            assert_eq!(coord_status.used_claude_slots, 0);

            // AC 3: Both AFK `wayfinder:research` Runs pushed `Verified` SSH-signed commits to
            // `research/<slug>` branches, opened ZERO PRs, closed #2 and #3, and posted summaries on #1!
            let bare_repo = remotes_dir.join("mikeacjones").join("wayfinder-lab.git");
            for branch in [&r1_branch, &r2_branch] {
                verify_git_commit_signed_by(
                    &bare_repo,
                    branch,
                    &ssh_key.public_key_openssh,
                    "wayfinder@tsf.local",
                );
            }
            assert!(
                read_git_blob_str(&bare_repo, &r1_branch, "docs/research/sqlite-wal.md")
                    .contains("https://www.sqlite.org/wal.html")
            );
            {
                let g = gh_state.lock().unwrap();
                assert!(
                    g.open_prs.is_empty(),
                    "AFK wayfinder:research Runs must open ZERO PRs: {:?}",
                    g.open_prs
                );
                assert_eq!(g.issues[&2].state, "closed");
                assert_eq!(g.issues[&3].state, "closed");
                let map_comments = &g.comments_by_issue[&1];
                assert!(
                    map_comments
                        .iter()
                        .filter(|(_, b, _)| b.contains(WAYFINDER_RESEARCH_REPORT_MARKER_PREFIX))
                        .count()
                        == 2,
                    "both AFK research summaries must be posted back to parent map #1"
                );
            }

            // 2. Operator replies on `wayfinder:grilling` #4 via GitHub `issue_comment.created` webhook ->
            //    Round 2 commits `Verified` `GLOSSARY.md` + `docs/adr/0001-sqlite-wal.md`, opens 1 Draft PR
            //    for domain docs, closes #4, posts decision pointer on #1, and terminates #4's workflow!
            let grill_body = {
                let mut g = gh_state.lock().unwrap();
                let reply = format!(
                    "{}\n\nConfirmed: use `PRAGMA journal_mode = WAL;` and `busy_timeout = 5000`.",
                    clarification_marker(
                        grill_snap_r1.prompt_rev,
                        grill_snap_r1.issue_body_sha256.as_deref().unwrap()
                    )
                );
                g.comments_by_issue
                    .entry(4)
                    .or_default()
                    .push((5901, reply.clone(), false));
                (g.issues[&4].body.clone(), reply)
            };
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "wh-grill-reply-4".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issue_comment".into(),
                    payload: json!({
                        "action": "created",
                        "sender": { "login": "mikeacjones", "type": "User" },
                        "repository": {
                            "name": "wayfinder-lab",
                            "owner": { "login": "mikeacjones" }
                        },
                        "issue": {
                            "number": 4,
                            "body": grill_body.0,
                            "labels": [{ "name": "wayfinder:grilling" }]
                        },
                        "comment": {
                            "id": 5901,
                            "body": grill_body.1
                        }
                    }),
                    received_at_ms: 1_700_000_010_000,
                })
                .await
                .unwrap();

            let grill_done: WorkItemWorkflowSnapshot = client
                .get_workflow_handle::<WorkItemWorkflow>(grill_wf_id)
                .get_result(Default::default())
                .await
                .expect("resolved grilling workflow closes and terminates");
            assert!(grill_done.closed);

            {
                let g = gh_state.lock().unwrap();
                assert_eq!(g.issues[&4].state, "closed");
                assert_eq!(
                    g.open_prs.len(),
                    1,
                    "exactly 1 domain-docs Draft PR opened from grilling resolve_ticket"
                );
                let docs_branch = g.open_prs[0].head_branch.clone();
                assert!(docs_branch.starts_with("wayfinder/issue-4-"));
                verify_git_commit_signed_by(
                    &bare_repo,
                    &docs_branch,
                    &ssh_key.public_key_openssh,
                    "wayfinder@tsf.local",
                );
                assert!(
                    read_git_blob_str(&bare_repo, &docs_branch, "GLOSSARY.md")
                        .contains("Checkpoint Ledger")
                );
                assert!(
                    read_git_blob_str(&bare_repo, &docs_branch, "docs/adr/0001-sqlite-wal.md")
                        .contains("ADR 0001")
                );
                assert!(
                    g.comments_by_issue[&1]
                        .iter()
                        .any(|(_, b, _)| b.contains(WAYFINDER_DECISION_MARKER_PREFIX)),
                    "grilling decision summary must be posted back to parent map #1"
                );
            }

            // 3. Operator replies on parent `wayfinder:map` #1 via GitHub `issue_comment.created` webhook ->
            //    Round 2 resolves map #1 into a self-contained destination specification (`#48` AC 4)!
            let (map_body_r1, map_reply) = {
                let mut g = gh_state.lock().unwrap();
                let body = g.issues[&1].body.clone();
                let sha = compute_issue_body_sha256(&body);
                let reply = format!(
                    "{}\n\n1. Yes, single-node SQLite WAL.\n2. Yes, 30-day retention.",
                    clarification_marker(1, &sha)
                );
                g.comments_by_issue
                    .entry(1)
                    .or_default()
                    .push((5902, reply.clone(), false));
                (body, reply)
            };
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "wh-map-reply-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issue_comment".into(),
                    payload: json!({
                        "action": "created",
                        "sender": { "login": "mikeacjones", "type": "User" },
                        "repository": {
                            "name": "wayfinder-lab",
                            "owner": { "login": "mikeacjones" }
                        },
                        "issue": {
                            "number": 1,
                            "body": map_body_r1,
                            "labels": [{ "name": "wayfinder:map" }]
                        },
                        "comment": {
                            "id": 5902,
                            "body": map_reply
                        }
                    }),
                    received_at_ms: 1_700_000_020_000,
                })
                .await
                .unwrap();

            let map_snap_r2 = wait_for_snapshot(&client, &map_wf_id, |s| {
                s.phase_label == "wayfinder_destination_ready" && s.completed_wayfinder_runs == 2
            })
            .await;
            assert!(map_snap_r2.wayfinder_ready_for_decompose);

            let finalized_map_body = {
                let g = gh_state.lock().unwrap();
                let body = g.issues[&1].body.clone();
                assert!(
                    is_wayfinder_destination_spec_ready(&body),
                    "completed Wayfinder map body must carry destination-spec marker: {body}"
                );
                assert!(
                    body.contains("<!-- tsf-inception: 01JWAYFINDERINCEPTION00001 -->"),
                    "destination spec update must preserve greenfield inception dedupe marker"
                );
                body
            };

            // 4. AC 4: Applying `tsf:decompose` on the completed Wayfinder map #1 decomposes the
            //    destination specification into contract-stamped sub-issues (`#5` and `#6`)!
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "wh-map-decompose-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    payload: json!({
                        "action": "labeled",
                        "sender": { "login": "mikeacjones", "type": "User" },
                        "repository": {
                            "name": "wayfinder-lab",
                            "owner": { "login": "mikeacjones" }
                        },
                        "label": { "name": "tsf:decompose" },
                        "issue": {
                            "number": 1,
                            "body": finalized_map_body,
                            "labels": [
                                { "name": "wayfinder:map" },
                                { "name": "tsf:decompose" }
                            ]
                        }
                    }),
                    received_at_ms: 1_700_000_030_000,
                })
                .await
                .unwrap();

            let map_snap_decomposed = wait_for_snapshot(&client, &map_wf_id, |s| {
                s.completed_decompose_runs == 1
            })
            .await;
            assert_eq!(map_snap_decomposed.decomposed_child_issues, vec![5, 6]);

            // Verify `runs-ledger.db` recorded Wayfinder runs (`task="wayfinder"`, `tier="heavy"`,
            // `effort="high"`) and emitted zero non-spec `events.block_schema` rows!
            {
                let guard = ledger.lock().unwrap();
                let wf_runs = guard
                    .list_runs(&RunListFilter {
                        project_id: Some("wayfinder-lab".into()),
                        task: Some("wayfinder".into()),
                        limit: Some(20),
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(
                    wf_runs.len(),
                    6,
                    "expected 6 stateless Wayfinder Runs (2 map + 2 research + 2 grilling)"
                );
                for run in &wf_runs {
                    assert_eq!(run.tier, "heavy");
                    assert_eq!(run.effort.as_deref(), Some("high"));
                }
                let events = guard.list_events_after(0, 50).unwrap();
                assert!(
                    events
                        .iter()
                        .all(|e| tsf_policy::ui::UiBlockSchema::parse(&e.block_schema).is_known()),
                    "Wayfinder must emit strictly Spec §1.6 events.block_schema rows"
                );
            }

            client
                .get_workflow_handle::<WorkItemWorkflow>(map_wf_id)
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await
                .unwrap();
            coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord.get_result(Default::default()).await;
            orch_sd();
            runner_sd();
            let _ = h1.await;
            let _ = h2.await;
        })
        .await;

    let _ = env.shutdown().await;
}
