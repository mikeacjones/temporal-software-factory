use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_activities::inception::{
    LiveProvisionRepositoryConfig, LiveProvisionRepositoryExecutor, ProvisionRepositoryExecutor,
};
use tsf_activities::webhook::WebhookTriggerClient;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github::HumanSurface;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::config::{
    AutonomyMode, GitHubAppConfig, ProjectsConfig, RepoConfig, RunnerCache, RunnerPool,
};
use tsf_policy::inception::{INCEPTION_WAYFINDER_LABEL, InceptionOwner, InceptionVisibility};
use tsf_workflows::activities::ProvisionRepositoryInput;
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

#[derive(Default)]
struct RecordingTriggerClient {
    dispatches: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.dispatches.lock().unwrap().push((input, signal));
            Ok(())
        })
    }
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

/// Create a hermetic fake `gh` CLI handling both:
/// - `gh repo create <owner>/<slug> --private|--public` (initializes bare repo at `<remotes_dir>/<owner>/<slug>.git`
///   and fails with exit 1 if called a second time on an already-created repository!)
/// - `gh api ...` for `rulesets` (`tsf-default-branch`, `tsf-immutable-tags`) and `immutable-releases`.
fn create_fake_gh_for_inception(dir: &Path, remotes_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let state_path = dir.join("gh_state.json");
    let log_path = dir.join("gh_calls.ndjson");
    let script_path = dir.join("fake_gh");

    fs::write(
        &state_path,
        r#"{"next_id": 100, "fail_next_rulesets": false, "repos": {}}"#,
    )
    .unwrap();
    fs::write(&log_path, "").unwrap();

    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys

STATE = {state:?}
LOG = {log:?}
REMOTES = {remotes:?}

def load_state():
    with open(STATE, "r") as f:
        return json.load(f)

def save_state(st):
    with open(STATE, "w") as f:
        json.dump(st, f)

def log_call(entry):
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")

args = sys.argv[1:]
if len(args) >= 3 and args[0] == "repo" and args[1] == "create":
    slug_arg = args[2]
    flags = args[3:]
    log_call({{"cmd": "repo_create", "repo": slug_arg, "flags": flags}})
    owner, repo = slug_arg.split("/", 1)
    bare_dir = os.path.join(REMOTES, owner, f"{{repo}}.git")
    if os.path.exists(bare_dir):
        sys.stderr.write(f"GraphQL: Name already exists on this account (createRepository): {{slug_arg}}\n")
        sys.exit(1)
    os.makedirs(bare_dir, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "--initial-branch=main", bare_dir], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    st = load_state()
    st["repos"].setdefault(slug_arg, {{"rulesets": {{}}, "immutable_releases": False, "flags": flags}})
    save_state(st)
    sys.stdout.write(f"https://github.com/{{slug_arg}}\n")
    sys.exit(0)

if not args or args[0] != "api":
    sys.stderr.write(f"unsupported gh subcommand: {{args}}\n")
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

log_call({{"cmd": "api", "method": method, "endpoint": endpoint, "body": body}})
if endpoint == "user" and method == "GET":
    sys.stdout.write(json.dumps({{"login": "mikeacjones"}}))
    sys.exit(0)
st = load_state()
if st.get("fail_next_rulesets"):
    st["fail_next_rulesets"] = False
    save_state(st)
    sys.stderr.write("gh: HTTP 503 Service Unavailable\n")
    sys.exit(1)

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

sys.stderr.write(f"unhandled fake_gh api: {{method}} {{endpoint}}\n")
sys.exit(1)
"#,
        state = state_path.to_string_lossy(),
        log = log_path.to_string_lossy(),
        remotes = remotes_dir.to_string_lossy(),
    );

    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    (script_path, state_path, log_path)
}

#[derive(Default)]
struct MockProvisionGitHubState {
    remotes_dir: PathBuf,
    labels: BTreeMap<String, Vec<String>>,
    issues: BTreeMap<String, Vec<Value>>,
    fail_next_create_issue_503: bool,
}

#[tokio::test]
async fn provision_repository_is_idempotent_across_partial_failures_verifies_ssh_seed_commit_and_blocks_concurrent_slug_race()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_dir = tmp.path().join("remotes");
    fs::create_dir_all(&remotes_dir).unwrap();

    let (fake_gh, gh_state_path, gh_log_path) =
        create_fake_gh_for_inception(tmp.path(), &remotes_dir);

    let mock_gh = Arc::new(Mutex::new(MockProvisionGitHubState {
        remotes_dir: remotes_dir.clone(),
        labels: BTreeMap::new(),
        issues: BTreeMap::new(),
        fail_next_create_issue_503: true, // Inject transient 503 on first Issue #1 creation!
    }));

    // Inject transient failure during ruleset reconciliation on first attempt as well!
    {
        let mut st: Value =
            serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
        st["fail_next_rulesets"] = json!(true);
        fs::write(&gh_state_path, serde_json::to_string(&st).unwrap()).unwrap();
    }

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_provision_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(
                |State(st): State<Arc<Mutex<MockProvisionGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let bare = st
                        .lock()
                        .unwrap()
                        .remotes_dir
                        .join(&owner)
                        .join(format!("{repo}.git"));
                    if bare.exists() {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "name": repo,
                                "full_name": format!("{owner}/{repo}"),
                                "private": true
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{branch}",
            get(
                |State(st): State<Arc<Mutex<MockProvisionGitHubState>>>,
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
                            Json(json!({
                                "ref": format!("refs/heads/{branch}"),
                                "object": { "sha": sha, "type": "commit" }
                            })),
                        )
                    } else {
                        // Real GitHub returns 409 on unborn empty repositories!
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
            post(
                |State(st): State<Arc<Mutex<MockProvisionGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let key = format!("{owner}/{repo}");
                    let name = body["name"].as_str().unwrap_or_default().to_string();
                    let list = g.labels.entry(key).or_default();
                    if list.contains(&name) {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"message": "Validation Failed", "errors": [{"code": "already_exists"}]})),
                        );
                    }
                    list.push(name.clone());
                    (StatusCode::CREATED, Json(json!({"name": name})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(
                |State(st): State<Arc<Mutex<MockProvisionGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    let g = st.lock().unwrap();
                    let key = format!("{owner}/{repo}");
                    let list = g.issues.get(&key).cloned().unwrap_or_default();
                    (StatusCode::OK, Json(json!(list)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockProvisionGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if g.fail_next_create_issue_503 {
                        g.fail_next_create_issue_503 = false;
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"message": "Transient GitHub 503"})),
                        );
                    }
                    let key = format!("{owner}/{repo}");
                    let list = g.issues.entry(key).or_default();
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
        .with_state(Arc::clone(&mock_gh));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let signing_key = generate_ed25519_signing_key("mikeacjones@users.noreply.github.com").unwrap();
    let secrets = Arc::new(InMemorySecretStore::new());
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
            .with_api_base_url(format!("http://{addr}")),
    );

    let trigger = Arc::new(RecordingTriggerClient::default());
    let executor = LiveProvisionRepositoryExecutor::new(LiveProvisionRepositoryConfig {
        state_dir: state_dir.clone(),
        github: gh_client as Arc<dyn HumanSurface>,
        secret_store: secrets,
        signing_key_account: "github-ssh-signing-ed25519".into(),
        committer_name: "Mike Jones".into(),
        committer_email: "mikeacjones@users.noreply.github.com".into(),
        gh_bin: Some(fake_gh),
        git_remote_base_url: Some(remotes_dir.display().to_string()),
        app_integration_id: None,
    })
    .with_trigger_client(Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>);

    let input = ProvisionRepositoryInput {
        inception_id: "01JFG8K3N4P5Q6R7S8T9V0WXYZ".into(),
        workitem_id: "workitem/inception/01JFG8K3N4P5Q6R7S8T9V0WXYZ".into(),
        owner: InceptionOwner::Mikeacjones,
        slug: "temporal-chronicle".into(),
        rationale: "Highlights durable event-sourced factory chronicles.".into(),
        visibility: InceptionVisibility::Private,
        idea: "Build a local-first durable event chronicle CLI in Rust.".into(),
        pool: RunnerPool::LinuxStandard,
    };

    // Attempt 1: Reserves `(mikeacjones, temporal-chronicle)`, runs `gh repo create --private`,
    // pushes SSH-signed seed commit, then hits transient 503 during rulesets reconciliation!
    let err1 = executor
        .provision_repository(input.clone())
        .await
        .expect_err("attempt 1 should fail transiently on injected rulesets 503");
    assert!(
        format!("{err1:?}").contains("503"),
        "expected ruleset 503 error, got: {err1:?}"
    );

    // Concurrent competing inception on the SAME `(mikeacjones, temporal-chronicle)` MUST be
    // rejected by the atomic reservation lock before touching `gh repo create`!
    let mut competing = input.clone();
    competing.inception_id = "01COMPETING000000000000000".into();
    competing.workitem_id = "workitem/inception/01COMPETING000000000000000".into();
    let race_err = executor
        .provision_repository(competing)
        .await
        .expect_err("competing inception must be rejected by reservation lock");
    assert!(
        format!("{race_err:?}").contains("reserved")
            || format!("{race_err:?}").contains("already"),
        "unexpected race error: {race_err:?}"
    );

    // Attempt 2 (retry of original inception): Skips `gh repo create` and seed push idempotently,
    // reconciles rulesets + immutable releases, initializes bare mirror + `projects.toml`,
    // then hits transient 503 on `POST /issues`!
    let err2 = executor
        .provision_repository(input.clone())
        .await
        .expect_err("attempt 2 should fail transiently on injected POST /issues 503");
    assert!(
        format!("{err2:?}").contains("503"),
        "expected issue 503 error, got: {err2:?}"
    );

    // Attempt 3 (retry after `projects.toml` was ALREADY enrolled!): Completes Issue #1 cleanly!
    let out3 = executor
        .provision_repository(input.clone())
        .await
        .expect("attempt 3 should complete cleanly");
    assert_eq!(out3.project_id, "temporal-chronicle");
    assert_eq!(out3.wayfinder_issue_number, 1);
    assert!(out3.issue_created);

    // Attempt 4 (post-completion retry, e.g. worker crash before RPC ack): Zero duplicate repo,
    // zero duplicate seed commit, zero duplicate Issue #2!
    let out4 = executor
        .provision_repository(input.clone())
        .await
        .expect("attempt 4 should be 100% idempotent");
    assert_eq!(out4.seed_commit_sha, out3.seed_commit_sha);
    assert_eq!(out4.wayfinder_issue_number, 1);
    assert!(!out4.repo_created);
    assert!(!out4.seed_pushed);
    assert!(!out4.issue_created);

    // Verify `gh repo create` ran EXACTLY ONCE with `--private`, and all 3 immutability protections are active!
    let gh_calls: Vec<Value> = fs::read_to_string(&gh_log_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let repo_creates: Vec<&Value> = gh_calls
        .iter()
        .filter(|c| c["cmd"] == "repo_create")
        .collect();
    assert_eq!(
        repo_creates.len(),
        1,
        "gh repo create must execute at most once across retries"
    );
    assert_eq!(repo_creates[0]["flags"], json!(["--private"]));

    let gh_final_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let repo_prot = &gh_final_state["repos"]["mikeacjones/temporal-chronicle"];
    assert_eq!(repo_prot["immutable_releases"], json!(true));
    let ruleset_names: Vec<&str> = repo_prot["rulesets"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|v| v["name"].as_str())
        .collect();
    assert!(ruleset_names.contains(&"tsf-default-branch"));
    assert!(ruleset_names.contains(&"tsf-immutable-tags"));

    // Verify ONLY Issue #1 (`wayfinder:map`) exists (no duplicate Issue #2!).
    {
        let g = mock_gh.lock().unwrap();
        let issues = g
            .issues
            .get("mikeacjones/temporal-chronicle")
            .expect("created issues");
        assert_eq!(issues.len(), 1, "must never create duplicate Issue #1 maps");
        assert_eq!(issues[0]["number"], json!(1));
        assert!(
            issues[0]["body"]
                .as_str()
                .unwrap()
                .contains("Build a local-first durable event chronicle CLI in Rust.")
        );
        assert_eq!(
            issues[0]["labels"],
            json!([{"name": INCEPTION_WAYFINDER_LABEL}])
        );
    }

    // Verify `git verify-commit` cryptographically validates the `mikeacjones` SSH-signed seed commit
    // AND starter `README.md`, `AGENTS.md`, and `.tsf.toml` v1 exist in the local bare mirror!
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    let mirror_path = mirrors
        .repo_mirror_path("mikeacjones", "temporal-chronicle")
        .unwrap();
    assert!(mirror_path.exists());
    for expected_file in ["README.md", "AGENTS.md", ".tsf.toml"] {
        let blob = mirrors
            .read_blob(
                "mikeacjones",
                "temporal-chronicle",
                &out3.seed_commit_sha,
                expected_file,
            )
            .unwrap();
        assert!(blob.is_some(), "missing seeded {expected_file} in bare mirror");
    }
    let seeded_toml = String::from_utf8(
        mirrors
            .read_blob(
                "mikeacjones",
                "temporal-chronicle",
                &out3.seed_commit_sha,
                ".tsf.toml",
            )
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(RepoConfig::from_toml_str(&seeded_toml).is_ok());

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
            &out3.seed_commit_sha,
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "git verify-commit failed on seed commit: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );

    // Verify `projects.toml` registered `temporal-chronicle` with `autonomy_mode = "human_merge"`!
    let projects_raw = fs::read_to_string(state_dir.join("projects.toml")).unwrap();
    let projects_cfg = ProjectsConfig::from_toml_str(&projects_raw).unwrap();
    let (proj, repo_entry) = projects_cfg
        .find_enrolled_repo("mikeacjones", "temporal-chronicle")
        .expect("enrolled project in projects.toml");
    assert_eq!(proj.project_id, "temporal-chronicle");
    assert_eq!(proj.autonomy_mode, AutonomyMode::HumanMerge);
    assert_eq!(repo_entry.full_name(), "mikeacjones/temporal-chronicle");

    // Verify `pool = macos-xcode` seeds a valid `macos-xcode` `.tsf.toml` and dispatches Issue #1
    // Wayfinder with `default_pool == RunnerPool::MacosXcode`!
    let macos_out = executor
        .provision_repository(ProvisionRepositoryInput {
            inception_id: "01JMACOSCONSOLE00000000056".into(),
            workitem_id: "workitem/inception/01JMACOSCONSOLE00000000056".into(),
            owner: InceptionOwner::Mikeacjones,
            slug: "tsf-console".into(),
            rationale: "Dedicated multiplatform SwiftUI Operator console.".into(),
            visibility: InceptionVisibility::Private,
            idea: "Build TSFConsole native macOS and iOS Operator console.".into(),
            pool: RunnerPool::MacosXcode,
        })
        .await
        .expect("provision macos-xcode repository");
    assert_eq!(macos_out.slug, "tsf-console");

    let macos_toml = String::from_utf8(
        mirrors
            .read_blob(
                "mikeacjones",
                "tsf-console",
                &macos_out.seed_commit_sha,
                ".tsf.toml",
            )
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let macos_cfg = RepoConfig::from_toml_str(&macos_toml).expect("valid seeded macos-xcode .tsf.toml");
    assert_eq!(macos_cfg.runner.pool, RunnerPool::MacosXcode);
    assert_eq!(macos_cfg.runner.timeout_minutes, 35);
    assert_eq!(macos_cfg.runner.caches, vec![RunnerCache::Swiftpm]);
    let preflight = macos_cfg.preflight.expect("macos-xcode preflight");
    assert_eq!(
        preflight.require_bins,
        vec!["xcodebuild", "xcrun", "xcodegen"]
    );

    let dispatches = trigger.dispatches.lock().unwrap();
    let macos_dispatch = dispatches
        .iter()
        .find(|(wf_in, _)| wf_in.repo == "tsf-console")
        .expect("dispatched Wayfinder workflow for tsf-console");
    assert_eq!(macos_dispatch.0.default_pool, RunnerPool::MacosXcode);

    // Backwards-compatible serde default for pre-#56 InceptionWorkflowSpec & ProvisionRepositoryInput histories
    let legacy_spec: tsf_workflows::workitem::InceptionWorkflowSpec = serde_json::from_str(
        r#"{
            "inception_id": "01JLEGACY00000000000000001",
            "idea": "Legacy history payload",
            "owner": "mikeacjones",
            "visibility": "private",
            "auto_accept_first": true
        }"#,
    )
    .expect("deserialize legacy InceptionWorkflowSpec");
    assert_eq!(legacy_spec.pool, RunnerPool::LinuxStandard);

    let legacy_prov: ProvisionRepositoryInput = serde_json::from_str(
        r#"{
            "inception_id": "01JLEGACY00000000000000001",
            "workitem_id": "workitem/inception/01JLEGACY00000000000000001",
            "owner": "mikeacjones",
            "slug": "legacy-slug",
            "rationale": "Legacy history activity input",
            "visibility": "private",
            "idea": "Legacy history payload"
        }"#,
    )
    .expect("deserialize legacy ProvisionRepositoryInput");
    assert_eq!(legacy_prov.pool, RunnerPool::LinuxStandard);

    server_handle.abort();
}
