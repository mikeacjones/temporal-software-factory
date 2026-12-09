use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tempfile::TempDir;
use tsf_adapters::gh_rulesets::{GhCliRulesetClient, ReconcileRepoProtectionsRequest};
use tsf_policy::config::{AutonomyMode, RepoRole};

/// Create an executable fake `gh` CLI script backed by a JSON state file and an NDJSON call log.
///
/// Faithfully models GitHub REST API behavior:
/// - `GET repos/{o}/{r}/rulesets` returns summary objects WITHOUT `rules`/`conditions`/`bypass_actors`
/// - `GET repos/{o}/{r}/rulesets/{id}` returns full objects WITH extra server metadata (`node_id`, `created_at`)
/// - `POST repos/{o}/{r}/rulesets` creates a ruleset with a new ID
/// - `PUT repos/{o}/{r}/rulesets/{id}` updates an existing ruleset
/// - `GET repos/{o}/{r}/immutable-releases` returns `{"enabled": true|false}`
/// - `PUT repos/{o}/{r}/immutable-releases` enables immutable releases (204-style empty body)
/// - `GET repos/{o}/{r}/contents/{path}` returns raw file content if registered in state["files"]
fn create_fake_gh(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let state_path = dir.join("gh_state.json");
    let log_path = dir.join("gh_calls.ndjson");
    let script_path = dir.join("fake_gh");

    fs::write(
        &state_path,
        r#"{"next_id": 100, "repos": {}, "files": {}}"#,
    )
    .expect("write initial state");
    fs::write(&log_path, "").expect("write empty log");

    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, sys

STATE = {state:?}
LOG = {log:?}

def load_state():
    with open(STATE, "r") as f:
        return json.load(f)

def save_state(st):
    with open(STATE, "w") as f:
        json.dump(st, f)

def log_call(method, endpoint, body):
    with open(LOG, "a") as f:
        f.write(json.dumps({{"method": method, "endpoint": endpoint, "body": body}}) + "\n")

args = sys.argv[1:]
if not args or args[0] != "api":
    sys.stderr.write("unsupported gh subcommand\n")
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

log_call(method, endpoint, body)
st = load_state()

parts = endpoint.split("/")
if len(parts) < 4 or parts[0] != "repos":
    sys.stderr.write(f"unknown endpoint: {{endpoint}}\n")
    sys.exit(1)

repo_key = f"{{parts[1]}}/{{parts[2]}}"
repo = st["repos"].setdefault(repo_key, {{"rulesets": {{}}, "immutable_releases": False}})

if parts[3] == "contents" and method == "GET":
    file_path = "/".join(parts[4:])
    fkey = f"{{repo_key}}:{{file_path}}"
    if fkey in st["files"]:
        sys.stdout.write(st["files"][fkey])
        sys.exit(0)
    sys.stderr.write("gh: Not Found (HTTP 404)\n")
    sys.exit(1)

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
            for rid, rs in repo["rulesets"].items()
        ]
        sys.stdout.write(json.dumps(summaries))
        sys.exit(0)
    if len(parts) == 5 and method == "GET":
        rid = parts[4]
        if rid not in repo["rulesets"]:
            sys.stderr.write("gh: Not Found (HTTP 404)\n")
            sys.exit(1)
        full = dict(repo["rulesets"][rid])
        full["id"] = int(rid)
        full["node_id"] = f"RRS_{{rid}}"
        full["created_at"] = "2026-12-09T00:00:00Z"
        sys.stdout.write(json.dumps(full))
        sys.exit(0)
    if len(parts) == 4 and method == "POST":
        rid = st["next_id"]
        st["next_id"] += 1
        saved = dict(body)
        saved["id"] = rid
        repo["rulesets"][str(rid)] = saved
        save_state(st)
        sys.stdout.write(json.dumps(saved))
        sys.exit(0)
    if len(parts) == 5 and method == "PUT":
        rid = parts[4]
        if rid not in repo["rulesets"]:
            sys.stderr.write("gh: Not Found (HTTP 404)\n")
            sys.exit(1)
        saved = dict(body)
        saved["id"] = int(rid)
        repo["rulesets"][rid] = saved
        save_state(st)
        sys.stdout.write(json.dumps(saved))
        sys.exit(0)

sys.stderr.write(f"unhandled {{method}} {{endpoint}}\n")
sys.exit(1)
"#,
        state = state_path.to_str().unwrap(),
        log = log_path.to_str().unwrap()
    );

    fs::write(&script_path, script).expect("write fake_gh");
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).expect("chmod fake_gh");
    (script_path, state_path, log_path)
}

fn read_calls(log_path: &Path) -> Vec<Value> {
    fs::read_to_string(log_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn dry_run_plans_protections_without_mutating_github() {
    let tmp = TempDir::new().unwrap();
    let (gh_bin, state_path, log_path) = create_fake_gh(tmp.path());
    let client = GhCliRulesetClient::new(&gh_bin);

    let report = client
        .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            role: RepoRole::Primary,
            autonomy_mode: AutonomyMode::HumanMerge,
            app_integration_id: None,
            dry_run: true,
        })
        .expect("dry-run reconcile succeeds");

    assert!(report.dry_run);
    assert_eq!(report.default_branch.action, "create");
    assert!(!report.default_branch.applied);
    assert_eq!(report.immutable_tags.action, "create");
    assert!(!report.immutable_tags.applied);
    assert_eq!(report.immutable_releases.action, "enable");
    assert!(!report.immutable_releases.applied);

    // Zero POST/PUT calls recorded during --dry-run!
    let calls = read_calls(&log_path);
    assert!(
        calls.iter().all(|c| c["method"] == "GET"),
        "dry-run must execute only GET calls, saw: {calls:?}"
    );
    let state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state["repos"], serde_json::json!({}));
}

#[test]
fn live_reconcile_enforces_working_and_public_release_rulesets_idempotently_and_repairs_drift() {
    let tmp = TempDir::new().unwrap();
    let (gh_bin, state_path, log_path) = create_fake_gh(tmp.path());
    let client = GhCliRulesetClient::new(&gh_bin);

    // 1. Live reconcile on working primary repo
    let first = client
        .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
            owner: "mikeacjones".into(),
            repo: "audiobookshelf-ios".into(),
            role: RepoRole::Primary,
            autonomy_mode: AutonomyMode::HumanMerge,
            app_integration_id: None,
            dry_run: false,
        })
        .expect("first live reconcile succeeds");

    assert_eq!(first.default_branch.action, "create");
    assert!(first.default_branch.applied);
    assert!(first.default_branch.ruleset_id.is_some());
    assert_eq!(first.immutable_tags.action, "create");
    assert!(first.immutable_tags.applied);
    assert_eq!(first.immutable_releases.action, "enable");
    assert!(first.immutable_releases.applied);

    // 2. Second live reconcile is 100% idempotent (zero POST/PUT calls!)
    fs::write(&log_path, "").unwrap();
    let second = client
        .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
            owner: "mikeacjones".into(),
            repo: "audiobookshelf-ios".into(),
            role: RepoRole::Primary,
            autonomy_mode: AutonomyMode::HumanMerge,
            app_integration_id: None,
            dry_run: false,
        })
        .expect("second live reconcile succeeds");

    assert_eq!(second.default_branch.action, "unchanged");
    assert!(!second.default_branch.applied);
    assert_eq!(second.immutable_tags.action, "unchanged");
    assert!(!second.immutable_tags.applied);
    assert_eq!(second.immutable_releases.action, "already_enabled");
    assert!(!second.immutable_releases.applied);

    let second_calls = read_calls(&log_path);
    assert!(
        second_calls.iter().all(|c| c["method"] == "GET"),
        "idempotent re-run must not POST/PUT, saw: {second_calls:?}"
    );

    // 3. Simulate drift on GitHub (removing required_signatures) -> reconcile repairs via PUT
    let mut state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    let branch_id = first.default_branch.ruleset_id.unwrap().to_string();
    state["repos"]["mikeacjones/audiobookshelf-ios"]["rulesets"][&branch_id]["rules"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["type"] != "required_signatures");
    fs::write(&state_path, serde_json::to_string(&state).unwrap()).unwrap();
    fs::write(&log_path, "").unwrap();

    let repaired = client
        .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
            owner: "mikeacjones".into(),
            repo: "audiobookshelf-ios".into(),
            role: RepoRole::Primary,
            autonomy_mode: AutonomyMode::HumanMerge,
            app_integration_id: None,
            dry_run: false,
        })
        .expect("drift repair succeeds");
    assert_eq!(repaired.default_branch.action, "update");
    assert!(repaired.default_branch.applied);
    assert_eq!(repaired.immutable_tags.action, "unchanged");
    assert_eq!(repaired.immutable_releases.action, "already_enabled");

    // 4. Live reconcile on public_release repo (SpokenShelf) omits all tsf/* bot checks!
    let public_res = client
        .reconcile_repo_protections(&ReconcileRepoProtectionsRequest {
            owner: "mikeacjones".into(),
            repo: "SpokenShelf".into(),
            role: RepoRole::PublicRelease,
            autonomy_mode: AutonomyMode::HumanMerge,
            app_integration_id: None,
            dry_run: false,
        })
        .expect("public_release reconcile succeeds");
    assert_eq!(public_res.default_branch.action, "create");
    assert!(public_res.immutable_releases.applied);

    let final_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    let public_rulesets = &final_state["repos"]["mikeacjones/SpokenShelf"]["rulesets"];
    let public_json = serde_json::to_string(public_rulesets).unwrap();
    assert!(
        !public_json.contains("tsf/"),
        "public_release rulesets must have zero tsf/* bot checks: {public_json}"
    );
    assert!(
        final_state["repos"]["mikeacjones/SpokenShelf"]["immutable_releases"]
            .as_bool()
            .unwrap()
    );
}
