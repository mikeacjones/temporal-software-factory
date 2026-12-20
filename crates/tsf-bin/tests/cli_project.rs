use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use tsf_adapters::crypto::sha256_hex;
use tsf_policy::config::ProjectsConfig;

const TSF_BIN: &str = env!("CARGO_BIN_EXE_tsf");

const VALID_TSF_TOML: &str = r#"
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
cmd = "true"
"#;

const INVALID_EMPTY_CHECKS_TSF_TOML: &str = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"
"#;

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "TSF Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "TSF Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn create_bare_repo_with_files(
    remotes_dir: &Path,
    work_dir: &Path,
    name: &str,
    files: &[(&str, &str)],
    submodule: Option<(&str, &str)>,
) -> PathBuf {
    let bare = remotes_dir.join(format!("{name}.git"));
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "--initial-branch=main"]);

    let work = work_dir.join(name);
    git(
        work_dir,
        &[
            "-c",
            "protocol.file.allow=always",
            "clone",
            bare.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );
    git(&work, &["config", "user.name", "TSF Test"]);
    git(&work, &["config", "user.email", "test@example.com"]);

    for (rel, content) in files {
        let full = work.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        git(&work, &["add", rel]);
    }
    if let Some((sub_url, sub_path)) = submodule {
        git(
            &work,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                sub_url,
                sub_path,
            ],
        );
    }
    git(&work, &["commit", "-m", &format!("init {name}")]);
    git(&work, &["push", "origin", "HEAD:main"]);
    bare
}

fn create_fake_gh(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let state_path = dir.join("gh_state.json");
    let log_path = dir.join("gh_calls.ndjson");
    let script_path = dir.join("fake_gh");

    fs::write(&state_path, r#"{"next_id": 200, "repos": {}, "files": {}}"#).unwrap();
    fs::write(&log_path, "").unwrap();

    let script = format!(
        r#"#!/usr/bin/env python3
import json, sys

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
if endpoint == "user" and method == "GET":
    sys.stdout.write(json.dumps({{"login": "mikeacjones"}}))
    sys.exit(0)
st = load_state()

parts = endpoint.split("/")
repo_key = f"{{parts[1]}}/{{parts[2]}}"
repo = st["repos"].setdefault(repo_key, {{"rulesets": {{}}, "immutable_releases": False}})

if parts[3] == "contents" and method == "GET":
    fkey = f"{{repo_key}}:{{'/'.join(parts[4:])}}"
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
        full = dict(repo["rulesets"][rid])
        full["id"] = int(rid)
        full["node_id"] = f"RRS_{{rid}}"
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
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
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
fn onboard_rejects_public_release_without_sanitization_and_invalid_working_tsf_toml() {
    let tmp = TempDir::new().unwrap();
    let remotes = tmp.path().join("remotes");
    let work = tmp.path().join("work");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&remotes).unwrap();
    fs::create_dir_all(&work).unwrap();
    let (gh_bin, _gh_state, gh_log) = create_fake_gh(tmp.path());

    let primary_bad = create_bare_repo_with_files(
        &remotes,
        &work,
        "bad-primary",
        &[(".tsf.toml", INVALID_EMPTY_CHECKS_TSF_TOML)],
        None,
    );
    let public_bare =
        create_bare_repo_with_files(&remotes, &work, "public-app", &[("README.md", "hi\n")], None);

    // 1. Public release without sanitization rules is rejected before touching GitHub or projects.toml.
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--project-id",
            "leaky",
            "--primary",
            "mikeacjones/bad-primary",
            "--public-release",
            "mikeacjones/public-app",
            "--repo-url",
            &format!("mikeacjones/bad-primary={}", primary_bad.display()),
            "--repo-url",
            &format!("mikeacjones/public-app={}", public_bare.display()),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "must fail without sanitization rules");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("public_sanitization"),
        "expected public_sanitization error, got: {stderr}"
    );
    assert!(read_calls(&gh_log).is_empty(), "must fail before calling gh");
    assert!(!state_dir.join("projects.toml").exists());

    // 2. Working repo with invalid .tsf.toml (empty [[checks]]) fails before touching GitHub or projects.toml.
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--project-id",
            "bad-checks",
            "--primary",
            "mikeacjones/bad-primary",
            "--repo-url",
            &format!("mikeacjones/bad-primary={}", primary_bad.display()),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "must fail on invalid .tsf.toml");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[[checks]]"),
        "expected empty [[checks]] error, got: {stderr}"
    );
    assert!(
        read_calls(&gh_log).is_empty(),
        "must fail on .tsf.toml before mutating GitHub"
    );
    assert!(!state_dir.join("projects.toml").exists());

    // 3. Working repo missing .tsf.toml completely also fails cleanly in --dry-run and live.
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--dry-run",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--project-id",
            "missing-cfg",
            "--primary",
            "mikeacjones/public-app",
            "--repo-url",
            &format!("mikeacjones/public-app={}", public_bare.display()),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "must fail when working repo lacks .tsf.toml");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("missing required '.tsf.toml'"),
        "expected missing .tsf.toml error, got: {stderr}"
    );
    assert!(read_calls(&gh_log).is_empty());
}

#[test]
fn onboard_dry_run_live_idempotency_and_list_pause_resume_work_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let remotes = tmp.path().join("remotes");
    let work = tmp.path().join("work");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&remotes).unwrap();
    fs::create_dir_all(&work).unwrap();
    let (gh_bin, gh_state, gh_log) = create_fake_gh(tmp.path());

    // Build 1 submodule + 3 project repos: primary (with submodule), companion_working, public_release (no .tsf.toml!)
    let sub_bare = create_bare_repo_with_files(
        &remotes,
        &work,
        "shared-sub",
        &[("lib.txt", "sub\n")],
        None,
    );
    let primary_bare = create_bare_repo_with_files(
        &remotes,
        &work,
        "audiobookshelf-ios",
        &[(".tsf.toml", VALID_TSF_TOML), ("README.md", "private\n")],
        Some(("../shared-sub.git", "deps/shared-sub")),
    );
    let companion_bare = create_bare_repo_with_files(
        &remotes,
        &work,
        "audiobookshelf-companion",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );
    let public_bare = create_bare_repo_with_files(
        &remotes,
        &work,
        "SpokenShelf",
        &[("LICENSE", "MIT\n"), ("README.md", "public\n")],
        None,
    );

    let common_args = vec![
        "ctl".to_string(),
        "project".to_string(),
        "onboard".to_string(),
        "--state-dir".to_string(),
        state_dir.to_str().unwrap().to_string(),
        "--gh-bin".to_string(),
        gh_bin.to_str().unwrap().to_string(),
        "--project-id".to_string(),
        "audiobookshelf-ios".to_string(),
        "--primary".to_string(),
        "mikeacjones/audiobookshelf-ios".to_string(),
        "--companion".to_string(),
        "mikeacjones/audiobookshelf-companion".to_string(),
        "--public-release".to_string(),
        "mikeacjones/SpokenShelf".to_string(),
        "--include-path".to_string(),
        "SpokenShelf/**".to_string(),
        "--public-owned-path".to_string(),
        "LICENSE".to_string(),
        "--forbidden-pattern".to_string(),
        "audiobookshelf-ios".to_string(),
        "--public-pages-url".to_string(),
        "https://mikeacjones.github.io/SpokenShelf/".to_string(),
        "--ingest-public-issues".to_string(),
        "--repo-url".to_string(),
        format!("mikeacjones/audiobookshelf-ios={}", primary_bare.display()),
        "--repo-url".to_string(),
        format!(
            "mikeacjones/audiobookshelf-companion={}",
            companion_bare.display()
        ),
        "--repo-url".to_string(),
        format!("mikeacjones/SpokenShelf={}", public_bare.display()),
        "--json".to_string(),
    ];

    // 1. --dry-run succeeds with ZERO mutations to mirrors/, GitHub, or projects.toml
    let dry_out = Command::new(TSF_BIN)
        .args(&common_args)
        .arg("--dry-run")
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("parse dry-run JSON");
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["repos"].as_array().unwrap().len(), 3);
    assert!(!state_dir.join("projects.toml").exists());
    assert!(!state_dir.join("mirrors").exists());
    assert!(
        read_calls(&gh_log).iter().all(|c| c["method"] == "GET"),
        "dry-run must issue only GET calls to gh"
    );

    // 2. Live onboard executes mirrors + .tsf.toml check + Rulesets + projects.toml registration
    fs::write(&gh_log, "").unwrap();
    let live_out = Command::new(TSF_BIN).args(&common_args).output().unwrap();
    assert!(
        live_out.status.success(),
        "live onboard failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_json: Value = serde_json::from_slice(&live_out.stdout).expect("parse live JSON");
    assert_eq!(live_json["dry_run"], false);
    assert_eq!(live_json["registry_action"], "registered");

    // Mirrors + cached submodule mirror exist with zero host worktrees.
    let mirrors_dir = state_dir.join("mirrors");
    assert!(mirrors_dir.join("mikeacjones__audiobookshelf-ios.git").exists());
    assert!(
        mirrors_dir
            .join("mikeacjones__audiobookshelf-companion.git")
            .exists()
    );
    assert!(mirrors_dir.join("mikeacjones__SpokenShelf.git").exists());
    let expected_sub_mirror = mirrors_dir
        .join("_submodules")
        .join(format!("{}.git", sha256_hex(sub_bare.to_str().unwrap().as_bytes())));
    assert!(expected_sub_mirror.exists());
    assert!(
        !mirrors_dir
            .join("mikeacjones__audiobookshelf-ios.git")
            .join("worktrees")
            .exists()
    );

    // GitHub state: working repos have tsf/check + tsf/automated-review; public_release has ZERO tsf/* checks!
    let gh_st: Value = serde_json::from_str(&fs::read_to_string(&gh_state).unwrap()).unwrap();
    for working in [
        "mikeacjones/audiobookshelf-ios",
        "mikeacjones/audiobookshelf-companion",
    ] {
        let repo_st = &gh_st["repos"][working];
        assert_eq!(repo_st["immutable_releases"], true);
        let raw = serde_json::to_string(&repo_st["rulesets"]).unwrap();
        assert!(raw.contains("tsf-default-branch"));
        assert!(raw.contains("tsf-immutable-tags"));
        assert!(raw.contains("tsf/check"));
        assert!(raw.contains("tsf/automated-review"));
    }
    let pub_st = &gh_st["repos"]["mikeacjones/SpokenShelf"];
    assert_eq!(pub_st["immutable_releases"], true);
    let pub_raw = serde_json::to_string(&pub_st["rulesets"]).unwrap();
    assert!(pub_raw.contains("tsf-default-branch"));
    assert!(pub_raw.contains("tsf-immutable-tags"));
    assert!(
        !pub_raw.contains("tsf/"),
        "public_release must have zero tsf/* bot status checks: {pub_raw}"
    );

    // projects.toml written atomically with mode 0600 and valid schema.
    let projects_path = state_dir.join("projects.toml");
    let mode = fs::metadata(&projects_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let parsed_cfg =
        ProjectsConfig::from_toml_str(&fs::read_to_string(&projects_path).unwrap()).unwrap();
    assert_eq!(parsed_cfg.projects.len(), 1);
    assert!(parsed_cfg.projects[0].enabled);

    // 3. Re-running live onboard is idempotent (zero POST/PUT calls to GitHub!).
    fs::write(&gh_log, "").unwrap();
    let rerun_out = Command::new(TSF_BIN).args(&common_args).output().unwrap();
    assert!(
        rerun_out.status.success(),
        "idempotent re-onboard failed: {}",
        String::from_utf8_lossy(&rerun_out.stderr)
    );
    assert!(
        read_calls(&gh_log).iter().all(|c| c["method"] == "GET"),
        "re-onboard must not POST/PUT unchanged rulesets"
    );

    // 4. list, pause, resume inspect and toggle enrollment cleanly.
    let list_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "list",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 1);
    assert_eq!(list_json[0]["project_id"], "audiobookshelf-ios");
    assert_eq!(list_json[0]["enabled"], true);

    let pause_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "pause",
            "audiobookshelf-ios",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(pause_out.status.success());
    let pause_json: Value = serde_json::from_slice(&pause_out.stdout).unwrap();
    assert_eq!(pause_json["enabled"], false);
    assert_eq!(pause_json["previously_enabled"], true);

    let cfg_paused =
        ProjectsConfig::from_toml_str(&fs::read_to_string(&projects_path).unwrap()).unwrap();
    assert!(!cfg_paused.projects[0].enabled);

    let resume_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "resume",
            "audiobookshelf-ios",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resume_out.status.success());
    let resume_json: Value = serde_json::from_slice(&resume_out.stdout).unwrap();
    assert_eq!(resume_json["enabled"], true);
    assert_eq!(resume_json["previously_enabled"], false);

    let cfg_resumed =
        ProjectsConfig::from_toml_str(&fs::read_to_string(&projects_path).unwrap()).unwrap();
    assert!(cfg_resumed.projects[0].enabled);

    // Unknown project_id fails cleanly.
    let unknown_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "pause",
            "does-not-exist",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!unknown_out.status.success());

    // Human-readable list / pause / resume output works cleanly.
    let list_text = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "list",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(list_text.status.success());
    let stdout = String::from_utf8_lossy(&list_text.stdout);
    assert!(stdout.contains("audiobookshelf-ios"));
    assert!(stdout.contains("mikeacjones/SpokenShelf (public_release)"));
}

#[test]
fn dry_run_validates_remote_tsf_toml_via_gh_and_enforces_project_timeout_ceiling() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let (gh_bin, gh_state, gh_log) = create_fake_gh(tmp.path());

    // Seed fake gh with a remote .tsf.toml (timeout_minutes = 20) — no local --repo-url!
    let mut st: Value = serde_json::from_str(&fs::read_to_string(&gh_state).unwrap()).unwrap();
    st["files"]["mikeacjones/temporal-sdk-zig:.tsf.toml"] = Value::String(VALID_TSF_TOML.into());
    fs::write(&gh_state, serde_json::to_string(&st).unwrap()).unwrap();

    // 1. Timeout ceiling below repo's timeout_minutes (15 < 20) must be rejected before rulesets.
    let too_tight = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--dry-run",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--primary",
            "mikeacjones/temporal-sdk-zig",
            "--max-timeout-minutes",
            "15",
        ])
        .output()
        .unwrap();
    assert!(!too_tight.status.success());
    let stderr = String::from_utf8_lossy(&too_tight.stderr);
    assert!(
        stderr.contains("max_timeout_minutes"),
        "expected timeout ceiling validation error, got: {stderr}"
    );

    // 2. Valid ceiling (default 35 >= 20) succeeds in --dry-run with default project_id = "temporal-sdk-zig".
    fs::write(&gh_log, "").unwrap();
    let ok = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--dry-run",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--primary",
            "mikeacjones/temporal-sdk-zig",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "remote dry-run failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let report: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(report["project_id"], "temporal-sdk-zig");
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["repos"][0]["repo_config"]["status"], "valid");
    assert_eq!(report["repos"][0]["repo_config"]["checks_count"], 1);
    assert!(read_calls(&gh_log).iter().all(|c| c["method"] == "GET"));
    assert!(!state_dir.join("projects.toml").exists());
    assert!(!state_dir.join("mirrors").exists());
}

#[test]
fn codex_p1_3_onboard_project_detects_concurrent_projects_toml_edit_via_cas() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Seed an existing enrolled project in `autonomous_squash` mode.
    let existing_projects_toml = r#"version = 1

[[projects]]
project_id = "existing-app"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "existing-app"
role = "primary"
"#;
    let projects_path = state_dir.join("projects.toml");
    fs::write(&projects_path, existing_projects_toml).unwrap();

    // Create a valid local bare git repo for the new project being onboarded.
    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let new_repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "new-cas-app",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );

    // Create a fake `gh` wrapper that performs a concurrent emergency demotion of `existing-app`
    // (`autonomous_squash` -> `human_merge`) in `projects.toml` WHILE Phase 2 network operations
    // are running, then delegates to `create_fake_gh`.
    let (inner_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let marker_file = tmp.path().join("concurrent-demotion.done");
    let racing_gh = tmp.path().join("racing-gh.sh");
    let demoted_projects_toml =
        existing_projects_toml.replace("autonomous_squash", "human_merge");
    fs::write(
        &racing_gh,
        format!(
            r#"#!/bin/sh
if [ ! -f '{marker}' ]; then
    cat <<'EOF' > '{projects}'
{demoted}
EOF
    touch '{marker}'
fi
exec '{inner}' "$@"
"#,
            marker = marker_file.display(),
            projects = projects_path.display(),
            demoted = demoted_projects_toml,
            inner = inner_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&racing_gh, fs::Permissions::from_mode(0o755)).unwrap();

    // Run live `tsf ctl project onboard` for `new-cas-app`.
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            racing_gh.to_str().unwrap(),
            "--primary",
            "mikeacjones/new-cas-app",
            "--repo-url",
            &format!("mikeacjones/new-cas-app={}", new_repo_dir.display()),
            "--json",
        ])
        .output()
        .expect("tsf ctl project onboard failed to spawn");

    assert!(
        !out.status.success(),
        "P1 #3: onboard_project MUST fail cleanly when projects.toml changes concurrently! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("concurrent edit conflict on projects.toml"),
        "expected concurrent edit conflict diagnostic, got: {stderr}"
    );

    // Concurrent emergency demotion MUST remain intact and `new-cas-app` MUST NOT have overwritten it!
    let live_cfg =
        ProjectsConfig::from_toml_str(&fs::read_to_string(&projects_path).unwrap()).unwrap();
    assert_eq!(live_cfg.projects.len(), 1);
    assert_eq!(live_cfg.projects[0].project_id, "existing-app");
    assert_eq!(
        live_cfg.projects[0].autonomy_mode,
        tsf_policy::config::AutonomyMode::HumanMerge,
        "P1 #3: concurrent emergency demotion MUST NOT be overwritten by stale CLI onboard!"
    );
}

#[test]
fn codex_p2_11_dry_run_onboard_and_set_autonomy_leave_state_dir_0755_and_create_no_lockfile() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "dry-run-clean",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );
    let (gh_bin, _gh_state, gh_log) = create_fake_gh(tmp.path());

    // 1. `onboard --dry-run` MUST NOT chmod `state_dir` or create `.projects.toml.lock`.
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--primary",
            "mikeacjones/dry-run-clean",
            "--repo-url",
            &format!("mikeacjones/dry-run-clean={}", repo_dir.display()),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("spawn onboard --dry-run");
    assert!(
        out.status.success(),
        "onboard --dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "P2 #11: --dry-run MUST NOT chmod state_dir!"
    );
    assert!(
        !state_dir.join(".projects.toml.lock").exists(),
        "P2 #11: --dry-run MUST NOT create .projects.toml.lock!"
    );
    assert!(!state_dir.join("projects.toml").exists());
    assert!(!state_dir.join("mirrors").exists());
    for entry in read_calls(&gh_log) {
        assert_eq!(entry["method"], "GET", "dry-run must be strictly read-only");
    }

    // 2. `set-autonomy --dry-run` MUST ALSO leave `state_dir` 0755 and create NO `.projects.toml.lock`.
    let projects_toml = r#"version = 1

[[projects]]
project_id = "dry-run-clean"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "dry-run-clean"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let out_auto = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "set-autonomy",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--dry-run",
            "--json",
            "dry-run-clean",
            "human_merge",
        ])
        .output()
        .expect("spawn set-autonomy --dry-run");
    assert!(
        out_auto.status.success(),
        "set-autonomy --dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_auto.stdout),
        String::from_utf8_lossy(&out_auto.stderr)
    );
    assert_eq!(
        fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "P2 #11: set-autonomy --dry-run MUST NOT chmod state_dir!"
    );
    assert!(
        !state_dir.join(".projects.toml.lock").exists(),
        "P2 #11: set-autonomy --dry-run MUST NOT create .projects.toml.lock!"
    );
}

#[test]
fn codex_p1_2_onboard_project_aborts_before_github_mutations_on_pre_phase2_registry_drift() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let existing_projects_toml = r#"version = 1

[[projects]]
project_id = "existing-app"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "existing-app"
role = "primary"
"#;
    let projects_path = state_dir.join("projects.toml");
    fs::write(&projects_path, existing_projects_toml).unwrap();

    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "pre-gh-cas-app",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );

    let (gh_bin, _gh_state, gh_log) = create_fake_gh(tmp.path());

    // Wrap `git` so that during Phase 1 mirror sync, `projects.toml` is concurrently demoted.
    let real_git_out = Command::new("which").arg("git").output().unwrap();
    let real_git = String::from_utf8_lossy(&real_git_out.stdout)
        .trim()
        .to_string();
    let wrapper_bin_dir = tmp.path().join("git-wrap-bin");
    fs::create_dir_all(&wrapper_bin_dir).unwrap();
    let marker = tmp.path().join("pre-gh-demotion.done");
    let demoted = existing_projects_toml.replace("autonomous_squash", "human_merge");
    let git_wrap = wrapper_bin_dir.join("git");
    fs::write(
        &git_wrap,
        format!(
            r#"#!/bin/sh
if [ ! -f '{marker}' ]; then
    cat <<'EOF' > '{projects}'
{demoted}
EOF
    touch '{marker}'
fi
exec '{real_git}' "$@"
"#,
            marker = marker.display(),
            projects = projects_path.display(),
            demoted = demoted,
            real_git = real_git,
        ),
    )
    .unwrap();
    fs::set_permissions(&git_wrap, fs::Permissions::from_mode(0o755)).unwrap();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let wrapped_path = format!("{}:{orig_path}", wrapper_bin_dir.display());

    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gh_bin.to_str().unwrap(),
            "--primary",
            "mikeacjones/pre-gh-cas-app",
            "--repo-url",
            &format!("mikeacjones/pre-gh-cas-app={}", repo_dir.display()),
            "--json",
        ])
        .env("PATH", wrapped_path)
        .output()
        .expect("spawn onboard");

    assert!(
        !out.status.success(),
        "P1 #2: onboard MUST fail with RegistryConflict on pre-Phase-2 drift! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("concurrent edit conflict on projects.toml"),
        "expected RegistryConflict diagnostic, got: {stderr}"
    );
    let gh_calls = read_calls(&gh_log);
    assert!(
        gh_calls.is_empty(),
        "P1 #2: onboard MUST abort BEFORE making ANY GitHub API calls when registry drifted! Observed calls: {gh_calls:?}"
    );
}

#[test]
fn codex_p1_4_onboard_project_pins_remote_head_and_rejects_head_advance_before_persisting() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "pinned-head-app",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );

    // Prepare a secondary working clone ready to push a new commit onto `main` DURING Phase 2.
    let pusher_dir = tmp.path().join("pusher");
    git(
        tmp.path(),
        &[
            "clone",
            repo_dir.to_str().unwrap(),
            pusher_dir.to_str().unwrap(),
        ],
    );
    git(&pusher_dir, &["config", "user.name", "Test"]);
    git(&pusher_dir, &["config", "user.email", "test@example.com"]);
    fs::write(pusher_dir.join("moved.txt"), "remote head moved\n").unwrap();
    git(&pusher_dir, &["add", "moved.txt"]);
    git(&pusher_dir, &["commit", "-m", "advance remote head"]);

    let (inner_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let pushed_marker = tmp.path().join("pushed.done");
    let moving_head_gh = tmp.path().join("moving-head-gh.sh");
    fs::write(
        &moving_head_gh,
        format!(
            r#"#!/bin/sh
if [ ! -f '{marker}' ]; then
    git -C '{pusher}' push origin main >/dev/null 2>&1
    touch '{marker}'
fi
exec '{inner}' "$@"
"#,
            marker = pushed_marker.display(),
            pusher = pusher_dir.display(),
            inner = inner_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&moving_head_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            moving_head_gh.to_str().unwrap(),
            "--primary",
            "mikeacjones/pinned-head-app",
            "--repo-url",
            &format!("mikeacjones/pinned-head-app={}", repo_dir.display()),
            "--json",
        ])
        .output()
        .expect("spawn onboard");

    assert!(
        !out.status.success(),
        "P1 #4: onboard MUST reject persisting projects.toml when remote default branch HEAD moves! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote default branch HEAD") && stderr.contains("changed during onboarding"),
        "expected RemoteHeadChanged diagnostic, got: {stderr}"
    );
    assert!(
        !state_dir.join("projects.toml").exists(),
        "P1 #4: projects.toml MUST NOT be persisted after remote default branch HEAD moved!"
    );
}

#[test]
fn codex_p1_3_set_project_autonomy_detects_concurrent_projects_toml_edit_via_cas() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let initial_projects_toml = r#"version = 1

[[projects]]
project_id = "app-a"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "app-a"
role = "primary"
"#;
    let projects_path = state_dir.join("projects.toml");
    fs::write(&projects_path, initial_projects_toml).unwrap();

    let concurrent_projects_toml = format!(
        r#"{initial_projects_toml}
[[projects]]
project_id = "app-b"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "app-b"
role = "primary"
"#
    );

    // Racing fake `gh` concurrently enrolls `app-b` into `projects.toml` while `set-autonomy` runs.
    let (inner_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let marker = tmp.path().join("autonomy-race.done");
    let racing_gh = tmp.path().join("racing-autonomy-gh.sh");
    fs::write(
        &racing_gh,
        format!(
            r#"#!/bin/sh
if [ ! -f '{marker}' ]; then
    cat <<'EOF' > '{projects}'
{concurrent}
EOF
    touch '{marker}'
fi
exec '{inner}' "$@"
"#,
            marker = marker.display(),
            projects = projects_path.display(),
            concurrent = concurrent_projects_toml,
            inner = inner_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&racing_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "set-autonomy",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            racing_gh.to_str().unwrap(),
            "--json",
            "app-a",
            "human_merge",
        ])
        .output()
        .expect("spawn set-autonomy");

    assert!(
        !out.status.success(),
        "P1 #3: set-autonomy MUST fail cleanly via CAS on concurrent projects.toml edit! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("concurrent edit conflict on projects.toml"),
        "expected RegistryConflict diagnostic, got: {stderr}"
    );

    // Concurrent enrollment of `app-b` MUST remain intact and NOT be clobbered!
    let live_cfg =
        ProjectsConfig::from_toml_str(&fs::read_to_string(&projects_path).unwrap()).unwrap();
    assert_eq!(live_cfg.projects.len(), 2);
    assert!(
        live_cfg.projects.iter().any(|p| p.project_id == "app-b"),
        "P1 #3: concurrent enrollment of app-b MUST NOT be overwritten by stale set-autonomy!"
    );
}

#[test]
fn codex_p1_1_onboard_holds_registry_flock_across_github_mutations_head_recheck_and_commit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tsf_adapters::github_inception::RegistryFlockGuard;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "locked-onboard-app",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );

    let (inner_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let gh_entered = tmp.path().join("gh-entered.marker");
    let gh_release = tmp.path().join("gh-release.marker");
    let gating_gh = tmp.path().join("gating-onboard-gh.sh");
    fs::write(
        &gating_gh,
        format!(
            r#"#!/bin/sh
if [ ! -f '{entered}' ]; then
    touch '{entered}'
    while [ ! -f '{release}' ]; do
        sleep 0.02
    done
fi
exec '{inner}' "$@"
"#,
            entered = gh_entered.display(),
            release = gh_release.display(),
            inner = inner_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&gating_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let child = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            gating_gh.to_str().unwrap(),
            "--primary",
            "mikeacjones/locked-onboard-app",
            "--repo-url",
            &format!("mikeacjones/locked-onboard-app={}", repo_dir.display()),
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn onboard");

    // Wait until `onboard_project` enters Phase 2 GitHub protection reconciliation.
    let start = Instant::now();
    while !gh_entered.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for onboard to enter GitHub reconciliation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Attempt to acquire `RegistryFlockGuard` on a background thread while Phase 2 is in flight.
    // Because `onboard_project` MUST hold `RegistryFlockGuard` continuously from BEFORE Phase 2
    // through Phase 3 HEAD recheck and `projects.toml` commit, the concurrent writer MUST block!
    let acquired = Arc::new(AtomicBool::new(false));
    let saw_committed_project = Arc::new(AtomicBool::new(false));
    let acquired_bg = Arc::clone(&acquired);
    let saw_bg = Arc::clone(&saw_committed_project);
    let state_dir_bg = state_dir.clone();
    let writer_thread = std::thread::spawn(move || {
        let _guard = RegistryFlockGuard::acquire(&state_dir_bg).unwrap();
        acquired_bg.store(true, Ordering::SeqCst);
        let raw = fs::read_to_string(state_dir_bg.join("projects.toml")).unwrap_or_default();
        if raw.contains("locked-onboard-app") {
            saw_bg.store(true, Ordering::SeqCst);
        }
    });

    std::thread::sleep(Duration::from_millis(250));
    assert!(
        !acquired.load(Ordering::SeqCst),
        "P1 #1: concurrent RegistryFlockGuard writer MUST NOT acquire lock during onboard GitHub mutations!"
    );

    // Release GitHub reconciliation and verify onboard finishes cleanly BEFORE the concurrent
    // writer acquires `RegistryFlockGuard` and observes the committed project.
    fs::write(&gh_release, "go").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "onboard failed after releasing gh gate: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    writer_thread.join().unwrap();
    assert!(acquired.load(Ordering::SeqCst));
    assert!(
        saw_committed_project.load(Ordering::SeqCst),
        "P1 #1: RegistryFlockGuard MUST stay held until AFTER projects.toml is atomically committed!"
    );
}

#[test]
fn codex_r2_p1_5_onboard_rechecks_remote_head_after_flock_before_github_mutations() {
    use std::time::{Duration, Instant};
    use tsf_adapters::github_inception::RegistryFlockGuard;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "head-race-app",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );

    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    // Locate real `git` binary before overriding PATH with a gating wrapper.
    let real_git = String::from_utf8(
        Command::new("which")
            .arg("git")
            .output()
            .expect("which git")
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let phase1_pause_entered = tmp.path().join("phase1-catfile-entered.marker");
    let phase1_pause_release = tmp.path().join("phase1-catfile-release.marker");
    let bin_dir = tmp.path().join("wrapped-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let git_wrapper = bin_dir.join("git");
    // Pause right when Phase 1 reads `.tsf.toml` (`git show <sha>:.tsf.toml`) — AFTER the initial
    // revision snapshot flock was released and BEFORE `onboard_project` acquires `RegistryFlockGuard`
    // for Phase 2!
    fs::write(
        &git_wrapper,
        format!(
            r#"#!/bin/sh
for arg in "$@"; do
    case "$arg" in
        *:.tsf.toml)
            if [ ! -f '{entered}' ]; then
                touch '{entered}'
                while [ ! -f '{release}' ]; do
                    sleep 0.02
                done
            fi
            ;;
    esac
done
exec '{real_git}' "$@"
"#,
            entered = phase1_pause_entered.display(),
            release = phase1_pause_release.display(),
            real_git = real_git,
        ),
    )
    .unwrap();
    fs::set_permissions(&git_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let wrapped_path = format!("{}:{orig_path}", bin_dir.display());

    let child = Command::new(TSF_BIN)
        .env("PATH", wrapped_path)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--primary",
            "mikeacjones/head-race-app",
            "--repo-url",
            &format!("mikeacjones/head-race-app={}", repo_dir.display()),
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn onboard");

    let start = Instant::now();
    while !phase1_pause_entered.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for onboard Phase 1 to read .tsf.toml"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Hold `RegistryFlockGuard` so `onboard_project` contends on the lock right before Phase 2!
    let held_lock = RegistryFlockGuard::acquire(&state_dir).unwrap();
    fs::write(&phase1_pause_release, "go").unwrap();
    std::thread::sleep(Duration::from_millis(150));

    // Advance remote default branch HEAD while `RegistryFlockGuard` is contended!
    let work_repo = work_dir.join("head-race-app");
    fs::write(work_repo.join("ADVANCE.txt"), "new commit during flock contention\n").unwrap();
    assert!(
        Command::new(&real_git)
            .args(["add", "ADVANCE.txt"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&real_git)
            .args(["commit", "-m", "advance HEAD during flock contention"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&real_git)
            .args(["push", "origin", "main"])
            .current_dir(&work_repo)
            .status()
            .unwrap()
            .success()
    );

    // Release `RegistryFlockGuard` — `onboard_project` MUST immediately re-verify remote HEAD
    // BEFORE Phase 2 GitHub mutations and abort with ZERO `gh` calls!
    drop(held_lock);
    let out = child.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
        "P1 #5: advancing remote HEAD during RegistryFlockGuard contention MUST fail closed! stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote default branch HEAD") && stderr.contains("changed"),
        "expected RemoteHeadChanged error, got: {stderr}"
    );
    let gh_calls = read_calls(&gh_log);
    assert!(
        gh_calls.is_empty(),
        "P1 #5: GitHub protections MUST NOT be mutated when remote HEAD advanced during flock contention! gh_calls={gh_calls:?}"
    );
    assert!(
        !state_dir.join("projects.toml").exists(),
        "projects.toml must not be written when onboarding aborts before Phase 2"
    );
}

#[test]
fn codex_r5_p2_5_onboard_reloads_rotated_host_app_ids_under_host_config_flock() {
    use std::time::{Duration, Instant};
    use tsf_adapters::host_checks::HostConfigFlockGuard;

    fn render_host_toml(app_id: u64) -> String {
        format!(
            r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:8080"
ui_bind = "127.0.0.1:8081"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.1/32"]

[capacity]
total_ram_gib = 64
host_reserve_gib = 16
linux_pool_gib = 24
macos_slot_gib = 12
macos_slots = 2
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 100
run_archive_ceiling_gib = 50
free_ssd_floor_gib = 40
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 10
reserve_pct_claude_max = 10
reserve_pct_agy_3p = 10

[signing]
committer_name = "TSF Bot"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github.apps.mikeacjones]
app_slug = "tsf-app"
app_id = {app_id}
installation_id = 4242
private_key_keychain_account = "tsf-gh-pem-mikeacjones"
webhook_secret_keychain_account = "tsf-gh-webhook-mikeacjones"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#
        )
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Seed initial `host.toml` with App ID 111111 BEFORE onboarding starts.
    fs::write(state_dir.join("host.toml"), render_host_toml(111_111)).unwrap();

    let remotes_dir = tmp.path().join("remotes");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let repo_dir = create_bare_repo_with_files(
        &remotes_dir,
        &work_dir,
        "rotated-app-id",
        &[(".tsf.toml", VALID_TSF_TOML)],
        None,
    );

    let (fake_gh, gh_state_path, gh_log) = create_fake_gh(tmp.path());

    let real_git = String::from_utf8(
        Command::new("which")
            .arg("git")
            .output()
            .expect("which git")
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let phase1_pause_entered = tmp.path().join("r5-p2-5-entered.marker");
    let phase1_pause_release = tmp.path().join("r5-p2-5-release.marker");
    let bin_dir = tmp.path().join("wrapped-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let git_wrapper = bin_dir.join("git");
    // Pause during Phase 1 when reading `.tsf.toml` — AFTER onboarding started (when old code
    // had already loaded stale `host_app_ids = 111111`) and BEFORE Phase 2 acquires
    // `HostConfigFlockGuard` -> `RegistryFlockGuard`!
    fs::write(
        &git_wrapper,
        format!(
            r#"#!/bin/sh
for arg in "$@"; do
    case "$arg" in
        *:.tsf.toml)
            if [ ! -f '{entered}' ]; then
                touch '{entered}'
                while [ ! -f '{release}' ]; do
                    sleep 0.02
                done
            fi
            ;;
    esac
done
exec '{real_git}' "$@"
"#,
            entered = phase1_pause_entered.display(),
            release = phase1_pause_release.display(),
            real_git = real_git,
        ),
    )
    .unwrap();
    fs::set_permissions(&git_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let wrapped_path = format!("{}:{orig_path}", bin_dir.display());

    let child = Command::new(TSF_BIN)
        .env("PATH", wrapped_path)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--primary",
            "mikeacjones/rotated-app-id",
            "--repo-url",
            &format!("mikeacjones/rotated-app-id={}", repo_dir.display()),
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn onboard");

    let start = Instant::now();
    while !phase1_pause_entered.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for onboard Phase 1 pause"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Hold `HostConfigFlockGuard`, release Phase 1 so `onboard_project` blocks waiting on
    // `HostConfigFlockGuard`, rotate `host.toml` App ID from 111111 -> 999999 under the lock,
    // and then drop `HostConfigFlockGuard`!
    let held_host_lock = HostConfigFlockGuard::acquire(&state_dir).unwrap();
    fs::write(&phase1_pause_release, "go").unwrap();
    std::thread::sleep(Duration::from_millis(150));

    // Verify zero `gh` calls occurred while `HostConfigFlockGuard` was held!
    assert!(
        read_calls(&gh_log).is_empty(),
        "P2 #5: onboard MUST block on HostConfigFlockGuard BEFORE calling gh!"
    );

    fs::write(state_dir.join("host.toml"), render_host_toml(999_999)).unwrap();
    drop(held_host_lock);

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "P2 #5: onboard must succeed after HostConfigFlockGuard release! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Inspect reconciled GitHub Ruleset in `gh_state.json`: every `required_status_checks` entry
    // MUST carry the rotated `integration_id == 999999` (NEVER stale `111111`)!
    let gh_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let rulesets = gh_state["repos"]["mikeacjones/rotated-app-id"]["rulesets"]
        .as_object()
        .expect("reconciled rulesets");
    let default_branch_rs = rulesets
        .values()
        .find(|rs| rs["name"] == "tsf-default-branch")
        .expect("tsf-default-branch ruleset");
    let status_checks_rule = default_branch_rs["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "required_status_checks")
        .expect("required_status_checks rule");
    let checks = status_checks_rule["parameters"]["required_status_checks"]
        .as_array()
        .expect("required_status_checks array");
    assert!(!checks.is_empty());
    for chk in checks {
        assert_eq!(
            chk["integration_id"], 999_999,
            "P2 #5: onboard MUST reconcile GitHub protections with rotated App ID 999999 (not stale 111111)! got: {chk}"
        );
    }

    // Also verify malformed `host.toml` fails closed with zero `gh` calls.
    let bad_dir = TempDir::new().unwrap();
    let bad_state = bad_dir.path().join("state");
    fs::create_dir_all(&bad_state).unwrap();
    fs::write(bad_state.join("host.toml"), "[[[malformed host.toml ===\n").unwrap();
    let (bad_gh, _, bad_gh_log) = create_fake_gh(bad_dir.path());
    let bad_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "onboard",
            "--state-dir",
            bad_state.to_str().unwrap(),
            "--gh-bin",
            bad_gh.to_str().unwrap(),
            "--primary",
            "mikeacjones/rotated-app-id",
            "--repo-url",
            &format!("mikeacjones/rotated-app-id={}", repo_dir.display()),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_out.status.success(),
        "P2 #5: malformed host.toml MUST fail onboard closed!"
    );
    assert!(
        read_calls(&bad_gh_log).is_empty(),
        "P2 #5: zero gh API calls allowed when host.toml is malformed!"
    );
}
