use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::ledger::{CiHealthRow, RunRecord, RunsLedger, TicketDedupeRow};
use tsf_bin::project::ProjectCliError;
use tsf_bin::project_autonomy::{
    ProjectSetAutonomyArgs, SetProjectAutonomyOptions, SetProjectAutonomyReport,
    set_project_autonomy_with_options,
};
use tsf_policy::config::{AutonomyMode, ProjectsConfig};
use tsf_policy::readiness::SCOUT_DEDUPE_SOURCE_KIND;

const TSF_BIN: &str = env!("CARGO_BIN_EXE_tsf");

fn trusted_remotes_root(state_dir: &Path) -> PathBuf {
    state_dir.join("trusted-remotes")
}

fn seed_host_app_toml(state_dir: &Path, owner: &str, app_id: u64) {
    let rendered = format!(
        r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "0.0.0.0:7335"
ui_bind = "0.0.0.0:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0

[signing]
committer_name = "Test Operator"
committer_email = "test@example.org"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = ""

[github.apps.{owner}]
app_slug = "tsf-test-app"
app_id = {app_id}
installation_id = 789012
private_key_keychain_account = "github-app-private-key-{owner}"
webhook_secret_keychain_account = "github-app-webhook-secret-{owner}"

[observability]
ops_repo = "{owner}/tsf-ops"
desktop_notifications = false
"#
    );
    tsf_policy::config::HostConfig::from_toml_str(&rendered)
        .expect("seed_host_app_toml must produce valid HostConfig");
    fs::write(state_dir.join("host.toml"), rendered).unwrap();
}

fn seed_local_remote_only(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    tsf_toml: &str,
) -> (PathBuf, String) {
    let remotes_root = trusted_remotes_root(state_dir);
    let remote_bare = remotes_root.join(owner).join(format!("{repo}.git"));
    if remote_bare.exists() {
        fs::remove_dir_all(&remote_bare).unwrap();
    }
    fs::create_dir_all(remote_bare.parent().unwrap()).unwrap();
    let work = state_dir.join(format!("work-{owner}-{repo}"));
    if work.exists() {
        fs::remove_dir_all(&work).unwrap();
    }
    fs::create_dir_all(&work).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&remote_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "--initial-branch=main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    for (k, v) in [
        ("user.name", "Test Seeder"),
        ("user.email", "seeder@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&work)
                .status()
                .unwrap()
                .success()
        );
    }

    fs::write(work.join(".tsf.toml"), tsf_toml).unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "seed .tsf.toml"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    let remote_url = format!("file://{}", remote_bare.display());
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", &remote_url])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "-u", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    (remote_bare, remote_url)
}

fn seed_origin_and_mirror(state_dir: &Path, owner: &str, repo: &str, tsf_toml: &str) {
    let (_remote_bare, remote_url) = seed_local_remote_only(state_dir, owner, repo, tsf_toml);
    BareMirrorStore::in_state_dir(state_dir)
        .sync_repo(&MirrorSyncRequest {
            owner: owner.into(),
            repo: repo.into(),
            remote_url,
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .unwrap();
}

fn run_set_autonomy_with_trusted_root(
    state_dir: &Path,
    project_id: &str,
    mode: &str,
    dry_run: bool,
    gh_bin: &Path,
) -> Result<SetProjectAutonomyReport, ProjectCliError> {
    set_project_autonomy_with_options(
        state_dir,
        ProjectSetAutonomyArgs {
            project_id: project_id.into(),
            mode: mode.into(),
            dry_run,
            gh_bin: Some(gh_bin.to_path_buf()),
            acknowledge_protection_limitations: false,
            force: false,
            json: true,
        },
        SetProjectAutonomyOptions {
            trusted_local_remotes_root: Some(trusted_remotes_root(state_dir)),
            ..Default::default()
        },
    )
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
fn ctl_project_set_autonomy_enforces_rung3_sql_gate_and_reconciles_rulesets_for_graduation_and_demotion()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, gh_state_path, gh_log_path) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    seed_origin_and_mirror(
        &state_dir,
        "mikeacjones",
        "demo",
        r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#,
    );

    // Seed an empty ledger -> Rung 3 fails!
    let _ = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();

    // 1. Attempting `set-autonomy demo autonomous_squash` before Rung 3 passes MUST fail,
    //    make ZERO `gh` calls, and leave `projects.toml` at `human_merge`.
    let refused_err =
        run_set_autonomy_with_trusted_root(&state_dir, "demo", "autonomous_squash", false, &fake_gh)
            .expect_err("expected set-autonomy to refuse graduation when Rung 3 fails");
    let stderr = refused_err.to_string();
    assert!(
        stderr.contains("Rung 3")
            || stderr.contains("rung3")
            || stderr.contains("merged_delivery_prs"),
        "expected failed Rung-3 criteria in stderr, got: {stderr}"
    );
    assert!(
        read_calls(&gh_log_path).is_empty(),
        "must not call gh api when Rung-3 readiness fails"
    );
    let after_refused = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        after_refused.projects[0].autonomy_mode,
        AutonomyMode::HumanMerge
    );

    // 2. Now populate `runs-ledger.db` to satisfy all Rung 1, Rung 2, and Rung 3 criteria:
    //    - 30 clean merged delivery PRs (`>= 25`), 0 breaks, 0 reverts
    //    - 10 accepted triaged scheduled tickets, 0 duplicate escapes
    //    - 30 green check evaluations, 0 flakes
    //    - 10 consecutive distinct PRs passing adversarial verification
    {
        let ledger = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();
        let now_ms = 1_780_000_000_000_i64;
        for pr in 1..=30_u64 {
            ledger
                .record_merged_delivery_pr(
                    "demo",
                    &format!("workitem/mikeacjones/demo/issue/{pr}"),
                    200 + pr,
                    true,
                    now_ms - 60_000 + (pr as i64),
                )
                .unwrap();
        }
        for idx in 1..=30_u64 {
            let run_ulid = format!("01JPR00000000000000000{:04}", idx);
            ledger
                .upsert_run(
                    &RunRecord {
                        run_ulid: run_ulid.clone(),
                        workitem_id: format!("workitem/mikeacjones/demo/issue/{idx}"),
                        project_id: "demo".into(),
                        repo: "mikeacjones/demo".into(),
                        task: "check".into(),
                        tier: "deterministic".into(),
                        runner_pool: "linux-standard".into(),
                        harness: None,
                        model: None,
                        effort: None,
                        epoch_id: 1,
                        base_sha: Some("aaaa1111".into()),
                        head_sha: Some(format!("bbbb{:04}", idx)),
                        failure_bucket: None,
                        fault_code: None,
                        failure_sig_hash: None,
                        duration_ms: Some(400),
                        turns: None,
                        input_tokens: None,
                        output_tokens: None,
                        cache_read_tokens: None,
                        thinking_tokens: None,
                        landed_at_ms: None,
                        archive_pruned_stage: 0,
                        started_at_ms: now_ms - 50_000 + (idx as i64) * 10,
                        finished_at_ms: Some(now_ms - 49_500 + (idx as i64) * 10),
                    },
                    None,
                )
                .unwrap();
            ledger
                .record_ci_health(&CiHealthRow {
                    sighting_id: 0,
                    project_id: "demo".into(),
                    repo: "mikeacjones/demo".into(),
                    step_name: "unit".into(),
                    event_kind: "pass".into(),
                    duration_ms: 400,
                    failure_sig_hash: None,
                    fault_code: None,
                    run_ulid,
                    recorded_at_ms: now_ms - 49_500 + (idx as i64) * 10,
                })
                .unwrap();
        }
        for adv in 21..=30_u64 {
            ledger
                .upsert_run(
                    &RunRecord {
                        run_ulid: format!("01JPRADVS1000000000000{:04}", adv),
                        workitem_id: format!("workitem/mikeacjones/demo/issue/{adv}"),
                        project_id: "demo".into(),
                        repo: "mikeacjones/demo".into(),
                        task: "adversarial_stage1".into(),
                        tier: "deterministic".into(),
                        runner_pool: "linux-standard".into(),
                        harness: None,
                        model: None,
                        effort: None,
                        epoch_id: 1,
                        base_sha: Some("aaaa1111".into()),
                        head_sha: Some(format!("bbbb{:04}", adv)),
                        failure_bucket: None,
                        fault_code: None,
                        failure_sig_hash: None,
                        duration_ms: Some(250),
                        turns: None,
                        input_tokens: None,
                        output_tokens: None,
                        cache_read_tokens: None,
                        thinking_tokens: None,
                        landed_at_ms: None,
                        archive_pruned_stage: 0,
                        started_at_ms: now_ms - 10_500 + (adv as i64) * 10,
                        finished_at_ms: Some(now_ms - 10_100 + (adv as i64) * 10),
                    },
                    None,
                )
                .unwrap();
            ledger
                .upsert_run(
                    &RunRecord {
                        run_ulid: format!("01JPRADV00000000000000{:04}", adv),
                        workitem_id: format!("workitem/mikeacjones/demo/issue/{adv}"),
                        project_id: "demo".into(),
                        repo: "mikeacjones/demo".into(),
                        task: "adversarial_verify".into(),
                        tier: "cross-family-brake".into(),
                        runner_pool: "linux-standard".into(),
                        harness: Some("agy".into()),
                        model: Some("gemini-2.5-pro".into()),
                        effort: Some("high".into()),
                        epoch_id: 1,
                        base_sha: Some("aaaa1111".into()),
                        head_sha: Some(format!("bbbb{:04}", adv)),
                        failure_bucket: None,
                        fault_code: None,
                        failure_sig_hash: None,
                        duration_ms: Some(500),
                        turns: Some(3),
                        input_tokens: Some(80),
                        output_tokens: Some(40),
                        cache_read_tokens: None,
                        thinking_tokens: None,
                        landed_at_ms: None,
                        archive_pruned_stage: 0,
                        started_at_ms: now_ms - 10_000 + (adv as i64) * 10,
                        finished_at_ms: Some(now_ms - 9_500 + (adv as i64) * 10),
                    },
                    None,
                )
                .unwrap();
        }
        for t in 1..=10_i64 {
            ledger
                .upsert_ticket_dedupe(&TicketDedupeRow {
                    project_id: "demo".into(),
                    source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                    dedupe_key: format!("drift-v1.{t}.0"),
                    issue_number: 500 + t,
                    issue_state: "completed".into(),
                    evidence_sha256: format!("sha-{t}"),
                    created_at_ms: now_ms - 30_000 + t,
                    last_supplemented_at_ms: None,
                })
                .unwrap();
        }
    }

    // 3. Graduate to `autonomous_squash`!
    let grad_report = run_set_autonomy_with_trusted_root(
        &state_dir,
        "demo",
        "autonomous_squash",
        false,
        &fake_gh,
    )
    .expect("expected set-autonomy graduation to succeed");
    assert_eq!(grad_report.autonomy_mode, AutonomyMode::AutonomousSquash);
    assert_eq!(grad_report.previous_autonomy_mode, AutonomyMode::HumanMerge);

    // Verify `projects.toml` updated to `autonomous_squash`.
    let after_grad = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        after_grad.projects[0].autonomy_mode,
        AutonomyMode::AutonomousSquash
    );

    // Verify `tsf-default-branch` ruleset in fake_gh state:
    // - required_approving_review_count: 0
    // - require_code_owner_review: false
    // - require_last_push_approval: false
    // - allowed_merge_methods: ["squash"]
    // - zero bot bypass (only RepositoryRole 5)
    // - required status checks: tsf/check, tsf/automated-review, tsf/adversarial-verify
    let gh_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let rulesets = gh_state["repos"]["mikeacjones/demo"]["rulesets"]
        .as_object()
        .unwrap();
    let default_branch_rs = rulesets
        .values()
        .find(|rs| rs["name"] == "tsf-default-branch")
        .expect("expected tsf-default-branch ruleset");

    let bypass = default_branch_rs["bypass_actors"].as_array().unwrap();
    assert_eq!(bypass.len(), 1);
    assert_eq!(bypass[0]["actor_type"], "RepositoryRole");
    assert_eq!(bypass[0]["actor_id"], 5);

    let rules = default_branch_rs["rules"].as_array().unwrap();
    let pr_rule = rules
        .iter()
        .find(|r| r["type"] == "pull_request")
        .expect("pull_request rule");
    assert_eq!(pr_rule["parameters"]["required_approving_review_count"], 0);
    assert_eq!(pr_rule["parameters"]["require_code_owner_review"], false);
    assert_eq!(pr_rule["parameters"]["require_last_push_approval"], false);
    assert_eq!(
        pr_rule["parameters"]["allowed_merge_methods"],
        serde_json::json!(["rebase"])
    );

    let checks_rule = rules
        .iter()
        .find(|r| r["type"] == "required_status_checks")
        .expect("required_status_checks rule");
    let check_contexts: Vec<&str> = checks_rule["parameters"]["required_status_checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["context"].as_str().unwrap())
        .collect();
    assert!(check_contexts.contains(&"tsf/check"));
    assert!(check_contexts.contains(&"tsf/adversarial-verify"));
    assert!(check_contexts.contains(&"tsf/automated-review"));

    // 4. Demote back to `human_merge` -> restores `required_approving_review_count: 1`.
    let demoted = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo",
            "human_merge",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(demoted.status.success());
    let after_demote = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        after_demote.projects[0].autonomy_mode,
        AutonomyMode::HumanMerge
    );

    let gh_state_demoted: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let rs_demoted = gh_state_demoted["repos"]["mikeacjones/demo"]["rulesets"]
        .as_object()
        .unwrap()
        .values()
        .find(|rs| rs["name"] == "tsf-default-branch")
        .unwrap();
    let pr_rule_demoted = rs_demoted["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .unwrap();
    assert_eq!(
        pr_rule_demoted["parameters"]["required_approving_review_count"],
        1
    );
}

#[test]
fn codex_p1_2_set_autonomy_holds_registry_flock_across_github_mutations_and_commit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tsf_adapters::github_inception::RegistryFlockGuard;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let projects_toml = r#"version = 1

[[projects]]
project_id = "locked-auto"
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
name = "locked-auto"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    let (inner_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let gh_entered = tmp.path().join("auto-gh-entered.marker");
    let gh_release = tmp.path().join("auto-gh-release.marker");
    let gating_gh = tmp.path().join("gating-auto-gh.sh");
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
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "locked-auto",
            "human_merge",
            "--gh-bin",
            gating_gh.to_str().unwrap(),
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn set-autonomy");

    let start = Instant::now();
    while !gh_entered.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for set-autonomy to enter GitHub protection reconciliation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let acquired = Arc::new(AtomicBool::new(false));
    let saw_demoted_mode = Arc::new(AtomicBool::new(false));
    let acquired_bg = Arc::clone(&acquired);
    let saw_bg = Arc::clone(&saw_demoted_mode);
    let state_dir_bg = state_dir.clone();
    let writer_thread = std::thread::spawn(move || {
        let _guard = RegistryFlockGuard::acquire(&state_dir_bg).unwrap();
        acquired_bg.store(true, Ordering::SeqCst);
        let raw = fs::read_to_string(state_dir_bg.join("projects.toml")).unwrap_or_default();
        if raw.contains("autonomy_mode = \"human_merge\"") {
            saw_bg.store(true, Ordering::SeqCst);
        }
    });

    std::thread::sleep(Duration::from_millis(250));
    assert!(
        !acquired.load(Ordering::SeqCst),
        "P1 #2: concurrent RegistryFlockGuard writer MUST NOT acquire lock during set-autonomy GitHub mutations!"
    );

    fs::write(&gh_release, "go").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "set-autonomy failed after releasing gh gate: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    writer_thread.join().unwrap();
    assert!(acquired.load(Ordering::SeqCst));
    assert!(
        saw_demoted_mode.load(Ordering::SeqCst),
        "P1 #2: RegistryFlockGuard MUST stay held until AFTER set-autonomy commits projects.toml!"
    );
}

#[test]
fn codex_p2_6_set_autonomy_dry_run_autonomous_squash_never_creates_runs_ledger_db() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("fresh-state");
    fs::create_dir_all(&state_dir).unwrap();

    let projects_toml = r#"version = 1

[[projects]]
project_id = "fresh-demo"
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
name = "fresh-demo"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();
    let (fake_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_local_remote_only(&state_dir, "mikeacjones", "fresh-demo", valid_tsf);

    // 1. Fresh state_dir without `runs-ledger.db`: `set-autonomy --dry-run fresh-demo autonomous_squash`
    //    MUST evaluate readiness as 0 runs (refusing graduation) AND create ZERO `runs-ledger.db`!
    let err = run_set_autonomy_with_trusted_root(
        &state_dir,
        "fresh-demo",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect_err("0-run project must fail Rung-3 readiness gate");
    let stderr = err.to_string();
    assert!(
        stderr.contains("Rung 3 SQL readiness failed"),
        "expected Rung-3 readiness failure diagnostic, got: {stderr}"
    );
    assert!(
        !state_dir.join("runs-ledger.db").exists(),
        "P2 #6: set-autonomy --dry-run MUST NOT create runs-ledger.db on a fresh state_dir!"
    );
    assert!(!state_dir.join("runs-ledger.db-wal").exists());
    assert!(!state_dir.join("runs-ledger.db-shm").exists());

    // 2. Existing `runs-ledger.db` set strictly read-only (`0o444`) inside a writable dir:
    //    `set-autonomy --dry-run` MUST open it via `SQLITE_OPEN_READ_ONLY` with zero schema writes!
    let ledger_path = state_dir.join("runs-ledger.db");
    {
        let _ledger = RunsLedger::open(&ledger_path).unwrap();
    }
    fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o444)).unwrap();
    let err_ro = run_set_autonomy_with_trusted_root(
        &state_dir,
        "fresh-demo",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect_err("0-run read-only ledger must fail Rung-3 readiness gate");
    let stderr_ro = err_ro.to_string();
    assert!(
        stderr_ro.contains("Rung 3 SQL readiness failed") && !stderr_ro.contains("readonly database"),
        "P2 #6: set-autonomy --dry-run MUST read existing 0444 runs-ledger.db without write/migration errors, got: {stderr_ro}"
    );
    // Restore write bit for TempDir cleanup.
    let _ = fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600));
}

fn seed_full_rung3_ledger(state_dir: &Path, project_id: &str, repo_slug: &str) {
    let ledger = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();
    let now_ms = 1_780_000_000_000_i64;
    for pr in 1..=30_u64 {
        ledger
            .record_merged_delivery_pr(
                project_id,
                &format!("workitem/{repo_slug}/issue/{pr}"),
                200 + pr,
                true,
                now_ms - 60_000 + (pr as i64),
            )
            .unwrap();
    }
    for idx in 1..=30_u64 {
        let run_ulid = format!("01JPR00000000000000000{:04}", idx);
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: run_ulid.clone(),
                    workitem_id: format!("workitem/{repo_slug}/issue/{idx}"),
                    project_id: project_id.into(),
                    repo: repo_slug.into(),
                    task: "check".into(),
                    tier: "deterministic".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: Some("aaaa1111".into()),
                    head_sha: Some(format!("bbbb{:04}", idx)),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(400),
                    turns: None,
                    input_tokens: None,
                    output_tokens: None,
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: now_ms - 50_000 + (idx as i64) * 10,
                    finished_at_ms: Some(now_ms - 49_500 + (idx as i64) * 10),
                },
                None,
            )
            .unwrap();
        ledger
            .record_ci_health(&CiHealthRow {
                sighting_id: 0,
                project_id: project_id.into(),
                repo: repo_slug.into(),
                step_name: "unit".into(),
                event_kind: "pass".into(),
                duration_ms: 400,
                failure_sig_hash: None,
                fault_code: None,
                run_ulid,
                recorded_at_ms: now_ms - 49_500 + (idx as i64) * 10,
            })
            .unwrap();
    }
    for adv in 21..=30_u64 {
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: format!("01JPRADVS1000000000000{:04}", adv),
                    workitem_id: format!("workitem/{repo_slug}/issue/{adv}"),
                    project_id: project_id.into(),
                    repo: repo_slug.into(),
                    task: "adversarial_stage1".into(),
                    tier: "deterministic".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: Some("aaaa1111".into()),
                    head_sha: Some(format!("bbbb{:04}", adv)),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(250),
                    turns: None,
                    input_tokens: None,
                    output_tokens: None,
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: now_ms - 10_500 + (adv as i64) * 10,
                    finished_at_ms: Some(now_ms - 10_100 + (adv as i64) * 10),
                },
                None,
            )
            .unwrap();
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: format!("01JPRADV00000000000000{:04}", adv),
                    workitem_id: format!("workitem/{repo_slug}/issue/{adv}"),
                    project_id: project_id.into(),
                    repo: repo_slug.into(),
                    task: "adversarial_verify".into(),
                    tier: "cross-family-brake".into(),
                    runner_pool: "linux-standard".into(),
                    harness: Some("agy".into()),
                    model: Some("gemini-2.5-pro".into()),
                    effort: Some("high".into()),
                    epoch_id: 1,
                    base_sha: Some("aaaa1111".into()),
                    head_sha: Some(format!("bbbb{:04}", adv)),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(500),
                    turns: Some(3),
                    input_tokens: Some(80),
                    output_tokens: Some(40),
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: now_ms - 10_000 + (adv as i64) * 10,
                    finished_at_ms: Some(now_ms - 9_500 + (adv as i64) * 10),
                },
                None,
            )
            .unwrap();
    }
    for t in 1..=10_i64 {
        ledger
            .upsert_ticket_dedupe(&TicketDedupeRow {
                project_id: project_id.into(),
                source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                dedupe_key: format!("drift-v1.{t}.0"),
                issue_number: 500 + t,
                issue_state: "completed".into(),
                evidence_sha256: format!("sha-{t}"),
                created_at_ms: now_ms - 30_000 + t,
                last_supplemented_at_ms: None,
            })
            .unwrap();
    }
}

#[test]
fn codex_r2_p1_4_set_autonomy_pins_remote_head_and_fails_closed_when_tsf_toml_removed() {
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo-pin"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-pin"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    seed_origin_and_mirror(&state_dir, "mikeacjones", "demo-pin", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "demo-pin", "mikeacjones/demo-pin");

    let work = state_dir.join("work-mikeacjones-demo-pin");

    // Part A: Remove `.tsf.toml` on remote default branch (without refreshing stale local mirror!)
    // -> `set-autonomy` MUST resolve remote HEAD, see `.tsf.toml` missing, and fail closed with
    // ZERO `gh` calls and `projects.toml` remaining `human_merge`!
    assert!(
        Command::new("git")
            .args(["rm", ".tsf.toml"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "remove .tsf.toml"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    let failed_removed = run_set_autonomy_with_trusted_root(
        &state_dir,
        "demo-pin",
        "autonomous_squash",
        false,
        &fake_gh,
    );
    assert!(
        failed_removed.is_err(),
        "P1 #4: removing .tsf.toml on remote MUST fail closed before graduating!"
    );
    assert!(
        read_calls(&gh_log).is_empty(),
        "P1 #4: must make ZERO gh calls when .tsf.toml was removed on remote!"
    );
    let after_a = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after_a.projects[0].autonomy_mode, AutonomyMode::HumanMerge);

    // Part B: Restore `.tsf.toml` on remote, then remove `.tsf.toml` on remote DURING live GitHub
    // reconciliation (while `set-autonomy` is inside `gating_gh`) -> post-reconciliation recheck
    // inside `RegistryFlockGuard` MUST detect remote HEAD drift and refuse to graduate `projects.toml`!
    fs::write(work.join(".tsf.toml"), valid_tsf).unwrap();
    assert!(
        Command::new("git")
            .args(["add", ".tsf.toml"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "restore .tsf.toml"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    let gh_entered = tmp.path().join("p1-4-gh-entered.marker");
    let gh_release = tmp.path().join("p1-4-gh-release.marker");
    let gating_gh = tmp.path().join("p1-4-gating-gh.sh");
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
            inner = fake_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&gating_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let state_dir_bg = state_dir.clone();
    let gating_gh_bg = gating_gh.clone();
    let child = std::thread::spawn(move || {
        run_set_autonomy_with_trusted_root(
            &state_dir_bg,
            "demo-pin",
            "autonomous_squash",
            false,
            &gating_gh_bg,
        )
    });

    let start = Instant::now();
    while !gh_entered.exists() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }

    // Remove `.tsf.toml` and push to remote while graduation is mid-reconciliation!
    assert!(
        Command::new("git")
            .args(["rm", ".tsf.toml"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "remove .tsf.toml mid-graduation"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    fs::write(&gh_release, "go").unwrap();
    let err = child
        .join()
        .unwrap()
        .expect_err("P1 #4: removing .tsf.toml on remote during graduation MUST fail closed!");
    let stderr = err.to_string();
    assert!(
        stderr.contains("remote default branch HEAD") && stderr.contains("changed"),
        "expected remote HEAD drift error, got: {stderr}"
    );
    let after_b = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        after_b.projects[0].autonomy_mode,
        AutonomyMode::HumanMerge,
        "P1 #4: projects.toml MUST NOT graduate when remote .tsf.toml was removed!"
    );
}

#[test]
fn codex_r2_p2_6_set_autonomy_dry_run_on_closed_wal_db_leaves_zero_wal_shm_sidecars() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("closed-wal-state");
    fs::create_dir_all(&state_dir).unwrap();

    fs::write(
        state_dir.join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "wal-demo"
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
name = "wal-demo"
role = "primary"
"#,
    )
    .unwrap();

    let ledger_path = state_dir.join("runs-ledger.db");
    let wal_path = state_dir.join("runs-ledger.db-wal");
    let shm_path = state_dir.join("runs-ledger.db-shm");
    // Open and cleanly drop a WAL-mode `runs-ledger.db` so it exists in WAL mode with ZERO `-wal`/`-shm` sidecars.
    {
        let _ledger = RunsLedger::open(&ledger_path).unwrap();
    }
    assert!(ledger_path.exists());
    assert!(
        !wal_path.exists() && !shm_path.exists(),
        "precondition: closed WAL runs-ledger.db must have neither -wal nor -shm sidecars"
    );

    let (fake_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());
    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_local_remote_only(&state_dir, "mikeacjones", "wal-demo", valid_tsf);

    let err = run_set_autonomy_with_trusted_root(
        &state_dir,
        "wal-demo",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect_err("0-run project must fail Rung 3 readiness");
    let stderr = err.to_string();
    assert!(
        stderr.contains("Rung 3 SQL readiness failed"),
        "expected Rung 3 readiness evaluation to succeed read-only, got: {stderr}"
    );
    assert!(
        !wal_path.exists(),
        "P2 #6: set-autonomy --dry-run against closed WAL DB MUST NOT create runs-ledger.db-wal!"
    );
    assert!(
        !shm_path.exists(),
        "P2 #6: set-autonomy --dry-run against closed WAL DB MUST NOT create runs-ledger.db-shm!"
    );

    // Also verify `RunsLedger::open_read_only` still works cleanly when an active WAL writer holds the DB open!
    let _active_writer = RunsLedger::open(&ledger_path).unwrap();
    let ro = RunsLedger::open_read_only(&ledger_path)
        .expect("P2 #6: open_read_only must fall back cleanly when active WAL sidecar exists");
    assert!(ro.get_project_rollup("wal-demo").unwrap().is_none());
}

#[test]
fn codex_r3_p1_1_failed_graduation_rolls_back_and_verifies_github_protections() {
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, gh_state_path, gh_log_path) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo-rb"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-rb"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    seed_origin_and_mirror(&state_dir, "mikeacjones", "demo-rb", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "demo-rb", "mikeacjones/demo-rb");
    let work = state_dir.join("work-mikeacjones-demo-rb");

    // Pre-seed GitHub protections at `human_merge` (`required_approving_review_count == 1`).
    let init_human = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo-rb",
            "human_merge",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init_human.status.success());
    fs::write(&gh_log_path, "").unwrap();

    let gh_entered = tmp.path().join("r3-p1-1-entered.marker");
    let gh_release = tmp.path().join("r3-p1-1-release.marker");
    let gating_gh = tmp.path().join("r3-p1-1-gating-gh.sh");
    // Pause on the first `PUT` (which relaxes approvals 1 -> 0), let it apply, so remote HEAD
    // advances before the post-reconciliation recheck!
    fs::write(
        &gating_gh,
        format!(
            r#"#!/bin/sh
if [ ! -f '{entered}' ]; then
    for arg in "$@"; do
        if [ "$arg" = "PUT" ]; then
            touch '{entered}'
            while [ ! -f '{release}' ]; do
                sleep 0.02
            done
            break
        fi
    done
fi
exec '{inner}' "$@"
"#,
            entered = gh_entered.display(),
            release = gh_release.display(),
            inner = fake_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&gating_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let state_dir_bg = state_dir.clone();
    let gating_gh_bg = gating_gh.clone();
    let child = std::thread::spawn(move || {
        run_set_autonomy_with_trusted_root(
            &state_dir_bg,
            "demo-rb",
            "autonomous_squash",
            false,
            &gating_gh_bg,
        )
    });

    let start = Instant::now();
    while !gh_entered.exists() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }

    // Advance remote default branch HEAD while graduation is applying the 0-approval PUT!
    fs::write(work.join("CHANGELOG.md"), "moved during graduation\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "CHANGELOG.md"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "advance HEAD during graduation"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    fs::write(&gh_release, "go").unwrap();
    let res = child.join().unwrap();
    assert!(
        res.is_err(),
        "P1 #1: graduation MUST fail when remote HEAD moved during GitHub reconciliation"
    );

    // 1. Verify live GitHub protections in `gh_state.json` were ROLLED BACK to 1 approval!
    let gh_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let rulesets = gh_state["repos"]["mikeacjones/demo-rb"]["rulesets"]
        .as_object()
        .unwrap();
    let default_branch_rs = rulesets
        .values()
        .find(|rs| rs["name"] == "tsf-default-branch")
        .expect("tsf-default-branch ruleset must exist");
    let pr_rule = default_branch_rs["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .expect("pull_request rule must exist");
    assert_eq!(
        pr_rule["parameters"]["required_approving_review_count"], 1,
        "P1 #1: failed graduation MUST roll back GitHub protections to 1 required approval, got: {pr_rule}"
    );

    // 2. Verify call log shows: PUT(0 approvals) -> rollback PUT(1 approval) -> verification GETs AFTER rollback PUT!
    let calls = read_calls(&gh_log_path);
    let mut put_approval_counts: Vec<(usize, u64)> = Vec::new();
    for (idx, call) in calls.iter().enumerate() {
        if call["method"] == "PUT"
            && call["endpoint"]
                .as_str()
                .is_some_and(|e| e.contains("/rulesets/"))
            && call["body"]["name"] == "tsf-default-branch"
            && let Some(pr) = call["body"]["rules"]
                .as_array()
                .and_then(|arr| arr.iter().find(|r| r["type"] == "pull_request"))
            && let Some(cnt) = pr["parameters"]["required_approving_review_count"].as_u64()
        {
            put_approval_counts.push((idx, cnt));
        }
    }
    assert_eq!(
        put_approval_counts.iter().map(|(_, c)| *c).collect::<Vec<_>>(),
        vec![0, 1],
        "P1 #1: expected graduation PUT(0) followed immediately by rollback PUT(1), got: {put_approval_counts:?}"
    );
    let rollback_put_idx = put_approval_counts[1].0;
    let verified_after_rollback = calls[rollback_put_idx + 1..].iter().any(|c| {
        c["method"] == "GET"
            && c["endpoint"]
                .as_str()
                .is_some_and(|e| e.contains("repos/mikeacjones/demo-rb/rulesets"))
    });
    assert!(
        verified_after_rollback,
        "P1 #1: rollback MUST re-fetch and verify remote GitHub protections AFTER restoring 1 approval!"
    );

    // 3. `projects.toml` remains `human_merge`.
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[test]
fn codex_r3_p1_2_graduation_rejects_mirror_repointed_to_different_repository() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "enrolled-no-toml"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "enrolled-no-toml"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    // Seed a decoy repo WITH valid `.tsf.toml`, and seed the enrolled repo WITHOUT `.tsf.toml`.
    seed_origin_and_mirror(&state_dir, "mikeacjones", "decoy-valid", valid_tsf);
    seed_origin_and_mirror(&state_dir, "mikeacjones", "enrolled-no-toml", valid_tsf);
    let enrolled_work = state_dir.join("work-mikeacjones-enrolled-no-toml");
    assert!(
        Command::new("git")
            .args(["rm", ".tsf.toml"])
            .current_dir(&enrolled_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "remove .tsf.toml from enrolled repo"])
            .current_dir(&enrolled_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&enrolled_work)
            .status()
            .unwrap()
            .success()
    );

    seed_full_rung3_ledger(
        &state_dir,
        "enrolled-no-toml",
        "mikeacjones/enrolled-no-toml",
    );

    // Repoint enrolled repo's bare mirror `remote.origin.url` to the DECOY repo that has valid `.tsf.toml`!
    let enrolled_mirror = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "enrolled-no-toml")
        .unwrap();
    let decoy_remote_url = format!(
        "file://{}",
        trusted_remotes_root(&state_dir)
            .join("mikeacjones")
            .join("decoy-valid.git")
            .display()
    );
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&enrolled_mirror)
            .args(["remote", "set-url", "origin", &decoy_remote_url])
            .status()
            .unwrap()
            .success()
    );

    // Both `--dry-run` and live graduation MUST fail closed and make ZERO `gh` calls!
    for dry_run in [true, false] {
        let err = run_set_autonomy_with_trusted_root(
            &state_dir,
            "enrolled-no-toml",
            "autonomous_squash",
            dry_run,
            &fake_gh,
        )
        .expect_err("P1 #2: graduation with repointed mirror origin MUST fail closed!");
        let stderr = err.to_string();
        assert!(
            stderr.contains("mismatched remote") && stderr.contains("enrolled-no-toml"),
            "P1 #2: expected MirrorRemoteIdentityMismatch diagnostic, got: {stderr}"
        );
    }
    assert!(
        read_calls(&gh_log).is_empty(),
        "P1 #2: zero gh calls allowed when mirror origin does not match enrolled repo!"
    );
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[test]
fn codex_r3_p2_3_dry_run_evaluates_valid_newer_remote_commit_without_mutating_mirror() {
    use tsf_adapters::git_mirror::git_commit_exists;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "dry-newer"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "dry-newer"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    seed_origin_and_mirror(&state_dir, "mikeacjones", "dry-newer", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "dry-newer", "mikeacjones/dry-newer");

    let mirror_store = BareMirrorStore::in_state_dir(&state_dir);
    let mirror_path = mirror_store
        .repo_mirror_path("mikeacjones", "dry-newer")
        .unwrap();
    let c1_sha = mirror_store
        .resolve_commit_sha("mikeacjones", "dry-newer", "HEAD")
        .unwrap();

    // Advance remote default branch to a NEW valid commit C2 WITHOUT fetching into persistent local mirror!
    let work = state_dir.join("work-mikeacjones-dry-newer");
    fs::write(work.join("README.md"), "newer valid remote commit\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "README.md"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "newer commit c2"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "origin", "main"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    let c2_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&work)
        .output()
        .unwrap();
    let c2_sha = String::from_utf8(c2_out.stdout).unwrap().trim().to_string();
    assert_ne!(c1_sha, c2_sha);
    assert!(
        !git_commit_exists(&mirror_path, &c2_sha),
        "precondition: persistent local mirror must NOT contain newer remote commit C2 yet"
    );

    let report = run_set_autonomy_with_trusted_root(
        &state_dir,
        "dry-newer",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect("P2 #3: --dry-run MUST pass readiness for valid newer remote commit absent from persistent mirror!");
    assert!(report.dry_run);
    let readiness = report.readiness.as_ref().expect("readiness report");
    assert!(readiness.rung3.passed);
    let non_empty_checks_passed = readiness
        .rung1
        .criteria
        .iter()
        .find(|c| c.name == "non_empty_checks")
        .is_some_and(|c| c.passed);
    assert!(
        non_empty_checks_passed,
        "P2 #3: non_empty_checks must be true for valid newer remote commit in --dry-run!"
    );

    // Persistent local mirror MUST remain completely untouched!
    assert!(
        !git_commit_exists(&mirror_path, &c2_sha),
        "P2 #3: --dry-run MUST NOT fetch newer commit C2 into persistent local mirror!"
    );
    assert_eq!(
        mirror_store
            .resolve_commit_sha("mikeacjones", "dry-newer", "HEAD")
            .unwrap(),
        c1_sha,
        "P2 #3: persistent local mirror HEAD must remain unchanged after --dry-run!"
    );
}

#[test]
fn codex_r3_p2_4_dry_run_with_wal_without_shm_reads_wal_and_creates_zero_shm() {
    let tmp = TempDir::new().unwrap();
    let staging_dir = tmp.path().join("staging");
    let state_dir = tmp.path().join("live-state");
    fs::create_dir_all(&staging_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());

    let projects_toml = r#"
version = 1

[[projects]]
project_id = "wal-noshm"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "wal-noshm"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_origin_and_mirror(&state_dir, "mikeacjones", "wal-noshm", valid_tsf);

    // Build a full Rung-3 ledger in staging, keeping all rows uncheckpointed in `-wal` by
    // disabling autocheckpoint before inserting, then copy ONLY `<db>` and `<db>-wal` (NO `-shm`)!
    let src_db = staging_dir.join("runs-ledger.db");
    let src_wal = staging_dir.join("runs-ledger.db-wal");
    {
        // Initialize schema first, then disable autocheckpoint and seed Rung 3 rows into `-wal`.
        let _init = RunsLedger::open(&src_db).unwrap();
    }
    let raw_conn = rusqlite::Connection::open(&src_db).unwrap();
    raw_conn
        .execute_batch("PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    drop(raw_conn);
    // Keep a writer open while seeding so `-wal` stays uncheckpointed during copy!
    let holder = rusqlite::Connection::open(&src_db).unwrap();
    holder
        .execute_batch("PRAGMA wal_autocheckpoint = 0; BEGIN DEFERRED; SELECT count(*) FROM sqlite_master;")
        .unwrap();
    seed_full_rung3_ledger(&staging_dir, "wal-noshm", "mikeacjones/wal-noshm");
    assert!(
        fs::metadata(&src_wal).unwrap().len() > 0,
        "precondition: staged -wal must contain uncheckpointed Rung 3 rows"
    );
    fs::copy(&src_db, state_dir.join("runs-ledger.db")).unwrap();
    fs::copy(&src_wal, state_dir.join("runs-ledger.db-wal")).unwrap();
    drop(holder);

    let live_shm = state_dir.join("runs-ledger.db-shm");
    assert!(!live_shm.exists());

    let report = run_set_autonomy_with_trusted_root(
        &state_dir,
        "wal-noshm",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect("P2 #4: set-autonomy --dry-run MUST read uncheckpointed Rung-3 rows from -wal without -shm!");
    assert!(report.readiness.as_ref().unwrap().rung3.passed);
    assert!(
        !live_shm.exists(),
        "P2 #4: set-autonomy --dry-run MUST NOT create runs-ledger.db-shm in state_dir!"
    );
}

#[test]
fn codex_r4_p1_1_partial_reconciliation_failure_rolls_back_and_verifies_same_repo() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, gh_state_path, gh_log_path) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "demo-partial"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-partial"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_origin_and_mirror(&state_dir, "mikeacjones", "demo-partial", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "demo-partial", "mikeacjones/demo-partial");

    // Pre-seed GitHub protections at `human_merge` (`required_approving_review_count == 1`),
    // then flip `immutable_releases` to `false` so live graduation executes `PUT rulesets/<id>`
    // (0 approvals) FIRST and then `PUT immutable-releases` SECOND.
    run_set_autonomy_with_trusted_root(&state_dir, "demo-partial", "human_merge", false, &fake_gh)
        .unwrap();
    {
        let mut st: Value =
            serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
        st["repos"]["mikeacjones/demo-partial"]["immutable_releases"] = serde_json::json!(false);
        fs::write(&gh_state_path, serde_json::to_string(&st).unwrap()).unwrap();
    }
    fs::write(&gh_log_path, "").unwrap();

    // Wrapper `gh` that lets `tsf-default-branch` PUT(0 approvals) succeed, then FAILS ONCE on
    // `PUT .../immutable-releases` (simulating partial mid-reconciliation failure on the same repo!).
    // Subsequent rollback calls (`PUT` restoring 1 approval + `PUT immutable-releases` +
    // `dry_run: true` verification GETs) delegate normally to `fake_gh`.
    let fail_once_marker = tmp.path().join("partial-imm-rel-failed.marker");
    let partial_fail_gh = tmp.path().join("partial-fail-gh.sh");
    fs::write(
        &partial_fail_gh,
        format!(
            r#"#!/bin/sh
if [ ! -f '{marker}' ]; then
    is_put=0
    is_imm=0
    for arg in "$@"; do
        if [ "$arg" = "PUT" ]; then is_put=1; fi
        case "$arg" in
            *immutable-releases*) is_imm=1 ;;
        esac
    done
    if [ "$is_put" = "1" ] && [ "$is_imm" = "1" ]; then
        touch '{marker}'
        echo "simulated transient immutable-releases PUT failure" >&2
        exit 1
    fi
fi
exec '{inner}' "$@"
"#,
            marker = fail_once_marker.display(),
            inner = fake_gh.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&partial_fail_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let err = run_set_autonomy_with_trusted_root(
        &state_dir,
        "demo-partial",
        "autonomous_squash",
        false,
        &partial_fail_gh,
    )
    .expect_err("P1 #1: partial mid-reconciliation failure MUST fail graduation");
    assert!(
        matches!(err, ProjectCliError::GitHubProtections { .. }),
        "P1 #1: expected clean GitHubProtections error after successful rollback & verification, got: {err}"
    );
    assert!(
        fail_once_marker.exists(),
        "precondition: immutable-releases failure must have been triggered"
    );

    // 1. Live GitHub state for `mikeacjones/demo-partial` MUST be restored to 1 required approval!
    let gh_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let rulesets = gh_state["repos"]["mikeacjones/demo-partial"]["rulesets"]
        .as_object()
        .unwrap();
    let default_branch_rs = rulesets
        .values()
        .find(|rs| rs["name"] == "tsf-default-branch")
        .expect("tsf-default-branch ruleset must exist");
    let pr_rule = default_branch_rs["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .expect("pull_request rule must exist");
    assert_eq!(
        pr_rule["parameters"]["required_approving_review_count"], 1,
        "P1 #1: rollback MUST restore 1 approval on the repository whose reconciliation partially failed!"
    );

    // 2. Call log MUST show PUT(0) -> rollback PUT(1) -> verification GETs AFTER rollback PUT!
    let calls = read_calls(&gh_log_path);
    let mut put_approval_counts: Vec<(usize, u64)> = Vec::new();
    for (idx, call) in calls.iter().enumerate() {
        if call["method"] == "PUT"
            && call["endpoint"]
                .as_str()
                .is_some_and(|e| e.contains("/rulesets/"))
            && call["body"]["name"] == "tsf-default-branch"
            && let Some(pr) = call["body"]["rules"]
                .as_array()
                .and_then(|arr| arr.iter().find(|r| r["type"] == "pull_request"))
            && let Some(cnt) = pr["parameters"]["required_approving_review_count"].as_u64()
        {
            put_approval_counts.push((idx, cnt));
        }
    }
    assert_eq!(
        put_approval_counts.iter().map(|(_, c)| *c).collect::<Vec<_>>(),
        vec![0, 1],
        "P1 #1: expected PUT(0) followed by rollback PUT(1) on partial failure, got: {put_approval_counts:?}"
    );
    let rollback_put_idx = put_approval_counts[1].0;
    let verified_after_rollback = calls[rollback_put_idx + 1..].iter().any(|c| {
        c["method"] == "GET"
            && c["endpoint"]
                .as_str()
                .is_some_and(|e| e.contains("repos/mikeacjones/demo-partial/rulesets"))
    });
    assert!(
        verified_after_rollback,
        "P1 #1: rollback MUST verify remote restoration via dry-run GETs after restoring 1 approval!"
    );

    // 3. `projects.toml` remains `human_merge`.
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[test]
fn codex_r4_p2_2_malformed_host_toml_aborts_graduation_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "bad-host"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "bad-host"
role = "primary"
"#,
    )
    .unwrap();

    // Write malformed `host.toml` -> MUST fail closed instead of silently dropping App bindings!
    fs::write(
        state_dir.join("host.toml"),
        "[[[broken host.toml syntax ====\n",
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_origin_and_mirror(&state_dir, "mikeacjones", "bad-host", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "bad-host", "mikeacjones/bad-host");

    for dry_run in [true, false] {
        let err = run_set_autonomy_with_trusted_root(
            &state_dir,
            "bad-host",
            "autonomous_squash",
            dry_run,
            &fake_gh,
        )
        .expect_err("P2 #2: malformed host.toml MUST fail graduation closed!");
        assert!(
            matches!(err, ProjectCliError::Config(_)),
            "P2 #2: expected Config parse error for malformed host.toml (dry_run={dry_run}), got: {err}"
        );
    }
    assert!(
        read_calls(&gh_log).is_empty(),
        "P2 #2: zero gh API calls allowed when host.toml is malformed!"
    );
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[test]
fn codex_r4_p1_6_unrelated_local_backup_named_owner_repo_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "backup-spoof"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "backup-spoof"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    // Seed a valid enrolled repo inside `trusted-remotes`, AND create an UNRELATED local backup
    // directory outside `trusted-remotes` that ALSO has the exact `{owner}/{repo}.git` tail name!
    seed_origin_and_mirror(&state_dir, "mikeacjones", "backup-spoof", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "backup-spoof", "mikeacjones/backup-spoof");

    let backup_bare = tmp
        .path()
        .join("unrelated-backup")
        .join("mikeacjones")
        .join("backup-spoof.git");
    fs::create_dir_all(backup_bare.parent().unwrap()).unwrap();
    let backup_work = tmp.path().join("backup-work");
    fs::create_dir_all(&backup_work).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&backup_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "--initial-branch=main"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    for (k, v) in [
        ("user.name", "Backup Seeder"),
        ("user.email", "backup@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&backup_work)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(backup_work.join(".tsf.toml"), valid_tsf).unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "backup commit"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    let backup_url = format!("file://{}", backup_bare.display());
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", &backup_url])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "-u", "origin", "main"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );

    // 1. Production CLI (`trusted_local_remotes_root == None`) MUST reject even a local remote
    //    inside `trusted-remotes` with exact `{owner}/{repo}.git` naming!
    let prod_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "backup-spoof",
            "autonomous_squash",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !prod_out.status.success(),
        "P1 #6: production CLI MUST reject local file:// mirror remote fail-closed!"
    );
    let prod_stderr = String::from_utf8_lossy(&prod_out.stderr);
    assert!(
        prod_stderr.contains("mismatched remote"),
        "P1 #6: expected MirrorRemoteIdentityMismatch in production CLI, got: {prod_stderr}"
    );

    // 2. Point mirror at the unrelated backup directory `{backup}/mikeacjones/backup-spoof.git`
    //    outside `trusted_local_remotes_root` -> MUST fail closed for BOTH `None` AND `Some(root)`!
    let mirror_dir = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "backup-spoof")
        .unwrap();
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&mirror_dir)
            .args(["remote", "set-url", "origin", &backup_url])
            .status()
            .unwrap()
            .success()
    );

    for trusted_root in [None, Some(trusted_remotes_root(&state_dir))] {
        let err = set_project_autonomy_with_options(
            &state_dir,
            ProjectSetAutonomyArgs {
                project_id: "backup-spoof".into(),
                mode: "autonomous_squash".into(),
                dry_run: false,
                gh_bin: Some(fake_gh.clone()),
                acknowledge_protection_limitations: false,
                force: false,
                json: true,
            },
            SetProjectAutonomyOptions {
                trusted_local_remotes_root: trusted_root.clone(),
                ..Default::default()
            },
        )
        .expect_err("P1 #6: unrelated local backup named {owner}/{repo}.git MUST fail closed!");
        assert!(
            matches!(err, ProjectCliError::MirrorRemoteIdentityMismatch { .. }),
            "P1 #6: expected MirrorRemoteIdentityMismatch (trusted_root={trusted_root:?}), got: {err}"
        );
    }
    assert!(
        read_calls(&gh_log).is_empty(),
        "P1 #6: zero gh API calls allowed when mirror remote fails identity verification!"
    );
}

#[test]
fn codex_r4_p2_7_dry_run_without_persistent_mirror_validates_remote_ephemerally() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);
    let (fake_gh, _gh_state, _gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "no-mirror-dry"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "no-mirror-dry"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    // Seed ONLY the remote bare repo under `trusted-remotes` — DO NOT create a persistent mirror!
    seed_local_remote_only(&state_dir, "mikeacjones", "no-mirror-dry", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "no-mirror-dry", "mikeacjones/no-mirror-dry");

    let mirror_path = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "no-mirror-dry")
        .unwrap();
    assert!(
        !mirror_path.exists(),
        "precondition: persistent mirror directory must NOT exist before --dry-run"
    );

    let report = run_set_autonomy_with_trusted_root(
        &state_dir,
        "no-mirror-dry",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect("P2 #7: --dry-run with missing persistent mirror MUST validate remote ephemerally and succeed!");
    assert!(report.dry_run);
    let readiness = report.readiness.as_ref().expect("readiness report");
    assert!(readiness.rung3.passed);
    let non_empty_checks_passed = readiness
        .rung1
        .criteria
        .iter()
        .find(|c| c.name == "non_empty_checks")
        .is_some_and(|c| c.passed);
    assert!(
        non_empty_checks_passed,
        "P2 #7: non_empty_checks MUST be true when validating remote ephemerally without a persistent mirror!"
    );
    assert!(
        !mirror_path.exists(),
        "P2 #7: --dry-run MUST NOT create persistent mirror directory!"
    );
    assert!(
        !state_dir.join("mirrors").exists(),
        "P2 #7: --dry-run MUST NOT create persistent mirrors/ directory!"
    );
}

#[test]
fn codex_r5_p1_3_production_graduation_ignores_url_insteadof_and_mirror_local_rewrites() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "insteadof-spoof"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "insteadof-spoof"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    // Seed a local backup bare repo containing a valid `.tsf.toml`, outside any trusted root.
    let backup_bare = tmp
        .path()
        .join("local-backup")
        .join("mikeacjones")
        .join("insteadof-spoof.git");
    fs::create_dir_all(backup_bare.parent().unwrap()).unwrap();
    let backup_work = tmp.path().join("backup-work");
    fs::create_dir_all(&backup_work).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&backup_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "--initial-branch=main"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    for (k, v) in [
        ("user.name", "Backup Seeder"),
        ("user.email", "backup@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&backup_work)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(backup_work.join(".tsf.toml"), valid_tsf).unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "valid backup commit"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    let backup_url = format!("file://{}", backup_bare.display());
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", &backup_url])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "-u", "origin", "main"])
            .current_dir(&backup_work)
            .status()
            .unwrap()
            .success()
    );

    seed_full_rung3_ledger(&state_dir, "insteadof-spoof", "mikeacjones/insteadof-spoof");

    // Create a temporary global gitconfig that rewrites the canonical GitHub HTTPS URL to the
    // local backup bare repo (mimicking a host `~/.gitconfig` `url.*.insteadOf` entry).
    let evil_gitconfig = tmp.path().join("evil-gitconfig");
    fs::write(
        &evil_gitconfig,
        format!(
            "[url \"{backup_url}\"]\n\tinsteadOf = https://github.com/mikeacjones/insteadof-spoof.git\n[protocol \"file\"]\n\tallow = always\n"
        ),
    )
    .unwrap();

    // Precondition proof: plain `git ls-remote` WITH `GIT_CONFIG_GLOBAL=<evil_gitconfig>` WOULD
    // rewrite the HTTPS URL to the local backup and succeed even with HTTPS_PROXY pointing at a
    // closed port!
    let probe = Command::new("git")
        .args([
            "ls-remote",
            "https://github.com/mikeacjones/insteadof-spoof.git",
            "HEAD",
        ])
        .env("GIT_CONFIG_GLOBAL", &evil_gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .output()
        .unwrap();
    assert!(
        probe.status.success() && !String::from_utf8_lossy(&probe.stdout).trim().is_empty(),
        "precondition: evil GIT_CONFIG_GLOBAL url.*.insteadOf must redirect plain git ls-remote to local backup; stderr={}",
        String::from_utf8_lossy(&probe.stderr)
    );

    // 1. Production CLI (`trusted_local_remotes_root == None`) MUST ignore `GIT_CONFIG_GLOBAL` AND
    //    `GIT_CONFIG_KEY_0` `url.*.insteadOf` rewrites in BOTH `--dry-run` and live mode and FAIL
    //    CLOSED without ever validating the local backup!
    for dry_run in [true, false] {
        let mut cmd = Command::new(TSF_BIN);
        cmd.args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "insteadof-spoof",
            "autonomous_squash",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
        ]);
        if dry_run {
            cmd.arg("--dry-run");
        }
        cmd.env("GIT_CONFIG_GLOBAL", &evil_gitconfig)
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", format!("url.{backup_url}.insteadOf"))
            .env(
                "GIT_CONFIG_VALUE_0",
                "https://github.com/mikeacjones/insteadof-spoof.git",
            )
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1");
        let out = cmd.output().unwrap();
        assert!(
            !out.status.success(),
            "P1 #3: production graduation (dry_run={dry_run}) MUST ignore url.*.insteadOf and fail closed! stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Persistent bare mirror with canonical `remote.origin.url` PLUS a local `url.*.insteadOf`
    //    entry in `<mirror>/config` MUST ALSO fail closed in BOTH `--dry-run` and live mode!
    let mirror_dir = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "insteadof-spoof")
        .unwrap();
    fs::create_dir_all(mirror_dir.parent().unwrap()).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&mirror_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&mirror_dir)
            .args([
                "remote",
                "add",
                "origin",
                "https://github.com/mikeacjones/insteadof-spoof.git",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&mirror_dir)
            .args([
                "config",
                "--local",
                &format!("url.{backup_url}.insteadOf"),
                "https://github.com/mikeacjones/insteadof-spoof.git",
            ])
            .status()
            .unwrap()
            .success()
    );

    for dry_run in [true, false] {
        let err = set_project_autonomy_with_options(
            &state_dir,
            ProjectSetAutonomyArgs {
                project_id: "insteadof-spoof".into(),
                mode: "autonomous_squash".into(),
                dry_run,
                gh_bin: Some(fake_gh.clone()),
                acknowledge_protection_limitations: false,
                force: false,
                json: true,
            },
            SetProjectAutonomyOptions {
                trusted_local_remotes_root: None,
                ..Default::default()
            },
        )
        .expect_err("P1 #3: mirror-local url.*.insteadOf MUST fail closed!");
        assert!(
            err.to_string().contains("forbidden local git config entry"),
            "P1 #3: expected forbidden local git config entry error (dry_run={dry_run}), got: {err}"
        );
    }

    assert!(
        read_calls(&gh_log).is_empty(),
        "P1 #3: zero gh API calls allowed when graduation fails closed on url.*.insteadOf!"
    );
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[test]
fn codex_r5_p2_2_dry_run_rejects_symlink_remote_escaping_trusted_root() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "symlink-escape"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "symlink-escape"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;

    // Seed a real bare repo OUTSIDE `trusted_local_remotes_root`, then plant a symlink inside
    // `trusted_local_remotes_root/mikeacjones/symlink-escape.git` pointing outside!
    let outside_bare = tmp
        .path()
        .join("outside-escape")
        .join("mikeacjones")
        .join("symlink-escape.git");
    fs::create_dir_all(outside_bare.parent().unwrap()).unwrap();
    let outside_work = tmp.path().join("outside-work");
    fs::create_dir_all(&outside_work).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&outside_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "--initial-branch=main"])
            .current_dir(&outside_work)
            .status()
            .unwrap()
            .success()
    );
    for (k, v) in [
        ("user.name", "Outside Seeder"),
        ("user.email", "outside@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&outside_work)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(outside_work.join(".tsf.toml"), valid_tsf).unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&outside_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "outside commit"])
            .current_dir(&outside_work)
            .status()
            .unwrap()
            .success()
    );
    let outside_url = format!("file://{}", outside_bare.display());
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", &outside_url])
            .current_dir(&outside_work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "-u", "origin", "main"])
            .current_dir(&outside_work)
            .status()
            .unwrap()
            .success()
    );

    let trusted_owner_dir = trusted_remotes_root(&state_dir).join("mikeacjones");
    fs::create_dir_all(&trusted_owner_dir).unwrap();
    let symlink_remote = trusted_owner_dir.join("symlink-escape.git");
    std::os::unix::fs::symlink(&outside_bare, &symlink_remote).unwrap();

    seed_full_rung3_ledger(&state_dir, "symlink-escape", "mikeacjones/symlink-escape");

    // Precondition: no persistent mirror exists.
    let mirror_path = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "symlink-escape")
        .unwrap();
    assert!(!mirror_path.exists());

    // `--dry-run` MUST validate the derived remote URL through `remote_url_matches_enrolled_repo`
    // and fail closed with `MirrorRemoteIdentityMismatch`!
    let err = run_set_autonomy_with_trusted_root(
        &state_dir,
        "symlink-escape",
        "autonomous_squash",
        true,
        &fake_gh,
    )
    .expect_err("P2 #2: --dry-run MUST reject derived symlink remote escaping trusted_local_remotes_root!");
    assert!(
        matches!(err, ProjectCliError::MirrorRemoteIdentityMismatch { .. }),
        "P2 #2: expected MirrorRemoteIdentityMismatch, got: {err}"
    );
    assert!(
        read_calls(&gh_log).is_empty(),
        "P2 #2: zero gh API calls allowed on symlink remote escape!"
    );
    assert!(
        !state_dir.join("mirrors").exists(),
        "P2 #2: --dry-run must not create persistent mirrors/"
    );
}

#[test]
fn codex_p4b_p1_3_graduation_fails_closed_without_verified_app_integration_id() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (fake_gh, _gh_state, gh_log) = create_fake_gh(tmp.path());

    // Deliberately omit `host.toml` (so no GitHub App `integration_id` exists for `mikeacjones`).
    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "missing-app-id"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "missing-app-id"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_origin_and_mirror(&state_dir, "mikeacjones", "missing-app-id", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "missing-app-id", "mikeacjones/missing-app-id");

    for dry_run in [true, false] {
        let err = run_set_autonomy_with_trusted_root(
            &state_dir,
            "missing-app-id",
            "autonomous_squash",
            dry_run,
            &fake_gh,
        )
        .expect_err("P1 #3: missing app integration_id MUST fail graduation closed");
        assert!(
            matches!(err, ProjectCliError::ProtectionFloorFailed { .. }),
            "expected ProtectionFloorFailed (dry_run={dry_run}), got: {err:?}"
        );
    }

    assert!(
        read_calls(&gh_log).is_empty(),
        "P1 #3: zero gh mutations allowed when app integration_id is missing"
    );
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
}

#[test]
fn codex_p4b_p1_3_graduation_fails_closed_and_rolls_back_when_live_protection_floor_fails() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    seed_host_app_toml(&state_dir, "mikeacjones", 424242);

    // Create a fake `gh` CLI that accepts ruleset writes, EXCEPT it simulates GitHub failing to
    // keep `immutable-releases` enabled (`GET immutable-releases` always reports `enabled: false`)
    // so `evaluate_protection_floor` MUST reject graduation and trigger rollback!
    let (inner_gh, gh_state_path, _inner_log) = create_fake_gh(tmp.path());
    let degraded_gh = tmp.path().join("degraded_gh");
    let wrapper = format!(
        r#"#!/usr/bin/env python3
import json, subprocess, sys

args = sys.argv[1:]
method = "GET"
endpoint = ""
i = 1
while i < len(args):
    a = args[i]
    if a in ("-X", "--method"):
        method = args[i + 1].upper()
        i += 2
    elif a in ("-H", "--header", "--input"):
        i += 2
    else:
        endpoint = a.lstrip("/")
        i += 1

if method == "GET" and endpoint.endswith("/immutable-releases"):
    sys.stdout.write(json.dumps({{"enabled": False}}))
    sys.exit(0)
if method == "PUT" and endpoint.endswith("/immutable-releases"):
    sys.exit(0)

res = subprocess.run([{inner:?}] + args)
sys.exit(res.returncode)
"#,
        inner = inner_gh.to_str().unwrap(),
    );
    fs::write(&degraded_gh, wrapper).unwrap();
    fs::set_permissions(&degraded_gh, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "degraded-floor"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "degraded-floor"
role = "primary"
"#,
    )
    .unwrap();

    let valid_tsf = r#"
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
cmd = "cargo test"

[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
probe = "always"
"#;
    seed_origin_and_mirror(&state_dir, "mikeacjones", "degraded-floor", valid_tsf);
    seed_full_rung3_ledger(&state_dir, "degraded-floor", "mikeacjones/degraded-floor");

    let err = run_set_autonomy_with_trusted_root(
        &state_dir,
        "degraded-floor",
        "autonomous_squash",
        false,
        &degraded_gh,
    )
    .expect_err("P1 #3: degraded live protection floor MUST fail graduation closed");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("native protection floor failed") || err_msg.contains("immutable releases"),
        "expected ProtectionFloorFailed diagnostic, got: {err_msg}"
    );

    // `projects.toml` MUST remain at `human_merge`!
    let after = ProjectsConfig::from_toml_str(
        &fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(after.projects[0].autonomy_mode, AutonomyMode::HumanMerge);

    // And GitHub `tsf-default-branch` MUST have been rolled back to `required_approving_review_count: 1`!
    let gh_state: Value =
        serde_json::from_str(&fs::read_to_string(&gh_state_path).unwrap()).unwrap();
    let rulesets = gh_state["repos"]["mikeacjones/degraded-floor"]["rulesets"]
        .as_object()
        .unwrap();
    let default_branch_rs = rulesets
        .values()
        .find(|rs| rs["name"] == "tsf-default-branch")
        .expect("default branch ruleset");
    let pr_rule = default_branch_rs["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .expect("pull_request rule");
    assert_eq!(
        pr_rule["parameters"]["required_approving_review_count"], 1,
        "rollback must restore 1 required approving review after protection floor failure"
    );
}
