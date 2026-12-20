use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::ledger::{CiHealthRow, RunRecord, RunsLedger, TicketDedupeRow};
use tsf_policy::config::{AutonomyMode, ProjectsConfig};
use tsf_policy::readiness::SCOUT_DEDUPE_SOURCE_KIND;

const TSF_BIN: &str = env!("CARGO_BIN_EXE_tsf");

fn seed_origin_and_mirror(state_dir: &Path, owner: &str, repo: &str, tsf_toml: &str) {
    let remote_bare = state_dir.join(format!("origin-{owner}-{repo}.git"));
    if remote_bare.exists() {
        fs::remove_dir_all(&remote_bare).unwrap();
    }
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
    let refused = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo",
            "autonomous_squash",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "expected set-autonomy to refuse graduation when Rung 3 fails"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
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
    let graduated = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo",
            "autonomous_squash",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        graduated.status.success(),
        "expected set-autonomy graduation to succeed, stderr: {}",
        String::from_utf8_lossy(&graduated.stderr)
    );
    let grad_json: Value = serde_json::from_slice(&graduated.stdout).unwrap();
    assert_eq!(grad_json["autonomy_mode"], "autonomous_squash");
    assert_eq!(grad_json["previous_autonomy_mode"], "human_merge");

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
        serde_json::json!(["squash"])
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

    // 1. Fresh state_dir without `runs-ledger.db`: `set-autonomy --dry-run fresh-demo autonomous_squash`
    //    MUST evaluate readiness as 0 runs (refusing graduation) AND create ZERO `runs-ledger.db`!
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "fresh-demo",
            "autonomous_squash",
            "--dry-run",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn set-autonomy --dry-run");
    assert!(
        !out.status.success(),
        "0-run project must fail Rung-3 readiness gate, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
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
    let out_ro = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "fresh-demo",
            "autonomous_squash",
            "--dry-run",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn set-autonomy --dry-run on read-only db");
    let stderr_ro = String::from_utf8_lossy(&out_ro.stderr);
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

    let failed_removed = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo-pin",
            "autonomous_squash",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !failed_removed.status.success(),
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

    let child = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo-pin",
            "autonomous_squash",
            "--gh-bin",
            gating_gh.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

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
    let out = child.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
        "P1 #4: removing .tsf.toml on remote during graduation MUST fail closed! stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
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
    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "wal-demo",
            "autonomous_squash",
            "--dry-run",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn set-autonomy --dry-run");
    let stderr = String::from_utf8_lossy(&out.stderr);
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

    let child = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "demo-rb",
            "autonomous_squash",
            "--gh-bin",
            gating_gh.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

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
    let out = child.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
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
        state_dir.join("origin-mikeacjones-decoy-valid.git").display()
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
    for extra_args in [&["--dry-run"][..], &[][..]] {
        let mut cmd = Command::new(TSF_BIN);
        cmd.args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "enrolled-no-toml",
            "autonomous_squash",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
        ]);
        cmd.args(extra_args);
        let out = cmd.output().unwrap();
        assert!(
            !out.status.success(),
            "P1 #2: graduation with repointed mirror origin MUST fail closed (extra_args={extra_args:?})!"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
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

    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "dry-newer",
            "autonomous_squash",
            "--dry-run",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "P2 #3: --dry-run MUST pass readiness for valid newer remote commit absent from persistent mirror! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["readiness"]["rung3"]["passed"], true);
    let non_empty_checks_passed = report["readiness"]["rung1"]["criteria"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "non_empty_checks")
        .and_then(|c| c["passed"].as_bool())
        .unwrap_or(false);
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

    let out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "set-autonomy",
            "wal-noshm",
            "autonomous_squash",
            "--dry-run",
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "P2 #4: set-autonomy --dry-run MUST read uncheckpointed Rung-3 rows from -wal without -shm! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["readiness"]["rung3"]["passed"], true);
    assert!(
        !live_shm.exists(),
        "P2 #4: set-autonomy --dry-run MUST NOT create runs-ledger.db-shm in state_dir!"
    );
}
