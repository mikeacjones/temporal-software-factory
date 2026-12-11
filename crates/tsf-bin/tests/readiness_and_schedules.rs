use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::Value;
use tempfile::TempDir;
use temporalio_client::schedules::ListSchedulesOptions;
use temporalio_client::{ClientOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::ledger::{CiHealthRow, RunRecord, RunsLedger, TicketDedupeRow};
use tsf_bin::schedule::{list_schedules_entries, reconcile_project_schedules};
use tsf_bin::ui::{TemporalUiScheduleClient, UiScheduleClient};
use tsf_bin::worker::ensure_webhook_replay_schedule;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::readiness::SCOUT_DEDUPE_SOURCE_KIND;
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::ScheduledTriggerWorkflow;
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WEBHOOK_REPLAY_SCHEDULE_ID, WorkflowTimingConfig,
};

const TSF_BIN: &str = env!("CARGO_BIN_EXE_tsf");

fn pick_free_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn seed_origin_and_mirror(state_dir: &Path, owner: &str, repo: &str, tsf_toml: &str) -> String {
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

    fs::create_dir_all(work.join(".tsf/scouts")).unwrap();
    fs::create_dir_all(work.join(".tsf/retros")).unwrap();
    fs::write(work.join(".tsf.toml"), tsf_toml).unwrap();
    fs::write(
        work.join(".tsf/scouts/sdk-core-drift.md"),
        "Check upstream sdk-core releases.",
    )
    .unwrap();
    fs::write(
        work.join(".tsf/retros/monthly.md"),
        "Retire recurring defect classes into executable checks.",
    )
    .unwrap();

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
            remote_url: remote_url.clone(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .unwrap();
    remote_url
}

#[test]
fn ctl_project_readiness_evaluates_rung_1_2_3_sql_metrics_and_repo_config_in_json_and_table_modes() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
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
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();

    seed_origin_and_mirror(
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[adversarial]
enabled = true
probe = "autonomous_only"

[[checks]]
name = "zig-test"
cmd = "zig build test"
tier = "hermetic"
"#,
    );

    let ledger = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();
    let now_ms = 1_780_000_000_000_i64;

    // 30 clean merged delivery PRs (`>= 10` for Rung 1, `>= 25` for Rung 3; `100% >= 90%` clean trailing 20)
    for pr in 1..=30_u64 {
        ledger
            .record_merged_delivery_pr(
                "temporal-sdk-zig",
                &format!("workitem/mikeacjones/temporal-sdk-zig/issue/{pr}"),
                pr,
                true,
                now_ms - 60_000 + (pr as i64),
            )
            .unwrap();
    }

    // 30 clean check/implement Runs (`0% <= 5%` CIRefused/RunnerFault rate) + 10 trailing clean adversarial_stage1 Runs
    for idx in 1..=30_u64 {
        let run_ulid = format!("01JPR00000000000000000{:04}", idx);
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: run_ulid.clone(),
                    workitem_id: format!("workitem/mikeacjones/temporal-sdk-zig/issue/{idx}"),
                    project_id: "temporal-sdk-zig".into(),
                    repo: "mikeacjones/temporal-sdk-zig".into(),
                    task: "check".into(),
                    tier: "deterministic".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: Some("aaa".into()),
                    head_sha: Some("bbb".into()),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(1_000),
                    turns: None,
                    input_tokens: None,
                    output_tokens: None,
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: now_ms - 50_000 + (idx as i64) * 10,
                    finished_at_ms: Some(now_ms - 49_000 + (idx as i64) * 10),
                },
                None,
            )
            .unwrap();
        ledger
            .record_ci_health(&CiHealthRow {
                sighting_id: 0,
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                step_name: "zig-test".into(),
                event_kind: "pass".into(),
                duration_ms: 1_000,
                failure_sig_hash: None,
                fault_code: None,
                run_ulid,
                recorded_at_ms: now_ms - 49_000 + (idx as i64) * 10,
            })
            .unwrap();
    }
    for adv in 1..=10_u64 {
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: format!("01JPRADV00000000000000{:04}", adv),
                    workitem_id: format!("workitem/mikeacjones/temporal-sdk-zig/issue/{adv}"),
                    project_id: "temporal-sdk-zig".into(),
                    repo: "mikeacjones/temporal-sdk-zig".into(),
                    task: "adversarial_stage1".into(),
                    tier: "deterministic".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: Some("aaa".into()),
                    head_sha: Some("bbb".into()),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(500),
                    turns: None,
                    input_tokens: None,
                    output_tokens: None,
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

    // 10 triaged Scout tickets: 9 promoted to ready (`ready`), 1 closed `not_planned`, 0 `duplicate` -> 90% >= 80%
    for t in 1..=10_i64 {
        ledger
            .upsert_ticket_dedupe(&TicketDedupeRow {
                project_id: "temporal-sdk-zig".into(),
                source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                dedupe_key: format!("sdk-core:v1.4.{t}"),
                issue_number: 500 + t,
                issue_state: if t == 10 {
                    "not_planned".into()
                } else {
                    "open".into()
                },
                evidence_sha256: format!("sha-{t}"),
                last_supplemented_at_ms: None,
                created_at_ms: now_ms - 30_000 + t,
            })
            .unwrap();
        if t <= 9 {
            assert_eq!(
                ledger
                    .mark_ticket_dedupe_triaged_ready("temporal-sdk-zig", 500 + t)
                    .unwrap(),
                1
            );
        }
    }

    // 0. While `probe = "autonomous_only"` under `autonomy_mode = "human_merge"` (and only Stage-1 Runs exist),
    //    Rung 1 & Rung 2 pass, while Rung 3 MUST fail!
    let pre_s2_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "readiness",
            "temporal-sdk-zig",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(pre_s2_out.status.success());
    let pre_s2_parsed: Value = serde_json::from_slice(&pre_s2_out.stdout).unwrap();
    assert_eq!(pre_s2_parsed["rung1"]["passed"], true);
    assert_eq!(pre_s2_parsed["rung2"]["passed"], true);
    assert_eq!(
        pre_s2_parsed["rung3"]["passed"], false,
        "Rung 3 must fail under human_merge when probe = autonomous_only or Stage-2 Runs are absent: {pre_s2_parsed}"
    );

    // Enable `probe = "always"` in `.tsf.toml` and record 10 consecutive Stage-2 `adversarial_verify` passes!
    seed_origin_and_mirror(
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[adversarial]
enabled = true
probe = "always"

[[checks]]
name = "zig-test"
cmd = "zig build test"
tier = "hermetic"
"#,
    );
    for adv in 1..=10_u64 {
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: format!("01JPRADVS2000000000000{:04}", adv),
                    workitem_id: format!("workitem/mikeacjones/temporal-sdk-zig/issue/{adv}"),
                    project_id: "temporal-sdk-zig".into(),
                    repo: "mikeacjones/temporal-sdk-zig".into(),
                    task: "adversarial_verify".into(),
                    tier: "cross-family-brake".into(),
                    runner_pool: "linux-standard".into(),
                    harness: Some("agy".into()),
                    model: Some("gemini-2.5-pro".into()),
                    effort: Some("high".into()),
                    epoch_id: 1,
                    base_sha: Some("aaa".into()),
                    head_sha: Some("bbb".into()),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(500),
                    turns: Some(3),
                    input_tokens: Some(100),
                    output_tokens: Some(40),
                    cache_read_tokens: None,
                    thinking_tokens: None,
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: now_ms - 9_400 + (adv as i64) * 10,
                    finished_at_ms: Some(now_ms - 9_000 + (adv as i64) * 10),
                },
                None,
            )
            .unwrap();
    }

    // 1. `--json` mode: all 3 rungs pass!
    let json_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "readiness",
            "temporal-sdk-zig",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "readiness --json failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["project_id"], "temporal-sdk-zig");
    assert_eq!(parsed["rung1"]["passed"], true);
    assert_eq!(parsed["rung2"]["passed"], true);
    assert_eq!(parsed["rung3"]["passed"], true);

    // 2. Human-readable table mode works cleanly.
    let human_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "readiness",
            "temporal-sdk-zig",
        ])
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_stdout.contains("temporal-sdk-zig"));
    assert!(human_stdout.contains("Rung 1"));
    assert!(human_stdout.contains("Rung 2"));
    assert!(human_stdout.contains("Rung 3"));

    // 3. Inject 1 post-merge `base_branch` break -> Rungs 1, 2, and 3 immediately fail!
    ledger
        .record_post_merge_base_break("temporal-sdk-zig", now_ms)
        .unwrap();
    let broken_out = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "readiness",
            "temporal-sdk-zig",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(broken_out.status.success());
    let broken_json: Value = serde_json::from_slice(&broken_out.stdout).unwrap();
    assert_eq!(broken_json["rung1"]["passed"], false);
    assert_eq!(broken_json["rung2"]["passed"], false);
    assert_eq!(broken_json["rung3"]["passed"], false);
}

#[tokio::test]
async fn schedule_reconciler_and_ctl_schedule_list_trigger_pause_resume_work_atomically() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();

    seed_origin_and_mirror(
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "zig-test"
cmd = "zig build test"
tier = "hermetic"

[[schedules]]
name = "weekly-sdk-core-drift"
cron = "0 9 * * MON"
timezone = "America/New_York"
task = "scout"
prompt_file = ".tsf/scouts/sdk-core-drift.md"
pool = "linux-standard"
ticket_policy = "intake"

[[schedules]]
name = "monthly-retro"
cron = "0 10 1 * *"
timezone = "America/New_York"
task = "retro"
prompt_file = ".tsf/retros/monthly.md"
pool = "linux-heavy"
"#,
    );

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
    let addr = format!("http://127.0.0.1:{temporal_port}");

    // Seed a factory maintenance schedule (`sched/_factory/webhook-replay`) to prove reconciler never deletes it.
    ensure_webhook_replay_schedule(&client).await.unwrap();

    // 1. Reconcile with `schedules_enabled = false`: creates both `tsf-sched/...` schedules atomically
    //    with `catchup_window = 2h` (7200s), `overlap_policy = Skip` (1), `jitter = 15m` (900s), and `paused = true`.
    let report1 = reconcile_project_schedules(&client, &state_dir, None)
        .await
        .unwrap();
    assert_eq!(report1.created.len(), 2);
    assert!(report1.deleted.is_empty());

    let scout_sched_id = "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/weekly-sdk-core-drift";
    let retro_sched_id = "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/monthly-retro";

    let scout_desc = client
        .get_schedule_handle(scout_sched_id)
        .describe(Default::default())
        .await
        .unwrap();
    let raw_sched = scout_desc.raw().schedule.as_ref().expect("schedule proto");
    let policies = raw_sched.policies.as_ref().expect("policies proto");
    assert_eq!(policies.overlap_policy, 1, "ScheduleOverlapPolicy::Skip");
    assert_eq!(
        policies.catchup_window.as_ref().map(|d| d.seconds),
        Some(7_200),
        "catchup_window must be set atomically to 2h (7200s) on creation"
    );
    let spec = raw_sched.spec.as_ref().expect("spec proto");
    assert_eq!(spec.timezone_name, "America/New_York");
    assert_eq!(
        spec.jitter.as_ref().map(|d| d.seconds),
        Some(900),
        "jitter must default to 15m (900s)"
    );
    let state = raw_sched.state.as_ref().expect("state proto");
    assert!(
        state.paused,
        "schedule must be created paused when schedules_enabled = false"
    );

    // 2. `tsf ctl schedule resume` refuses while `schedules_enabled = false` in `projects.toml`.
    let sd_refuse = state_dir.clone();
    let addr_refuse = addr.clone();
    let refuse_out = tokio::task::spawn_blocking(move || {
        Command::new(TSF_BIN)
            .args([
                "ctl",
                "schedule",
                "--state-dir",
                sd_refuse.to_str().unwrap(),
                "--address",
                &addr_refuse,
                "--namespace",
                "factory",
                "resume",
                "temporal-sdk-zig",
                "weekly-sdk-core-drift",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        !refuse_out.status.success(),
        "resume must fail closed while schedules_enabled = false"
    );

    // 3. Flip `schedules_enabled = true` in `projects.toml` and remove `monthly-retro` from `.tsf.toml`,
    //    then re-run `reconcile_project_schedules`:
    //    - `monthly-retro` is deleted
    //    - `sched/_factory/webhook-replay` is untouched
    //    - `weekly-sdk-core-drift` is updated to `paused = false` while keeping `catchup_window = 2h`!
    fs::write(
        state_dir.join("projects.toml"),
        r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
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
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();

    seed_origin_and_mirror(
        &state_dir,
        "mikeacjones",
        "temporal-sdk-zig",
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "zig-test"
cmd = "zig build test"
tier = "hermetic"

[[climbs]]
name = "p95-latency"
metric_cmd = "sh bench/score.sh"
direction = "minimize"
samples = 3
min_delta = 5.0
immutable_globs = [".tsf.toml", "bench/score.sh"]

[[schedules]]
name = "weekly-sdk-core-drift"
cron = "0 9 * * MON"
timezone = "America/New_York"
task = "scout"
prompt_file = ".tsf/scouts/sdk-core-drift.md"
pool = "linux-standard"
ticket_policy = "intake"

[[schedules]]
name = "daily-intake-explore"
cron = "0 11 * * *"
timezone = "America/New_York"
task = "explore"
prompt_file = ".tsf/explores/intake.md"
pool = "linux-standard"
ticket_policy = "intake"

[[schedules]]
name = "nightly-p95-ratchet"
cron = "0 2 * * *"
timezone = "America/New_York"
task = "ratchet"
climb = "p95-latency"
prompt_file = ".tsf/climbs/p95.md"
pool = "linux-standard"
"#,
    );

    let report2 = reconcile_project_schedules(&client, &state_dir, None)
        .await
        .unwrap();
    let explore_sched_id = "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/daily-intake-explore";
    let ratchet_sched_id = "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/nightly-p95-ratchet";
    assert_eq!(
        report2.created,
        vec![explore_sched_id.to_string(), ratchet_sched_id.to_string()]
    );
    assert!(report2.skipped_unsupported.is_empty());
    assert_eq!(report2.updated, vec![scout_sched_id.to_string()]);
    assert_eq!(report2.deleted, vec![retro_sched_id.to_string()]);

    // Verify `monthly-retro` is gone and `sched/_factory/webhook-replay` still exists.
    assert!(
        client
            .get_schedule_handle(retro_sched_id)
            .describe(Default::default())
            .await
            .is_err()
    );
    assert!(
        client
            .get_schedule_handle(WEBHOOK_REPLAY_SCHEDULE_ID)
            .describe(Default::default())
            .await
            .is_ok()
    );
    let scout_desc2 = client
        .get_schedule_handle(scout_sched_id)
        .describe(Default::default())
        .await
        .unwrap();
    assert!(
        !scout_desc2
            .raw()
            .schedule
            .as_ref()
            .unwrap()
            .state
            .as_ref()
            .unwrap()
            .paused,
        "weekly-sdk-core-drift must unpause when schedules_enabled = true"
    );

    // 4. Exercise `tsf ctl schedule list --json`, `pause`, `resume`, and `trigger`!
    let sd_list = state_dir.clone();
    let addr_list = addr.clone();
    let list_out = tokio::task::spawn_blocking(move || {
        Command::new(TSF_BIN)
            .args([
                "ctl",
                "schedule",
                "--state-dir",
                sd_list.to_str().unwrap(),
                "--address",
                &addr_list,
                "--namespace",
                "factory",
                "list",
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        list_out.status.success(),
        "schedule list failed:\n{}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let listed: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let listed_arr = listed.as_array().expect("JSON array of schedules");
    assert!(
        listed_arr
            .iter()
            .any(|e| e["schedule_id"] == scout_sched_id && e["paused"] == false)
    );
    assert!(
        listed_arr
            .iter()
            .any(|e| e["schedule_id"] == explore_sched_id && e["paused"] == false)
    );
    assert!(
        listed_arr
            .iter()
            .any(|e| e["schedule_id"] == ratchet_sched_id && e["paused"] == false)
    );
    assert!(
        listed_arr.iter().any(|e| {
            e["schedule_id"] == WEBHOOK_REPLAY_SCHEDULE_ID
                && e["project_id"] == "_factory"
                && e["schedule_name"] == "webhook-replay"
        }),
        "sched/_factory/webhook-replay must list with project_id=_factory and schedule_name=webhook-replay: {listed_arr:?}"
    );

    // `_factory` filter + pause/resume via `_factory <name>` shorthand + missing `_factory` returns NotFound.
    let factory_entries = list_schedules_entries(&client, Some("_factory")).await.unwrap();
    assert_eq!(factory_entries.len(), 1);
    assert_eq!(factory_entries[0].schedule_id, WEBHOOK_REPLAY_SCHEDULE_ID);

    let ui_sched = TemporalUiScheduleClient::new(client.clone(), state_dir.clone());
    let paused_factory = ui_sched
        .pause_schedule("_factory".into(), "webhook-replay".into())
        .await
        .unwrap();
    assert_eq!(paused_factory.schedule_id, WEBHOOK_REPLAY_SCHEDULE_ID);
    assert_eq!(paused_factory.paused, Some(true));
    let resumed_factory = ui_sched
        .resume_schedule("_factory".into(), "webhook-replay".into())
        .await
        .unwrap();
    assert_eq!(resumed_factory.schedule_id, WEBHOOK_REPLAY_SCHEDULE_ID);
    assert_eq!(resumed_factory.paused, Some(false));
    assert!(
        ui_sched
            .pause_schedule("_factory".into(), "does-not-exist".into())
            .await
            .is_err(),
        "unknown _factory schedule must return NotFound"
    );

    // `sync_project_schedules(project, false)` guarantees existing Temporal Schedules for that project pause.
    ui_sched
        .sync_project_schedules("temporal-sdk-zig".into(), false)
        .await
        .unwrap();
    assert!(
        client
            .get_schedule_handle(scout_sched_id)
            .describe(Default::default())
            .await
            .unwrap()
            .raw()
            .schedule
            .as_ref()
            .unwrap()
            .state
            .as_ref()
            .unwrap()
            .paused,
        "sync_project_schedules(_, false) must pause existing project schedules"
    );
    ui_sched
        .sync_project_schedules("temporal-sdk-zig".into(), true)
        .await
        .unwrap();
    assert!(
        !client
            .get_schedule_handle(scout_sched_id)
            .describe(Default::default())
            .await
            .unwrap()
            .raw()
            .schedule
            .as_ref()
            .unwrap()
            .state
            .as_ref()
            .unwrap()
            .paused,
        "sync_project_schedules(_, true) must reconcile back to unpaused when enabled"
    );

    // Pause via `<project> <name>` shorthand
    let sd_pause = state_dir.clone();
    let addr_pause = addr.clone();
    let pause_out = tokio::task::spawn_blocking(move || {
        Command::new(TSF_BIN)
            .args([
                "ctl",
                "schedule",
                "--state-dir",
                sd_pause.to_str().unwrap(),
                "--address",
                &addr_pause,
                "--namespace",
                "factory",
                "pause",
                "temporal-sdk-zig",
                "weekly-sdk-core-drift",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(pause_out.status.success());
    assert!(
        client
            .get_schedule_handle(scout_sched_id)
            .describe(Default::default())
            .await
            .unwrap()
            .raw()
            .schedule
            .as_ref()
            .unwrap()
            .state
            .as_ref()
            .unwrap()
            .paused
    );

    // Resume via `<project> <name>` shorthand
    let sd_resume = state_dir.clone();
    let addr_resume = addr.clone();
    let resume_out = tokio::task::spawn_blocking(move || {
        Command::new(TSF_BIN)
            .args([
                "ctl",
                "schedule",
                "--state-dir",
                sd_resume.to_str().unwrap(),
                "--address",
                &addr_resume,
                "--namespace",
                "factory",
                "resume",
                "temporal-sdk-zig",
                "weekly-sdk-core-drift",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(resume_out.status.success());

    // Start minimal orchestrator + runner workers where project has `max_scheduled_runs_per_day = 0`
    // (or paused/skipping context) — actually let's run an orchestrator worker with a Scout executor
    // or verify `tsf ctl schedule trigger` dispatches `ScheduledTriggerWorkflow` (`sched/temporal-sdk-zig/weekly-sdk-core-drift*`)!
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<ScheduledTriggerWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_activities(OrchestratorActivitiesImpl::default())
            .build(),
    )
    .unwrap();
    let mut linux_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(RunnerActivitiesImpl::default())
            .build(),
    )
    .unwrap();
    let orch_sh = orch_worker.shutdown_handle();
    let linux_sh = linux_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let mut o_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let mut l_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            let _ = client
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

            let sd_trig = state_dir.clone();
            let addr_trig = addr.clone();
            let trig_out = tokio::task::spawn_blocking(move || {
                Command::new(TSF_BIN)
                    .args([
                        "ctl",
                        "schedule",
                        "--state-dir",
                        sd_trig.to_str().unwrap(),
                        "--address",
                        &addr_trig,
                        "--namespace",
                        "factory",
                        "trigger",
                        "temporal-sdk-zig",
                        "weekly-sdk-core-drift",
                        "--json",
                    ])
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                trig_out.status.success(),
                "schedule trigger failed:\n{}",
                String::from_utf8_lossy(&trig_out.stderr)
            );

            // Poll `describe()` on the schedule until `recent_actions` records the triggered `sched/temporal-sdk-zig/weekly-sdk-core-drift*` execution!
            let mut triggered_wf_id = None;
            for _ in 0..60 {
                let desc = client
                    .get_schedule_handle(scout_sched_id)
                    .describe(Default::default())
                    .await
                    .unwrap();
                if let Some(info) = desc.raw().info.as_ref()
                    && let Some(act) = info.recent_actions.last()
                    && let Some(exec) = act.start_workflow_result.as_ref()
                {
                    triggered_wf_id = Some(exec.workflow_id.clone());
                    break;
                }
                let _ = ListSchedulesOptions::default();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let wf_id = triggered_wf_id.expect("triggered ScheduledTriggerWorkflow recorded");
            assert!(
                wf_id.starts_with("sched/temporal-sdk-zig/weekly-sdk-core-drift"),
                "unexpected triggered workflow_id: {wf_id}"
            );

            linux_sh();
            orch_sh();
            let _ = (&mut l_task).await;
            let _ = (&mut o_task).await;
        })
        .await;
}
