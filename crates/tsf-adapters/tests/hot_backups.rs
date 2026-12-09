use std::fs;

use rusqlite::Connection;
use tempfile::TempDir;
use tsf_adapters::backup::{
    BackupDate, BackupError, HotBackupConfig, compute_retention_plan, run_hot_backups,
};
use tsf_adapters::ledger::{RunFtsEntry, RunRecord, RunsLedger};

fn create_sample_temporal_db(path: &std::path::Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE executions (id TEXT PRIMARY KEY, status TEXT NOT NULL);
         INSERT INTO executions (id, status) VALUES ('coordinator/mac-studio', 'Running');",
    )
    .unwrap();
}

#[test]
fn hot_backups_vacuum_into_both_wal_databases_and_copy_configs() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Populate temporal.db in WAL mode with an open concurrent writer connection
    let temporal_db = state_dir.join("temporal.db");
    create_sample_temporal_db(&temporal_db);
    let _live_temporal_conn = Connection::open(&temporal_db).unwrap();

    // Populate runs-ledger.db in WAL mode with a real RunRecord
    let ledger_db = state_dir.join("runs-ledger.db");
    let ledger = RunsLedger::open(&ledger_db).unwrap();
    ledger
        .upsert_run(
            &RunRecord {
                run_ulid: "01JFAKEBACKUP0000000000001".into(),
                workitem_id: "workitem/mikeacjones/demo/issue/1".into(),
                project_id: "demo".into(),
                repo: "mikeacjones/demo".into(),
                task: "implement".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: Some("agy".into()),
                model: Some("gemini-4-neon-high".into()),
                effort: Some("high".into()),
                epoch_id: 1,
                base_sha: Some("abc".into()),
                head_sha: Some("def".into()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(1200),
                turns: Some(2),
                input_tokens: Some(100),
                output_tokens: Some(50),
                cache_read_tokens: Some(0),
                thinking_tokens: Some(10),
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: 1_765_280_000_000,
                finished_at_ms: Some(1_765_280_001_200),
            },
            Some(&RunFtsEntry {
                summary_text: "hot backup verification run".into(),
                ..Default::default()
            }),
        )
        .unwrap();

    fs::write(state_dir.join("host.toml"), "version = 1\n").unwrap();
    fs::write(state_dir.join("projects.toml"), "version = 1\nprojects = []\n").unwrap();

    let cfg = HotBackupConfig::for_state_dir(&state_dir);
    let date = BackupDate::new(2026, 12, 9).unwrap();
    let report = run_hot_backups(&cfg, date).expect("hot backup must succeed");

    let snap_dir = state_dir.join("backups/2026-12-09");
    assert_eq!(report.snapshot_dir, snap_dir);
    assert!(snap_dir.join("temporal.db").exists());
    assert!(snap_dir.join("runs-ledger.db").exists());
    assert_eq!(
        fs::read_to_string(snap_dir.join("host.toml")).unwrap(),
        "version = 1\n"
    );
    assert_eq!(
        fs::read_to_string(snap_dir.join("projects.toml")).unwrap(),
        "version = 1\nprojects = []\n"
    );

    // Verify both VACUUM INTO snapshots are consistent, readable standalone SQLite databases
    let check_temporal = Connection::open(snap_dir.join("temporal.db")).unwrap();
    let status: String = check_temporal
        .query_row(
            "SELECT status FROM executions WHERE id = 'coordinator/mac-studio'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status, "Running");

    let check_ledger = RunsLedger::open(snap_dir.join("runs-ledger.db")).unwrap();
    let detail = check_ledger
        .get_run("01JFAKEBACKUP0000000000001")
        .unwrap()
        .expect("backed-up run must be readable");
    assert_eq!(detail.run.project_id, "demo");

    // Re-running on the exact same date must be idempotent (no VACUUM INTO exists error)
    let report2 = run_hot_backups(&cfg, date).expect("same-day backup re-run must succeed");
    assert_eq!(report2.snapshot_dir, snap_dir);
}

#[test]
fn retention_policy_keeps_14_daily_plus_4_weekly_and_prunes_older_snapshots() {
    // Generate 50 consecutive daily dates ending 2026-12-09.
    let end = BackupDate::new(2026, 12, 9).unwrap();
    let all_dates: Vec<BackupDate> = (0..50)
        .map(|offset| BackupDate::from_days_since_epoch(end.days_since_epoch() - offset))
        .collect();

    let plan = compute_retention_plan(&all_dates, 14, 4);
    assert_eq!(plan.keep_daily.len(), 14);
    assert_eq!(plan.keep_weekly.len(), 4);
    assert_eq!(plan.prune.len(), 50 - 14 - 4);

    // Verify none of keep_daily, keep_weekly, prune overlap
    for d in &plan.keep_daily {
        assert!(!plan.keep_weekly.contains(d));
        assert!(!plan.prune.contains(d));
    }
    for d in &plan.keep_weekly {
        assert!(!plan.prune.contains(d));
    }

    // Verify filesystem pruning in a real backups directory
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let backups_dir = state_dir.join("backups");
    fs::create_dir_all(&backups_dir).unwrap();
    create_sample_temporal_db(&state_dir.join("temporal.db"));
    let _ = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();

    for d in &all_dates {
        let p = backups_dir.join(d.format_ymd());
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("marker.txt"), d.format_ymd()).unwrap();
    }
    // Non-date directories must never be touched by retention pruning.
    fs::create_dir_all(backups_dir.join("manual-pre-upgrade")).unwrap();

    let cfg = HotBackupConfig::for_state_dir(&state_dir);
    let report = run_hot_backups(&cfg, end).unwrap();
    assert_eq!(report.pruned_dirs.len(), 32);
    assert!(backups_dir.join("manual-pre-upgrade").exists());

    let remaining_date_dirs: Vec<String> = fs::read_dir(&backups_dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.ok()?.file_name().to_string_lossy().to_string();
            BackupDate::parse_ymd(&name).map(|_| name)
        })
        .collect();
    assert_eq!(remaining_date_dirs.len(), 18);
}

#[test]
fn hot_backups_returns_missing_database_error_when_temporal_db_absent() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("empty-state");
    fs::create_dir_all(&state_dir).unwrap();

    let cfg = HotBackupConfig::for_state_dir(&state_dir);
    let err = run_hot_backups(&cfg, BackupDate::new(2026, 12, 9).unwrap())
        .expect_err("missing temporal.db must fail so BackupFailed ops alert fires");
    assert!(matches!(err, BackupError::MissingDatabase { .. }));
}
