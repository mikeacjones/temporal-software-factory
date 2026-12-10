use serde_json::{Value, json};
use tsf_adapters::ledger::{CiHealthRow, DiscoveryRow, EventInsert, RunsLedger};
use tsf_policy::evidence::{
    CI_HEALTH_ROLLING_WINDOW_MS, DISCOVERY_BLOCK_SCHEMA, DISCOVERY_TTL_MS,
    FLAKE_SIGHTING_BLOCK_SCHEMA, compute_discovery_anchor_hash, discovery_id_from_anchor_hash,
};
use tsf_policy::mcp::DiscoveryKind;

#[test]
fn record_discovery_with_event_deduplicates_anchor_hash_refreshes_30d_ttl_and_emits_discovery_v1_events() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).expect("open WAL ledger");

    let now_ms: i64 = 1_765_400_000_000;
    let paths = vec!["crates/tsf-policy/src/triage.rs".to_string()];
    let anchor = compute_discovery_anchor_hash(
        "temporal-sdk-zig",
        "mikeacjones/temporal-sdk-zig",
        DiscoveryKind::RootCause,
        &paths,
        Some("evaluate_six_gate_triage"),
    );
    let disc_id = discovery_id_from_anchor_hash(&anchor);

    let first_row = DiscoveryRow {
        discovery_id: disc_id.clone(),
        project_id: "temporal-sdk-zig".into(),
        repo: "mikeacjones/temporal-sdk-zig".into(),
        kind: "root_cause".into(),
        anchor_hash: anchor.clone(),
        paths_json: serde_json::to_string(&paths).unwrap(),
        symbol: Some("evaluate_six_gate_triage".into()),
        summary: "Initial hypothesis on exit code 127".into(),
        status: "active".into(),
        source_run_ulid: "01JFA000000000000000000001".into(),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + DISCOVERY_TTL_MS,
    };

    let c1 = ledger
        .record_discovery_with_event(
            &first_row,
            Some("workitem/mikeacjones/temporal-sdk-zig/issue/12"),
        )
        .expect("record first discovery");
    assert!(c1 > 0);

    // Re-recording same (project_id, kind, anchor_hash) in a later Run deduplicates the row,
    // updates summary + +30d expiry, and appends a fresh `discovery@1` event.
    let later_ms = now_ms + 3_600_000;
    let updated_row = DiscoveryRow {
        summary: "Confirmed Gate 2 classifies exit 127 before flaky rerun".into(),
        source_run_ulid: "01JFA000000000000000000002".into(),
        created_at_ms: later_ms,
        expires_at_ms: later_ms + DISCOVERY_TTL_MS,
        ..first_row
    };
    let c2 = ledger
        .record_discovery_with_event(
            &updated_row,
            Some("workitem/mikeacjones/temporal-sdk-zig/issue/12"),
        )
        .expect("record deduplicated discovery");
    assert!(c2 > c1);

    // Exactly 1 active row exists (deduplicated!), and expires after +30d.
    let active = ledger
        .list_active_discoveries("temporal-sdk-zig", later_ms + 1_000, 20)
        .expect("list active");
    assert_eq!(active.len(), 1);
    assert_eq!(
        active[0].summary,
        "Confirmed Gate 2 classifies exit 127 before flaky rerun"
    );
    assert_eq!(active[0].expires_at_ms, later_ms + DISCOVERY_TTL_MS);

    // Past +30d TTL, list_active_discoveries hides expired rows while audit table retains them.
    let after_ttl = ledger
        .list_active_discoveries("temporal-sdk-zig", later_ms + DISCOVERY_TTL_MS + 1, 20)
        .expect("list after ttl");
    assert!(after_ttl.is_empty());
    assert_eq!(
        ledger
            .list_discoveries_for_audit("temporal-sdk-zig")
            .expect("audit rows")
            .len(),
        1
    );

    // Both `discovery@1` events are persisted on `<project>/blackboard`.
    let events = ledger.list_events_after(0, 10).expect("events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].block_schema, DISCOVERY_BLOCK_SCHEMA);
    assert_eq!(events[1].channel_path, "temporal-sdk-zig/blackboard");
    let payload: Value = serde_json::from_str(&events[1].payload_json).unwrap();
    assert_eq!(payload["discovery_id"], disc_id);
    assert_eq!(
        payload["summary"],
        "Confirmed Gate 2 classifies exit 127 before flaky rerun"
    );
}

#[test]
fn sweep_stale_discoveries_for_push_marks_touched_paths_stale_without_deleting_audit_rows() {
    let ledger = RunsLedger::open_in_memory().expect("in-memory ledger");
    let now_ms: i64 = 1_765_400_000_000;

    let rows = [
        DiscoveryRow {
            discovery_id: "disc-touched-exact".into(),
            project_id: "abs".into(),
            repo: "mikeacjones/audiobookshelf-ios".into(),
            kind: "root_cause".into(),
            anchor_hash: "a1".into(),
            paths_json: r#"["Sources/Player/AudioEngine.swift"]"#.into(),
            symbol: None,
            summary: "Exact path discovery".into(),
            status: "active".into(),
            source_run_ulid: "01RUN1".into(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + DISCOVERY_TTL_MS,
        },
        DiscoveryRow {
            discovery_id: "disc-touched-glob".into(),
            project_id: "abs".into(),
            repo: "audiobookshelf-ios".into(),
            kind: "dead_end".into(),
            anchor_hash: "a2".into(),
            paths_json: r#"["Sources/Sync/**/*.swift"]"#.into(),
            symbol: None,
            summary: "Glob path discovery".into(),
            status: "active".into(),
            source_run_ulid: "01RUN2".into(),
            created_at_ms: now_ms + 1,
            expires_at_ms: now_ms + DISCOVERY_TTL_MS,
        },
        DiscoveryRow {
            discovery_id: "disc-untouched-path".into(),
            project_id: "abs".into(),
            repo: "mikeacjones/audiobookshelf-ios".into(),
            kind: "invariant".into(),
            anchor_hash: "a3".into(),
            paths_json: r#"["Sources/Auth/KeychainStore.swift"]"#.into(),
            symbol: None,
            summary: "Untouched path discovery".into(),
            status: "active".into(),
            source_run_ulid: "01RUN3".into(),
            created_at_ms: now_ms + 2,
            expires_at_ms: now_ms + DISCOVERY_TTL_MS,
        },
        DiscoveryRow {
            discovery_id: "disc-other-repo".into(),
            project_id: "abs".into(),
            repo: "mikeacjones/abs-companion".into(),
            kind: "invariant".into(),
            anchor_hash: "a4".into(),
            paths_json: r#"["Sources/Player/AudioEngine.swift"]"#.into(),
            symbol: None,
            summary: "Same relative path on sibling repo must stay active".into(),
            status: "active".into(),
            source_run_ulid: "01RUN4".into(),
            created_at_ms: now_ms + 3,
            expires_at_ms: now_ms + DISCOVERY_TTL_MS,
        },
    ];
    for r in &rows {
        ledger.upsert_discovery(r).expect("upsert");
    }

    let staled = ledger
        .sweep_stale_discoveries_for_push(
            "abs",
            "mikeacjones",
            "audiobookshelf-ios",
            &[
                "Sources/Player/AudioEngine.swift".into(),
                "Sources/Sync/Progress/BookmarkSync.swift".into(),
            ],
        )
        .expect("sweep stale");

    assert_eq!(
        staled,
        vec![
            "disc-touched-exact".to_string(),
            "disc-touched-glob".to_string(),
        ]
    );

    // Active discoveries now contain ONLY the 2 untouched entries.
    let active_ids: Vec<String> = ledger
        .list_active_discoveries("abs", now_ms + 10, 20)
        .expect("active")
        .into_iter()
        .map(|r| r.discovery_id)
        .collect();
    assert_eq!(
        active_ids,
        vec![
            "disc-other-repo".to_string(),
            "disc-untouched-path".to_string(),
        ]
    );

    // Historical audit rows are preserved (status == 'stale', never deleted!).
    let audit = ledger.list_discoveries_for_audit("abs").expect("audit");
    assert_eq!(audit.len(), 4);
    let exact_audit = ledger
        .get_discovery("disc-touched-exact")
        .expect("get_discovery")
        .expect("preserved");
    assert_eq!(exact_audit.status, "stale");
}

#[test]
fn rolling_30d_ci_health_and_flake_sighting_queries_filter_by_window_project_and_check_step() {
    let ledger = RunsLedger::open_in_memory().expect("in-memory ledger");
    let now_ms: i64 = 1_765_400_000_000;
    let expired_ms = now_ms - CI_HEALTH_ROLLING_WINDOW_MS - 1_000;

    // 1. Record an expired (> 30d old) failure that must be excluded from rolling 30d queries.
    ledger
        .record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "zig-sdk".into(),
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_name: "zig-unit".into(),
            event_kind: "fail".into(),
            duration_ms: 900,
            failure_sig_hash: Some("old-sig".into()),
            fault_code: Some("CheckFailed".into()),
            run_ulid: "01OLD".into(),
            recorded_at_ms: expired_ms,
        })
        .unwrap();

    // 2. Record rolling 30d outcomes across two steps (`zig-unit` and `zig-lint`).
    for (idx, (step, kind, ts)) in [
        ("zig-lint", "pass", now_ms - 50_000),
        ("zig-unit", "pass", now_ms - 40_000),
        ("zig-unit", "flake", now_ms - 30_000),
        ("zig-unit", "fail", now_ms - 20_000),
        ("zig-unit", "refused", now_ms - 10_000),
    ]
    .into_iter()
    .enumerate()
    {
        ledger
            .record_ci_health(&CiHealthRow {
                sighting_id: 0,
                project_id: "zig-sdk".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                step_name: step.into(),
                event_kind: kind.into(),
                duration_ms: 500 + idx as i64 * 100,
                failure_sig_hash: (kind == "flake" || kind == "fail").then(|| "sig-u1".into()),
                fault_code: None,
                run_ulid: format!("01RUN{idx}"),
                recorded_at_ms: ts,
            })
            .unwrap();
    }

    // Query rolling 30d rows across whole project (excludes expired row -> 5 rows)
    let all_recent = ledger
        .list_rolling_ci_health("zig-sdk", None, now_ms, 50)
        .expect("rolling all");
    assert_eq!(all_recent.len(), 5);

    // Query rolling 30d rows filtered by check step `zig-unit` -> 4 rows
    let unit_recent = ledger
        .list_rolling_ci_health("zig-sdk", Some("zig-unit"), now_ms, 50)
        .expect("rolling zig-unit");
    assert_eq!(unit_recent.len(), 4);

    // Summarize rolling 30d per-step counts
    let summaries = ledger
        .summarize_rolling_ci_health("zig-sdk", None, now_ms)
        .expect("summarize");
    assert_eq!(summaries.len(), 2);
    let unit_sum = summaries
        .iter()
        .find(|s| s.step_name == "zig-unit")
        .expect("zig-unit summary");
    assert_eq!(unit_sum.pass_count, 1);
    assert_eq!(unit_sum.flake_count, 1);
    assert_eq!(unit_sum.fail_count, 1);
    assert_eq!(unit_sum.refused_count, 1);

    // Record `flake-sighting@1` events (one expired, one on `zig-unit`, one on `zig-e2e`)
    for (step, created) in [
        ("zig-unit", expired_ms),
        ("zig-unit", now_ms - 30_000),
        ("zig-e2e", now_ms - 15_000),
    ] {
        ledger
            .append_event(&EventInsert {
                project_id: "zig-sdk".into(),
                channel_path: "zig-sdk/prs".into(),
                thread_id: "workitem/mikeacjones/temporal-sdk-zig/issue/9".into(),
                workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/9".into()),
                run_ulid: Some("01FLAKE".into()),
                block_schema: FLAKE_SIGHTING_BLOCK_SCHEMA.into(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: json!({
                    "repo": "mikeacjones/temporal-sdk-zig",
                    "step_name": step,
                    "failing_step": step,
                    "failure_sig_hash": "sig-flake",
                })
                .to_string(),
                created_at_ms: created,
            })
            .unwrap();
    }

    let project_flakes = ledger
        .list_flake_sighting_events("zig-sdk", None, now_ms, 20)
        .expect("project flakes");
    assert_eq!(project_flakes.len(), 2);

    let step_flakes = ledger
        .list_flake_sighting_events("zig-sdk", Some("zig-unit"), now_ms, 20)
        .expect("step flakes");
    assert_eq!(step_flakes.len(), 1);
}
