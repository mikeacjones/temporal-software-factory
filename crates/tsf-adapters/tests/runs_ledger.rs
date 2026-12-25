use std::time::Instant;

use tsf_adapters::ledger::{
    BaseCheckCacheRow, CiHealthRow, ClimbScoreCacheRow, DiscoveryRow, EventInsert,
    ExecutedTestCountCacheRow, LEDGER_SCHEMA_VERSION, MAX_RUN_FTS_BYTES, ProjectRollupRow,
    QuotaSnapshotRow, ReleaseStagingRecordRow, RunFtsEntry, RunListFilter, RunRecord,
    RunSearchFilter, RunsLedger, ScoutCursorRow, TicketDedupeRow, UiInboxStateRow,
    UpstreamProviderRateLimitRow, UpstreamWatchAssessmentRow, UpstreamWatchCursorRow,
    WebhookDeliveryRow,
};

fn sample_run(ulid: &str, project: &str, task: &str, started_at_ms: i64) -> RunRecord {
    RunRecord {
        run_ulid: ulid.into(),
        workitem_id: format!("workitem/mikeacjones/{project}/issue/42"),
        project_id: project.into(),
        repo: format!("mikeacjones/{project}"),
        task: task.into(),
        tier: "standard".into(),
        runner_pool: "linux-standard".into(),
        harness: Some("claude".into()),
        model: Some("claude-sonnet-5-5".into()),
        effort: Some("high".into()),
        epoch_id: 1,
        base_sha: Some("aaaa1111".into()),
        head_sha: Some("bbbb2222".into()),
        failure_bucket: None,
        fault_code: None,
        failure_sig_hash: None,
        duration_ms: Some(12_340),
        turns: Some(4),
        input_tokens: Some(4200),
        output_tokens: Some(980),
        cache_read_tokens: Some(15_000),
        thinking_tokens: Some(300),
        landed_at_ms: Some(started_at_ms + 12_340),
        archive_pruned_stage: 0,
        started_at_ms,
        finished_at_ms: Some(started_at_ms + 12_340),
    }
}

#[test]
fn ledger_migrations_enable_wal_and_initialize_all_13_spec_tables_idempotently() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("runs-ledger.db");

    let ledger = RunsLedger::open(&db_path).expect("open new runs-ledger.db");
    assert_eq!(ledger.journal_mode().expect("journal_mode"), "wal");

    let tables = ledger.list_tables().expect("list_tables");
    for required in [
        "runs",
        "runs_fts",
        "quota_snapshots",
        "base_check_cache",
        "executed_test_count_cache",
        "climb_score_cache",
        "events",
        "ui_inbox_state",
        "discoveries",
        "ci_health",
        "scout_cursors",
        "ticket_dedupe",
        "webhook_deliveries",
        "project_rollups",
    ] {
        assert!(
            tables.iter().any(|t| t == required),
            "missing required table '{required}' in {tables:?}"
        );
    }

    drop(ledger);
    // Reopening an existing database must be idempotent.
    let reopened = RunsLedger::open(&db_path).expect("reopen runs-ledger.db");
    assert_eq!(reopened.journal_mode().expect("journal_mode"), "wal");
}

#[test]
fn runs_fts_enforces_64_kib_cap_and_searches_100_runs_in_under_10ms() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).expect("open ledger");

    // Insert 100 runs with one oversized > 64 KiB FTS payload containing multi-byte UTF-8.
    let huge_excerpt = "🔥error-line ".repeat(10_000); // > 130 KiB
    assert!(huge_excerpt.len() > MAX_RUN_FTS_BYTES);

    for i in 0..100u32 {
        let ulid = format!("01JFA000000000000000000{i:03}");
        let mut run = sample_run(
            &ulid,
            "tsf",
            "check",
            1_765_000_000_000 + i64::from(i) * 1000,
        );
        if i == 73 {
            run.failure_bucket = Some("PolicyStop".into());
            run.fault_code = Some("CIRefused".into());
        }
        let fts = RunFtsEntry {
            summary_text: if i == 73 {
                "Xcode simulator preflight refused due to missing runtime".into()
            } else {
                format!("Routine check run {i} passed")
            },
            findings_text: if i == 73 {
                "iphonesimulator27.2 unavailable".into()
            } else {
                String::new()
            },
            check_excerpt: if i == 0 {
                huge_excerpt.clone()
            } else {
                format!("cargo test unit_{i} ok")
            },
            tool_signatures: "cargo_test".into(),
        };
        ledger.upsert_run(&run, Some(&fts)).expect("upsert_run");
    }

    // Verify 64 KiB cap on oversized run 0
    let detail_0 = ledger
        .get_run("01JFA000000000000000000000")
        .expect("get_run")
        .expect("run 0 exists");
    let fts_0 = detail_0.fts.expect("fts row exists");
    let stored_bytes = fts_0.summary_text.len()
        + fts_0.findings_text.len()
        + fts_0.check_excerpt.len()
        + fts_0.tool_signatures.len();
    assert!(
        stored_bytes <= MAX_RUN_FTS_BYTES,
        "FTS payload ({stored_bytes} bytes) exceeded 64 KiB cap ({MAX_RUN_FTS_BYTES})"
    );

    // Filter list_runs by fault_code
    let filtered = ledger
        .list_runs(&RunListFilter {
            fault_code: Some("CIRefused".into()),
            ..RunListFilter::default()
        })
        .expect("list_runs filtered");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].run_ulid, "01JFA000000000000000000073");

    // Full-text search must find run 73 in < 10ms
    let t0 = Instant::now();
    let hits = ledger
        .search_runs("iphonesimulator27", &RunSearchFilter::default())
        .expect("search_runs");
    let elapsed = t0.elapsed();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].run.run_ulid, "01JFA000000000000000000073");
    assert!(
        elapsed.as_millis() < 10,
        "FTS5 search took {:?}, expected < 10ms",
        elapsed
    );
}

#[test]
fn ledger_persists_all_auxiliary_control_plane_and_blackboard_tables() {
    let ledger = RunsLedger::open_in_memory().expect("open in-memory ledger");

    // 1. quota_snapshots
    ledger
        .insert_quota_snapshot(&QuotaSnapshotRow {
            snapshot_id: "qs-1".into(),
            captured_at_ms: 1000,
            pool: "agy:gemini-5h".into(),
            remaining_fraction: 0.85,
            resets_at_ms: Some(9000),
            source_run_ulid: Some("01JFA000000000000000000001".into()),
        })
        .expect("insert quota snapshot");
    let latest_q = ledger
        .latest_quota_snapshot("agy:gemini-5h")
        .expect("latest_quota_snapshot")
        .expect("exists");
    assert!((latest_q.remaining_fraction - 0.85).abs() < 1e-6);

    // 2. base_check_cache
    ledger
        .put_base_check_cache(&BaseCheckCacheRow {
            repo: "mikeacjones/tsf".into(),
            base_sha: "abc123".into(),
            check_config_sha: "cfg999".into(),
            passed: false,
            failing_step: Some("unit".into()),
            failure_sig_hash: Some("deadbeef".into()),
            run_ulid: "01JFA000000000000000000002".into(),
            recorded_at_ms: 2000,
            platform_fingerprint: None,
        })
        .expect("put_base_check_cache");
    let cached = ledger
        .get_base_check_cache("mikeacjones/tsf", "abc123", "cfg999")
        .expect("get_base_check_cache")
        .expect("exists");
    assert!(!cached.passed);
    assert_eq!(cached.failing_step.as_deref(), Some("unit"));

    // 3. climb_score_cache
    ledger
        .put_climb_score_cache(&ClimbScoreCacheRow {
            repo: "mikeacjones/tsf".into(),
            sha: "abc123".into(),
            climb_name: "decode_ms".into(),
            check_config_sha: "cfg999".into(),
            median_score: 12.5,
            samples_json: "[12.0,12.5,13.0]".into(),
            unit: "ms".into(),
            run_ulid: "01JFA000000000000000000003".into(),
            recorded_at_ms: 3000,
        })
        .expect("put_climb_score_cache");
    let climb = ledger
        .get_climb_score_cache("mikeacjones/tsf", "abc123", "decode_ms", "cfg999")
        .expect("get_climb_score_cache")
        .expect("exists");
    assert!((climb.median_score - 12.5).abs() < 1e-6);

    // 4. events (monotonic cursor_id)
    let c1 = ledger
        .append_event(&EventInsert {
            project_id: "tsf".into(),
            channel_path: "tsf/tickets".into(),
            thread_id: "workitem/mikeacjones/tsf/issue/1".into(),
            workitem_id: Some("workitem/mikeacjones/tsf/issue/1".into()),
            run_ulid: Some("01JFA000000000000000000001".into()),
            block_schema: "check-failure@1".into(),
            actionable: true,
            prompt_rev: Some(1),
            issue_body_sha256: Some("bodysha".into()),
            payload_json: r#"{"step":"unit"}"#.into(),
            created_at_ms: 4000,
        })
        .expect("append event 1");
    let c2 = ledger
        .append_event(&EventInsert {
            project_id: "tsf".into(),
            channel_path: "ops/".into(),
            thread_id: "ops/global".into(),
            workitem_id: None,
            run_ulid: None,
            block_schema: "ops-fault@1".into(),
            actionable: true,
            prompt_rev: None,
            issue_body_sha256: None,
            payload_json: r#"{"fault":"AuthFailed"}"#.into(),
            created_at_ms: 5000,
        })
        .expect("append event 2");
    assert!(c2 > c1);
    let after_c1 = ledger.list_events_after(c1, 10).expect("list_events_after");
    assert_eq!(after_c1.len(), 1);
    assert_eq!(after_c1[0].cursor_id, c2);

    // 5. ui_inbox_state
    ledger
        .upsert_ui_inbox_state(&UiInboxStateRow {
            thread_id: "workitem/mikeacjones/tsf/issue/1".into(),
            unread_from_cursor: c1,
            is_unread: true,
            snoozed_until_ms: None,
            last_reply_cursor: Some(c1),
            updated_at_ms: 5500,
        })
        .expect("upsert_ui_inbox_state");
    let inbox = ledger
        .get_ui_inbox_state("workitem/mikeacjones/tsf/issue/1")
        .expect("get_ui_inbox_state")
        .expect("exists");
    assert!(inbox.is_unread);

    // 6. discoveries (UNIQUE(project_id, kind, anchor_hash) + staleness)
    ledger
        .upsert_discovery(&DiscoveryRow {
            discovery_id: "disc-1".into(),
            project_id: "tsf".into(),
            repo: "mikeacjones/tsf".into(),
            kind: "root_cause".into(),
            anchor_hash: "anch-1".into(),
            paths_json: r#"["crates/tsf-policy/src/triage.rs"]"#.into(),
            symbol: Some("evaluate_six_gate_triage".into()),
            summary: "Gate 2 catches exit 127 before flaky reruns".into(),
            status: "active".into(),
            source_run_ulid: "01JFA000000000000000000001".into(),
            created_at_ms: 6000,
            expires_at_ms: 6000 + 30 * 86_400_000,
        })
        .expect("upsert_discovery");
    let active = ledger
        .list_active_discoveries("tsf", 7000, 20)
        .expect("list_active_discoveries");
    assert_eq!(active.len(), 1);
    ledger
        .mark_discovery_stale("disc-1")
        .expect("mark_discovery_stale");
    assert!(
        ledger
            .list_active_discoveries("tsf", 7000, 20)
            .expect("list_active_discoveries")
            .is_empty()
    );

    // 7. ci_health
    ledger
        .record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "tsf".into(),
            repo: "mikeacjones/tsf".into(),
            step_name: "unit".into(),
            event_kind: "flake".into(),
            duration_ms: 4200,
            failure_sig_hash: Some("sig123".into()),
            fault_code: None,
            run_ulid: "01JFA000000000000000000001".into(),
            recorded_at_ms: 8000,
        })
        .expect("record_ci_health");
    assert_eq!(
        ledger
            .list_ci_health("tsf", "mikeacjones/tsf", 10)
            .expect("list_ci_health")
            .len(),
        1
    );

    // 8. scout_cursors
    ledger
        .upsert_scout_cursor(&ScoutCursorRow {
            project_id: "tsf".into(),
            schedule_name: "weekly-drift".into(),
            cursor_json: r#"{"etag":"W/123"}"#.into(),
            last_run_ulid: Some("01JFA000000000000000000001".into()),
            last_outcome: "noop".into(),
            updated_at_ms: 9000,
        })
        .expect("upsert_scout_cursor");
    assert_eq!(
        ledger
            .get_scout_cursor("tsf", "weekly-drift")
            .expect("get_scout_cursor")
            .expect("exists")
            .last_outcome,
        "noop"
    );

    // 9. ticket_dedupe
    ledger
        .upsert_ticket_dedupe(&TicketDedupeRow {
            project_id: "tsf".into(),
            source_kind: "scout".into(),
            dedupe_key: "rust-1.101-upgrade".into(),
            issue_number: 99,
            issue_state: "open".into(),
            evidence_sha256: "evsha".into(),
            last_supplemented_at_ms: None,
            created_at_ms: 10_000,
        })
        .expect("upsert_ticket_dedupe");
    assert_eq!(
        ledger
            .get_ticket_dedupe("tsf", "scout", "rust-1.101-upgrade")
            .expect("get_ticket_dedupe")
            .expect("exists")
            .issue_number,
        99
    );

    // 10. webhook_deliveries (dedupe + TTL prune)
    let first = ledger
        .record_webhook_delivery(&WebhookDeliveryRow {
            delivery_guid: "guid-1".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            repo: "mikeacjones/tsf".into(),
            received_at_ms: 11_000,
            dispatched_workflow_id: Some("workitem/mikeacjones/tsf/issue/42".into()),
        })
        .expect("first webhook delivery");
    assert!(first, "first delivery_guid must return true");

    let dup = ledger
        .record_webhook_delivery(&WebhookDeliveryRow {
            delivery_guid: "guid-1".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            repo: "mikeacjones/tsf".into(),
            received_at_ms: 12_000,
            dispatched_workflow_id: Some("workitem/mikeacjones/tsf/issue/42".into()),
        })
        .expect("duplicate webhook delivery");
    assert!(!dup, "duplicate delivery_guid must return false");

    let pruned = ledger
        .prune_webhook_deliveries(20_000)
        .expect("prune_webhook_deliveries");
    assert_eq!(pruned, 1);

    // 11. project_rollups
    ledger
        .upsert_project_rollup(&ProjectRollupRow {
            project_id: "tsf".into(),
            merged_delivery_prs: 10,
            retro_watermark_pr_count: 10,
            last_post_merge_break_at_ms: None,
            last_human_revert_at_ms: None,
            rolling_outcomes_json: "[true,true,true,true,true]".into(),
        })
        .expect("upsert_project_rollup");
    assert_eq!(
        ledger
            .get_project_rollup("tsf")
            .expect("get_project_rollup")
            .expect("exists")
            .merged_delivery_prs,
        10
    );
}

#[test]
fn executed_test_count_cache_supports_put_get_overwrite_and_key_isolation() {
    let ledger = RunsLedger::open_in_memory().expect("open in-memory ledger");

    assert_eq!(
        ledger
            .get_executed_test_count("mikeacjones/demo", "sha111", "hash-a")
            .expect("get miss"),
        None
    );

    ledger
        .put_executed_test_count(&ExecutedTestCountCacheRow {
            repo: "mikeacjones/demo".into(),
            sha: "sha111".into(),
            checks_hash: "hash-a".into(),
            executed_tests: 42,
            run_ulid: "01JFA000000000000000000101".into(),
            recorded_at_ms: 1000,
        })
        .expect("put initial");

    let hit = ledger
        .get_executed_test_count("mikeacjones/demo", "sha111", "hash-a")
        .expect("get hit")
        .expect("row present");
    assert_eq!(hit.executed_tests, 42);
    assert_eq!(hit.run_ulid, "01JFA000000000000000000101");

    // Different checks_hash (e.g., .tsf.toml checks changed) misses cleanly.
    assert_eq!(
        ledger
            .get_executed_test_count("mikeacjones/demo", "sha111", "hash-b")
            .expect("get different hash"),
        None
    );

    // Overwrite same (repo, sha, checks_hash) updates count and run_ulid idempotently.
    ledger
        .put_executed_test_count(&ExecutedTestCountCacheRow {
            repo: "mikeacjones/demo".into(),
            sha: "sha111".into(),
            checks_hash: "hash-a".into(),
            executed_tests: 45,
            run_ulid: "01JFA000000000000000000102".into(),
            recorded_at_ms: 2000,
        })
        .expect("put overwrite");

    let updated = ledger
        .get_executed_test_count("mikeacjones/demo", "sha111", "hash-a")
        .expect("get updated")
        .expect("row present");
    assert_eq!(updated.executed_tests, 45);
    assert_eq!(updated.run_ulid, "01JFA000000000000000000102");
    assert_eq!(updated.recorded_at_ms, 2000);
}

#[test]
fn schema_v2_migrations_create_all_six_tables_idempotently_and_bump_user_version() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("runs-ledger-v2.db");

    let ledger = RunsLedger::open(&db_path).expect("open v2 ledger");
    assert_eq!(ledger.schema_version().expect("version"), LEDGER_SCHEMA_VERSION);
    assert_eq!(LEDGER_SCHEMA_VERSION, 3);

    let tables = ledger.list_tables().expect("list_tables");
    for required in [
        "upstream_watch_cursors",
        "upstream_watch_assessments",
        "upstream_provider_rate_limits",
        "scheduled_run_reservations",
        "release_staging_builds",
        "release_staging_records",
    ] {
        assert!(
            tables.iter().any(|t| t == required),
            "missing schema v2 table '{required}' in {tables:?}"
        );
    }
    drop(ledger);

    // Reopening existing DB must remain idempotent at current LEDGER_SCHEMA_VERSION (3).
    let reopened = RunsLedger::open(&db_path).expect("reopen v2 ledger");
    assert_eq!(reopened.schema_version().expect("version"), LEDGER_SCHEMA_VERSION);
}

#[test]
fn schema_v2_upstream_watch_cursors_assessments_rate_limits_and_budget_reservations_work() {
    let ledger = RunsLedger::open_in_memory().expect("open in-memory ledger");

    let cursor = UpstreamWatchCursorRow {
        project_id: "audiobookshelf-ios".into(),
        repo: "mikeacjones/audiobookshelf-ios".into(),
        schedule_name: "abs-server".into(),
        source_fingerprint: "fp-aaa".into(),
        baseline_release_id: Some("rel-100".into()),
        last_seen_version: Some("v2.39.0".into()),
        last_assessed_version: Some("v2.38.0".into()),
        etag: Some("\"etag-1\"".into()),
        last_modified: None,
        last_checked_at_ms: Some(1_000),
        last_success_at_ms: Some(1_000),
        consecutive_errors: 0,
        backoff_until_ms: None,
        updated_at_ms: 1_000,
    };
    let pending_asm = UpstreamWatchAssessmentRow {
        assessment_id: "asm-pending".into(),
        project_id: "audiobookshelf-ios".into(),
        repo: "mikeacjones/audiobookshelf-ios".into(),
        schedule_name: "abs-server".into(),
        source_fingerprint: "fp-aaa".into(),
        release_identity: "v2.39.0".into(),
        observed_version: "v2.39.0".into(),
        covered_releases_json: r#"["v2.39.0"]"#.into(),
        evidence_sha256: "ev-sha-1".into(),
        evidence_path: Some("/tmp/ev1.md".into()),
        base_sha: None,
        status: "pending".into(),
        run_ulid: None,
        verdict_json: None,
        issue_number: None,
        attempts: 0,
        updated_at_ms: 1_000,
    };

    assert!(
        ledger
            .record_upstream_observation_tx(&cursor, Some(&pending_asm))
            .expect("record observation tx")
    );
    let stored_cursor = ledger
        .get_upstream_watch_cursor("audiobookshelf-ios", "mikeacjones/audiobookshelf-ios", "abs-server")
        .expect("get cursor")
        .expect("cursor exists");
    assert_eq!(stored_cursor.etag.as_deref(), Some("\"etag-1\""));

    // Insert a second already-assessed row and verify drain prioritizes 'assessed' ahead of 'pending'.
    let assessed_asm = UpstreamWatchAssessmentRow {
        assessment_id: "asm-assessed".into(),
        release_identity: "v2.38.5".into(),
        observed_version: "v2.38.5".into(),
        status: "assessed".into(),
        verdict_json: Some(r#"{"action":"noop","summary":"No API delta"}"#.into()),
        updated_at_ms: 2_000,
        ..pending_asm.clone()
    };
    assert!(
        ledger
            .record_upstream_observation_tx(&cursor, Some(&assessed_asm))
            .expect("record assessed row")
    );
    let next = ledger
        .find_drainable_upstream_assessment(
            "audiobookshelf-ios",
            "mikeacjones/audiobookshelf-ios",
            "abs-server",
        )
        .expect("find drainable")
        .expect("row found");
    assert_eq!(next.assessment_id, "asm-assessed");

    // Completing assessment atomically advances cursor.last_assessed_version.
    assert!(
        ledger
            .complete_upstream_assessment_tx("asm-assessed", Some(412), "v2.38.5", 3_000)
            .expect("complete tx")
    );
    let updated_cursor = ledger
        .get_upstream_watch_cursor("audiobookshelf-ios", "mikeacjones/audiobookshelf-ios", "abs-server")
        .expect("get cursor")
        .unwrap();
    assert_eq!(updated_cursor.last_assessed_version.as_deref(), Some("v2.38.5"));
    let next_after = ledger
        .find_drainable_upstream_assessment(
            "audiobookshelf-ios",
            "mikeacjones/audiobookshelf-ios",
            "abs-server",
        )
        .expect("find next drainable")
        .expect("pending row remains");
    assert_eq!(next_after.assessment_id, "asm-pending");

    // Provider rate-limit backoff active before expiry, clear after expiry.
    ledger
        .upsert_upstream_provider_rate_limit(&UpstreamProviderRateLimitRow {
            provider: "github".into(),
            auth_scope: "anonymous".into(),
            blocked_until_ms: 50_000,
            last_status: Some(403),
            reason: Some("X-RateLimit-Remaining: 0".into()),
            updated_at_ms: 10_000,
        })
        .expect("upsert rate limit");
    assert!(
        ledger
            .get_active_upstream_provider_rate_limit("github", "anonymous", 49_999)
            .expect("query active")
            .is_some()
    );
    assert!(
        ledger
            .get_active_upstream_provider_rate_limit("github", "anonymous", 50_000)
            .expect("query expired")
            .is_none()
    );

    // Atomic daily scheduled-run budget reservation (idempotent by run_id, enforces max_per_day).
    assert!(
        ledger
            .reserve_scheduled_run_slot("run-1", "audiobookshelf-ios", "abs-server", "2026-12-17", 2, 1_000)
            .expect("reserve 1")
    );
    // Idempotent retry for run-1 does not double-count.
    assert!(
        ledger
            .reserve_scheduled_run_slot("run-1", "audiobookshelf-ios", "abs-server", "2026-12-17", 2, 1_001)
            .expect("reserve 1 retry")
    );
    assert_eq!(
        ledger
            .count_scheduled_run_reservations("audiobookshelf-ios", "2026-12-17")
            .expect("count"),
        1
    );
    assert!(
        ledger
            .reserve_scheduled_run_slot("run-2", "audiobookshelf-ios", "xcode-sdk", "2026-12-17", 2, 1_002)
            .expect("reserve 2")
    );
    assert!(
        !ledger
            .reserve_scheduled_run_slot("run-3", "audiobookshelf-ios", "fastlane", "2026-12-17", 2, 1_003)
            .expect("reserve 3 rejected at cap")
    );
    // Next UTC day has fresh quota.
    assert!(
        ledger
            .reserve_scheduled_run_slot("run-4", "audiobookshelf-ios", "fastlane", "2026-12-18", 2, 2_000)
            .expect("reserve next day")
    );
}

#[test]
fn schema_v2_release_staging_build_allocator_and_records_work() {
    let ledger = RunsLedger::open_in_memory().expect("open in-memory ledger");

    // max(watermark=0, asc_max=10, floor=1) + 1 = 11
    let b1 = ledger
        .allocate_release_build_number(
            "audiobookshelf-ios",
            "6740001234",
            "1.4.0",
            "sha-aaa",
            "cand-1",
            Some(10),
            1,
            10_000,
        )
        .expect("allocate first build");
    assert_eq!(b1.build_number, 11);
    assert_eq!(b1.state, "allocated");

    // Next allocation advances watermark monotonically even if asc_max lags behind.
    let b2 = ledger
        .allocate_release_build_number(
            "audiobookshelf-ios",
            "6740001234",
            "1.4.0",
            "sha-bbb",
            "cand-2",
            Some(10),
            1,
            11_000,
        )
        .expect("allocate second build");
    assert_eq!(b2.build_number, 12);

    assert!(
        ledger
            .update_release_staging_build_state(
                "audiobookshelf-ios",
                "6740001234",
                "1.4.0",
                12,
                "valid",
                Some("asc-build-999"),
                12_000,
            )
            .expect("update build state")
    );
    let loaded_b2 = ledger
        .latest_release_staging_build_for_candidate("cand-2")
        .expect("latest build")
        .expect("exists");
    assert_eq!(loaded_b2.state, "valid");
    assert_eq!(loaded_b2.asc_build_id.as_deref(), Some("asc-build-999"));

    // Release staging records insert / get / latest / update.
    let rec = ReleaseStagingRecordRow {
        candidate_id: "cand-1".into(),
        project_id: "audiobookshelf-ios".into(),
        version: "1.4.0".into(),
        generation: 1,
        source_sha: "sha-aaa".into(),
        private_pr_number: Some(201),
        private_pr_head_sha: Some("sha-priv".into()),
        public_pr_number: Some(15),
        public_head_sha: Some("sha-pub".into()),
        public_tree_sha: Some("tree-pub".into()),
        build_number: Some(11),
        asc_build_id: None,
        state: "staging".into(),
        updated_at_ms: 10_000,
    };
    ledger
        .insert_release_staging_record(&rec)
        .expect("insert record");
    let mut updated_rec = rec.clone();
    updated_rec.state = "staged".into();
    updated_rec.asc_build_id = Some("asc-build-888".into());
    updated_rec.updated_at_ms = 13_000;
    assert!(
        ledger
            .update_release_staging_record(&updated_rec)
            .expect("update record")
    );
    let fetched = ledger
        .latest_release_staging_record("audiobookshelf-ios", "1.4.0")
        .expect("latest record")
        .expect("exists");
    assert_eq!(fetched.state, "staged");
    assert_eq!(fetched.asc_build_id.as_deref(), Some("asc-build-888"));
}

#[test]
fn upsert_run_enrichment_preserves_non_null_telemetry_and_monotonic_pruned_stage() {
    let ledger = RunsLedger::open_in_memory().expect("open in-memory ledger");
    let baseline = RunRecord {
        run_ulid: "01JFA000000000000000000999".into(),
        workitem_id: "workitem/acme/demo/issue/7".into(),
        project_id: "demo".into(),
        repo: "acme/demo".into(),
        task: "rework".into(),
        tier: "standard".into(),
        runner_pool: "linux-standard".into(),
        harness: Some("agy".into()),
        model: Some("gemini-4-neon-high".into()),
        effort: Some("high".into()),
        epoch_id: 1,
        base_sha: Some("base111".into()),
        head_sha: Some("head111".into()),
        failure_bucket: None,
        fault_code: None,
        failure_sig_hash: None,
        duration_ms: Some(45_000),
        turns: Some(14),
        input_tokens: Some(100_000),
        output_tokens: Some(9_000),
        cache_read_tokens: Some(80_000),
        thinking_tokens: Some(5_000),
        landed_at_ms: None,
        archive_pruned_stage: 1,
        started_at_ms: 1_798_000_000_000,
        finished_at_ms: Some(1_798_000_045_000),
    };
    ledger.upsert_run(&baseline, None).expect("insert baseline");

    // Downstream publish enrichment omits `turns` and passes archive_pruned_stage=0,
    // while updating epoch_id, head_sha, landed_at_ms, and fault_code.
    let enrichment = RunRecord {
        turns: None,
        epoch_id: 3,
        head_sha: Some("head222".into()),
        landed_at_ms: Some(1_798_000_046_000),
        archive_pruned_stage: 0,
        failure_bucket: Some("Flake".into()),
        fault_code: Some("Flake".into()),
        ..baseline.clone()
    };
    ledger
        .upsert_run(&enrichment, None)
        .expect("enrich run record");

    let after = ledger
        .get_run(&baseline.run_ulid)
        .expect("get enriched")
        .expect("exists")
        .run;
    assert_eq!(after.turns, Some(14), "COALESCE must preserve turns");
    assert_eq!(after.effort.as_deref(), Some("high"));
    assert_eq!(
        after.archive_pruned_stage, 1,
        "archive_pruned_stage must never regress"
    );
    assert_eq!(after.epoch_id, 3);
    assert_eq!(after.head_sha.as_deref(), Some("head222"));
    assert_eq!(after.landed_at_ms, Some(1_798_000_046_000));
    assert_eq!(after.fault_code.as_deref(), Some("Flake"));

    // Authoritative clearance of fault_code/failure_bucket must still clear them.
    let cleared = RunRecord {
        failure_bucket: None,
        fault_code: None,
        ..enrichment
    };
    ledger.upsert_run(&cleared, None).expect("clear fault");
    let final_row = ledger
        .get_run(&baseline.run_ulid)
        .expect("get cleared")
        .expect("exists")
        .run;
    assert_eq!(final_row.fault_code, None);
    assert_eq!(final_row.failure_bucket, None);
    assert_eq!(final_row.turns, Some(14));
}
