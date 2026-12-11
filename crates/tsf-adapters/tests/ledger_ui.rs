use tsf_adapters::ledger::{
    CiHealthRow, DiscoveryRow, EventInsert, QuotaSnapshotRow, RunRecord, RunsLedger,
    UiInboxStateRow,
};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::evidence::DISCOVERY_TTL_MS;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::ui::{
    CHECK_FAILURE_BLOCK_SCHEMA, OPS_FAULT_BLOCK_SCHEMA, RELEASE_GATE_BLOCK_SCHEMA,
};

fn demo_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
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
name = "audiobookshelf-ios"
role = "primary"
"#,
    )
    .unwrap()
}

#[test]
fn builds_board_snapshot_with_monotonic_cursors_workitems_quotas_inbox_snooze_wake_and_blackboard()
{
    let ledger = RunsLedger::open_in_memory().unwrap();
    let now_ms = 1_770_000_000_000_i64;

    let v0 = ledger.ui_ledger_version().unwrap();
    assert_eq!(v0.latest_cursor, 0);

    // 1. Seed quota snapshots for agy:gemini (below 15% reserve -> unavailable above reserve!) and claude:max
    ledger
        .insert_quota_snapshot(&QuotaSnapshotRow {
            snapshot_id: "q1".into(),
            captured_at_ms: now_ms - 5_000,
            pool: "agy:gemini".into(),
            remaining_fraction: 0.12,
            resets_at_ms: Some(now_ms + 3_600_000),
            source_run_ulid: None,
        })
        .unwrap();
    ledger
        .insert_quota_snapshot(&QuotaSnapshotRow {
            snapshot_id: "q2".into(),
            captured_at_ms: now_ms - 3_000,
            pool: "claude:max".into(),
            remaining_fraction: 0.84,
            resets_at_ms: Some(now_ms + 7_200_000),
            source_run_ulid: None,
        })
        .unwrap();

    // 2. Seed a workitem RunRecord + actionable check-failure@1 event + global ops-fault@1 event
    ledger
        .upsert_run(
            &RunRecord {
                run_ulid: "01JTESTRUN0000000000000001".into(),
                workitem_id: "workitem/mikeacjones/audiobookshelf-ios/issue/19".into(),
                project_id: "audiobookshelf-ios".into(),
                repo: "mikeacjones/audiobookshelf-ios".into(),
                task: "check".into(),
                tier: "hermetic".into(),
                runner_pool: "macos-xcode".into(),
                harness: None,
                model: None,
                effort: None,
                epoch_id: 2,
                base_sha: Some("base111".into()),
                head_sha: Some("head222".into()),
                failure_bucket: Some("TaskFailure".into()),
                fault_code: Some("CheckFailed".into()),
                failure_sig_hash: Some("sig999".into()),
                duration_ms: Some(42_000),
                turns: None,
                input_tokens: None,
                output_tokens: None,
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: now_ms - 50_000,
                finished_at_ms: Some(now_ms - 8_000),
            },
            None,
        )
        .unwrap();

    let c1 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/prs".into(),
            thread_id: "workitem/mikeacjones/audiobookshelf-ios/issue/19".into(),
            workitem_id: Some("workitem/mikeacjones/audiobookshelf-ios/issue/19".into()),
            run_ulid: Some("01JTESTRUN0000000000000001".into()),
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(1),
            issue_body_sha256: Some("sha-issue-19".into()),
            payload_json: r#"{"failing_step":"unit-tests","summary":"ERROR PlayerTests.swift:44"}"#
                .into(),
            created_at_ms: now_ms - 8_000,
        })
        .unwrap();

    let c2 = ledger
        .append_event(&EventInsert {
            project_id: "_factory".into(),
            channel_path: "ops/".into(),
            thread_id: "ops/DiskFloorRefused".into(),
            workitem_id: None,
            run_ulid: None,
            block_schema: OPS_FAULT_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: None,
            issue_body_sha256: None,
            payload_json: r#"{"fault_code":"DiskFloorRefused","detail":"78 GiB free < 80 GiB"}"#
                .into(),
            created_at_ms: now_ms - 4_000,
        })
        .unwrap();

    // 3. Seed Evidence blackboard: 1 active discovery (atomically emits discovery@1 c3), 1 staled discovery, and ci_health sightings
    let c3 = ledger
        .record_discovery_with_event(
            &DiscoveryRow {
                discovery_id: "disc-active-1".into(),
                project_id: "audiobookshelf-ios".into(),
                repo: "mikeacjones/audiobookshelf-ios".into(),
                kind: "invariant".into(),
                anchor_hash: "anchor-1".into(),
                paths_json: r#"["SpokenShelf/Player/**"]"#.into(),
                symbol: Some("AudioPlayerCoordinator".into()),
                summary: "AVAudioSession category must activate before remote command binding"
                    .into(),
                status: "active".into(),
                source_run_ulid: "01JTESTRUN0000000000000001".into(),
                created_at_ms: now_ms - 2_000,
                expires_at_ms: now_ms + DISCOVERY_TTL_MS,
            },
            Some("workitem/mikeacjones/audiobookshelf-ios/issue/19"),
        )
        .unwrap();
    assert!(c1 < c2 && c2 < c3);

    ledger
        .upsert_discovery(&DiscoveryRow {
            discovery_id: "disc-stale-1".into(),
            project_id: "audiobookshelf-ios".into(),
            repo: "mikeacjones/audiobookshelf-ios".into(),
            kind: "dead_end".into(),
            anchor_hash: "anchor-2".into(),
            paths_json: r#"["SpokenShelf/Sync/SyncEngine.swift"]"#.into(),
            symbol: None,
            summary: "Old sync lock assumption staled by main push".into(),
            status: "stale".into(),
            source_run_ulid: "01JTESTRUN0000000000000000".into(),
            created_at_ms: now_ms - 100_000,
            expires_at_ms: now_ms + DISCOVERY_TTL_MS,
        })
        .unwrap();

    ledger
        .record_ci_health(&CiHealthRow {
            sighting_id: 0,
            project_id: "audiobookshelf-ios".into(),
            repo: "mikeacjones/audiobookshelf-ios".into(),
            step_name: "unit-tests".into(),
            event_kind: "flake".into(),
            duration_ms: 31_000,
            failure_sig_hash: Some("sig-flake-1".into()),
            fault_code: None,
            run_ulid: "01JTESTRUN0000000000000001".into(),
            recorded_at_ms: now_ms - 1_000,
        })
        .unwrap();

    let reserves = QuotaReserves::default();
    let snap = ledger
        .build_ui_console_snapshot(&demo_projects(), &reserves, now_ms)
        .unwrap();

    assert_eq!(snap.cursor, c3);
    assert_eq!(snap.attention_inbox.len(), 2);
    assert_eq!(snap.workitems.len(), 1);
    assert_eq!(
        snap.workitems[0].workitem_id,
        "workitem/mikeacjones/audiobookshelf-ios/issue/19"
    );
    assert_eq!(snap.workitems[0].status, "action_required");
    assert_eq!(snap.workitems[0].prompt_rev, Some(1));

    // Verify quota gauges include all 3 canonical pools with reserve calculation
    let gemini_gauge = snap
        .quota_gauges
        .iter()
        .find(|g| g.pool == "agy:gemini")
        .expect("agy:gemini gauge");
    assert_eq!(gemini_gauge.remaining_fraction, Some(0.12));
    assert_eq!(gemini_gauge.available_above_reserve, Some(false));

    let claude_gauge = snap
        .quota_gauges
        .iter()
        .find(|g| g.pool == "claude:max")
        .expect("claude:max gauge");
    assert_eq!(claude_gauge.remaining_fraction, Some(0.84));
    assert_eq!(claude_gauge.available_above_reserve, Some(true));

    let agy_3p_gauge = snap
        .quota_gauges
        .iter()
        .find(|g| g.pool == "agy:3p")
        .expect("agy:3p gauge placeholder");
    assert_eq!(agy_3p_gauge.remaining_fraction, None);

    // Verify Evidence blackboard separates active vs staled discoveries and includes rolling 30d ci-health
    let bb = snap
        .blackboards
        .get("audiobookshelf-ios")
        .expect("project blackboard");
    assert_eq!(bb.active_discoveries.len(), 1);
    assert_eq!(bb.active_discoveries[0].discovery_id, "disc-active-1");
    assert_eq!(bb.stale_discoveries.len(), 1);
    assert_eq!(bb.stale_discoveries[0].discovery_id, "disc-stale-1");
    assert_eq!(bb.ci_health_rollups.len(), 1);
    assert_eq!(bb.ci_health_rollups[0].flake_count, 1);

    // Snoozing thread c1 hides it while snoozed_until_ms > now_ms, UNLESS a newer actionable event wakes it early!
    ledger
        .upsert_ui_inbox_state(&UiInboxStateRow {
            thread_id: "workitem/mikeacjones/audiobookshelf-ios/issue/19".into(),
            unread_from_cursor: c1,
            is_unread: true,
            snoozed_until_ms: Some(now_ms + 600_000),
            last_reply_cursor: Some(c1),
            updated_at_ms: now_ms,
        })
        .unwrap();

    let inbox_while_snoozed = ledger.list_attention_inbox_items(now_ms, 50).unwrap();
    assert_eq!(inbox_while_snoozed.len(), 1);
    assert_eq!(inbox_while_snoozed[0].thread_id, "ops/DiskFloorRefused");

    // Newer actionable event on the snoozed thread wakes it early!
    let c4 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/prs".into(),
            thread_id: "workitem/mikeacjones/audiobookshelf-ios/issue/19".into(),
            workitem_id: Some("workitem/mikeacjones/audiobookshelf-ios/issue/19".into()),
            run_ulid: None,
            block_schema: RELEASE_GATE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(2),
            issue_body_sha256: Some("sha-issue-19-v2".into()),
            payload_json: r#"{"tag":"v1.2.0"}"#.into(),
            created_at_ms: now_ms + 1_000,
        })
        .unwrap();

    let inbox_after_wake = ledger.list_attention_inbox_items(now_ms + 1_000, 50).unwrap();
    assert_eq!(inbox_after_wake.len(), 2);
    assert_eq!(
        inbox_after_wake[0].thread_id,
        "workitem/mikeacjones/audiobookshelf-ios/issue/19"
    );
    assert!(inbox_after_wake[0].early_woken_from_snooze);

    // Monotonic delta query returns strictly cursor_id > c2 in ascending order
    let delta = ledger.list_ui_events_after(c2, 50).unwrap();
    let delta_cursors: Vec<i64> = delta.iter().map(|e| e.cursor_id).collect();
    assert_eq!(delta_cursors, vec![c3, c4]);
}

#[test]
fn inbox_triage_persists_read_unread_multi_event_snooze_early_wake_and_reply_cursor_with_notify_bump()
{
    let ledger = RunsLedger::open_in_memory().unwrap();
    let now_ms = 1_780_000_000_000_i64;
    let thread = "workitem/mikeacjones/audiobookshelf-ios/issue/44";

    // Two actionable events on the same thread before any human reply (`last_reply_cursor == None`)
    let c1 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/tickets".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(1),
            issue_body_sha256: Some("sha-v1".into()),
            payload_json: r#"{"question_md":"Support iOS 26 or 27?"}"#.into(),
            created_at_ms: now_ms - 10_000,
        })
        .unwrap();
    let c2 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/prs".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(1),
            issue_body_sha256: Some("sha-v1".into()),
            payload_json: r#"{"failing_step":"swift-test"}"#.into(),
            created_at_ms: now_ms - 5_000,
        })
        .unwrap();

    // 1. Snoozing a multi-event thread without a prior reply hides it until `snoozed_until_ms`,
    //    preserving `last_reply_cursor == None` and bumping `ui_ledger_version`.
    let ver_before = ledger.ui_ledger_version().unwrap();
    let snooze_until = now_ms + 3_600_000;
    let st_snoozed = ledger
        .snooze_ui_inbox_thread(thread, snooze_until, None, now_ms)
        .unwrap();
    assert!(st_snoozed.is_unread);
    assert_eq!(st_snoozed.unread_from_cursor, c2);
    assert_eq!(st_snoozed.snoozed_until_ms, Some(snooze_until));
    assert_eq!(st_snoozed.last_reply_cursor, None);
    assert_ne!(ledger.ui_ledger_version().unwrap(), ver_before);

    assert!(ledger.list_attention_inbox_items(now_ms + 500, 50).unwrap().is_empty());
    let all_including_snoozed = ledger
        .list_attention_inbox_items_filtered(now_ms + 500, true, 50)
        .unwrap();
    assert_eq!(all_including_snoozed.len(), 1);
    assert!(all_including_snoozed[0].is_snoozed);

    // Timer expiry wakes the snoozed item cleanly without `early_woken_from_snooze`
    let after_expiry = ledger
        .list_attention_inbox_items(snooze_until + 1, 50)
        .unwrap();
    assert_eq!(after_expiry.len(), 1);
    assert!(!after_expiry[0].early_woken_from_snooze);
    assert!(after_expiry[0].is_unread);

    // Snooze again, then append a newer actionable event `c3`: wakes early before timer expires!
    ledger
        .snooze_ui_inbox_thread(thread, snooze_until + 7_200_000, Some(c2), snooze_until + 10)
        .unwrap();
    let c3 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/prs".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: RELEASE_GATE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(2),
            issue_body_sha256: Some("sha-v2".into()),
            payload_json: r#"{"tag":"v2.0.0"}"#.into(),
            created_at_ms: snooze_until + 20,
        })
        .unwrap();
    let early = ledger
        .list_attention_inbox_items(snooze_until + 20, 50)
        .unwrap();
    assert_eq!(early.len(), 1);
    assert!(early[0].early_woken_from_snooze);
    assert_eq!(early[0].latest_event.cursor_id, c3);

    // 2. Mark Read hides thread; Mark Unread restores it immediately; Mark Read + 2 new events sets `unread_from_cursor` to first new event `c4`
    let st_read = ledger
        .mark_ui_inbox_thread_read(thread, None, snooze_until + 30)
        .unwrap();
    assert!(!st_read.is_unread);
    assert_eq!(st_read.unread_from_cursor, c3);
    assert_eq!(st_read.snoozed_until_ms, None);
    assert!(
        ledger
            .list_attention_inbox_items(snooze_until + 30, 50)
            .unwrap()
            .is_empty()
    );

    let st_unread = ledger
        .mark_ui_inbox_thread_unread(thread, Some(c1), snooze_until + 40)
        .unwrap();
    assert!(st_unread.is_unread);
    assert_eq!(st_unread.unread_from_cursor, c1);
    let reopened = ledger
        .list_attention_inbox_items(snooze_until + 40, 50)
        .unwrap();
    assert_eq!(reopened.len(), 1);
    assert_eq!(reopened[0].unread_from_cursor, c1);

    ledger
        .mark_ui_inbox_thread_read(thread, Some(c3), snooze_until + 50)
        .unwrap();
    let c4 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/tickets".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(3),
            issue_body_sha256: Some("sha-v3".into()),
            payload_json: r#"{"question_md":"Follow-up 1"}"#.into(),
            created_at_ms: snooze_until + 60,
        })
        .unwrap();
    let c5 = ledger
        .append_event(&EventInsert {
            project_id: "audiobookshelf-ios".into(),
            channel_path: "audiobookshelf-ios/tickets".into(),
            thread_id: thread.into(),
            workitem_id: Some(thread.into()),
            run_ulid: None,
            block_schema: CHECK_FAILURE_BLOCK_SCHEMA.into(),
            actionable: true,
            prompt_rev: Some(3),
            issue_body_sha256: Some("sha-v3".into()),
            payload_json: r#"{"question_md":"Follow-up 2"}"#.into(),
            created_at_ms: snooze_until + 70,
        })
        .unwrap();
    let unread_after_read = ledger
        .list_attention_inbox_items(snooze_until + 70, 50)
        .unwrap();
    assert_eq!(unread_after_read.len(), 1);
    assert_eq!(unread_after_read[0].unread_from_cursor, c4);
    assert_eq!(unread_after_read[0].latest_event.cursor_id, c5);

    // 3. Recording an operator HITL reply persists `last_reply_cursor`, clears `is_unread`, and resolves workitem actionable state
    let st_replied = ledger
        .record_ui_inbox_thread_reply(thread, None, snooze_until + 80)
        .unwrap();
    assert!(!st_replied.is_unread);
    assert_eq!(st_replied.last_reply_cursor, Some(c5));
    assert!(
        ledger
            .list_attention_inbox_items(snooze_until + 80, 50)
            .unwrap()
            .is_empty()
    );
    let wi_snaps = ledger.list_workitem_status_snapshots(None, 10).unwrap();
    assert_eq!(wi_snaps.len(), 1);
    assert!(!wi_snaps[0].actionable);
}
