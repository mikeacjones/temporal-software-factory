use serde_json::json;
use tsf_adapters::ledger::{
    CiHealthRow, EventInsert, RunFtsEntry, RunRecord, RunsLedger, TicketDedupeRow,
};
use tsf_policy::readiness::{
    RetroFindingSource, SCOUT_DEDUPE_SOURCE_KIND, cluster_recurring_retro_findings,
    evaluate_project_readiness, should_trigger_watermark_retro,
};

fn make_run(
    run_ulid: &str,
    workitem_id: &str,
    project_id: &str,
    task: &str,
    failure_bucket: Option<&str>,
    fault_code: Option<&str>,
    started_at_ms: i64,
) -> RunRecord {
    RunRecord {
        run_ulid: run_ulid.into(),
        workitem_id: workitem_id.into(),
        project_id: project_id.into(),
        repo: "mikeacjones/temporal-sdk-zig".into(),
        task: task.into(),
        tier: "standard".into(),
        runner_pool: "linux-standard".into(),
        harness: Some("agy".into()),
        model: Some("gemini-4-neon-high".into()),
        effort: Some("high".into()),
        epoch_id: 1,
        base_sha: Some("base000".into()),
        head_sha: Some("head111".into()),
        failure_bucket: failure_bucket.map(str::to_string),
        fault_code: fault_code.map(str::to_string),
        failure_sig_hash: None,
        duration_ms: Some(1_200),
        turns: Some(3),
        input_tokens: Some(1_000),
        output_tokens: Some(400),
        cache_read_tokens: Some(0),
        thinking_tokens: Some(100),
        landed_at_ms: None,
        archive_pruned_stage: 0,
        started_at_ms,
        finished_at_ms: Some(started_at_ms + 1_200),
    }
}

#[test]
fn ledger_computes_rung_1_2_and_3_sql_graduation_metrics_accurately() {
    let ledger = RunsLedger::open_in_memory().expect("in-memory ledger");
    let project_id = "temporal-sdk-zig";

    // Seed 25 merged delivery PRs: 22 clean human-merged, 3 requiring human changes_requested (18/20 = 90% in trailing 20).
    for i in 1..=25_u64 {
        let wi = format!("workitem/mikeacjones/temporal-sdk-zig/issue/{i}");
        let started = (i as i64) * 100_000;
        let run = make_run(
            &format!("01J0000000000000000000{:04}", i),
            &wi,
            project_id,
            "implement",
            None,
            None,
            started,
        );
        ledger
            .upsert_run(
                &run,
                Some(&RunFtsEntry {
                    summary_text: format!("Implement HeartbeatDetails framing for issue {i}"),
                    ..Default::default()
                }),
            )
            .unwrap();

        // Check Run (40 total check runs: 1 flake sighting -> 2.5% <= 5%)
        let check_ulid = format!("01J0000000000000000100{:04}", i);
        let check_run = make_run(&check_ulid, &wi, project_id, "check", None, None, started + 10);
        ledger.upsert_run(&check_run, None).unwrap();
        ledger
            .record_ci_health(&CiHealthRow {
                sighting_id: 0,
                project_id: project_id.into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                step_name: "unit".into(),
                event_kind: if i == 4 { "flake".into() } else { "pass".into() },
                duration_ms: 500,
                failure_sig_hash: None,
                fault_code: None,
                run_ulid: check_ulid,
                recorded_at_ms: started + 20,
            })
            .unwrap();

        // Adversarial Stage-1 + Stage-2 Runs: fail at i=13, then pass across i=14..=25 (12 consecutive passing PRs >= 10!)
        let adv_failed = i == 13;
        let adv_run = make_run(
            &format!("01J0000000000000000200{:04}", i),
            &wi,
            project_id,
            "adversarial_stage1",
            adv_failed.then_some("TaskFailure"),
            adv_failed.then_some("AdversarialFailed"),
            started + 30,
        );
        ledger.upsert_run(&adv_run, None).unwrap();
        let adv_s2_run = make_run(
            &format!("01J0000000000000000300{:04}", i),
            &wi,
            project_id,
            "adversarial_verify",
            adv_failed.then_some("TaskFailure"),
            adv_failed.then_some("AdversarialFailed"),
            started + 40,
        );
        ledger.upsert_run(&adv_s2_run, None).unwrap();

        let clean = !matches!(i, 7 | 12 | 19);
        let rollup = ledger
            .record_merged_delivery_pr(project_id, &wi, 100 + i, clean, started + 50)
            .unwrap();
        if i == 10 {
            assert!(should_trigger_watermark_retro(
                rollup.merged_delivery_prs,
                rollup.retro_watermark_pr_count,
                false
            ));
            let updated = ledger.advance_retro_watermark(project_id, None).unwrap();
            assert_eq!(updated.retro_watermark_pr_count, 10);
        }
    }

    // Add 1 CIRefused run (`1 / 76 < 10%`).
    let refused = make_run(
        "01J00000000000000009990001",
        "workitem/mikeacjones/temporal-sdk-zig/issue/99",
        project_id,
        "check",
        Some("PolicyStop"),
        Some("CIRefused"),
        3_000_000,
    );
    ledger.upsert_run(&refused, None).unwrap();

    // Seed 10 triaged scheduled Scout tickets: 9 accepted (`8` completed + `1` promoted to `ready`),
    // 1 `not_planned` (`9/10 = 90% >= 80%`), 0 `duplicate` escapes, plus 1 brand-new untriaged `open` ticket.
    for idx in 1..=11_i64 {
        let state = match idx {
            3 => "not_planned",
            10 => "open",
            11 => "open",
            _ => "completed",
        };
        ledger
            .upsert_ticket_dedupe(&TicketDedupeRow {
                project_id: project_id.into(),
                source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                dedupe_key: format!("sdk-core:v1.{idx}.0"),
                issue_number: 200 + idx,
                issue_state: state.into(),
                evidence_sha256: format!("ev-{idx}"),
                last_supplemented_at_ms: None,
                created_at_ms: idx * 10_000,
            })
            .unwrap();
    }
    // Promote issue #210 (`open` -> `ready` when mikeacjones applies `tsf:ready`), leaving #211 `open`.
    ledger
        .mark_ticket_dedupe_triaged_ready(project_id, 210)
        .unwrap();

    let metrics = ledger
        .query_project_readiness_metrics(project_id, true, true, true)
        .expect("query readiness metrics");
    assert_eq!(metrics.merged_delivery_prs, 25);
    assert_eq!(metrics.post_merge_base_branch_breaks, 0);
    assert_eq!(metrics.human_reverts, 0);
    assert_eq!(metrics.ci_refused_or_runner_fault_runs, 1);
    assert_eq!(metrics.consecutive_triaged_scheduled_tickets, 10);
    assert_eq!(metrics.accepted_triaged_scheduled_tickets, 9);
    assert_eq!(metrics.duplicate_escapes, 0);
    assert_eq!(metrics.trailing_ready_for_review_prs, 20);
    assert_eq!(metrics.clean_human_merge_accepted_prs, 17); // issues 6..=25: only 7, 12, 19 unclean -> 17/20 = 85.0%!
    assert_eq!(metrics.flaky_rerun_sightings, 1);
    assert_eq!(metrics.trailing_adversarial_pass_streak, 12);

    let report = evaluate_project_readiness(&metrics);
    assert!(report.rung1.passed, "Rung 1 must pass: {:?}", report.rung1);
    assert!(report.rung2.passed, "Rung 2 must pass: {:?}", report.rung2);
    assert!(report.rung3.passed, "Rung 3 must pass: {:?}", report.rung3);
    assert_eq!(report.max_eligible_rung, 3);

    // Recording a human revert immediately fails Rung 1 & Rung 3!
    ledger
        .record_human_revert(project_id, Some("deadbeef"), 4_000_000)
        .unwrap();
    let after_revert = ledger
        .query_project_readiness_metrics(project_id, true, true, true)
        .unwrap();
    assert_eq!(after_revert.human_reverts, 1);
    assert_eq!(after_revert.trailing_20_human_reverts, 1);
    let reverted_report = evaluate_project_readiness(&after_revert);
    assert!(!reverted_report.rung1.passed);
    assert!(!reverted_report.rung3.passed);
}

#[test]
fn ledger_fts_similarity_scheduled_daily_counter_and_retro_candidate_queries_work() {
    let ledger = RunsLedger::open_in_memory().expect("in-memory ledger");
    let project_id = "temporal-sdk-zig";

    // 1. FTS5 similarity lookup extracts issue number from `workitem/<owner>/<repo>/issue/<n>`
    let run = make_run(
        "01J00000000000000005550001",
        "workitem/mikeacjones/temporal-sdk-zig/issue/55",
        project_id,
        "implement",
        None,
        None,
        1_000_000,
    );
    ledger
        .upsert_run(
            &run,
            Some(&RunFtsEntry {
                summary_text: "Implement HeartbeatDetails protobuf framing in Zig worker".into(),
                ..Default::default()
            }),
        )
        .unwrap();

    let hits = ledger
        .find_fts_similar_workitem_issues(
            project_id,
            "Support HeartbeatDetails protobuf framing",
            10,
        )
        .unwrap();
    assert!(hits.contains(&55), "FTS5 must locate issue #55: {hits:?}");

    // 2. Daily scheduled run counter counts only scheduled tasks (`scout`, `retro`, `ratchet`) >= cutoff
    let scout_old = make_run(
        "01J00000000000000005550002",
        "sched/temporal-sdk-zig/drift-1",
        project_id,
        "scout",
        None,
        None,
        1_000_000,
    );
    let scout_today = make_run(
        "01J00000000000000005550003",
        "sched/temporal-sdk-zig/drift-2",
        project_id,
        "scout",
        None,
        None,
        2_000_000,
    );
    let retro_today = make_run(
        "01J00000000000000005550004",
        "sched/temporal-sdk-zig/retro-1",
        project_id,
        "retro",
        None,
        None,
        2_100_000,
    );
    ledger.upsert_run(&scout_old, None).unwrap();
    ledger.upsert_run(&scout_today, None).unwrap();
    ledger.upsert_run(&retro_today, None).unwrap();

    assert_eq!(
        ledger
            .count_scheduled_runs_since(project_id, 1_500_000)
            .unwrap(),
        2
    );

    // 3. Retro finding candidates project review-finding@1 and flake-sighting@1 events for >= 2 clustering
    for (idx, path) in [(1, "src/worker.zig"), (2, "src/client.zig")] {
        ledger
            .append_event(&EventInsert {
                project_id: project_id.into(),
                channel_path: format!("{project_id}/prs"),
                thread_id: format!("workitem/mikeacjones/temporal-sdk-zig/issue/{idx}"),
                workitem_id: Some(format!("workitem/mikeacjones/temporal-sdk-zig/issue/{idx}")),
                run_ulid: None,
                block_schema: "review-finding@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: json!({
                    "severity": "blocking",
                    "repo": "mikeacjones/temporal-sdk-zig",
                    "path": path,
                    "message": format!("Missing `errdefer` cleanup on socket init line {}", idx * 10),
                })
                .to_string(),
                created_at_ms: 2_000_000 + idx,
            })
            .unwrap();
    }
    let cands = ledger
        .list_retro_finding_candidates(project_id, None, 100)
        .unwrap();
    let clusters = cluster_recurring_retro_findings(&cands);
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].source, RetroFindingSource::ReviewFinding);
    assert_eq!(clusters[0].occurrences, 2);
}

#[test]
fn rung2_triage_precision_evaluates_trailing_10_without_all_time_short_circuit() {
    let ledger = RunsLedger::open_in_memory().expect("in-memory ledger");
    let project_id = "temporal-sdk-zig";

    // Seed 20 older accepted (`completed`) scheduled tickets followed by 5 recent rejected (`not_planned`) tickets.
    // All-time precision is `20 / 25 = 80%`, which previously short-circuited Rung 2 even though
    // the trailing 10 consecutive triaged tickets are `5 / 10 = 50% < 80%`!
    for idx in 1..=25_i64 {
        let state = if idx <= 20 {
            "completed"
        } else {
            "not_planned"
        };
        ledger
            .upsert_ticket_dedupe(&TicketDedupeRow {
                project_id: project_id.into(),
                source_kind: SCOUT_DEDUPE_SOURCE_KIND.into(),
                dedupe_key: format!("sdk-core:v2.{idx}.0"),
                issue_number: 600 + idx,
                issue_state: state.into(),
                evidence_sha256: format!("ev2-{idx}"),
                last_supplemented_at_ms: None,
                created_at_ms: idx * 10_000,
            })
            .unwrap();
    }

    let metrics = ledger
        .query_project_readiness_metrics(project_id, true, true, true)
        .unwrap();
    assert_eq!(metrics.consecutive_triaged_scheduled_tickets, 10);
    assert_eq!(metrics.accepted_triaged_scheduled_tickets, 5);
    let report = evaluate_project_readiness(&metrics);
    assert!(
        !report.rung2.passed,
        "trailing-10 precision is 50% (< 80%); all-time 80% must not short-circuit Rung 2: {:?}",
        report.rung2
    );
}

#[test]
fn rung3_adversarial_streak_requires_both_stage1_and_stage2_verify_on_each_pr() {
    let ledger = RunsLedger::open_in_memory().expect("in-memory ledger");
    let project_id = "temporal-sdk-zig";

    // 12 consecutive PRs that ONLY ran `adversarial_stage1` (zero Stage-2 `adversarial_verify` Runs)
    // must NOT count toward Rung 3's Stage-1 + Stage-2 adversarial pass streak!
    for i in 1..=12_u64 {
        let wi = format!("workitem/mikeacjones/temporal-sdk-zig/issue/{i}");
        let started = (i as i64) * 10_000;
        let s1 = make_run(
            &format!("01JSTAGE1ONLY000000000{:04}", i),
            &wi,
            project_id,
            "adversarial_stage1",
            None,
            None,
            started,
        );
        ledger.upsert_run(&s1, None).unwrap();
    }

    let stage1_only_metrics = ledger
        .query_project_readiness_metrics(project_id, true, true, true)
        .unwrap();
    assert_eq!(
        stage1_only_metrics.trailing_adversarial_pass_streak, 0,
        "Stage-1-only runs without Stage-2 adversarial_verify must yield streak 0"
    );

    // Now record passing Stage-2 `adversarial_verify` Runs on those 12 PRs -> streak becomes 12!
    for i in 1..=12_u64 {
        let wi = format!("workitem/mikeacjones/temporal-sdk-zig/issue/{i}");
        let started = (i as i64) * 10_000 + 500;
        let s2 = make_run(
            &format!("01JSTAGE2VERIFY0000000{:04}", i),
            &wi,
            project_id,
            "adversarial_verify",
            None,
            None,
            started,
        );
        ledger.upsert_run(&s2, None).unwrap();
    }

    let both_stages_metrics = ledger
        .query_project_readiness_metrics(project_id, true, true, true)
        .unwrap();
    assert_eq!(both_stages_metrics.trailing_adversarial_pass_streak, 12);
}
