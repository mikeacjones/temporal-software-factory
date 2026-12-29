use tempfile::TempDir;
use tsf_adapters::ledger::{ProjectQuarantineRow, RunFtsEntry, RunRecord, RunsLedger};
use tsf_policy::fault::FaultCode;

#[test]
fn ledger_project_quarantine_lifecycle_deduplicates_tracks_parked_and_wakes_exactly_once() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&db).expect("open ledger");
    let now = 1_765_800_000_000i64;

    // 1. Seed 2 failed runs across distinct workitems and verify `query_recent_project_failures`.
    for (idx, wi) in ["workitem/blood/issue/42", "workitem/blood/issue/43"]
        .iter()
        .enumerate()
    {
        let rec = RunRecord {
            run_ulid: format!("01TESTRUN0000000000000000{idx}"),
            workitem_id: (*wi).into(),
            project_id: "temporal-sdk-blood".into(),
            repo: "mikeacjones/temporal-sdk-blood".into(),
            task: "check".into(),
            tier: "standard".into(),
            runner_pool: "linux-standard".into(),
            harness: None,
            model: None,
            effort: None,
            epoch_id: 1,
            base_sha: Some("aaa".into()),
            head_sha: Some("bbb".into()),
            failure_bucket: Some("ci".into()),
            fault_code: Some(FaultCode::CiRefused.as_str().into()),
            failure_sig_hash: Some("sig_ci_broken".into()),
            duration_ms: Some(1200),
            turns: None,
            input_tokens: None,
            output_tokens: None,
            cache_read_tokens: None,
            thinking_tokens: None,
            landed_at_ms: None,
            archive_pruned_stage: 0,
            started_at_ms: now - 10_000,
            finished_at_ms: Some(now - 5_000 + idx as i64),
        };
        ledger
            .upsert_run(
                &rec,
                Some(&RunFtsEntry {
                    summary_text: "GitHub Actions failed".into(),
                    findings_text: String::new(),
                    check_excerpt: String::new(),
                    tool_signatures: String::new(),
                }),
            )
            .unwrap();
    }

    let recent = ledger
        .query_recent_project_failures("temporal-sdk-blood", now - 60_000, 50)
        .unwrap();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].fault_code, FaultCode::CiRefused);
    assert_eq!(recent[0].failure_sig_hash.as_deref(), Some("sig_ci_broken"));

    // 2. Insert active quarantine with repair issue #99; second upsert for same cluster deduplicates!
    let row = ProjectQuarantineRow {
        quarantine_id: "q-1".into(),
        project_id: "temporal-sdk-blood".into(),
        cluster_key: "CIRefused:sig_ci_broken".into(),
        fault_code: "CIRefused".into(),
        action_kind: "open_ci_repair_ticket".into(),
        summary: "CI broken".into(),
        repair_issue_number: Some(99),
        affected_workitems: vec!["workitem/blood/issue/42".into()],
        quarantined_at_ms: now,
        expires_at_ms: now + 7_200_000,
        resolved_at_ms: None,
        resolution_detail: None,
    };
    assert!(ledger.upsert_active_project_quarantine(&row).unwrap());

    let mut dup = row.clone();
    dup.quarantine_id = "q-2".into();
    dup.affected_workitems = vec!["workitem/blood/issue/43".into()];
    assert!(
        !ledger.upsert_active_project_quarantine(&dup).unwrap(),
        "duplicate active cluster must merge rather than insert"
    );

    // 3. Record an additional parked workitem via `record_quarantine_parked_workitem`.
    ledger
        .record_quarantine_parked_workitem("q-1", "workitem/blood/issue/44")
        .unwrap();
    let active = ledger
        .active_project_quarantine("temporal-sdk-blood", now + 1000)
        .unwrap()
        .expect("active quarantine");
    assert_eq!(active.repair_issue_number, Some(99));
    assert_eq!(
        active.affected_workitems,
        vec![
            "workitem/blood/issue/42",
            "workitem/blood/issue/43",
            "workitem/blood/issue/44",
        ]
    );

    // 4. Simulate automerge resolving the quarantine immediately, followed by `issues.closed`
    //    webhook atomically claiming the parked workitems EXACTLY ONCE.
    let resolved = ledger
        .resolve_project_quarantine_by_repair_issue(
            "temporal-sdk-blood",
            99,
            now + 60_000,
            "merged PR #100",
        )
        .unwrap()
        .expect("resolved quarantine");
    assert!(resolved.resolved_at_ms.is_some());
    assert!(
        ledger
            .active_project_quarantine("temporal-sdk-blood", now + 61_000)
            .unwrap()
            .is_none(),
        "quarantine must immediately stop blocking new tickets after automerge"
    );

    // Webhook now claims the parked workitems once!
    let wake = ledger
        .resolve_and_take_quarantine_wakeups_by_repair_issue(
            "temporal-sdk-blood",
            99,
            now + 62_000,
            "issue #99 closed",
        )
        .unwrap()
        .expect("webhook claims parked workitems");
    assert_eq!(wake.affected_workitems.len(), 3);

    // Second webhook delivery sees zero remaining wakeups (exactly-once wakeup!).
    assert!(
        ledger
            .resolve_and_take_quarantine_wakeups_by_repair_issue(
                "temporal-sdk-blood",
                99,
                now + 63_000,
                "duplicate close",
            )
            .unwrap()
            .is_none()
    );
}
