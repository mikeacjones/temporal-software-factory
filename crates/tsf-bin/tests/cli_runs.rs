use std::process::Command;

use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};

fn tsf_bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_tsf")
}

fn seed_ledger(db_path: &std::path::Path) {
    let ledger = RunsLedger::open(db_path).expect("open temp runs-ledger.db");

    let r1 = RunRecord {
        run_ulid: "01JFA000000000000000000101".into(),
        workitem_id: "workitem/mikeacjones/tsf/issue/23".into(),
        project_id: "tsf".into(),
        repo: "mikeacjones/tsf".into(),
        task: "implement".into(),
        tier: "standard".into(),
        runner_pool: "linux-standard".into(),
        harness: Some("claude".into()),
        model: Some("claude-sonnet-5-5".into()),
        effort: Some("high".into()),
        epoch_id: 1,
        base_sha: Some("1111aaaa".into()),
        head_sha: Some("2222bbbb".into()),
        failure_bucket: None,
        fault_code: None,
        failure_sig_hash: None,
        duration_ms: Some(15_200),
        turns: Some(6),
        input_tokens: Some(5000),
        output_tokens: Some(1200),
        cache_read_tokens: Some(20_000),
        thinking_tokens: Some(400),
        landed_at_ms: Some(1_765_000_015_200),
        archive_pruned_stage: 0,
        started_at_ms: 1_765_000_000_000,
        finished_at_ms: Some(1_765_000_015_200),
    };
    ledger
        .upsert_run(
            &r1,
            Some(&RunFtsEntry {
                summary_text: "Implemented pure workitem state machine and 6-gate triage".into(),
                findings_text: String::new(),
                check_excerpt: "cargo test -p tsf-policy ok".into(),
                tool_signatures: "cargo_test".into(),
            }),
        )
        .expect("upsert r1");

    let r2 = RunRecord {
        run_ulid: "01JFA000000000000000000102".into(),
        workitem_id: "workitem/mikeacjones/spokenshelf/issue/9".into(),
        project_id: "spokenshelf".into(),
        repo: "mikeacjones/audiobookshelf-ios".into(),
        task: "check".into(),
        tier: "standard".into(),
        runner_pool: "macos-xcode".into(),
        harness: None,
        model: None,
        effort: None,
        epoch_id: 2,
        base_sha: Some("3333cccc".into()),
        head_sha: Some("4444dddd".into()),
        failure_bucket: Some("PolicyStop".into()),
        fault_code: Some("CIRefused".into()),
        failure_sig_hash: Some("abcdef123456".into()),
        duration_ms: Some(4_800),
        turns: None,
        input_tokens: None,
        output_tokens: None,
        cache_read_tokens: None,
        thinking_tokens: None,
        landed_at_ms: None,
        archive_pruned_stage: 0,
        started_at_ms: 1_765_000_050_000,
        finished_at_ms: Some(1_765_000_054_800),
    };
    ledger
        .upsert_run(
            &r2,
            Some(&RunFtsEntry {
                summary_text: "Xcode preflight refused missing simulator runtime".into(),
                findings_text: "Keychain XCTest error -34018 avoided by ad-hoc signing".into(),
                check_excerpt: "xcodebuild: error: SDK iphonesimulator27.2 cannot be located"
                    .into(),
                tool_signatures: "xcodebuild".into(),
            }),
        )
        .expect("upsert r2");

    ledger
        .append_event(&EventInsert {
            project_id: "spokenshelf".into(),
            channel_path: "spokenshelf/tickets".into(),
            thread_id: "workitem/mikeacjones/spokenshelf/issue/9".into(),
            workitem_id: Some("workitem/mikeacjones/spokenshelf/issue/9".into()),
            run_ulid: Some("01JFA000000000000000000102".into()),
            block_schema: "check-failure@1".into(),
            actionable: true,
            prompt_rev: None,
            issue_body_sha256: None,
            payload_json: r#"{"fault":"CIRefused"}"#.into(),
            created_at_ms: 1_765_000_054_900,
        })
        .expect("append event");
}

#[test]
fn cli_ctl_runs_list_show_and_search_work_against_temp_ledger() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("runs-ledger.db");
    seed_ledger(&db_path);
    let db_str = db_path.to_str().expect("utf8 path");

    // 1. `tsf ctl runs list --db <path> --json`
    let list_out = Command::new(tsf_bin_path())
        .args(["ctl", "runs", "list", "--db", db_str, "--json"])
        .output()
        .expect("run tsf ctl runs list");
    assert!(
        list_out.status.success(),
        "tsf ctl runs list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("valid JSON list");
    let arr = list_json.as_array().expect("JSON array");
    assert_eq!(arr.len(), 2);
    // Newest first (r2 started later than r1)
    assert_eq!(arr[0]["run_ulid"], "01JFA000000000000000000102");
    assert_eq!(arr[1]["run_ulid"], "01JFA000000000000000000101");

    // Filter by --fault CIRefused
    let list_filtered = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "runs",
            "list",
            "--db",
            db_str,
            "--fault",
            "CIRefused",
            "--json",
        ])
        .output()
        .expect("run filtered list");
    assert!(list_filtered.status.success());
    let filtered_json: serde_json::Value =
        serde_json::from_slice(&list_filtered.stdout).expect("valid JSON");
    assert_eq!(filtered_json.as_array().expect("array").len(), 1);
    assert_eq!(filtered_json[0]["project_id"], "spokenshelf");

    // 2. `tsf ctl runs show <run_ulid> --db <path> --json`
    let show_out = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "runs",
            "show",
            "01JFA000000000000000000102",
            "--db",
            db_str,
            "--json",
        ])
        .output()
        .expect("run tsf ctl runs show");
    assert!(
        show_out.status.success(),
        "tsf ctl runs show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_json: serde_json::Value =
        serde_json::from_slice(&show_out.stdout).expect("valid JSON show");
    assert_eq!(show_json["run"]["fault_code"], "CIRefused");
    assert_eq!(show_json["events"].as_array().expect("events").len(), 1);

    // Non-existent Run returns non-zero exit
    let missing_out = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "runs",
            "show",
            "01JFA999999999999999999999",
            "--db",
            db_str,
        ])
        .output()
        .expect("run show missing");
    assert!(!missing_out.status.success());

    // 3. `tsf ctl runs search <query> --db <path> --json`
    let search_out = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "runs",
            "search",
            "iphonesimulator27",
            "--db",
            db_str,
            "--json",
        ])
        .output()
        .expect("run tsf ctl runs search");
    assert!(
        search_out.status.success(),
        "tsf ctl runs search failed: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let search_json: serde_json::Value =
        serde_json::from_slice(&search_out.stdout).expect("valid JSON search");
    let hits = search_json.as_array().expect("hits array");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["run"]["run_ulid"], "01JFA000000000000000000102");
    assert!(
        hits[0]["snippet"]
            .as_str()
            .expect("snippet")
            .contains("iphonesimulator27")
    );

    // Human-readable output smoke check for list/show/search
    for args in [
        vec!["ctl", "runs", "list", "--db", db_str],
        vec![
            "ctl",
            "runs",
            "show",
            "01JFA000000000000000000101",
            "--db",
            db_str,
        ],
        vec!["ctl", "runs", "search", "triage", "--db", db_str],
    ] {
        let out = Command::new(tsf_bin_path())
            .args(&args)
            .output()
            .expect("run human-readable ctl runs");
        assert!(
            out.status.success(),
            "args {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8");
        assert!(
            !stdout.trim().is_empty(),
            "expected non-empty output for {args:?}"
        );
    }
}
