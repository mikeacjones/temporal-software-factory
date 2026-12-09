use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use tsf_adapters::harness::contracts::{VERIFIED_CLI_VERSIONS_FILENAME, VerifiedCliVersions};

fn tsf_bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_tsf")
}

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/contracts")
        .canonicalize()
        .expect("testdata/contracts exists")
}

fn write_fake_clis(dir: &Path, claude_version: &str, agy_version: &str) -> (PathBuf, PathBuf) {
    let claude_fixture = contracts_dir().join("claude/stream-json-success-hooks-schema.ndjson");
    let agy_fixture = contracts_dir().join("agy/stream-json-success-schema.ndjson");

    let fake_claude = dir.join("fake-claude");
    std::fs::write(
        &fake_claude,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "{claude_version}"
  exit 0
fi
cat "{}"
"#,
            claude_fixture.display()
        ),
    )
    .expect("write fake-claude");
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake-claude");

    let fake_agy = dir.join("fake-agy");
    std::fs::write(
        &fake_agy,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "{agy_version}"
  exit 0
fi
if [ "$1" = "usage" ]; then
  cat <<'EOF'
{{"conversation_id":"","status":"SUCCESS","response":"ok","duration_seconds":0,"num_turns":0,"usage":{{"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0}},"command":{{"name":"usage","data":{{"description":"Quota","groups":[{{"name":"Gemini Models","buckets":[{{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.82,"reset_time":"2026-12-13T23:19:38Z"}}]}},{{"name":"Claude and GPT models","buckets":[{{"id":"3p-weekly","window":"weekly","remaining_fraction":1}}]}}]}}}}}}
EOF
  exit 0
fi
cat "{}"
"#,
            agy_fixture.display()
        ),
    )
    .expect("write fake-agy");
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake-agy");

    (fake_claude, fake_agy)
}

#[test]
fn doctor_verify_contracts_passes_hermetically_records_versions_and_detects_upgrades() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");

    let (fake_claude, fake_agy) = write_fake_clis(&bin_dir, "2.1.337 (Claude Code)", "1.5.27");

    // 1. Before verification, --check-upgrade fails because no verified state exists
    let unverified = Command::new(tsf_bin_path())
        .args([
            "doctor",
            "--check-upgrade",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
            "--agy-bin",
            fake_agy.to_str().unwrap(),
        ])
        .output()
        .expect("run unverified check-upgrade");
    assert!(
        !unverified.status.success(),
        "unverified state must fail --check-upgrade"
    );

    // 2. Run hermetic --verify-contracts and persist verified CLI binary versions
    let verify_out = Command::new(tsf_bin_path())
        .args([
            "doctor",
            "--verify-contracts",
            "--contracts-dir",
            contracts_dir().to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
            "--agy-bin",
            fake_agy.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run tsf doctor --verify-contracts");
    assert!(
        verify_out.status.success(),
        "tsf doctor --verify-contracts failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );

    let report: serde_json::Value =
        serde_json::from_slice(&verify_out.stdout).expect("valid JSON report");
    let checks = report["checks"].as_array().expect("checks array");
    assert!(checks.len() >= 10);
    assert!(checks.iter().all(|c| c["passed"].as_bool() == Some(true)));

    let recorded_raw = std::fs::read_to_string(state_dir.join(VERIFIED_CLI_VERSIONS_FILENAME))
        .expect("verified-cli-versions.json written");
    let recorded: VerifiedCliVersions =
        serde_json::from_str(&recorded_raw).expect("valid VerifiedCliVersions");
    assert_eq!(
        recorded.claude_version.as_deref(),
        Some("2.1.337 (Claude Code)")
    );
    assert_eq!(recorded.agy_version.as_deref(), Some("1.5.27"));
    assert!(recorded.golden_passed);
    assert!(!recorded.live_verified);

    // 3. --check-upgrade passes while versions match
    let up_to_date = Command::new(tsf_bin_path())
        .args([
            "doctor",
            "--check-upgrade",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
            "--agy-bin",
            fake_agy.to_str().unwrap(),
        ])
        .output()
        .expect("run up-to-date check-upgrade");
    assert!(
        up_to_date.status.success(),
        "matching CLI versions must pass --check-upgrade: stderr={}",
        String::from_utf8_lossy(&up_to_date.stderr)
    );

    // 4. Simulate an automatic CLI binary upgrade -> --check-upgrade must fail with upgrade drift
    let _ = write_fake_clis(&bin_dir, "2.1.337 (Claude Code)", "1.5.28");
    let drifted = Command::new(tsf_bin_path())
        .args([
            "doctor",
            "--check-upgrade",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
            "--agy-bin",
            fake_agy.to_str().unwrap(),
        ])
        .output()
        .expect("run drifted check-upgrade");
    assert!(
        !drifted.status.success(),
        "upgraded agy binary must fail --check-upgrade"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&drifted.stdout),
        String::from_utf8_lossy(&drifted.stderr)
    );
    assert!(
        combined.contains("1.5.27") && combined.contains("1.5.28"),
        "expected upgrade diff in output, got: {combined}"
    );
}

#[test]
fn doctor_verify_contracts_runs_without_contracts_dir_from_tmp_cwd() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let (fake_claude, fake_agy) = write_fake_clis(&bin_dir, "2.1.337 (Claude Code)", "1.5.27");

    // Omit --contracts-dir and run from /tmp -> built-in embedded fixtures MUST pass hermetically
    let out = Command::new(tsf_bin_path())
        .current_dir("/tmp")
        .args([
            "doctor",
            "--verify-contracts",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
            "--agy-bin",
            fake_agy.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run tsf doctor --verify-contracts from /tmp");
    assert!(
        out.status.success(),
        "doctor --verify-contracts with built-in fixtures from /tmp failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let checks = report["checks"].as_array().expect("checks array");
    assert!(checks.len() >= 10);
    assert!(checks.iter().all(|c| c["passed"].as_bool() == Some(true)));
    // Plain --verify-contracts stays hermetic-only (no host/SWAG checks)
    assert!(
        !checks
            .iter()
            .any(|c| c["name"] == "swag_webhook_reachability" || c["name"] == "keychain_read"),
        "plain --verify-contracts must remain hermetic-only"
    );
}

#[test]
fn doctor_verify_contracts_with_live_flag_runs_1turn_probes_and_host_and_swag_checks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let (fake_claude, fake_agy) = write_fake_clis(&bin_dir, "2.1.337 (Claude Code)", "1.5.27");

    let out = Command::new(tsf_bin_path())
        .args([
            "doctor",
            "--verify-contracts",
            "--verify-live",
            "--contracts-dir",
            contracts_dir().to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--claude-bin",
            fake_claude.to_str().unwrap(),
            "--agy-bin",
            fake_agy.to_str().unwrap(),
            // Point SWAG & Temporal to an unbound localhost port so the test is fast & offline-safe
            "--swag-webhook-url",
            "http://127.0.0.1:1/webhooks/github",
            "--temporal-address",
            "127.0.0.1:1",
            "--json",
        ])
        .output()
        .expect("run tsf doctor --verify-contracts --verify-live");

    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON report");
    let checks = report["checks"].as_array().expect("checks array");
    let has_check = |name: &str| checks.iter().any(|c| c["name"] == name);

    // Must execute BOTH contract/live-CLI checks AND host + Temporal + SWAG checks!
    assert!(has_check("claude/golden-success-hooks-schema"));
    assert!(has_check("keychain_read"), "must run keychain_read under --verify-contracts --verify-live");
    assert!(has_check("softnet_suid"), "must run softnet_suid under --verify-contracts --verify-live");
    assert!(has_check("free_ssd_floor"), "must run free_ssd_floor under --verify-contracts --verify-live");
    assert!(has_check("temporal_db_wal"), "must run temporal_db_wal under --verify-contracts --verify-live");
    assert!(has_check("temporal_grpc_endpoint"), "must run temporal_grpc_endpoint under --verify-contracts --verify-live");
    assert!(has_check("github_app"), "must run github_app under --verify-contracts --verify-live");
    assert!(
        has_check("swag_webhook_reachability"),
        "must run swag_webhook_reachability under --verify-contracts --verify-live"
    );

    // Contract + 1-turn live probes passed, so verified-cli-versions.json is recorded with live_verified=true
    let recorded_raw = std::fs::read_to_string(state_dir.join(VERIFIED_CLI_VERSIONS_FILENAME))
        .expect("verified-cli-versions.json written");
    let recorded: VerifiedCliVersions =
        serde_json::from_str(&recorded_raw).expect("valid VerifiedCliVersions");
    assert!(recorded.golden_passed);
    assert!(recorded.live_verified);
}

#[test]
fn doctor_verify_contracts_fails_on_missing_or_corrupt_contracts_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("does-not-exist");
    let state_dir = tmp.path().join("state");

    let out = Command::new(tsf_bin_path())
        .args([
            "doctor",
            "--verify-contracts",
            "--contracts-dir",
            missing.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run doctor on missing contracts dir");
    assert!(!out.status.success(), "missing contracts dir must fail");
    assert!(
        !state_dir.join(VERIFIED_CLI_VERSIONS_FILENAME).exists(),
        "failed verification must not persist verified-cli-versions.json"
    );
}
