use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tsf_adapters::harness::contracts::{
    CliVersionDriftStatus, LiveProbeOptions, VerifiedCliVersions, check_cli_version_drift,
    detect_cli_version, load_verified_cli_versions, save_verified_cli_versions,
    verify_golden_contracts, verify_golden_contracts_builtin, verify_live_contracts,
};
use tsf_policy::harness::HarnessKind;

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/contracts")
        .canonicalize()
        .expect("testdata/contracts exists")
}

#[test]
fn verify_golden_contracts_passes_checked_in_suite_and_fails_on_corrupt_fixture() {
    let report = verify_golden_contracts(&contracts_dir());
    assert!(
        report.passed(),
        "golden contract suite failed: {:#?}",
        report
            .checks
            .iter()
            .filter(|c| !c.passed)
            .collect::<Vec<_>>()
    );
    assert!(
        report.checks.len() >= 10,
        "expected comprehensive check coverage, got {}",
        report.checks.len()
    );

    // Copy contracts into tempdir and corrupt one fixture -> report must fail closed
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_dir_recursive(&contracts_dir(), tmp.path());
    std::fs::write(
        tmp.path()
            .join("claude/stream-json-success-hooks-schema.ndjson"),
        b"{not valid json\n",
    )
    .expect("corrupt fixture");

    let bad_report = verify_golden_contracts(tmp.path());
    assert!(
        !bad_report.passed(),
        "corrupt golden fixture must fail verification"
    );
    assert!(bad_report.failed_count() >= 1);
}

#[test]
fn verify_golden_contracts_builtin_passes_without_disk_fixtures() {
    let report = verify_golden_contracts_builtin();
    assert!(
        report.passed(),
        "builtin golden contract suite failed: {:#?}",
        report
            .checks
            .iter()
            .filter(|c| !c.passed)
            .collect::<Vec<_>>()
    );
    assert!(
        report.checks.len() >= 10,
        "expected comprehensive check coverage, got {}",
        report.checks.len()
    );
}

#[test]
fn verified_cli_version_state_detects_upgrades_and_missing_state() {
    let tmp = tempfile::tempdir().expect("tempdir");

    assert_eq!(
        check_cli_version_drift(tmp.path(), Some("2.1.337 (Claude Code)"), Some("1.5.27"))
            .expect("check unverified"),
        CliVersionDriftStatus::NotVerified
    );

    let state = VerifiedCliVersions {
        claude_version: Some("2.1.337 (Claude Code)".into()),
        agy_version: Some("1.5.27".into()),
        codex_version: Some("codex-cli 0.178.0".into()),
        verified_at_epoch_secs: 1_796_840_000,
        golden_passed: true,
        live_verified: false,
    };
    save_verified_cli_versions(tmp.path(), &state).expect("save versions");
    let loaded = load_verified_cli_versions(tmp.path())
        .expect("load versions")
        .expect("state present");
    assert_eq!(loaded, state);

    assert_eq!(
        check_cli_version_drift(tmp.path(), Some("2.1.337 (Claude Code)"), Some("1.5.27"))
            .expect("check up to date"),
        CliVersionDriftStatus::UpToDate {
            recorded: state.clone(),
        }
    );

    let drift = check_cli_version_drift(tmp.path(), Some("2.1.338 (Claude Code)"), Some("1.5.27"))
        .expect("check upgrade drift");
    match drift {
        CliVersionDriftStatus::UpgradeDetected { changes, .. } => {
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].harness, HarnessKind::Claude);
            assert_eq!(
                changes[0].recorded.as_deref(),
                Some("2.1.337 (Claude Code)")
            );
            assert_eq!(changes[0].current.as_deref(), Some("2.1.338 (Claude Code)"));
        }
        other => panic!("expected UpgradeDetected, got {other:?}"),
    }
}

#[tokio::test]
async fn live_probe_runner_verifies_stub_claude_and_agy_binaries_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let claude_fixture = contracts_dir().join("claude/stream-json-success-hooks-schema.ndjson");
    let agy_fixture = contracts_dir().join("agy/stream-json-success-schema.ndjson");

    let fake_claude = tmp.path().join("fake-claude");
    std::fs::write(
        &fake_claude,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "2.1.337 (Claude Code)"
  exit 0
fi
for arg in "$@"; do
  if [ "$arg" = "--bare" ]; then
    echo "FORBIDDEN --bare flag passed" >&2
    exit 99
  fi
done
if [ -n "${{CLAUDE_CODE_DISABLE_1M_CONTEXT:-}}" ]; then
  echo "FORBIDDEN CLAUDE_CODE_DISABLE_1M_CONTEXT set" >&2
  exit 98
fi
cat "{}"
"#,
            claude_fixture.display()
        ),
    )
    .expect("write fake-claude");
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake-claude");

    let fake_agy = tmp.path().join("fake-agy");
    std::fs::write(
        &fake_agy,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.27"
  exit 0
fi
if [ "$1" = "usage" ]; then
  cat <<'EOF'
{{"conversation_id":"","status":"SUCCESS","response":"ok","duration_seconds":0,"num_turns":0,"usage":{{"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0}},"command":{{"name":"usage","data":{{"description":"Quota","groups":[{{"name":"Gemini Models","buckets":[{{"id":"gemini-weekly","name":"Weekly","window":"weekly","remaining_fraction":0.82,"reset_time":"2026-12-13T23:19:38Z"}}]}},{{"name":"Claude and GPT models","buckets":[{{"id":"3p-weekly","name":"Weekly","window":"weekly","remaining_fraction":1}}]}}]}}}}}}
EOF
  exit 0
fi
found_bound_p=0
for arg in "$@"; do
  if [ "$arg" = "-p" ]; then
    echo "FORBIDDEN bare -p flag passed" >&2
    exit 2
  fi
  case "$arg" in
    -p=*) found_bound_p=1 ;;
  esac
done
if [ "$found_bound_p" -ne 1 ]; then
  echo "MISSING -p=<prompt> binding" >&2
  exit 2
fi
cat "{}"
"#,
            agy_fixture.display()
        ),
    )
    .expect("write fake-agy");
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake-agy");

    let claude_ver = detect_cli_version(fake_claude.to_str().unwrap())
        .await
        .expect("detect fake claude version");
    assert_eq!(claude_ver, "2.1.337 (Claude Code)");

    let agy_ver = detect_cli_version(fake_agy.to_str().unwrap())
        .await
        .expect("detect fake agy version");
    assert_eq!(agy_ver, "1.5.27");

    let fake_codex = tmp.path().join("fake-codex");
    std::fs::write(
        &fake_codex,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"codex-cli 0.178.0\"; exit 0; fi\nexit 0\n",
    )
    .expect("write fake codex");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake codex");
    }

    let report = verify_live_contracts(&LiveProbeOptions {
        claude_bin: fake_claude.to_string_lossy().into_owned(),
        agy_bin: fake_agy.to_string_lossy().into_owned(),
        codex_bin: fake_codex.to_string_lossy().into_owned(),
        claude_model: "sonnet".into(),
        agy_model: "gemini-4-neon-high".into(),
        codex_model: "gpt-6.3-astra".into(),
        require_claude: true,
        timeout_secs: 15,
        workdir: Some(tmp.path().to_path_buf()),
    })
    .await;

    assert!(
        report.passed(),
        "live probe against stub CLIs failed: {:#?}",
        report
            .checks
            .iter()
            .filter(|c| !c.passed)
            .collect::<Vec<_>>()
    );
    let versions = report
        .verified_versions
        .expect("live report must include verified versions");
    assert_eq!(
        versions.claude_version.as_deref(),
        Some("2.1.337 (Claude Code)")
    );
    assert_eq!(versions.agy_version.as_deref(), Some("1.5.27"));
    assert!(versions.live_verified);
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("file_type").is_dir() {
            std::fs::create_dir_all(&target).expect("create_dir_all");
            copy_dir_recursive(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}
