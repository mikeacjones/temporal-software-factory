use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;
use tsf_policy::config::HostConfig;

fn tsf_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tsf")
}

#[cfg(target_os = "macos")]
#[test]
fn auth_bootstrap_init_keychain_import_github_app_shreds_pem_and_captures_credentials() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    // 1. --init-keychain --skip-codesign creates 0600 keychain, 0400 pass, codesign cert,
    //    Ed25519 SSH signing key, and valid host.toml
    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--init-keychain",
            "--skip-codesign",
            "--json",
        ])
        .output()
        .expect("tsf auth bootstrap failed to spawn");
    assert!(
        out.status.success(),
        "auth bootstrap --init-keychain failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    let cert_sha1 = report["codesign_cert_sha1"].as_str().unwrap();
    assert_eq!(cert_sha1.len(), 40);
    let ssh_pub = report["ssh_signing_public_key"].as_str().unwrap();
    assert!(ssh_pub.starts_with("ssh-ed25519 "));

    let host_toml_raw = fs::read_to_string(state_dir.join("host.toml")).unwrap();
    let host_cfg = HostConfig::from_toml_str(&host_toml_raw).expect("host.toml must be valid");
    assert_eq!(host_cfg.signing.codesign_cert_sha1, cert_sha1);

    // 2. --import-github-app imports PEM + webhook secret and deletes the PEM file when --delete-pem is set
    let pem_path = dir.path().join("tsf-factory.private-key.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", pem_path.to_str().unwrap(), "2048"])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(pem_path.exists());

    let out_gh = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--import-github-app",
            "--owner",
            "mikeacjones",
            "--app-slug",
            "tsf-factory",
            "--app-id",
            "424242",
            "--installation-id",
            "989898",
            "--pem-file",
            pem_path.to_str().unwrap(),
            "--delete-pem",
            "--skip-codesign",
        ])
        .env("TSF_WEBHOOK_SECRET", "super-secret-webhook-hex-123456")
        .output()
        .unwrap();
    assert!(
        out_gh.status.success(),
        "import-github-app failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_gh.stdout),
        String::from_utf8_lossy(&out_gh.stderr)
    );
    assert!(
        !pem_path.exists(),
        ".pem file MUST be shredded/removed after Keychain import"
    );

    let host_cfg2 =
        HostConfig::from_toml_str(&fs::read_to_string(state_dir.join("host.toml")).unwrap())
            .unwrap();
    let app = host_cfg2.github.apps.get("mikeacjones").unwrap();
    assert_eq!(app.app_id, 424_242);
    assert_eq!(app.installation_id, 989_898);
    assert_eq!(app.app_slug, "tsf-factory");

    // 3. --import-claude-token & --capture-agy & --write-temporal-profile
    let agy_src = dir.path().join("agy-src");
    fs::create_dir_all(&agy_src).unwrap();
    let tok_src = agy_src.join("antigravity-oauth-token");
    let scope_src = agy_src.join("credential-user-scope");
    fs::write(&tok_src, b"fake-agy-oauth-json").unwrap();
    fs::write(&scope_src, b"fake-agy-scope").unwrap();
    let temporal_toml = dir.path().join("temporal.toml");

    let out_creds = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--import-claude-token",
            "--capture-agy",
            "--agy-token-src",
            tok_src.to_str().unwrap(),
            "--agy-scope-src",
            scope_src.to_str().unwrap(),
            "--skip-agy-probe",
            "--write-temporal-profile",
            "--temporal-config-path",
            temporal_toml.to_str().unwrap(),
            "--skip-codesign",
        ])
        .env("TSF_CLAUDE_TOKEN", "sk-ant-oat01-test-token")
        .output()
        .unwrap();
    assert!(
        out_creds.status.success(),
        "import-claude-token/capture-agy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_creds.stdout),
        String::from_utf8_lossy(&out_creds.stderr)
    );

    let staged_tok = state_dir.join("auth/agy-runner/antigravity-oauth-token");
    assert_eq!(
        fs::metadata(&staged_tok).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let temporal_raw = fs::read_to_string(&temporal_toml).unwrap();
    assert!(temporal_raw.contains("[profile.factory]"));
    assert!(temporal_raw.contains("127.0.0.1:7333"));

    // 4. `tsf doctor` runs against the isolated state_dir (with WAL temporal.db & live TCP listener)
    let temporal_db = state_dir.join("temporal.db");
    {
        let conn = Connection::open(&temporal_db).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
    }
    let temporal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let temporal_addr = temporal_listener.local_addr().unwrap().to_string();

    let fake_gh = dir.path().join("gh-ok");
    fs::write(&fake_gh, "#!/bin/sh\necho 'Logged in to github.com as mikeacjones'\nexit 0\n")
        .unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_softnet = dir.path().join("softnet-nonroot");
    fs::write(&fake_softnet, b"fake").unwrap();
    fs::set_permissions(&fake_softnet, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_tart_ok = dir.path().join("tart-ok");
    fs::write(
        &fake_tart_ok,
        "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"-q\" ]; then\n  echo 'tsf-macos-xcode-27.2'\n  exit 0\nfi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fake_tart_ok, fs::Permissions::from_mode(0o755)).unwrap();

    // Stage factory codex credentials (0600) so codex_credentials host check passes (#100).
    let codex_auth_dir = state_dir.join("auth").join("codex-runner");
    fs::create_dir_all(&codex_auth_dir).unwrap();
    let codex_auth_file = codex_auth_dir.join("auth.json");
    fs::write(
        &codex_auth_file,
        r#"{"auth_mode":"chatgpt","tokens":{"access_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDB9.sig","refresh_token":"rt-test","id_token":"id-test","account_id":"acct-test"}}"#,
    )
    .unwrap();
    fs::set_permissions(&codex_auth_file, fs::Permissions::from_mode(0o600)).unwrap();

    let doctor_out = Command::new(tsf_bin())
        .args([
            "doctor",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--softnet-path",
            fake_softnet.to_str().unwrap(),
            "--tart-bin",
            fake_tart_ok.to_str().unwrap(),
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--ssd-floor-gib",
            "1",
            "--temporal-address",
            &temporal_addr,
            "--json",
        ])
        .output()
        .unwrap();

    // softnet is non-root in tempdir so doctor exits non-zero, while keychain/ssd/gh/agy/temporal/tart pass!
    assert!(!doctor_out.status.success());
    let checks: Vec<Value> =
        serde_json::from_slice(&doctor_out.stdout).expect("doctor --json must output JSON array");
    let status_of = |name: &str| {
        checks
            .iter()
            .find(|c| c["name"] == name)
            .and_then(|c| c["status"].as_str())
            .unwrap_or("missing")
    };
    assert_eq!(status_of("keychain_read"), "pass");
    assert_eq!(status_of("free_ssd_floor"), "pass");
    assert_eq!(status_of("agy_credentials"), "pass");
    assert_eq!(status_of("codex_credentials"), "pass");
    assert_eq!(status_of("gh_auth_status"), "pass");
    assert_eq!(status_of("temporal_db_wal"), "pass");
    assert_eq!(status_of("temporal_grpc_endpoint"), "pass");
    assert_eq!(status_of("tart_base_image"), "pass");
    assert_eq!(status_of("softnet_suid"), "fail");

    // Verify missing `tsf-macos-xcode-27.2` image fails `tart_base_image` in `tsf doctor`!
    let fake_tart_missing = dir.path().join("tart-missing");
    fs::write(
        &fake_tart_missing,
        "#!/bin/sh\necho 'other-vm-image'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_tart_missing, fs::Permissions::from_mode(0o755)).unwrap();
    let doctor_missing_tart = Command::new(tsf_bin())
        .args([
            "doctor",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--softnet-path",
            fake_softnet.to_str().unwrap(),
            "--tart-bin",
            fake_tart_missing.to_str().unwrap(),
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--ssd-floor-gib",
            "1",
            "--temporal-address",
            &temporal_addr,
            "--json",
        ])
        .output()
        .unwrap();
    let missing_checks: Vec<Value> =
        serde_json::from_slice(&doctor_missing_tart.stdout).expect("doctor --json array");
    assert_eq!(
        missing_checks
            .iter()
            .find(|c| c["name"] == "tart_base_image")
            .and_then(|c| c["status"].as_str()),
        Some("fail"),
        "Spec P2: tsf doctor MUST fail tart_base_image when tsf-macos-xcode-27.2 is absent!"
    );
    drop(temporal_listener);

    // 5. Verify `agy usage --json` probe unsets DBUS_SESSION_BUS_ADDRESS
    let fake_agy = dir.path().join("fake-agy");
    fs::write(
        &fake_agy,
        r#"#!/bin/sh
if [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
  echo "DBUS_SESSION_BUS_ADDRESS must be unset!" >&2
  exit 1
fi
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  echo '{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[]}}}'
  exit 0
fi
exit 2
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o755)).unwrap();

    let out_agy_probe = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--capture-agy",
            "--agy-token-src",
            tok_src.to_str().unwrap(),
            "--agy-scope-src",
            scope_src.to_str().unwrap(),
            "--skip-codesign",
            "--json",
        ])
        .env("TSF_AGY_BIN", fake_agy.to_str().unwrap())
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/should-be-unset")
        .output()
        .unwrap();
    assert!(
        out_agy_probe.status.success(),
        "agy probe with DBUS_SESSION_BUS_ADDRESS unset failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_agy_probe.stdout),
        String::from_utf8_lossy(&out_agy_probe.stderr)
    );
    let agy_report: Value = serde_json::from_slice(&out_agy_probe.stdout).unwrap();
    assert_eq!(agy_report["agy_probe_ok"], Value::Bool(true));
}

#[test]
fn auth_bootstrap_install_launch_agents_writes_three_plists_to_isolated_dir() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let agents_dir = dir.path().join("LaunchAgents");
    let logs_dir = dir.path().join("Logs");

    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--install-launch-agents",
            "--launch-agents-dir",
            agents_dir.to_str().unwrap(),
            "--logs-dir",
            logs_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("tsf auth bootstrap --install-launch-agents failed to spawn");
    assert!(
        out.status.success(),
        "install-launch-agents failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let installed = report["launch_agents_installed"]
        .as_array()
        .expect("launch_agents_installed array");
    assert_eq!(installed.len(), 3);
    assert!(agents_dir.join("com.mikeacjones.tsf.temporal.plist").exists());
    assert!(agents_dir.join("com.mikeacjones.tsf.worker.plist").exists());
    assert!(agents_dir.join("com.mikeacjones.tsf.ingress.plist").exists());

    let worker_plist =
        fs::read_to_string(agents_dir.join("com.mikeacjones.tsf.worker.plist")).unwrap();
    assert!(worker_plist.contains("<integer>2700</integer>"));
    assert!(worker_plist.contains("<key>TEMPORAL_CONFIG_FILE</key>"));
    assert!(worker_plist.contains("<key>PATH</key>"));
    assert!(!worker_plist.contains("EnableTransactions"));
}

#[test]
fn auth_bootstrap_capture_agy_finds_macos_application_support_scope_fallback() {
    let dir = TempDir::new().unwrap();
    let fake_home = dir.path().join("home");
    let state_dir = dir.path().join("state");

    let tok_dir = fake_home.join(".gemini/antigravity-cli");
    let scope_dir = fake_home.join("Library/Application Support/antigravity");
    fs::create_dir_all(&tok_dir).unwrap();
    fs::create_dir_all(&scope_dir).unwrap();
    fs::write(tok_dir.join("antigravity-oauth-token"), b"tok-macos").unwrap();
    fs::write(scope_dir.join("credential-user-scope"), b"scope-macos").unwrap();

    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--capture-agy",
            "--skip-agy-probe",
            "--skip-codesign",
            "--json",
        ])
        .env("HOME", fake_home.to_str().unwrap())
        .output()
        .expect("tsf auth bootstrap --capture-agy failed to spawn");
    assert!(
        out.status.success(),
        "capture-agy macOS fallback failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(state_dir.join("auth/agy-runner/antigravity-oauth-token")).unwrap(),
        b"tok-macos"
    );
    assert_eq!(
        fs::read(state_dir.join("auth/agy-runner/credential-user-scope")).unwrap(),
        b"scope-macos"
    );
}

#[test]
fn auth_bootstrap_init_ledger_creates_0600_wal_runs_ledger_db() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--init-ledger",
            "--json",
        ])
        .output()
        .expect("tsf auth bootstrap --init-ledger failed to spawn");
    assert!(
        out.status.success(),
        "init-ledger failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(report["runs_ledger_initialized"], Value::Bool(true));

    let ledger_path = state_dir.join("runs-ledger.db");
    assert!(ledger_path.exists());
    assert_eq!(
        fs::metadata(&ledger_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let conn = Connection::open(&ledger_path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
}

#[cfg(target_os = "macos")]
#[test]
fn auth_bootstrap_import_asc_key_validates_es256_shreds_source_and_passes_doctor_check() {
    use std::io::Write as _;
    use std::process::Stdio;
    use tsf_adapters::app_store_connect::{AscError, asc_keychain_account, load_asc_key_from_store};
    use tsf_adapters::keychain::{FactoryKeychain, KeychainError};

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    // 1. Initialize factory keychain
    let init = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--init-keychain",
            "--skip-codesign",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init-keychain failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // 2. Generate valid ECDSA P-256 PKCS#8 .p8 key
    let ec_path = dir.path().join("ec.pem");
    let p8_path = dir.path().join("AuthKey_ABC1234DEF.p8");
    assert!(
        Command::new("/usr/bin/openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                ec_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("/usr/bin/openssl")
            .args([
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                ec_path.to_str().unwrap(),
                "-out",
                p8_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let p8_text = fs::read_to_string(&p8_path).unwrap();

    // 3. Reject invalid/corrupt PEM cleanly without leaking content
    let bad_p8 = dir.path().join("bad.p8");
    fs::write(&bad_p8, "NOT-A-VALID-KEY-SECRET-MARKER-9999").unwrap();
    let bad_out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--import-asc-key",
            "--project",
            "audiobookshelf-ios",
            "--key-id",
            "ABC1234DEF",
            "--issuer-id",
            "11111111-2222-3333-4444-555555555555",
            "--asc-key-file",
            bad_p8.to_str().unwrap(),
            "--skip-asc-probe",
            "--skip-codesign",
        ])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let bad_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_out.stdout),
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert!(!bad_combined.contains("NOT-A-VALID-KEY-SECRET-MARKER-9999"));

    // 4. Import valid .p8 via --asc-key-file + --delete-asc-key (shreds file!)
    let import_out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--import-asc-key",
            "--project",
            "audiobookshelf-ios",
            "--key-id",
            "ABC1234DEF",
            "--issuer-id",
            "11111111-2222-3333-4444-555555555555",
            "--asc-key-file",
            p8_path.to_str().unwrap(),
            "--delete-asc-key",
            "--skip-asc-probe",
            "--skip-codesign",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        import_out.status.success(),
        "import-asc-key failed: stdout={} stderr={}",
        String::from_utf8_lossy(&import_out.stdout),
        String::from_utf8_lossy(&import_out.stderr)
    );
    assert!(!p8_path.exists(), "--delete-asc-key MUST shred and remove .p8 file");

    let stdout_str = String::from_utf8_lossy(&import_out.stdout);
    let stderr_str = String::from_utf8_lossy(&import_out.stderr);
    assert!(!stdout_str.contains("BEGIN PRIVATE KEY"));
    assert!(!stderr_str.contains("BEGIN PRIVATE KEY"));
    assert!(!stdout_str.contains("eyJ"));
    assert!(!stderr_str.contains("eyJ"));

    let report: Value = serde_json::from_str(&stdout_str).unwrap();
    assert_eq!(report["asc_key_project"], "audiobookshelf-ios");
    assert_eq!(report["asc_key_account"], "tsf-asc-key-audiobookshelf-ios");
    assert_eq!(report["asc_key_deleted"], true);

    // Verify Keychain ACL isolation: an unrelated binary (this test runner) cannot read the secret
    // stamped for `tsf` (`-25293`), while `tsf doctor` below reads it headlessly with UI disabled.
    let kc = FactoryKeychain::in_dir(&state_dir);
    let foreign_read = load_asc_key_from_store(
        &kc,
        &asc_keychain_account("audiobookshelf-ios"),
        None,
        None,
    );
    assert!(
        matches!(
            foreign_read,
            Err(AscError::SecretStore(KeychainError::AuthFailed { .. }))
        ),
        "unrelated binary must be denied Keychain read (-25293), got: {foreign_read:?}"
    );

    // 5. Verify --asc-key-stdin also works cleanly
    let mut child = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--import-asc-key",
            "--project",
            "stdin-ios-proj",
            "--key-id",
            "STDINKEY99",
            "--issuer-id",
            "22222222-3333-4444-5555-666666666666",
            "--asc-key-stdin",
            "--skip-asc-probe",
            "--skip-codesign",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(p8_text.as_bytes())
        .unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert!(
        stdin_out.status.success(),
        "stdin import failed: {}",
        String::from_utf8_lossy(&stdin_out.stderr)
    );
    let stdin_report: Value = serde_json::from_slice(&stdin_out.stdout).unwrap();
    assert_eq!(stdin_report["asc_key_project"], "stdin-ios-proj");
    assert_eq!(stdin_report["asc_key_account"], "tsf-asc-key-stdin-ios-proj");
    assert_eq!(stdin_report["asc_key_deleted"], false);

    // 6. Wire enabled [projects.testflight] in projects.toml for both imported projects
    //    (file + stdin) and confirm `tsf doctor` reads both headlessly and PASSes!
    let signing_kc = dir.path().join("tsf-release-signing.keychain-db");
    fs::write(&signing_kc, b"fake-signing-kc").unwrap();
    let fake_security = dir.path().join("fake-security");
    fs::write(
        &fake_security,
        "#!/bin/sh\necho '  1) AABBCCDDEEFF \"Apple Distribution: Michael Jones (TEAM123456)\"'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_security, fs::Permissions::from_mode(0o755)).unwrap();

    let projects_toml = format!(
        r#"version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[projects.testflight]
enabled = true
trigger = "explicit"
signing_user = "tsf-signer"
signing_keychain_path = "{kc}"
team_id = "TEAM123456"
asc_app_id = "6500000001"
bundle_id = "com.example.SpokenShelf"
scheme = "SpokenShelf"
signing_mode = "manual"
internal_only = false
internal_group_ids = ["group-internal-qa"]
processing_timeout_minutes = 45
build_number_floor = 1

[projects.testflight.profiles]
SpokenShelf = "SpokenShelf AppStore"

[[projects]]
project_id = "stdin-ios-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "stdin-ios-proj"
role = "primary"

[projects.testflight]
enabled = true
trigger = "explicit"
signing_user = "tsf-signer"
signing_keychain_path = "{kc}"
team_id = "TEAM123456"
asc_app_id = "6500000002"
bundle_id = "com.example.StdinApp"
scheme = "StdinApp"
signing_mode = "manual"
internal_only = false
internal_group_ids = ["group-internal-qa"]
processing_timeout_minutes = 45
build_number_floor = 1

[projects.testflight.profiles]
StdinApp = "StdinApp AppStore"
"#,
        kc = signing_kc.display()
    );
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    let fake_softnet = dir.path().join("softnet-nonroot");
    fs::write(&fake_softnet, b"fake").unwrap();
    let fake_gh = dir.path().join("gh-ok");
    fs::write(&fake_gh, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();
    let fake_tart = dir.path().join("tart-ok");
    fs::write(&fake_tart, "#!/bin/sh\necho 'tsf-macos-xcode-27.2'\nexit 0\n").unwrap();
    fs::set_permissions(&fake_tart, fs::Permissions::from_mode(0o755)).unwrap();

    let doc_out = Command::new(tsf_bin())
        .args([
            "doctor",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--softnet-path",
            fake_softnet.to_str().unwrap(),
            "--tart-bin",
            fake_tart.to_str().unwrap(),
            "--gh-bin",
            fake_gh.to_str().unwrap(),
            "--ssd-floor-gib",
            "1",
            "--json",
        ])
        .env("TSF_SECURITY_BIN", fake_security.to_str().unwrap())
        .output()
        .unwrap();

    let checks: Vec<Value> = serde_json::from_slice(&doc_out.stdout).unwrap_or_else(|e| {
        panic!(
            "doctor JSON array parse failed: {e}; stdout={} stderr={}",
            String::from_utf8_lossy(&doc_out.stdout),
            String::from_utf8_lossy(&doc_out.stderr)
        )
    });
    let status_of = |name: &str| {
        checks
            .iter()
            .find(|c| c["name"] == name)
            .and_then(|c| c["status"].as_str())
            .unwrap_or("missing")
    };
    assert_eq!(status_of("release_staging_asc_key:audiobookshelf-ios"), "pass");
    assert_eq!(status_of("release_staging_signing:audiobookshelf-ios"), "pass");
    assert_eq!(status_of("release_staging_asc_key:stdin-ios-proj"), "pass");
    assert_eq!(status_of("release_staging_signing:stdin-ios-proj"), "pass");
}

#[test]
fn codex_p2_6_write_temporal_profile_honors_custom_temporal_profile() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let agents_dir = dir.path().join("LaunchAgents");
    let logs_dir = dir.path().join("Logs");
    let custom_toml = dir.path().join("custom-temporal.toml");

    // 1. Custom `--temporal-profile` combined with `--write-temporal-profile --install-launch-agents`
    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--write-temporal-profile",
            "--install-launch-agents",
            "--temporal-config-path",
            custom_toml.to_str().unwrap(),
            "--temporal-profile",
            "custom-staging",
            "--temporal-address",
            "127.0.0.1:7444",
            "--temporal-namespace",
            "staging-ns",
            "--launch-agents-dir",
            agents_dir.to_str().unwrap(),
            "--logs-dir",
            logs_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("tsf auth bootstrap failed to spawn");
    assert!(
        out.status.success(),
        "custom temporal profile bootstrap failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let rendered = fs::read_to_string(&custom_toml).unwrap();
    let parsed: toml::Table = toml::from_str(&rendered).unwrap();
    let profiles = parsed["profile"].as_table().expect("profile table");
    assert!(
        profiles.contains_key("custom-staging"),
        "P2 #6: temporal.toml MUST write [profile.custom-staging], got:\n{rendered}"
    );
    assert!(
        !profiles.contains_key("factory"),
        "P2 #6: temporal.toml MUST NOT hardcode [profile.factory] when custom profile requested:\n{rendered}"
    );
    let custom_tbl = profiles["custom-staging"].as_table().unwrap();
    assert_eq!(custom_tbl["address"].as_str(), Some("127.0.0.1:7444"));
    assert_eq!(custom_tbl["namespace"].as_str(), Some("staging-ns"));

    // Verify installed worker and ingress LaunchAgents reference the same custom profile!
    let worker_plist =
        fs::read_to_string(agents_dir.join("com.mikeacjones.tsf.worker.plist")).unwrap();
    let ingress_plist =
        fs::read_to_string(agents_dir.join("com.mikeacjones.tsf.ingress.plist")).unwrap();
    assert!(
        worker_plist.contains("<string>custom-staging</string>"),
        "worker plist must match custom-staging profile: {worker_plist}"
    );
    assert!(
        ingress_plist.contains("<string>custom-staging</string>"),
        "ingress plist must match custom-staging profile: {ingress_plist}"
    );

    // 2. Omitting `--temporal-profile` still defaults cleanly to `[profile.factory]`.
    let default_toml = dir.path().join("default-temporal.toml");
    let out_default = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--write-temporal-profile",
            "--temporal-config-path",
            default_toml.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("tsf auth bootstrap default failed to spawn");
    assert!(out_default.status.success());
    let default_rendered = fs::read_to_string(&default_toml).unwrap();
    let default_parsed: toml::Table = toml::from_str(&default_rendered).unwrap();
    let default_profiles = default_parsed["profile"].as_table().unwrap();
    assert!(default_profiles.contains_key("factory"));
}

#[cfg(target_os = "macos")]
#[test]
fn codex_p1_1_import_github_app_acquires_host_config_flock_before_keychain_writes() {
    use std::time::Duration;
    use tsf_adapters::host_checks::HostConfigFlockGuard;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let pem_path = dir.path().join("app.pem");
    let pem_contents =
        "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEY\n-----END RSA PRIVATE KEY-----\n";
    fs::write(&pem_path, pem_contents).unwrap();

    // Acquire the exclusive `.host.toml.lock` BEFORE launching `--import-github-app`.
    let lock = HostConfigFlockGuard::acquire(&state_dir).unwrap();

    let child = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--import-github-app",
            "--owner",
            "mikeacjones",
            "--app-slug",
            "tsf-factory",
            "--app-id",
            "555111",
            "--installation-id",
            "666222",
            "--pem-file",
            pem_path.to_str().unwrap(),
            "--skip-codesign",
            "--json",
        ])
        .env("TSF_WEBHOOK_SECRET", "webhook-secret-lock-test")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn tsf auth bootstrap --import-github-app");

    // While we hold `.host.toml.lock`, `--import-github-app` MUST block BEFORE initializing or
    // writing Keychain entries (`tsf.keychain-db` / `tsf.keychain.pass`) or `host.toml`!
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !state_dir.join("tsf.keychain-db").exists()
            && !state_dir.join("keychain.pass").exists()
            && !state_dir.join("host.toml").exists(),
        "P1 #1: --import-github-app MUST acquire HostConfigFlockGuard BEFORE touching Keychain or host.toml!"
    );

    // Release `.host.toml.lock` and verify the import completes cleanly across Keychain + host.toml.
    drop(lock);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "import-github-app failed after lock release: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        state_dir.join("tsf.keychain-db").is_file() && state_dir.join("keychain.pass").is_file(),
        "Keychain files must be initialized after releasing HostConfigFlockGuard"
    );
    // Confirm both Keychain item metadata records exist in the isolated keychain.
    for account in [
        "github-app-pem-mikeacjones",
        "github-webhook-secret-mikeacjones",
    ] {
        let find_out = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                tsf_adapters::keychain::KEYCHAIN_SERVICE,
                "-a",
                account,
                state_dir.join("tsf.keychain-db").to_str().unwrap(),
            ])
            .output()
            .expect("invoke /usr/bin/security");
        assert!(
            find_out.status.success(),
            "expected Keychain item '{account}' after import: stderr={}",
            String::from_utf8_lossy(&find_out.stderr)
        );
    }

    let host_cfg =
        HostConfig::from_toml_str(&fs::read_to_string(state_dir.join("host.toml")).unwrap())
            .unwrap();
    let app = host_cfg.github.apps.get("mikeacjones").unwrap();
    assert_eq!(app.app_id, 555_111);
    assert_eq!(app.installation_id, 666_222);
}

#[test]
fn codex_p2_10_reconcile_temporal_honors_trimmed_custom_profile_and_explicit_config_path() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let custom_toml = dir.path().join("custom-reconcile-temporal.toml");

    // Grab an unused ephemeral loopback port so gRPC connect fails fast with a Connect error
    // targeting that exact address from `[profile.custom-staging]`.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    fs::write(
        &custom_toml,
        format!("[profile.custom-staging]\naddress = \"{closed_addr}\"\nnamespace = \"staging-ns\"\n"),
    )
    .unwrap();

    // Run `--reconcile-temporal` WITHOUT `--temporal-address`, passing padded `--temporal-profile`
    // and explicit `--temporal-config-path`. It must resolve `[profile.custom-staging]` from
    // `custom_toml` (not fail with EnvConfig looking for `factory` or untrimmed profile name!).
    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--reconcile-temporal",
            "--temporal-config-path",
            custom_toml.to_str().unwrap(),
            "--temporal-profile",
            "  custom-staging  ",
            "--skip-codesign",
        ])
        .env("HOME", dir.path().to_str().unwrap())
        .env_remove("TEMPORAL_CONFIG_FILE")
        .output()
        .expect("spawn tsf auth bootstrap --reconcile-temporal");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("failed to connect to Temporal server"),
        "P2 #10: expected Temporal Connect error (proving trimmed profile + explicit config path loaded), got: {stderr}"
    );
    assert!(
        !stderr.contains("failed to load Temporal envconfig profile"),
        "P2 #10: must NOT fail envconfig loading when explicit --temporal-config-path defines custom-staging: {stderr}"
    );

    // Asking for a nonexistent padded profile must report the trimmed profile name in EnvConfig error.
    let out_missing = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--reconcile-temporal",
            "--temporal-config-path",
            custom_toml.to_str().unwrap(),
            "--temporal-profile",
            "  missing-profile  ",
            "--skip-codesign",
        ])
        .env("HOME", dir.path().to_str().unwrap())
        .env_remove("TEMPORAL_CONFIG_FILE")
        .output()
        .expect("spawn tsf auth bootstrap --reconcile-temporal missing profile");
    assert!(!out_missing.status.success());
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(
        stderr_missing.contains("profile 'missing-profile'"),
        "P2 #10: expected trimmed profile name in envconfig error, got: {stderr_missing}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn codex_p1_5_init_keychain_blocks_on_host_config_flock_before_touching_ssh_signing_pub() {
    use std::time::Duration;
    use tsf_adapters::host_checks::HostConfigFlockGuard;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Acquire `.host.toml.lock` (`HostConfigFlockGuard`) BEFORE launching `--init-keychain`.
    let lock = HostConfigFlockGuard::acquire(&state_dir).unwrap();

    let child = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--init-keychain",
            "--skip-codesign",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn tsf auth bootstrap --init-keychain");

    // While we hold `.host.toml.lock`, `--init-keychain` MUST block BEFORE touching
    // `tsf.keychain-db`, `ssh-signing.pub`, or `host.toml`!
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !state_dir.join("ssh-signing.pub").exists()
            && !state_dir.join("tsf.keychain-db").exists()
            && !state_dir.join("host.toml").exists(),
        "P1 #5: --init-keychain MUST block on HostConfigFlockGuard BEFORE creating Keychain, ssh-signing.pub, or host.toml!"
    );

    // Release `.host.toml.lock` and verify `--init-keychain` finishes cleanly and writes matching files.
    drop(lock);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "init-keychain failed after lock release: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(state_dir.join("tsf.keychain-db").is_file());
    assert!(state_dir.join("ssh-signing.pub").is_file());
    assert!(state_dir.join("host.toml").is_file());
    let pub_text = fs::read_to_string(state_dir.join("ssh-signing.pub")).unwrap();
    assert!(
        pub_text.trim().starts_with("ssh-ed25519 "),
        "ssh-signing.pub must contain a valid Ed25519 OpenSSH public key, got: {pub_text}"
    );
}

#[test]
fn codex_p2_8_temporal_config_file_env_unified_across_profile_write_launch_agents_and_reconcile() {
    use std::net::TcpListener;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let agents_dir = dir.path().join("LaunchAgents");
    let logs_dir = dir.path().join("logs");
    let env_temporal_cfg = dir.path().join("custom-env").join("temporal.toml");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&agents_dir).unwrap();
    fs::create_dir_all(&logs_dir).unwrap();

    // Grab an unused ephemeral loopback port so `--reconcile-temporal` attempts to connect to the
    // exact address written into `$TEMPORAL_CONFIG_FILE`.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    // 1. Run `--write-temporal-profile` + `--install-launch-agents` WITHOUT `--temporal-config-path`
    //    while `TEMPORAL_CONFIG_FILE` is set in the environment!
    let out = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--write-temporal-profile",
            "--temporal-address",
            &closed_addr,
            "--temporal-namespace",
            "env-ns",
            "--temporal-profile",
            "env-prof",
            "--install-launch-agents",
            "--launch-agents-dir",
            agents_dir.to_str().unwrap(),
            "--logs-dir",
            logs_dir.to_str().unwrap(),
            "--skip-codesign",
            "--json",
        ])
        .env("HOME", dir.path().to_str().unwrap())
        .env("TEMPORAL_CONFIG_FILE", env_temporal_cfg.to_str().unwrap())
        .output()
        .expect("spawn tsf auth bootstrap with TEMPORAL_CONFIG_FILE");
    assert!(
        out.status.success(),
        "bootstrap with TEMPORAL_CONFIG_FILE failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Profile MUST have been written to `$TEMPORAL_CONFIG_FILE` (NOT `$HOME/.config/temporalio/temporal.toml`)!
    assert!(
        env_temporal_cfg.is_file(),
        "P2 #8: --write-temporal-profile MUST honor TEMPORAL_CONFIG_FILE"
    );
    assert!(
        !dir.path()
            .join(".config")
            .join("temporalio")
            .join("temporal.toml")
            .exists(),
        "P2 #8: default $HOME temporal.toml must NOT be created when TEMPORAL_CONFIG_FILE is set"
    );
    let written = fs::read_to_string(&env_temporal_cfg).unwrap();
    assert!(written.contains("[profile.env-prof]") && written.contains(&closed_addr));

    // LaunchAgent plists MUST embed the exact `$TEMPORAL_CONFIG_FILE` path!
    let worker_plist =
        fs::read_to_string(agents_dir.join("com.mikeacjones.tsf.worker.plist")).unwrap();
    let ingress_plist =
        fs::read_to_string(agents_dir.join("com.mikeacjones.tsf.ingress.plist")).unwrap();
    assert!(
        worker_plist.contains(env_temporal_cfg.to_str().unwrap())
            && ingress_plist.contains(env_temporal_cfg.to_str().unwrap()),
        "P2 #8: LaunchAgent plists MUST embed resolved TEMPORAL_CONFIG_FILE path, got:\n{worker_plist}\n{ingress_plist}"
    );

    // 2. Run `--reconcile-temporal` WITHOUT `--temporal-config-path` or `--temporal-address`
    //    while `TEMPORAL_CONFIG_FILE` is set -> MUST resolve `[profile.env-prof]` from `env_temporal_cfg`!
    let out_rec = Command::new(tsf_bin())
        .args([
            "auth",
            "bootstrap",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--reconcile-temporal",
            "--temporal-profile",
            "env-prof",
            "--skip-codesign",
        ])
        .env("HOME", dir.path().to_str().unwrap())
        .env("TEMPORAL_CONFIG_FILE", env_temporal_cfg.to_str().unwrap())
        .output()
        .expect("spawn --reconcile-temporal with TEMPORAL_CONFIG_FILE");
    assert!(!out_rec.status.success());
    let stderr = String::from_utf8_lossy(&out_rec.stderr);
    assert!(
        stderr.contains("failed to connect to Temporal server")
            && !stderr.contains("failed to load Temporal envconfig profile"),
        "P2 #8: --reconcile-temporal MUST resolve profile from TEMPORAL_CONFIG_FILE, got: {stderr}"
    );
}
