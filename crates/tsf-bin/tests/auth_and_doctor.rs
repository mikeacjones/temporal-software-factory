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
